#include "v8trace/pftrace_reader.h"
#include <zlib.h>
#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>
#include <fstream>
#include <map>
#include <unordered_map>

namespace v8trace {
namespace {

void require_pb(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(msg);
}

void check_pb_cancel(const std::atomic_bool* stop) {
  if (stop && stop->load(std::memory_order_relaxed)) {
    throw std::runtime_error("Native pftrace decode cancelled");
  }
}

struct Slice {
  const uint8_t* data = nullptr;
  size_t size = 0;
  size_t pos = 0;

  bool eof() const noexcept { return pos >= size; }
  size_t remaining() const noexcept { return pos <= size ? size - pos : 0; }

  bool read_varint(uint64_t& out) noexcept {
    uint64_t value = 0;
    unsigned shift = 0;
    while (pos < size && shift < 64) {
      const uint8_t byte = data[pos++];
      value |= uint64_t(byte & 0x7Fu) << shift;
      if ((byte & 0x80u) == 0) {
        out = value;
        return true;
      }
      shift += 7;
    }
    return false;
  }

  bool read_fixed32(uint32_t& out) noexcept {
    if (remaining() < 4) return false;
    std::memcpy(&out, data + pos, 4);
    pos += 4;
    return true;
  }

  bool read_fixed64(uint64_t& out) noexcept {
    if (remaining() < 8) return false;
    std::memcpy(&out, data + pos, 8);
    pos += 8;
    return true;
  }

  bool read_bytes(std::string_view& out) noexcept {
    uint64_t len = 0;
    if (!read_varint(len) || len > remaining()) return false;
    out = std::string_view(reinterpret_cast<const char*>(data + pos), size_t(len));
    pos += size_t(len);
    return true;
  }

  bool skip(uint32_t wire_type) noexcept {
    uint64_t tmp = 0;
    uint32_t tmp32 = 0;
    std::string_view bytes;
    switch (wire_type) {
      case 0: return read_varint(tmp);
      case 1: return read_fixed64(tmp);
      case 2: return read_bytes(bytes);
      case 5: return read_fixed32(tmp32);
      default: return false;
    }
  }
};

Slice make_slice(std::string_view sv) noexcept {
  return Slice{reinterpret_cast<const uint8_t*>(sv.data()), sv.size(), 0};
}

struct SeqClock {
  uint64_t current_ticks = 0;
  uint64_t base_ticks = 0;
  uint64_t base_ref_ns = 0;
  uint64_t unit_multiplier_ns = 1;
  bool is_incremental = false;
  bool has_ref = false;
};

struct SequenceState {
  std::unordered_map<uint64_t, std::string> categories;
  std::unordered_map<uint64_t, std::string> names;
  std::unordered_map<uint64_t, std::string> annotation_names;
  std::unordered_map<uint64_t, std::string> annotation_strings;
  uint64_t default_track_uuid = 0;
  uint32_t default_timestamp_clock_id = 0;
  bool saw_packet_drop = false;
  std::unordered_map<uint32_t, SeqClock> clocks;

  void clear_interned_tables() {
    categories.clear();
    names.clear();
    annotation_names.clear();
    annotation_strings.clear();
    saw_packet_drop = false;
  }

  void clear_incremental() {
    clear_interned_tables();
    default_track_uuid = 0;
    default_timestamp_clock_id = 0;
    clocks.clear();
  }
};

struct TrackInfo {
  uint64_t uuid = 0;
  uint64_t parent_uuid = 0;
  bool has_pid = false;
  bool has_tid = false;
  int64_t pid = 0;
  int64_t tid = 0;
  std::string name;
};

using InternedPairList = std::vector<std::pair<uint64_t, std::string>>;

void parse_interned_pair(std::string_view msg, InternedPairList& out) {
  auto s = make_slice(msg);
  uint64_t iid = 0;
  std::string val;
  while (!s.eof()) {
    uint64_t tag = 0;
    require_pb(s.read_varint(tag), "Corrupt interned pair tag in pftrace");
    const uint32_t field = uint32_t(tag >> 3);
    const uint32_t wire = uint32_t(tag & 7u);
    if (field == 1 && wire == 0) {
      require_pb(s.read_varint(iid), "Corrupt interned iid");
    } else if (field == 2 && wire == 2) {
      std::string_view sv;
      require_pb(s.read_bytes(sv), "Corrupt interned string");
      val.assign(sv.data(), sv.size());
    } else {
      require_pb(s.skip(wire), "Unsupported wire type in interned pair");
    }
  }
  if (iid != 0) out.emplace_back(iid, std::move(val));
}

struct ParsedInternedData {
  InternedPairList categories;
  InternedPairList names;
  InternedPairList annotation_names;
  InternedPairList annotation_strings;
};

ParsedInternedData parse_interned_data_entries(std::string_view msg) {
  ParsedInternedData parsed;
  auto s = make_slice(msg);
  while (!s.eof()) {
    uint64_t tag = 0;
    require_pb(s.read_varint(tag), "Corrupt InternedData tag");
    const uint32_t field = uint32_t(tag >> 3);
    const uint32_t wire = uint32_t(tag & 7u);
    if (wire == 2 && (field == 1 || field == 2 || field == 3 || field == 29)) {
      std::string_view sub;
      require_pb(s.read_bytes(sub), "Corrupt InternedData entry");
      if (field == 1) parse_interned_pair(sub, parsed.categories);
      else if (field == 2) parse_interned_pair(sub, parsed.names);
      else if (field == 3) parse_interned_pair(sub, parsed.annotation_names);
      else if (field == 29) parse_interned_pair(sub, parsed.annotation_strings);
    } else {
      require_pb(s.skip(wire), "Unsupported wire type in InternedData");
    }
  }
  return parsed;
}

bool interned_conflicts(const InternedPairList& incoming,
                        const std::unordered_map<uint64_t, std::string>& existing) {
  for (const auto& [iid, val] : incoming) {
    auto it = existing.find(iid);
    if (it != existing.end() && it->second != val) return true;
  }
  return false;
}

void apply_interned_entries(InternedPairList& incoming,
                            std::unordered_map<uint64_t, std::string>& target) {
  for (auto& [iid, val] : incoming) target[iid] = std::move(val);
}

void parse_trace_packet_defaults(std::string_view msg, SequenceState& seq) {
  auto s = make_slice(msg);
  while (!s.eof()) {
    uint64_t tag = 0;
    require_pb(s.read_varint(tag), "Corrupt TracePacketDefaults tag");
    const uint32_t field = uint32_t(tag >> 3);
    const uint32_t wire = uint32_t(tag & 7u);
    if (field == 58 && wire == 0) {
      uint64_t v = 0;
      require_pb(s.read_varint(v), "Corrupt TracePacketDefaults timestamp_clock_id");
      seq.default_timestamp_clock_id = static_cast<uint32_t>(v);
    } else if (field == 11 && wire == 2) {
      std::string_view ted;
      require_pb(s.read_bytes(ted), "Corrupt TrackEventDefaults");
      auto ts = make_slice(ted);
      while (!ts.eof()) {
        uint64_t ttag = 0;
        require_pb(ts.read_varint(ttag), "Corrupt TrackEventDefaults tag");
        const uint32_t tf = uint32_t(ttag >> 3);
        const uint32_t tw = uint32_t(ttag & 7u);
        if (tf == 11 && tw == 0) {
          require_pb(ts.read_varint(seq.default_track_uuid), "Corrupt default track_uuid");
        } else {
          require_pb(ts.skip(tw), "Unsupported TrackEventDefaults field");
        }
      }
    } else {
      require_pb(s.skip(wire), "Unsupported TracePacketDefaults field");
    }
  }
}

void parse_clock_snapshot(std::string_view msg, SequenceState& seq) {
  struct RawClock {
    uint32_t id = 0;
    uint64_t ts = 0;
    uint64_t unit_multiplier_ns = 1;
    bool is_incremental = false;
  };
  std::vector<RawClock> items;
  auto s = make_slice(msg);
  while (!s.eof()) {
    uint64_t tag = 0;
    require_pb(s.read_varint(tag), "Corrupt ClockSnapshot tag");
    const uint32_t field = uint32_t(tag >> 3);
    const uint32_t wire = uint32_t(tag & 7u);
    if (field == 1 && wire == 2) {
      std::string_view clk_sv;
      require_pb(s.read_bytes(clk_sv), "Corrupt ClockSnapshot Clock");
      auto cs = make_slice(clk_sv);
      RawClock rc;
      while (!cs.eof()) {
        uint64_t ctag = 0;
        require_pb(cs.read_varint(ctag), "Corrupt Clock tag");
        const uint32_t cf = uint32_t(ctag >> 3);
        const uint32_t cw = uint32_t(ctag & 7u);
        if (cf == 1 && cw == 0) {
          uint64_t v = 0;
          require_pb(cs.read_varint(v), "Corrupt Clock clock_id");
          rc.id = static_cast<uint32_t>(v);
        } else if (cf == 2 && cw == 0) {
          require_pb(cs.read_varint(rc.ts), "Corrupt Clock timestamp");
        } else if (cf == 3 && cw == 0) {
          uint64_t v = 0;
          require_pb(cs.read_varint(v), "Corrupt Clock is_incremental");
          rc.is_incremental = (v != 0);
        } else if (cf == 4 && cw == 0) {
          uint64_t v = 0;
          require_pb(cs.read_varint(v), "Corrupt Clock unit_multiplier_ns");
          if (v > 0) rc.unit_multiplier_ns = v;
        } else {
          require_pb(cs.skip(cw), "Unsupported Clock field");
        }
      }
      if (rc.id != 0) items.push_back(rc);
    } else {
      require_pb(s.skip(wire), "Unsupported ClockSnapshot field");
    }
  }
  bool has_ref = false;
  uint64_t ref_ns = 0;
  for (const auto& c : items) {
    if (c.id == 6) { has_ref = true; ref_ns = c.ts * c.unit_multiplier_ns; break; }
    if (c.id == 3 && !has_ref) { has_ref = true; ref_ns = c.ts * c.unit_multiplier_ns; }
  }
  for (const auto& c : items) {
    if (c.id >= 64) {
      seq.clocks[c.id] = SeqClock{c.ts, c.ts, ref_ns, c.unit_multiplier_ns ? c.unit_multiplier_ns : 1ULL, c.is_incremental, has_ref};
    }
  }
}

void parse_track_descriptor(std::string_view msg, std::unordered_map<uint64_t, TrackInfo>& tracks) {
  auto s = make_slice(msg);
  TrackInfo info;
  while (!s.eof()) {
    uint64_t tag = 0;
    require_pb(s.read_varint(tag), "Corrupt TrackDescriptor tag");
    const uint32_t field = uint32_t(tag >> 3);
    const uint32_t wire = uint32_t(tag & 7u);
    if (field == 1 && wire == 0) {
      require_pb(s.read_varint(info.uuid), "Corrupt TrackDescriptor uuid");
    } else if (field == 5 && wire == 0) {
      require_pb(s.read_varint(info.parent_uuid), "Corrupt TrackDescriptor parent_uuid");
    } else if ((field == 2 || field == 10) && wire == 2) {
      std::string_view sv;
      require_pb(s.read_bytes(sv), "Corrupt TrackDescriptor name");
      if (info.name.empty()) info.name.assign(sv.data(), sv.size());
    } else if (field == 3 && wire == 2) {
      std::string_view proc;
      require_pb(s.read_bytes(proc), "Corrupt ProcessDescriptor");
      auto ps = make_slice(proc);
      while (!ps.eof()) {
        uint64_t ptag = 0;
        require_pb(ps.read_varint(ptag), "Corrupt ProcessDescriptor tag");
        const uint32_t pf = uint32_t(ptag >> 3);
        const uint32_t pw = uint32_t(ptag & 7u);
        if (pf == 1 && pw == 0) {
          uint64_t v = 0;
          require_pb(ps.read_varint(v), "Corrupt ProcessDescriptor pid");
          info.pid = static_cast<int32_t>(v);
          info.has_pid = true;
        } else if (pf == 6 && pw == 2) {
          std::string_view sv;
          require_pb(ps.read_bytes(sv), "Corrupt ProcessDescriptor name");
          if (info.name.empty()) info.name.assign(sv.data(), sv.size());
        } else {
          require_pb(ps.skip(pw), "Unsupported ProcessDescriptor field");
        }
      }
    } else if (field == 4 && wire == 2) {
      std::string_view th;
      require_pb(s.read_bytes(th), "Corrupt ThreadDescriptor");
      auto ts = make_slice(th);
      while (!ts.eof()) {
        uint64_t ttag = 0;
        require_pb(ts.read_varint(ttag), "Corrupt ThreadDescriptor tag");
        const uint32_t tf = uint32_t(ttag >> 3);
        const uint32_t tw = uint32_t(ttag & 7u);
        if (tf == 1 && tw == 0) {
          uint64_t v = 0;
          require_pb(ts.read_varint(v), "Corrupt ThreadDescriptor pid");
          info.pid = static_cast<int32_t>(v);
          info.has_pid = true;
        } else if (tf == 2 && tw == 0) {
          uint64_t v = 0;
          require_pb(ts.read_varint(v), "Corrupt ThreadDescriptor tid");
          info.tid = static_cast<int64_t>(v);
          info.has_tid = true;
        } else if (tf == 5 && tw == 2) {
          std::string_view sv;
          require_pb(ts.read_bytes(sv), "Corrupt ThreadDescriptor name");
          if (info.name.empty()) info.name.assign(sv.data(), sv.size());
        } else {
          require_pb(ts.skip(tw), "Unsupported ThreadDescriptor field");
        }
      }
    } else {
      require_pb(s.skip(wire), "Unsupported TrackDescriptor field");
    }
  }
  if (info.uuid != 0) {
    auto& slot = tracks[info.uuid];
    slot.uuid = info.uuid;
    if (info.parent_uuid != 0) slot.parent_uuid = info.parent_uuid;
    if (info.has_pid) { slot.pid = info.pid; slot.has_pid = true; }
    if (info.has_tid) { slot.tid = info.tid; slot.has_tid = true; }
    if (!info.name.empty()) slot.name = std::move(info.name);
  }
}

void resolve_track_pid_tid(uint64_t uuid, const std::unordered_map<uint64_t, TrackInfo>& tracks,
                           int64_t& pid, int64_t& tid, bool& has_pid, bool& has_tid) {
  uint64_t cursor = uuid;
  for (int depth = 0; depth < 8 && cursor != 0; ++depth) {
    auto it = tracks.find(cursor);
    if (it == tracks.end()) break;
    if (!has_pid && it->second.has_pid) { pid = it->second.pid; has_pid = true; }
    if (!has_tid && it->second.has_tid) { tid = it->second.tid; has_tid = true; }
    if (has_pid && has_tid) break;
    cursor = it->second.parent_uuid;
  }
}

std::pair<std::string, Json> parse_debug_annotation(std::string_view msg, const SequenceState& seq, unsigned depth = 0) {
  require_pb(depth <= 32, "DebugAnnotation nesting exceeded 32");
  auto s = make_slice(msg);
  std::string name;
  uint64_t name_iid = 0;
  Json value = nullptr;
  bool has_dict = false, has_array = false;
  Json dict_obj = Json::object();
  Json arr_obj = Json::array();

  while (!s.eof()) {
    uint64_t tag = 0;
    require_pb(s.read_varint(tag), "Corrupt DebugAnnotation tag");
    const uint32_t field = uint32_t(tag >> 3);
    const uint32_t wire = uint32_t(tag & 7u);
    if (field == 1 && wire == 0) {
      require_pb(s.read_varint(name_iid), "Corrupt DebugAnnotation name_iid");
    } else if (field == 10 && wire == 2) {
      std::string_view sv;
      require_pb(s.read_bytes(sv), "Corrupt DebugAnnotation name");
      name.assign(sv.data(), sv.size());
    } else if (field == 2 && wire == 0) {
      uint64_t b = 0;
      require_pb(s.read_varint(b), "Corrupt DebugAnnotation bool");
      value = (b != 0);
    } else if (field == 3 && wire == 0) {
      uint64_t u = 0;
      require_pb(s.read_varint(u), "Corrupt DebugAnnotation uint64");
      value = u;
    } else if (field == 4 && wire == 0) {
      uint64_t raw = 0;
      require_pb(s.read_varint(raw), "Corrupt DebugAnnotation int64");
      value = static_cast<int64_t>(raw);
    } else if (field == 5 && wire == 1) {
      uint64_t bits = 0;
      require_pb(s.read_fixed64(bits), "Corrupt DebugAnnotation double");
      const double d = std::bit_cast<double>(bits);
      value = std::isfinite(d) ? Json(d) : Json(nullptr);
    } else if (field == 6 && wire == 2) {
      std::string_view sv;
      require_pb(s.read_bytes(sv), "Corrupt DebugAnnotation string");
      value = sanitize_utf8(sv);
    } else if (field == 17 && wire == 0) {
      uint64_t sid = 0;
      require_pb(s.read_varint(sid), "Corrupt DebugAnnotation string_value_iid");
      auto it = seq.annotation_strings.find(sid);
      value = it != seq.annotation_strings.end() ? Json(sanitize_utf8(it->second)) : Json("");
    } else if (field == 7 && wire == 0) {
      uint64_t ptr = 0;
      require_pb(s.read_varint(ptr), "Corrupt DebugAnnotation pointer");
      char buf[32];
      std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(ptr));
      value = std::string(buf);
    } else if (field == 9 && wire == 2) {
      std::string_view sv;
      require_pb(s.read_bytes(sv), "Corrupt DebugAnnotation legacy_json_value");
      try { value = parse(sv); } catch (...) { value = sanitize_utf8(sv); }
    } else if (field == 11 && wire == 2) {
      std::string_view sub;
      require_pb(s.read_bytes(sub), "Corrupt DebugAnnotation dict_entries");
      auto [k, v] = parse_debug_annotation(sub, seq, depth + 1);
      dict_obj[k] = std::move(v);
      has_dict = true;
    } else if (field == 12 && wire == 2) {
      std::string_view sub;
      require_pb(s.read_bytes(sub), "Corrupt DebugAnnotation array_values");
      auto [unused_k, v] = parse_debug_annotation(sub, seq, depth + 1);
      (void)unused_k;
      arr_obj.push_back(std::move(v));
      has_array = true;
    } else {
      require_pb(s.skip(wire), "Unsupported DebugAnnotation field");
    }
  }
  if (name.empty() && name_iid != 0) {
    auto it = seq.annotation_names.find(name_iid);
    if (it != seq.annotation_names.end()) {
      name = it->second;
    } else if (depth == 0) {
      name = "_iid_" + std::to_string(name_iid);
    }
  }
  if (has_dict) value = std::move(dict_obj);
  else if (has_array) value = std::move(arr_obj);
  return {std::move(name), std::move(value)};
}

Json parse_buffer_stats(std::string_view msg) {
  auto s = make_slice(msg);
  Json out = Json::object();
  while (!s.eof()) {
    uint64_t tag = 0;
    require_pb(s.read_varint(tag), "Corrupt BufferStats tag");
    const uint32_t field = uint32_t(tag >> 3);
    const uint32_t wire = uint32_t(tag & 7u);
    if (wire == 0) {
      uint64_t v = 0;
      require_pb(s.read_varint(v), "Corrupt BufferStats value");
      switch (field) {
        case 12: out["buffer_size"] = v; break;
        case 1: out["bytes_written"] = v; break;
        case 13: out["bytes_overwritten"] = v; break;
        case 14: out["bytes_read"] = v; break;
        case 2: out["chunks_written"] = v; break;
        case 10: out["chunks_rewritten"] = v; break;
        case 3: out["chunks_overwritten"] = v; break;
        case 18: out["chunks_discarded"] = v; break;
        case 17: out["chunks_read"] = v; break;
        case 11: out["chunks_committed_out_of_order"] = v; break;
        case 4: out["write_wrap_count"] = v; break;
        case 5: out["patches_succeeded"] = v; break;
        case 6: out["patches_failed"] = v; break;
        case 7: out["readaheads_succeeded"] = v; break;
        case 8: out["readaheads_failed"] = v; break;
        case 9: out["abi_violations"] = v; break;
        case 19: out["trace_writer_packet_loss"] = v; break;
        default: break;
      }
    } else {
      require_pb(s.skip(wire), "Unsupported BufferStats wire type");
    }
  }
  return out;
}

void parse_trace_stats(std::string_view msg, Json& stats) {
  auto s = make_slice(msg);
  Json bufs = Json::array();
  while (!s.eof()) {
    uint64_t tag = 0;
    require_pb(s.read_varint(tag), "Corrupt TraceStats tag");
    const uint32_t field = uint32_t(tag >> 3);
    const uint32_t wire = uint32_t(tag & 7u);
    if (field == 1 && wire == 2) {
      std::string_view sub;
      require_pb(s.read_bytes(sub), "Corrupt TraceStats buffer_stats");
      bufs.push_back(parse_buffer_stats(sub));
    } else if (wire == 0) {
      uint64_t v = 0;
      require_pb(s.read_varint(v), "Corrupt TraceStats counter");
      switch (field) {
        case 6: stats["traced_tracing_sessions"] = v; break;
        case 8: stats["traced_chunks_discarded"] = v; break;
        case 9: stats["traced_patches_discarded"] = v; break;
        case 10: stats["traced_invalid_packets"] = v; break;
        case 12: stats["traced_flushes_requested"] = v; break;
        case 13: stats["traced_flushes_succeeded"] = v; break;
        case 14: stats["traced_flushes_failed"] = v; break;
        case 15:
          if (v == 1) stats["traced_final_flush_succeeded"] = 1;
          else if (v == 2) stats["traced_final_flush_failed"] = 1;
          break;
        default: break;
      }
    } else {
      require_pb(s.skip(wire), "Unsupported TraceStats wire type");
    }
  }
  if (!bufs.empty()) stats["traced_buf"] = std::move(bufs);
}

struct DecodeContext {
  std::unordered_map<uint32_t, SequenceState> sequences;
  std::unordered_map<uint64_t, TrackInfo> tracks;
  Json stats = Json::object();
  bool has_stats = false;
  uint64_t packets = 0;
  uint64_t events = 0;
  uint64_t output_bytes = 0;
  uint64_t max_output_bytes = 0;
  std::ofstream* out = nullptr;
  std::string out_buf;
  const std::atomic_bool* stop = nullptr;

  void flush_buf() {
    if (out_buf.empty()) return;
    out->write(out_buf.data(), std::streamsize(out_buf.size()));
    require_pb(bool(*out), "Write decoded pftrace JSON failed");
    out_buf.clear();
  }

  void write_raw(std::string_view s) {
    require_pb(s.size() <= max_output_bytes - output_bytes, "Decoded native pftrace JSON exceeds byte budget");
    output_bytes += s.size();
    if (out_buf.size() + s.size() >= 262144) {
      flush_buf();
      if (s.size() >= 262144) {
        out->write(s.data(), std::streamsize(s.size()));
        require_pb(bool(*out), "Write decoded pftrace JSON failed");
        return;
      }
    }
    out_buf.append(s.data(), s.size());
  }

  void process_compressed_stream(std::string_view compressed_sv, unsigned depth) {
    z_stream stream{};
    require_pb(inflateInit(&stream) == Z_OK, "zlib inflateInit failed");
    struct Guard { z_stream* s; ~Guard() { inflateEnd(s); } } guard{&stream};
    stream.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(compressed_sv.data()));
    stream.avail_in = static_cast<uInt>(compressed_sv.size());
    std::string pending;
    pending.reserve(131072);
    size_t cursor = 0;
    uint64_t total_inflated = 0;
    char chunk[65536];
    auto compact = [&]() {
      if (cursor >= 65536) {
        pending.erase(0, cursor);
        cursor = 0;
      }
    };
    auto drain_packets = [&](bool final_pass) {
      while (cursor < pending.size()) {
        size_t p = cursor;
        auto try_varint = [&](uint64_t& val) -> bool {
          val = 0;
          unsigned shift = 0;
          while (p < pending.size() && shift < 64) {
            uint8_t b = static_cast<uint8_t>(pending[p++]);
            val |= uint64_t(b & 0x7Fu) << shift;
            if ((b & 0x80u) == 0) return true;
            shift += 7;
          }
          return false;
        };
        uint64_t ctag = 0;
        if (!try_varint(ctag)) {
          require_pb(!final_pass, "Corrupt inner Trace tag");
          break;
        }
        const uint32_t cf = uint32_t(ctag >> 3);
        const uint32_t cw = uint32_t(ctag & 7u);
        if (cw == 2) {
          uint64_t plen = 0;
          if (!try_varint(plen)) {
            require_pb(!final_pass, "Corrupt inner TracePacket length");
            break;
          }
          require_pb(plen <= 67108864ULL, "Inner TracePacket exceeds budget");
          if (pending.size() - p < plen) {
            require_pb(!final_pass, "Truncated inner TracePacket");
            break;
          }
          if (cf == 1) {
            process_packet(std::string_view(pending.data() + p, size_t(plen)), depth + 1);
          }
          cursor = p + size_t(plen);
        } else if (cw == 0) {
          uint64_t skip_v = 0;
          if (!try_varint(skip_v)) {
            require_pb(!final_pass, "Truncated inner varint");
            break;
          }
          cursor = p;
        } else if (cw == 1) {
          if (pending.size() - p < 8) { require_pb(!final_pass, "Truncated inner fixed64"); break; }
          cursor = p + 8;
        } else if (cw == 5) {
          if (pending.size() - p < 4) { require_pb(!final_pass, "Truncated inner fixed32"); break; }
          cursor = p + 4;
        } else {
          throw std::runtime_error("Unsupported inner Trace wire type");
        }
        compact();
      }
      if (cursor == pending.size()) { pending.clear(); cursor = 0; }
    };
    while (true) {
      check_pb_cancel(stop);
      stream.next_out = reinterpret_cast<Bytef*>(chunk);
      stream.avail_out = sizeof(chunk);
      const int rc = inflate(&stream, Z_NO_FLUSH);
      const size_t produced = sizeof(chunk) - stream.avail_out;
      total_inflated += produced;
      require_pb(total_inflated <= max_output_bytes, "Decompressed pftrace packet exceeds byte budget");
      pending.append(chunk, produced);
      if (rc == Z_STREAM_END) {
        drain_packets(true);
        break;
      }
      require_pb(rc == Z_OK, "Corrupt zlib compressed_packets payload in pftrace");
      drain_packets(false);
    }
  }

  void process_packet(std::string_view packet_bytes, unsigned depth = 0) {
    require_pb(depth <= 4, "Nested compressed pftrace packet depth exceeded");
    check_pb_cancel(stop);
    ++packets;
    auto s = make_slice(packet_bytes);
    uint64_t timestamp_raw = 0;
    bool has_timestamp = false;
    uint32_t packet_clock_id = 0;
    bool has_packet_clock_id = false;
    uint32_t seq_id = 0;
    bool has_trusted_pid = false;
    int64_t trusted_pid = 0;
    bool cleared = false;
    bool prev_dropped = false;
    std::string_view clock_snap_sv, interned_sv, defaults_sv, track_desc_sv, track_event_sv, stats_sv, compressed_sv;

    while (!s.eof()) {
      uint64_t tag = 0;
      require_pb(s.read_varint(tag), "Corrupt TracePacket tag in pftrace");
      const uint32_t field = uint32_t(tag >> 3);
      const uint32_t wire = uint32_t(tag & 7u);
      if (field == 6 && wire == 2) {
        require_pb(s.read_bytes(clock_snap_sv), "Corrupt clock_snapshot");
      } else if (field == 8 && wire == 0) {
        require_pb(s.read_varint(timestamp_raw), "Corrupt TracePacket timestamp");
        has_timestamp = true;
      } else if (field == 58 && wire == 0) {
        uint64_t v = 0;
        require_pb(s.read_varint(v), "Corrupt TracePacket timestamp_clock_id");
        packet_clock_id = static_cast<uint32_t>(v);
        has_packet_clock_id = true;
      } else if (field == 10 && wire == 0) {
        uint64_t v = 0;
        require_pb(s.read_varint(v), "Corrupt trusted_packet_sequence_id");
        seq_id = static_cast<uint32_t>(v);
      } else if (field == 79 && wire == 0) {
        uint64_t v = 0;
        require_pb(s.read_varint(v), "Corrupt trusted_pid");
        trusted_pid = static_cast<int32_t>(v);
        has_trusted_pid = true;
      } else if (field == 41 && wire == 0) {
        uint64_t v = 0;
        require_pb(s.read_varint(v), "Corrupt incremental_state_cleared");
        cleared = (v != 0);
      } else if (field == 42 && wire == 0) {
        uint64_t v = 0;
        require_pb(s.read_varint(v), "Corrupt previous_packet_dropped");
        prev_dropped = (v != 0);
      } else if (field == 13 && wire == 0) {
        uint64_t v = 0;
        require_pb(s.read_varint(v), "Corrupt sequence_flags");
        if ((v & 1u) != 0) cleared = true;
      } else if (field == 12 && wire == 2) {
        require_pb(s.read_bytes(interned_sv), "Corrupt interned_data");
      } else if (field == 59 && wire == 2) {
        require_pb(s.read_bytes(defaults_sv), "Corrupt trace_packet_defaults");
      } else if (field == 60 && wire == 2) {
        require_pb(s.read_bytes(track_desc_sv), "Corrupt track_descriptor");
      } else if (field == 11 && wire == 2) {
        require_pb(s.read_bytes(track_event_sv), "Corrupt track_event");
      } else if (field == 35 && wire == 2) {
        require_pb(s.read_bytes(stats_sv), "Corrupt trace_stats");
      } else if (field == 50 && wire == 2) {
        require_pb(s.read_bytes(compressed_sv), "Corrupt compressed_packets");
      } else {
        require_pb(s.skip(wire), "Corrupt or unsupported TracePacket wire type");
      }
    }

    if (!compressed_sv.empty()) {
      process_compressed_stream(compressed_sv, depth);
      return;
    }

    auto& seq = sequences[seq_id];
    if (prev_dropped) seq.saw_packet_drop = true;
    ParsedInternedData parsed_interned;
    const bool has_interned = !interned_sv.empty();
    if (has_interned) parsed_interned = parse_interned_data_entries(interned_sv);
    if (cleared) {
      seq.clear_incremental();
    } else if (has_interned) {
      if (interned_conflicts(parsed_interned.categories, seq.categories)) {
        seq.categories.clear();
        seq.saw_packet_drop = false;
      }
      if (interned_conflicts(parsed_interned.names, seq.names) ||
          interned_conflicts(parsed_interned.annotation_names, seq.annotation_names)) {
        seq.names.clear();
        seq.annotation_names.clear();
        seq.saw_packet_drop = false;
      }
      if (interned_conflicts(parsed_interned.annotation_strings, seq.annotation_strings)) {
        seq.annotation_strings.clear();
        seq.saw_packet_drop = false;
      }
    }
    if (!defaults_sv.empty()) parse_trace_packet_defaults(defaults_sv, seq);
    if (!clock_snap_sv.empty()) parse_clock_snapshot(clock_snap_sv, seq);
    if (has_interned) {
      apply_interned_entries(parsed_interned.categories, seq.categories);
      apply_interned_entries(parsed_interned.names, seq.names);
      apply_interned_entries(parsed_interned.annotation_names, seq.annotation_names);
      apply_interned_entries(parsed_interned.annotation_strings, seq.annotation_strings);
    }
    if (!track_desc_sv.empty()) parse_track_descriptor(track_desc_sv, tracks);
    if (!stats_sv.empty()) {
      has_stats = true;
      parse_trace_stats(stats_sv, stats);
    }

    uint64_t timestamp_ns = timestamp_raw;
    const uint32_t eff_clock_id = has_packet_clock_id ? packet_clock_id : seq.default_timestamp_clock_id;
    if (has_timestamp && eff_clock_id >= 64) {
      if (auto cit = seq.clocks.find(eff_clock_id); cit != seq.clocks.end()) {
        auto& clk = cit->second;
        if (clk.is_incremental) {
          clk.current_ticks += timestamp_raw;
        } else {
          clk.current_ticks = timestamp_raw;
        }
        const uint64_t mult = clk.unit_multiplier_ns ? clk.unit_multiplier_ns : 1ULL;
        if (clk.has_ref && clk.current_ticks >= clk.base_ticks) {
          timestamp_ns = clk.base_ref_ns + (clk.current_ticks - clk.base_ticks) * mult;
        } else {
          timestamp_ns = clk.current_ticks * mult;
        }
      }
    }
    if (track_event_sv.empty()) return;

    auto ts = make_slice(track_event_sv);
    std::vector<std::string> cats;
    std::string name;
    uint64_t name_iid = 0;
    uint64_t track_uuid = seq.default_track_uuid;
    uint64_t ev_type = 0;
    bool has_pid_override = false, has_tid_override = false;
    int64_t pid_override = 0, tid_override = 0;
    Json args = Json::object();

    while (!ts.eof()) {
      uint64_t etag = 0;
      require_pb(ts.read_varint(etag), "Corrupt TrackEvent tag");
      const uint32_t ef = uint32_t(etag >> 3);
      const uint32_t ew = uint32_t(etag & 7u);
      if (ef == 3 && ew == 0) {
        uint64_t iid = 0;
        require_pb(ts.read_varint(iid), "Corrupt TrackEvent category_iid");
        if (auto it = seq.categories.find(iid); it != seq.categories.end()) cats.push_back(it->second);
      } else if (ef == 3 && ew == 2) {
        std::string_view packed;
        require_pb(ts.read_bytes(packed), "Corrupt packed category_iids");
        auto ps = make_slice(packed);
        while (!ps.eof()) {
          uint64_t iid = 0;
          require_pb(ps.read_varint(iid), "Corrupt packed category_iid");
          if (auto it = seq.categories.find(iid); it != seq.categories.end()) cats.push_back(it->second);
        }
      } else if (ef == 22 && ew == 2) {
        std::string_view sv;
        require_pb(ts.read_bytes(sv), "Corrupt TrackEvent category");
        cats.emplace_back(sv.data(), sv.size());
      } else if (ef == 10 && ew == 0) {
        require_pb(ts.read_varint(name_iid), "Corrupt TrackEvent name_iid");
      } else if (ef == 23 && ew == 2) {
        std::string_view sv;
        require_pb(ts.read_bytes(sv), "Corrupt TrackEvent name");
        name.assign(sv.data(), sv.size());
      } else if (ef == 9 && ew == 0) {
        require_pb(ts.read_varint(ev_type), "Corrupt TrackEvent type");
      } else if (ef == 11 && ew == 0) {
        require_pb(ts.read_varint(track_uuid), "Corrupt TrackEvent track_uuid");
      } else if (ef == 18 && ew == 0) {
        uint64_t v = 0;
        require_pb(ts.read_varint(v), "Corrupt TrackEvent pid_override");
        pid_override = static_cast<int32_t>(v);
        has_pid_override = true;
      } else if (ef == 19 && ew == 0) {
        uint64_t v = 0;
        require_pb(ts.read_varint(v), "Corrupt TrackEvent tid_override");
        tid_override = static_cast<int32_t>(v);
        has_tid_override = true;
      } else if (ef == 4 && ew == 2) {
        std::string_view dbg;
        require_pb(ts.read_bytes(dbg), "Corrupt TrackEvent debug_annotation");
        auto [k, v] = parse_debug_annotation(dbg, seq);
        if (!k.empty()) args[k] = std::move(v);
      } else {
        require_pb(ts.skip(ew), "Unsupported TrackEvent field");
      }
    }

    if (name.empty() && name_iid != 0) {
      if (auto it = seq.names.find(name_iid); it != seq.names.end()) name = it->second;
    }
    int64_t pid = 0, tid = 0;
    bool has_pid = false, has_tid = false;
    resolve_track_pid_tid(track_uuid, tracks, pid, tid, has_pid, has_tid);
    if (has_pid_override) { pid = pid_override; has_pid = true; }
    if (has_tid_override) { tid = tid_override; has_tid = true; }
    if (!has_pid && has_trusted_pid) { pid = trusted_pid; has_pid = true; }

    std::string cat_joined;
    for (size_t i = 0; i < cats.size(); ++i) {
      if (i) cat_joined.push_back(',');
      cat_joined += cats[i];
    }
    const char* ph = "i";
    if (ev_type == 1) ph = "B";
    else if (ev_type == 2) ph = "E";
    else if (ev_type == 3) ph = "i";
    else if (ev_type == 4) ph = "C";

    Json ev = Json::object();
    ev["name"] = sanitize_utf8(name);
    ev["cat"] = sanitize_utf8(cat_joined);
    ev["ph"] = ph;
    if (timestamp_ns % 1000 == 0) ev["ts"] = timestamp_ns / 1000ULL;
    else ev["ts"] = double(timestamp_ns) / 1000.0;
    ev["pid"] = pid;
    ev["tid"] = tid;
    if (!args.empty()) ev["args"] = std::move(args);

    if (events > 0) write_raw(",");
    write_raw(dump(ev));
    ++events;
  }
};

class StreamReader {
 public:
  explicit StreamReader(std::ifstream& in) : in_(in) {}

  bool eof() {
    if (pos_ < avail_) return false;
    return !fill();
  }

  bool read_byte(uint8_t& out) {
    if (pos_ >= avail_ && !fill()) return false;
    out = buf_[pos_++];
    ++consumed_;
    return true;
  }

  bool read_varint(uint64_t& out) {
    uint64_t value = 0;
    unsigned shift = 0;
    while (shift < 64) {
      uint8_t b = 0;
      if (!read_byte(b)) return false;
      value |= uint64_t(b & 0x7Fu) << shift;
      if ((b & 0x80u) == 0) {
        out = value;
        return true;
      }
      shift += 7;
    }
    return false;
  }

  bool read_exact(std::string& dst, size_t len) {
    dst.resize(len);
    size_t got = 0;
    while (got < len) {
      if (pos_ >= avail_ && !fill()) return false;
      const size_t take = std::min(len - got, avail_ - pos_);
      std::memcpy(dst.data() + got, buf_ + pos_, take);
      pos_ += take;
      got += take;
      consumed_ += take;
    }
    return true;
  }

  bool skip_exact(size_t len) {
    size_t skipped = 0;
    while (skipped < len) {
      if (pos_ >= avail_ && !fill()) return false;
      const size_t take = std::min(len - skipped, avail_ - pos_);
      pos_ += take;
      skipped += take;
      consumed_ += take;
    }
    return true;
  }

  uint64_t consumed() const noexcept { return consumed_; }

 private:
  bool fill() {
    if (eof_) return false;
    in_.read(reinterpret_cast<char*>(buf_), sizeof(buf_));
    avail_ = size_t(in_.gcount());
    pos_ = 0;
    if (avail_ == 0) { eof_ = true; return false; }
    return true;
  }

  std::ifstream& in_;
  uint8_t buf_[65536]{};
  size_t pos_ = 0, avail_ = 0;
  uint64_t consumed_ = 0;
  bool eof_ = false;
};

}  // namespace

Json convert_pftrace_native(const fs::path& input, const fs::path& output,
                            uint64_t maximum_bytes,
                            const std::atomic_bool* stop,
                            const Sink& progress) {
  require_pb(maximum_bytes > 0, "Native pftrace decode byte budget must be positive");
  const auto source = fs::canonical(input);
  require_pb(fs::is_regular_file(source) && !fs::is_symlink(source), "Native pftrace input must be an ordinary regular file");
  const auto raw_bytes = fs::file_size(source);
  require_pb(raw_bytes > 0 && raw_bytes <= maximum_bytes, "Native pftrace input is empty or exceeds byte budget");
  require_pb(!fs::exists(output) && !fs::is_symlink(output), "Native pftrace decoded output must be a new file");
  fs::create_directories(output.parent_path());

  const auto started = std::chrono::steady_clock::now();
  const auto temp = output.parent_path() / (utf8(output.filename()) + ".tmp-" + uuid());
  std::ifstream in(source, std::ios::binary);
  require_pb(bool(in), "Open pftrace input failed");

  DecodeContext ctx;
  ctx.max_output_bytes = maximum_bytes;
  ctx.stop = stop;
  try {
    std::ofstream out(temp, std::ios::binary | std::ios::trunc);
    require_pb(bool(out), "Open pftrace temporary output failed");
    ctx.out = &out;
    ctx.write_raw("{\"traceEvents\":[");

    StreamReader sr(in);
    std::string packet_buf;
    auto last_report = started;
    while (!sr.eof()) {
      check_pb_cancel(stop);
      uint64_t tag = 0;
      require_pb(sr.read_varint(tag), "Corrupt top-level Trace tag in pftrace");
      const uint32_t field = uint32_t(tag >> 3);
      const uint32_t wire = uint32_t(tag & 7u);
      if (field == 1 && wire == 2) {
        uint64_t len = 0;
        require_pb(sr.read_varint(len) && len <= 67108864ULL, "Invalid TracePacket length in pftrace");
        require_pb(sr.read_exact(packet_buf, size_t(len)), "Truncated TracePacket payload in pftrace");
        ctx.process_packet(packet_buf);
      } else if (wire == 0) {
        uint64_t ignored = 0;
        require_pb(sr.read_varint(ignored), "Truncated top-level varint in pftrace");
      } else if (wire == 1) {
        require_pb(sr.skip_exact(8), "Truncated top-level fixed64 in pftrace");
      } else if (wire == 2) {
        uint64_t len = 0;
        require_pb(sr.read_varint(len) && sr.skip_exact(size_t(len)), "Truncated top-level bytes in pftrace");
      } else if (wire == 5) {
        require_pb(sr.skip_exact(4), "Truncated top-level fixed32 in pftrace");
      } else {
        throw std::runtime_error("Unsupported top-level protobuf wire type in pftrace");
      }
      if (progress && (ctx.packets & 1023ULL) == 0) {
        const auto now_pt = std::chrono::steady_clock::now();
        if (now_pt - last_report >= std::chrono::milliseconds(500)) {
          last_report = now_pt;
          progress({{"phase", "native-pftrace-decode"}, {"packets", ctx.packets}, {"events", ctx.events}, {"consumedBytes", sr.consumed()}, {"rawBytes", raw_bytes}});
        }
      }
    }
    require_pb(ctx.packets > 0, "Native pftrace input contained zero packets");
    ctx.write_raw("]");
    if (ctx.has_stats) {
      ctx.write_raw(",\"metadata\":{\"trace_processor_stats\":");
      ctx.write_raw(dump(ctx.stats));
      ctx.write_raw("}");
    }
    ctx.write_raw("}\n");
    ctx.flush_buf();
    out.flush();
    require_pb(bool(out), "Flush decoded pftrace JSON failed");
    out.close();
    fs::rename(temp, output);
  } catch (...) {
    std::error_code ignored;
    fs::remove(temp, ignored);
    throw;
  }

  const auto elapsed_ms = uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count());
  return {
      {"protocol", "v8trace/native-pftrace-decode/1"},
      {"decoder", "cpp-streaming-protobuf"},
      {"externalProcessUsed", false},
      {"rawUnchanged", true},
      {"rawPath", utf8(source)},
      {"rawBytes", raw_bytes},
      {"rawSha256", file_sha256(source)},
      {"outputPath", utf8(output)},
      {"outputBytes", ctx.output_bytes},
      {"outputSha256", file_sha256(output)},
      {"packets", ctx.packets},
      {"events", ctx.events},
      {"statsDecoded", ctx.has_stats},
      {"elapsedMilliseconds", elapsed_ms},
  };
}

}  // namespace v8trace
