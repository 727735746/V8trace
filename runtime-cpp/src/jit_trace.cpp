#include "v8trace/jit_trace.h"
#include "../../native/v8trace-jit-ring.h"
#include <zstd.h>
#include <algorithm>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <sstream>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace v8trace {

namespace {

std::string hex_u64(uint64_t v) {
  std::ostringstream out;
  out << "0x" << std::hex << v;
  return out.str();
}

std::string hex_u128(uint64_t lo, uint64_t hi) {
  std::ostringstream out;
  out << "0x" << std::hex << std::setw(16) << std::setfill('0') << hi
      << std::setw(16) << std::setfill('0') << lo;
  return out.str();
}

std::vector<uint8_t> decode_hex_bytes(const std::string& hex) {
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2);
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    int hi = nibble(hex[i]);
    int lo = nibble(hex[i + 1]);
    if (hi >= 0 && lo >= 0) out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return out;
}

uint64_t parse_hex_or_dec_u64(const Json& v) {
  if (v.is_number_unsigned()) return v.get<uint64_t>();
  if (v.is_number_integer()) return static_cast<uint64_t>(v.get<int64_t>());
  if (v.is_string()) {
    const auto s = v.get<std::string>();
    if (s.empty()) return 0;
    try {
      return std::stoull(s, nullptr, 0);
    } catch (...) {}
  }
  return 0;
}

}  // namespace

const char* x64_gpr_name(uint8_t reg_id, uint8_t width) {
  static constexpr const char* k64[16] = {
      "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
      "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
  static constexpr const char* k32[16] = {
      "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
      "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"};
  static constexpr const char* k16[16] = {
      "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
      "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"};
  static constexpr const char* k8[16] = {
      "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
      "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"};
  if (reg_id >= 16) return "slot";
  if (width == 1) return k8[reg_id];
  if (width == 2) return k16[reg_id];
  if (width == 4) return k32[reg_id];
  return k64[reg_id];
}

const char* jit_tier_name(uint8_t tier) {
  switch (tier) {
    case v8trace_jit::kTierIgnition: return "Ignition";
    case v8trace_jit::kTierSparkplug: return "Sparkplug";
    case v8trace_jit::kTierMaglev: return "Maglev";
    case v8trace_jit::kTierTurboFan: return "TurboFan";
    case v8trace_jit::kTierTurboshaft: return "Turboshaft";
    case v8trace_jit::kTierDrumBrake: return "DrumBrake";
    case v8trace_jit::kTierLiftoff: return "Liftoff";
    case v8trace_jit::kTierWasmTurboshaft: return "WasmTurboshaft";
    default: return "Unknown";
  }
}

JitMetaCatalog load_jit_meta(const fs::path& meta_path, const fs::path& obj_path) {
  JitMetaCatalog cat;
  if (fs::is_regular_file(meta_path)) {
    std::ifstream in(io_path(meta_path), std::ios::binary);
    std::string line;
    while (std::getline(in, line)) {
      if (line.empty()) continue;
      Json row;
      try {
        row = parse(line);
      } catch (...) {
        continue;
      }
      if (!row.is_object()) continue;
      JitCodeUnitMeta cu;
      cu.code_id = field(row, "codeId", 0u).get<uint32_t>();
      cu.tier = static_cast<uint8_t>(field(row, "tierId", 0u).get<uint32_t>());
      cu.tier_name = str(row, "tier", jit_tier_name(cu.tier));
      cu.script_id = text(field(row, "scriptId", ""));
      cu.script_url = str(row, "scriptUrl");
      cu.function_name = str(row, "functionName");
      cu.function_start = field(row, "functionStart").is_number_integer() ? row.at("functionStart").get<int64_t>() : -1;
      cu.wasm_fn_index = field(row, "wasmFunctionIndex", 0u).get<uint32_t>();
      cu.wasm_module_id = str(row, "wasmModuleId");
      cu.code_start = parse_hex_or_dec_u64(field(row, "codeStart", 0ULL));
      cu.code_size = field(row, "codeSize", 0u).get<uint32_t>();
      cu.cage_base = parse_hex_or_dec_u64(field(row, "cageBase", 0ULL));
      if (cu.cage_base && !cat.cage_base) cat.cage_base = cu.cage_base;
      cat.codes.push_back(cu);

      const auto* sites = find_field(row, "sites");
      if (sites && sites->is_array()) {
        for (const auto& s : *sites) {
          if (!s.is_object()) continue;
          JitSiteMeta sm;
          sm.site_id = field(s, "siteId", 0u).get<uint32_t>();
          if (sm.site_id == 0) continue;
          sm.code_id = cu.code_id;
          sm.rel_pc = field(s, "relPc", 0u).get<uint32_t>();
          sm.abs_pc = cu.code_start ? (cu.code_start + sm.rel_pc) : parse_hex_or_dec_u64(field(s, "absPc", 0ULL));
          sm.tier = static_cast<uint8_t>(field(s, "tierId", static_cast<uint32_t>(cu.tier)).get<uint32_t>());
          sm.tier_name = str(s, "tier", cu.tier_name);
          sm.opcode = str(s, "opcode");
          sm.disasm = str(s, "disasm", sm.opcode);
          sm.script_id = cu.script_id;
          sm.script_url = cu.script_url;
          sm.function_name = cu.function_name;
          sm.function_start = cu.function_start;
          sm.source_position = field(s, "sourcePosition").is_number_integer() ? s.at("sourcePosition").get<int64_t>() : -1;
          sm.wasm_fn_index = field(s, "wasmFunctionIndex", cu.wasm_fn_index).get<uint32_t>();
          sm.wasm_pc = field(s, "wasmPc", 0u).get<uint32_t>();
          sm.wasm_module_id = cu.wasm_module_id;
          sm.record_kind = static_cast<uint8_t>(field(s, "recordKind", 1u).get<uint32_t>());
          sm.dst_reg = static_cast<uint8_t>(field(s, "dstReg", 255u).get<uint32_t>());
          sm.dst_width = static_cast<uint8_t>(field(s, "dstWidth", 8u).get<uint32_t>());
          if (const auto* srs = find_field(s, "srcRegs"); srs && srs->is_array()) {
            for (const auto& r : *srs) {
              if (safe_uint(r)) sm.src_regs.push_back(static_cast<uint8_t>(r.get<uint32_t>()));
            }
          }
          if (const auto* sxs = find_field(s, "srcXmms"); sxs && sxs->is_array()) {
            for (const auto& r : *sxs) {
              if (safe_uint(r)) sm.src_xmms.push_back(static_cast<uint8_t>(r.get<uint32_t>()));
            }
          }
          sm.mem_base_reg = static_cast<uint8_t>(field(s, "memBaseReg", 255u).get<uint32_t>());
          sm.mem_index_reg = static_cast<uint8_t>(field(s, "memIndexReg", 255u).get<uint32_t>());
          sm.mem_width = static_cast<uint8_t>(field(s, "memWidth", 0u).get<uint32_t>());
          sm.mem_is_store = field(s, "memIsStore", false) == true;
          sm.value_rep = str(s, "valueRep");
          const auto mhex = str(s, "bytesHex");
          if (!mhex.empty()) sm.machine_bytes = decode_hex_bytes(mhex);

          if (sm.site_id >= cat.sites_by_id.size()) {
            cat.sites_by_id.resize(static_cast<size_t>(sm.site_id) + 1u);
          }
          cat.sites_by_id[sm.site_id] = std::move(sm);
        }
      }
    }
  }

  if (!obj_path.empty() && fs::is_regular_file(obj_path)) {
    std::ifstream in(io_path(obj_path), std::ios::binary);
    std::string line;
    while (std::getline(in, line)) {
      if (line.empty()) continue;
      Json row;
      try {
        row = parse(line);
      } catch (...) {
        continue;
      }
      if (!row.is_object()) continue;
      JitObjectSnap snap;
      snap.gc_epoch = field(row, "gcEpoch", 0ULL).get<uint64_t>();
      snap.ptr = parse_hex_or_dec_u64(field(row, "ptr", 0ULL));
      snap.type = str(row, "type");
      snap.preview = str(row, "preview");
      snap.object_id = str(row, "objectId");
      snap.backing_store = str(row, "backingStore");
      snap.byte_offset = field(row, "byteOffset", 0ULL).get<uint64_t>();
      snap.byte_length = field(row, "byteLength", 0ULL).get<uint64_t>();
      snap.element_size = field(row, "elementSize", 1u).get<uint32_t>();
      const uint64_t k = (snap.gc_epoch << 44) ^ (snap.ptr & 0xFFFFFFFFFFFull);
      cat.objects[k] = snap;
      cat.objects[snap.ptr & 0xFFFFFFFFFFFull] = std::move(snap);
    }
  }
  return cat;
}

JitTraceReader::~JitTraceReader() { close(); }

bool JitTraceReader::open(const fs::path& trace_path) {
  close();
  std::error_code ec;
  if (!fs::is_regular_file(trace_path, ec)) return false;
  const uint64_t fsize = fs::file_size(trace_path, ec);
  if (ec || fsize < sizeof(v8trace_jit::FileHeader)) return false;

#if defined(_WIN32)
  HANDLE fh = CreateFileW(io_path(trace_path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                          nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
  if (fh == INVALID_HANDLE_VALUE) return false;
  HANDLE mh = CreateFileMappingW(fh, nullptr, PAGE_READONLY, 0, 0, nullptr);
  if (!mh) {
    CloseHandle(fh);
    return false;
  }
  const void* view = MapViewOfFile(mh, FILE_MAP_READ, 0, 0, 0);
  if (!view) {
    CloseHandle(mh);
    CloseHandle(fh);
    return false;
  }
  file_handle_ = fh;
  mapping_handle_ = mh;
  mapped_ = static_cast<const uint8_t*>(view);
  mapped_size_ = static_cast<size_t>(fsize);
#else
  std::ifstream in(io_path(trace_path), std::ios::binary);
  if (!in) return false;
  fallback_buf_.resize(static_cast<size_t>(fsize));
  in.read(reinterpret_cast<char*>(fallback_buf_.data()), static_cast<std::streamsize>(fsize));
  if (!in) {
    fallback_buf_.clear();
    return false;
  }
  mapped_ = fallback_buf_.data();
  mapped_size_ = fallback_buf_.size();
#endif

  v8trace_jit::FileHeader fh_hdr{};
  std::memcpy(&fh_hdr, mapped_, sizeof(fh_hdr));
  if (std::memcmp(fh_hdr.magic, v8trace_jit::kFileMagic, 8) != 0 ||
      fh_hdr.version != v8trace_jit::kFormatVersion) {
    close();
    return false;
  }
  summary_ = {};
  summary_.version = fh_hdr.version;
  summary_.flags = fh_hdr.flags;
  summary_.pid = fh_hdr.pid;
  summary_.tid = fh_hdr.tid;
  summary_.cage_base = fh_hdr.cage_base;
  summary_.stored_file_bytes = mapped_size_;
  summary_.zstd_compressed = (fh_hdr.flags & v8trace_jit::kFileFlagZstdChunks) != 0;
  return true;
}

void JitTraceReader::close() {
#if defined(_WIN32)
  if (mapped_) {
    UnmapViewOfFile(mapped_);
    mapped_ = nullptr;
  }
  if (mapping_handle_) {
    CloseHandle(static_cast<HANDLE>(mapping_handle_));
    mapping_handle_ = nullptr;
  }
  if (file_handle_) {
    CloseHandle(static_cast<HANDLE>(file_handle_));
    file_handle_ = nullptr;
  }
#else
  mapped_ = nullptr;
  fallback_buf_.clear();
#endif
  mapped_size_ = 0;
}

JitStreamSummary JitTraceReader::for_each_record(
    const std::function<bool(uint64_t seq, uint8_t kind, const void* rec_ptr)>& cb) const {
  JitStreamSummary out = summary_;
  if (!mapped_ || mapped_size_ < sizeof(v8trace_jit::FileHeader)) return out;

  std::vector<uint8_t> decomp_scratch;
  size_t off = sizeof(v8trace_jit::FileHeader);
  uint64_t seq = 0;
  bool keep_going = true;

  while (keep_going && off + sizeof(v8trace_jit::ChunkHeader) <= mapped_size_) {
    v8trace_jit::ChunkHeader ch{};
    std::memcpy(&ch, mapped_ + off, sizeof(ch));
    off += sizeof(ch);
    if (ch.magic != v8trace_jit::kChunkMagic) break;
    if (off + ch.stored_bytes > mapped_size_) break;

    const uint8_t* payload = mapped_ + off;
    size_t payload_len = ch.raw_bytes;
    off += ch.stored_bytes;
    ++out.total_chunks;
    out.raw_payload_bytes += ch.raw_bytes;
    if (ch.dropped_before > out.dropped_chunks) out.dropped_chunks = ch.dropped_before;

    if (ch.compression == v8trace_jit::kCompressionZstd) {
      out.zstd_compressed = true;
      decomp_scratch.resize(ch.raw_bytes);
      const size_t got = ZSTD_decompress(decomp_scratch.data(), decomp_scratch.size(), payload, ch.stored_bytes);
      if (ZSTD_isError(got) || got != ch.raw_bytes) break;
      payload = decomp_scratch.data();
    } else if (ch.compression != v8trace_jit::kCompressionNone) {
      break;
    }

    size_t pos = 0;
    while (keep_going && pos + sizeof(v8trace_jit::RecScalar16) <= payload_len) {
      const uint8_t kind = payload[pos + 4];
      const size_t rsize = v8trace_jit::RecordByteSize(kind);
      if (pos + rsize > payload_len) break;
      if (kind != v8trace_jit::kRecPad) {
        ++out.total_records;
        switch (kind) {
          case v8trace_jit::kRecScalar16: ++out.scalar_records; break;
          case v8trace_jit::kRecMem32: ++out.mem_records; break;
          case v8trace_jit::kRecSimd32: ++out.simd_records; break;
          case v8trace_jit::kRecKeyFrame: ++out.keyframe_records; break;
          case v8trace_jit::kRecModeSwitch: ++out.modeswitch_records; break;
          default: break;
        }
        if (cb && !cb(seq, kind, payload + pos)) {
          keep_going = false;
        }
        ++seq;
      }
      pos += rsize;
    }
  }
  return out;
}

Json compact_jit_trace(const fs::path& input_v8jt, const fs::path& output_v8jt, int zstd_level) {
  JitTraceReader reader;
  if (!reader.open(input_v8jt)) {
    throw std::runtime_error("Failed to open input .v8jt file: " + utf8(input_v8jt));
  }
  const uint64_t before_bytes = fs::file_size(input_v8jt);
  fs::path tmp_out = output_v8jt;
  const bool in_place = fs::exists(output_v8jt) && fs::equivalent(input_v8jt, output_v8jt);
  if (in_place) tmp_out = output_v8jt.string() + ".zstd.tmp";

  std::ifstream in(io_path(input_v8jt), std::ios::binary);
  std::ofstream out(io_path(tmp_out), std::ios::binary | std::ios::trunc);
  if (!in || !out) throw std::runtime_error("Failed to open files for JIT trace compaction");

  v8trace_jit::FileHeader fh{};
  in.read(reinterpret_cast<char*>(&fh), sizeof(fh));
  fh.flags |= v8trace_jit::kFileFlagZstdChunks;
  out.write(reinterpret_cast<const char*>(&fh), sizeof(fh));

  std::vector<uint8_t> raw_buf;
  std::vector<uint8_t> comp_buf;
  uint64_t chunks = 0;
  uint64_t total_raw = 0;
  uint64_t total_comp = 0;

  while (true) {
    v8trace_jit::ChunkHeader ch{};
    in.read(reinterpret_cast<char*>(&ch), sizeof(ch));
    if (in.gcount() != static_cast<std::streamsize>(sizeof(ch))) break;
    if (ch.magic != v8trace_jit::kChunkMagic) break;

    std::vector<uint8_t> stored(ch.stored_bytes);
    in.read(reinterpret_cast<char*>(stored.data()), static_cast<std::streamsize>(ch.stored_bytes));
    if (in.gcount() != static_cast<std::streamsize>(ch.stored_bytes)) break;

    const uint8_t* src_ptr = stored.data();
    size_t src_len = ch.raw_bytes;
    if (ch.compression == v8trace_jit::kCompressionZstd) {
      // Already compressed; preserve verbatim
      out.write(reinterpret_cast<const char*>(&ch), sizeof(ch));
      out.write(reinterpret_cast<const char*>(stored.data()), static_cast<std::streamsize>(stored.size()));
      total_raw += ch.raw_bytes;
      total_comp += ch.stored_bytes;
      ++chunks;
      continue;
    }

    const size_t bound = ZSTD_compressBound(src_len);
    comp_buf.resize(bound);
    const size_t csz = ZSTD_compress(comp_buf.data(), bound, src_ptr, src_len, zstd_level);
    if (ZSTD_isError(csz)) {
      throw std::runtime_error(std::string("ZSTD_compress failed: ") + ZSTD_getErrorName(csz));
    }
    ch.compression = v8trace_jit::kCompressionZstd;
    ch.stored_bytes = static_cast<uint32_t>(csz);
    out.write(reinterpret_cast<const char*>(&ch), sizeof(ch));
    out.write(reinterpret_cast<const char*>(comp_buf.data()), static_cast<std::streamsize>(csz));
    total_raw += src_len;
    total_comp += csz;
    ++chunks;
  }
  out.flush();
  out.close();
  in.close();
  reader.close();

  if (in_place) {
    std::error_code ec;
    fs::rename(tmp_out, output_v8jt, ec);
    if (ec) {
      fs::copy_file(tmp_out, output_v8jt, fs::copy_options::overwrite_existing);
      fs::remove(tmp_out);
    }
  }
  const uint64_t after_bytes = fs::file_size(output_v8jt);
  return {
      {"protocol", "v8trace/jit-compact/1"},
      {"input", utf8(input_v8jt)},
      {"output", utf8(output_v8jt)},
      {"chunks", chunks},
      {"rawPayloadBytes", total_raw},
      {"beforeFileBytes", before_bytes},
      {"afterFileBytes", after_bytes},
      {"compressionRatio", after_bytes ? static_cast<double>(before_bytes) / static_cast<double>(after_bytes) : 1.0},
  };
}

Json dump_jit_trace(const fs::path& source_path, const Json& options, const std::atomic_bool* stop) {
  fs::path trace_file;
  fs::path meta_file;
  fs::path obj_file;
  const fs::path canonical = fs::canonical(source_path);
  auto resolve_sidecars = [&](const fs::path& tf) {
    const fs::path parent = tf.parent_path();
    const std::string stem = utf8(tf.stem());
    std::string tag;
    if (stem.rfind("jit-trace-", 0) == 0) tag = stem.substr(9);
    std::error_code ec;
    meta_file = (!tag.empty() && fs::is_regular_file(parent / ("jit-meta" + tag + ".v8jm"), ec))
                    ? (parent / ("jit-meta" + tag + ".v8jm"))
                    : (parent / "jit-meta.v8jm");
    obj_file = (!tag.empty() && fs::is_regular_file(parent / ("jit-objects" + tag + ".v8jo"), ec))
                   ? (parent / ("jit-objects" + tag + ".v8jo"))
                   : (parent / "jit-objects.v8jo");
  };
  if (fs::is_directory(canonical)) {
    std::error_code ec;
    fs::path search_dir = fs::is_directory(canonical / "events", ec) ? (canonical / "events") : canonical;
    fs::path cand = search_dir / "jit-trace.v8jt";
    uint64_t best_sz = fs::is_regular_file(cand, ec) ? fs::file_size(cand, ec) : 0ULL;
    if (fs::is_regular_file(cand, ec)) trace_file = cand;
    if (best_sz <= 64ULL) {
      for (const auto& ent : fs::directory_iterator(search_dir, ec)) {
        if (!ent.is_regular_file(ec)) continue;
        const auto name = utf8(ent.path().filename());
        if (name.rfind("jit-trace", 0) == 0 && name.size() > 5 && name.substr(name.size() - 5) == ".v8jt") {
          const uint64_t sz = ent.file_size(ec);
          if (sz > best_sz || trace_file.empty()) {
            best_sz = sz;
            trace_file = ent.path();
          }
        }
      }
    }
    if (trace_file.empty() && search_dir != canonical && fs::is_regular_file(canonical / "jit-trace.v8jt", ec)) {
      trace_file = canonical / "jit-trace.v8jt";
    }
    if (trace_file.empty()) {
      throw std::runtime_error("No jit-trace.v8jt found in directory: " + utf8(canonical));
    }
    resolve_sidecars(trace_file);
  } else {
    trace_file = canonical;
    resolve_sidecars(trace_file);
  }

  JitMetaCatalog meta = load_jit_meta(meta_file, obj_file);
  JitTraceReader reader;
  if (!reader.open(trace_file)) {
    throw std::runtime_error("Failed to map jit-trace.v8jt: " + utf8(trace_file));
  }

  const uint64_t start_seq = field(options, "startSeq", 0ULL).get<uint64_t>();
  const uint64_t limit = std::min<uint64_t>(field(options, "limit", 500ULL).get<uint64_t>(), 50000ULL);
  const std::string filter_script = lower(str(options, "script"));
  const std::string filter_opcode = lower(str(options, "opcode"));
  const std::string filter_tier = lower(str(options, "tier"));
  const bool has_wasm_fn = options.contains("wasmFunctionIndex") && safe_uint(options.at("wasmFunctionIndex"));
  const uint32_t filter_wasm_fn = has_wasm_fn ? options.at("wasmFunctionIndex").get<uint32_t>() : 0u;
  const bool include_text = field(options, "includeText", true) == true;

  uint64_t gpr[16] = {};
  uint64_t xmm[16][2] = {};
  uint64_t current_gc_epoch = 0;
  const uint64_t cage_base = reader.header_info().cage_base ? reader.header_info().cage_base : meta.cage_base;

  Json records = Json::array();
  std::ostringstream text_out;
  uint64_t matched_count = 0;

  auto decode_tagged_note = [&](uint64_t val, const std::string& rep) -> std::string {
    if (rep == "smi" || (rep == "tagged" && (val & 1ull) == 0)) {
      const int32_t smi = static_cast<int32_t>(static_cast<uint32_t>(val)) >> 1;
      return "Smi(" + std::to_string(smi) + ")";
    }
    if (rep == "tagged" && (val & 1ull) == 1) {
      const uint64_t full = (val < 0x100000000ull && cage_base) ? (cage_base + (val & 0xFFFFFFFFull)) : val;
      if (const auto* snap = meta.find_object(current_gc_epoch, full)) {
        return snap->type + "(" + snap->preview + ")";
      }
      if (const auto* snap2 = meta.find_object(current_gc_epoch, val)) {
        return snap2->type + "(" + snap2->preview + ")";
      }
      return "HeapPtr(" + hex_u64(full) + ")";
    }
    if (rep == "float32") {
      uint32_t bits = static_cast<uint32_t>(val);
      float f = 0.0f;
      std::memcpy(&f, &bits, sizeof(f));
      std::ostringstream ss;
      ss << std::setprecision(9) << f;
      return "f32(" + ss.str() + ")";
    }
    if (rep == "float64") {
      double d = 0.0;
      std::memcpy(&d, &val, sizeof(d));
      std::ostringstream ss;
      ss << std::setprecision(17) << d;
      return "f64(" + ss.str() + ")";
    }
    return {};
  };

  const JitStreamSummary stats = reader.for_each_record([&](uint64_t seq, uint8_t kind, const void* ptr) -> bool {
    if (stop && stop->load(std::memory_order_relaxed)) return false;

    // Always advance shadow register state even before start_seq so displayed inputs are accurate!
    uint32_t site_id = 0;
    std::memcpy(&site_id, ptr, sizeof(site_id));
    const JitSiteMeta* sm = meta.find_site(site_id);

    // Snapshot pre-state inputs for this site before applying output
    std::string in_summary;
    Json inputs_json = Json::object();
    if (seq >= start_seq && sm) {
      std::ostringstream iss;
      bool first = true;
      for (uint8_t r : sm->src_regs) {
        if (r < 16) {
          if (!first) iss << ' ';
          first = false;
          const char* rn = x64_gpr_name(r, 8);
          iss << rn << '=' << hex_u64(gpr[r]);
          inputs_json[rn] = hex_u64(gpr[r]);
        }
      }
      for (uint8_t x : sm->src_xmms) {
        if (x < 16) {
          if (!first) iss << ' ';
          first = false;
          std::string xn = "xmm" + std::to_string(x);
          iss << xn << '=' << hex_u128(xmm[x][0], xmm[x][1]);
          inputs_json[xn] = hex_u128(xmm[x][0], xmm[x][1]);
        }
      }
      in_summary = iss.str();
    }

    // Apply record effect to shadow register state and construct formatted entry
    Json entry;
    std::string line;
    bool emit_candidate = (seq >= start_seq);
    if (emit_candidate && sm) {
      if (!filter_script.empty() && lower(sm->script_url).find(filter_script) == std::string::npos &&
          lower(sm->wasm_module_id).find(filter_script) == std::string::npos) {
        emit_candidate = false;
      }
      if (emit_candidate && !filter_opcode.empty() && lower(sm->opcode).find(filter_opcode) == std::string::npos &&
          lower(sm->disasm).find(filter_opcode) == std::string::npos) {
        emit_candidate = false;
      }
      if (emit_candidate && !filter_tier.empty() && lower(sm->tier_name).find(filter_tier) == std::string::npos) {
        emit_candidate = false;
      }
      if (emit_candidate && has_wasm_fn && sm->wasm_fn_index != filter_wasm_fn) {
        emit_candidate = false;
      }
    }

    if (kind == v8trace_jit::kRecKeyFrame) {
      const auto* kf = static_cast<const v8trace_jit::RecKeyFrame*>(ptr);
      current_gc_epoch = kf->gc_epoch;
      std::memcpy(gpr, kf->gpr, sizeof(gpr));
      std::memcpy(xmm, kf->xmm, sizeof(xmm));
      if (emit_candidate) {
        entry = {
            {"seq", seq},
            {"kind", "keyframe"},
            {"siteId", kf->site_id},
            {"tier", jit_tier_name(kf->tier)},
            {"reason", kf->reason},
            {"gcEpoch", kf->gc_epoch},
            {"rax", hex_u64(gpr[0])},
            {"rsp", hex_u64(gpr[4])},
            {"rbp", hex_u64(gpr[5])},
        };
        std::ostringstream ls;
        ls << "[seq=" << seq << "] [KeyFrame:" << jit_tier_name(kf->tier) << " reason=" << kf->reason
           << " gc=" << kf->gc_epoch << "] rax=" << hex_u64(gpr[0]) << " rcx=" << hex_u64(gpr[1])
           << " rdx=" << hex_u64(gpr[2]) << " rsi=" << hex_u64(gpr[6]) << " rdi=" << hex_u64(gpr[7]);
        line = ls.str();
      }
    } else if (kind == v8trace_jit::kRecScalar16) {
      const auto* rec = static_cast<const v8trace_jit::RecScalar16*>(ptr);
      uint64_t val = rec->value;
      if (rec->width == 1) val &= 0xFFull;
      else if (rec->width == 2) val &= 0xFFFFull;
      else if (rec->width == 4) val &= 0xFFFFFFFFull;
      if (rec->reg_id < 16) gpr[rec->reg_id] = val;
      if (emit_candidate) {
        const std::string rep = sm && !sm->value_rep.empty() ? sm->value_rep : ((rec->flags & 1u) ? "tagged" : "");
        const std::string note = decode_tagged_note(val, rep);
        const char* rname = x64_gpr_name(rec->reg_id, rec->width);
        entry = {
            {"seq", seq},
            {"kind", "scalar"},
            {"siteId", rec->site_id},
            {"tier", sm ? sm->tier_name : "JIT"},
            {"opcode", sm ? sm->opcode : ""},
            {"disasm", sm ? sm->disasm : ""},
            {"pc", sm ? hex_u64(sm->abs_pc) : "0x0"},
            {"reg", rname},
            {"width", rec->width},
            {"valueHex", hex_u64(val)},
            {"valueDec", static_cast<int64_t>(val)},
            {"inputs", inputs_json},
        };
        if (!note.empty()) entry["decoded"] = note;
        if (sm && sm->wasm_pc) entry["wasmPc"] = sm->wasm_pc;
        if (sm && sm->source_position >= 0) entry["sourcePosition"] = sm->source_position;
        std::ostringstream ls;
        ls << "[seq=" << seq << "] [" << (sm ? sm->tier_name : "JIT");
        if (sm && !sm->wasm_module_id.empty()) ls << " fn#" << sm->wasm_fn_index << " pc=0x" << std::hex << sm->wasm_pc << std::dec;
        else if (sm && !sm->function_name.empty()) ls << " " << sm->function_name;
        ls << "] " << (sm ? hex_u64(sm->abs_pc) : "0x0") << "  " << (sm ? sm->disasm : "op#" + std::to_string(rec->site_id))
           << "  ; ";
        if (!in_summary.empty()) ls << "in: " << in_summary << " -> ";
        ls << rname << '=' << hex_u64(val);
        if (!note.empty()) ls << " (" << note << ')';
        line = ls.str();
      }
    } else if (kind == v8trace_jit::kRecMem32) {
      const auto* rec = static_cast<const v8trace_jit::RecMem32*>(ptr);
      const bool is_store = (rec->rw_flags & 1u) != 0;
      if (!is_store && rec->reg_id < 16) {
        if (rec->width == 16) {
          xmm[rec->reg_id][0] = rec->val_lo;
          xmm[rec->reg_id][1] = rec->val_hi;
        } else {
          gpr[rec->reg_id] = rec->val_lo;
        }
      }
      if (emit_candidate) {
        const std::string vstr = rec->width == 16 ? hex_u128(rec->val_lo, rec->val_hi) : hex_u64(rec->val_lo);
        entry = {
            {"seq", seq},
            {"kind", is_store ? "mem-store" : "mem-load"},
            {"siteId", rec->site_id},
            {"tier", sm ? sm->tier_name : "JIT"},
            {"opcode", sm ? sm->opcode : ""},
            {"disasm", sm ? sm->disasm : ""},
            {"pc", sm ? hex_u64(sm->abs_pc) : "0x0"},
            {"addr", hex_u64(rec->eff_addr)},
            {"width", rec->width},
            {"isStore", is_store},
            {"isWasmMemory", (rec->rw_flags & 2u) != 0},
            {"valueHex", vstr},
            {"inputs", inputs_json},
        };
        std::ostringstream ls;
        ls << "[seq=" << seq << "] [" << (sm ? sm->tier_name : "JIT") << "] "
           << (sm ? hex_u64(sm->abs_pc) : "0x0") << "  " << (sm ? sm->disasm : "mem#" + std::to_string(rec->site_id))
           << "  ; MEM[" << hex_u64(rec->eff_addr) << "]:" << static_cast<unsigned>(rec->width) << "B "
           << (is_store ? "<- " : "-> ") << vstr;
        line = ls.str();
      }
    } else if (kind == v8trace_jit::kRecSimd32) {
      const auto* rec = static_cast<const v8trace_jit::RecSimd32*>(ptr);
      if (rec->xmm_id < 16) {
        xmm[rec->xmm_id][0] = rec->lo;
        xmm[rec->xmm_id][1] = rec->hi;
      }
      if (emit_candidate) {
        const std::string xname = "xmm" + std::to_string(rec->xmm_id);
        const std::string vstr = hex_u128(rec->lo, rec->hi);
        entry = {
            {"seq", seq},
            {"kind", "simd128"},
            {"siteId", rec->site_id},
            {"tier", sm ? sm->tier_name : "JIT"},
            {"opcode", sm ? sm->opcode : ""},
            {"disasm", sm ? sm->disasm : ""},
            {"pc", sm ? hex_u64(sm->abs_pc) : "0x0"},
            {"reg", xname},
            {"valueHex", vstr},
            {"inputs", inputs_json},
        };
        std::ostringstream ls;
        ls << "[seq=" << seq << "] [" << (sm ? sm->tier_name : "JIT") << "] "
           << (sm ? hex_u64(sm->abs_pc) : "0x0") << "  " << (sm ? sm->disasm : "simd#" + std::to_string(rec->site_id))
           << "  ; ";
        if (!in_summary.empty()) ls << "in: " << in_summary << " -> ";
        ls << xname << '=' << vstr;
        line = ls.str();
      }
    } else if (kind == v8trace_jit::kRecModeSwitch) {
      const auto* rec = static_cast<const v8trace_jit::RecModeSwitch*>(ptr);
      if (emit_candidate) {
        entry = {
            {"seq", seq},
            {"kind", "mode-switch"},
            {"siteId", rec->site_id},
            {"fromTier", jit_tier_name(rec->from_tier)},
            {"toTier", jit_tier_name(rec->to_tier)},
            {"reason", rec->reason},
            {"frameFp", hex_u64(rec->frame_fp)},
            {"targetPc", hex_u64(rec->target_pc)},
        };
        std::ostringstream ls;
        ls << "[seq=" << seq << "] [ModeSwitch " << jit_tier_name(rec->from_tier) << " -> "
           << jit_tier_name(rec->to_tier) << " reason=" << static_cast<unsigned>(rec->reason)
           << "] fp=" << hex_u64(rec->frame_fp) << " pc=" << hex_u64(rec->target_pc);
        line = ls.str();
      }
    }

    if (emit_candidate && !entry.is_null()) {
      ++matched_count;
      if (records.size() < limit) {
        records.push_back(std::move(entry));
        if (include_text && !line.empty()) text_out << line << '\n';
      }
      if (records.size() >= limit) return false;
    }
    return true;
  });

  Json result{
      {"protocol", "v8trace/jit-dump/1"},
      {"traceFile", utf8(trace_file)},
      {"metaFile", fs::is_regular_file(meta_file) ? utf8(meta_file) : ""},
      {"summary", {
          {"version", stats.version},
          {"pid", stats.pid},
          {"tid", stats.tid},
          {"cageBase", hex_u64(cage_base)},
          {"totalChunks", stats.total_chunks},
          {"scannedRecords", stats.total_records},
          {"scalarRecords", stats.scalar_records},
          {"memRecords", stats.mem_records},
          {"simdRecords", stats.simd_records},
          {"keyframeRecords", stats.keyframe_records},
          {"modeSwitchRecords", stats.modeswitch_records},
          {"rawPayloadBytes", stats.raw_payload_bytes},
          {"storedFileBytes", stats.stored_file_bytes},
          {"droppedChunks", stats.dropped_chunks},
          {"zstdCompressed", stats.zstd_compressed},
          {"integrityConclusion", stats.dropped_chunks == 0 ? "complete" : "partial"},
      }},
      {"returnedCount", records.size()},
      {"records", std::move(records)},
  };
  if (include_text) result["text"] = text_out.str();
  return result;
}

}  // namespace v8trace
