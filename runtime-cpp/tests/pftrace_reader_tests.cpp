#include "v8trace/pftrace_reader.h"
#include <zlib.h>
#include <cstring>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace v8trace;

void require_test(bool cond, const std::string& msg) {
  if (!cond) throw std::runtime_error("pftrace_reader_tests failed: " + msg);
}

void push_varint(std::string& out, uint64_t v) {
  while (v >= 0x80u) {
    out.push_back(static_cast<char>((v & 0x7Fu) | 0x80u));
    v >>= 7;
  }
  out.push_back(static_cast<char>(v));
}

void push_tag(std::string& out, uint32_t field, uint32_t wire) {
  push_varint(out, (uint64_t(field) << 3) | wire);
}

void push_len(std::string& out, uint32_t field, std::string_view payload) {
  push_tag(out, field, 2);
  push_varint(out, payload.size());
  out.append(payload);
}

void push_u64(std::string& out, uint32_t field, uint64_t v) {
  push_tag(out, field, 0);
  push_varint(out, v);
}

void push_double(std::string& out, uint32_t field, double v) {
  push_tag(out, field, 1);
  char buf[8];
  std::memcpy(buf, &v, 8);
  out.append(buf, 8);
}

std::string zlib_compress(std::string_view src) {
  uLongf bound = compressBound(static_cast<uLong>(src.size()));
  std::string dst(bound, '\0');
  int rc = compress2(reinterpret_cast<Bytef*>(dst.data()), &bound,
                     reinterpret_cast<const Bytef*>(src.data()),
                     static_cast<uLong>(src.size()), Z_BEST_SPEED);
  require_test(rc == Z_OK, "zlib compress2 failed");
  dst.resize(bound);
  return dst;
}

std::string make_interned_entry(uint64_t iid, std::string_view name) {
  std::string m;
  push_u64(m, 1, iid);
  push_len(m, 2, name);
  return m;
}

std::string build_sample_pftrace() {
  std::string trace;

  // Packet 1: Process TrackDescriptor (uuid=100, pid=4242, process_name="renderer")
  {
    std::string proc;
    push_u64(proc, 1, 4242);
    push_len(proc, 6, "renderer");
    std::string td;
    push_u64(td, 1, 100);
    push_len(td, 3, proc);
    std::string pkt;
    push_len(pkt, 60, td);
    push_len(trace, 1, pkt);
  }

  // Packet 2: Thread TrackDescriptor (uuid=200, parent_uuid=100, pid=4242, tid=9001, thread_name="CrRendererMain")
  {
    std::string th;
    push_u64(th, 1, 4242);
    push_u64(th, 2, 9001);
    push_len(th, 5, "CrRendererMain");
    std::string td;
    push_u64(td, 1, 200);
    push_u64(td, 5, 100);
    push_len(td, 4, th);
    std::string pkt;
    push_len(pkt, 60, td);
    push_len(trace, 1, pkt);
  }

  // Packet 3: InternedData + TracePacketDefaults + TrackEvent (sequence 7)
  {
    std::string interned;
    push_len(interned, 1, make_interned_entry(1, "v8.v8trace.jscall"));
    push_len(interned, 2, make_interned_entry(10, "V8Trace.JsCall"));
    push_len(interned, 3, make_interned_entry(20, "record"));
    push_len(interned, 29, make_interned_entry(30, "{\"fn\":\"sign\",\"ok\":true}"));

    std::string tdefaults;
    push_u64(tdefaults, 11, 200);
    std::string pdefaults;
    push_len(pdefaults, 11, tdefaults);

    std::string ann_nested_leaf;
    push_len(ann_nested_leaf, 10, "score");
    push_double(ann_nested_leaf, 5, 99.5);

    std::string ann_dict;
    push_len(ann_dict, 10, "meta");
    push_len(ann_dict, 11, ann_nested_leaf);

    std::string ann_str;
    push_u64(ann_str, 1, 20);   // name_iid = "record"
    push_u64(ann_str, 17, 30);  // string_value_iid

    std::string te;
    push_u64(te, 3, 1);         // category_iids = 1
    push_u64(te, 10, 10);       // name_iid = 10 (TrackEvent.name_iid is field 10)
    push_u64(te, 9, 3);         // TYPE_INSTANT
    push_len(te, 4, ann_str);
    push_len(te, 4, ann_dict);

    std::string pkt;
    push_u64(pkt, 8, 123456000ULL);  // timestamp 123456 us
    push_u64(pkt, 10, 7);            // trusted_packet_sequence_id = 7
    push_len(pkt, 12, interned);
    push_len(pkt, 59, pdefaults);
    push_len(pkt, 11, te);
    push_len(trace, 1, pkt);
  }

  // Packet 4: Zlib compressed_packets containing a slice-begin + slice-end reusing sequence 7 interning!
  {
    std::string inner_trace;
    {
      std::string ann;
      push_len(ann, 10, "flag");
      push_u64(ann, 2, 1);  // bool_value = true
      std::string te;
      push_u64(te, 3, 1);
      push_len(te, 23, "V8Trace.Opcode");
      push_u64(te, 9, 1);  // TYPE_SLICE_BEGIN
      push_len(te, 4, ann);
      std::string pkt;
      push_u64(pkt, 8, 123460000ULL);
      push_u64(pkt, 10, 7);
      push_len(pkt, 11, te);
      push_len(inner_trace, 1, pkt);
    }
    {
      std::string te;
      push_u64(te, 9, 2);  // TYPE_SLICE_END
      std::string pkt;
      push_u64(pkt, 8, 123465000ULL);
      push_u64(pkt, 10, 7);
      push_len(pkt, 11, te);
      push_len(inner_trace, 1, pkt);
    }
    std::string compressed = zlib_compress(inner_trace);
    std::string outer_pkt;
    push_len(outer_pkt, 50, compressed);
    push_len(trace, 1, outer_pkt);
  }

  // Packet 5: TraceStats with buffer stats & final_flush_succeeded=1
  {
    std::string buf_stats;
    push_u64(buf_stats, 1, 65536);
    push_u64(buf_stats, 2, 1024);
    push_u64(buf_stats, 11, 0);  // chunks_overwritten = 0
    push_u64(buf_stats, 13, 0);  // abi_violations = 0
    std::string stats;
    push_len(stats, 1, buf_stats);
    push_u64(stats, 6, 1);  // tracing_sessions
    push_u64(stats, 12, 1); // flushes_requested
    push_u64(stats, 13, 1); // flushes_succeeded
    push_u64(stats, 15, 1); // final_flush_outcome = FINAL_FLUSH_SUCCEEDED
    std::string pkt;
    push_len(pkt, 35, stats);
    push_len(trace, 1, pkt);
  }

  return trace;
}

}  // namespace

int main() {
  const auto temp_dir = fs::temp_directory_path() / ("v8trace-pftrace-test-" + uuid());
  fs::create_directories(temp_dir);
  try {
    const auto pf = temp_dir / "sample.pftrace";
    const auto decoded = temp_dir / "sample.decoded.json";
    write_file(pf, build_sample_pftrace(), true);

    auto receipt = convert_pftrace_native(pf, decoded, 16 * 1024 * 1024);
    require_test(str(receipt, "protocol") == "v8trace/native-pftrace-decode/1", "protocol mismatch");
    require_test(str(receipt, "decoder") == "cpp-streaming-protobuf", "decoder mismatch");
    require_test(receipt.at("externalProcessUsed") == false, "externalProcessUsed must be false");
    require_test(receipt.at("events").get<uint64_t>() == 3, "expected 3 decoded events");
    require_test(receipt.at("packets").get<uint64_t>() >= 5, "expected at least 5 packets");
    require_test(receipt.at("statsDecoded") == true, "expected trace stats");

    // Verify decoded JSON is valid Chrome Trace JSON and passes v8trace::Trace + diagnostics()!
    Trace trace(decoded);
    require_test(trace.has_array, "decoded trace missing traceEvents array");
    require_test(trace.event_count == 3, "Trace class should stream 3 events");
    auto diag = diagnostics(trace.properties);
    require_test(field(diag, "finalFlushSucceeded") == true, "diagnostics finalFlushSucceeded must be true");
    require_test(diag.at("losses").empty(), "diagnostics losses must be empty");

    auto doc = load_json(decoded, 1048576);
    const auto& evs = doc.at("traceEvents");
    require_test(evs.size() == 3, "JSON traceEvents size mismatch");
    require_test(str(evs[0], "name") == "V8Trace.JsCall", "ev0 name mismatch");
    require_test(str(evs[0], "cat") == "v8.v8trace.jscall", "ev0 cat mismatch");
    require_test(evs[0].at("pid").get<int64_t>() == 4242 && evs[0].at("tid").get<int64_t>() == 9001, "ev0 pid/tid inheritance mismatch");
    require_test(str(evs[0].at("args"), "record") == "{\"fn\":\"sign\",\"ok\":true}", "ev0 interned annotation mismatch");
    require_test(evs[0].at("args").at("meta").at("score").get<double>() == 99.5, "ev0 nested annotation mismatch");
    require_test(str(evs[1], "ph") == "B" && str(evs[1], "name") == "V8Trace.Opcode", "ev1 compressed slice begin mismatch");
    require_test(evs[1].at("args").at("flag") == true, "ev1 bool annotation mismatch");
    require_test(str(evs[2], "ph") == "E", "ev2 slice end mismatch");

    // Negative test: empty file must throw.
    const auto empty_pf = temp_dir / "empty.pftrace";
    write_file(empty_pf, "", true);
    bool threw_empty = false;
    try { convert_pftrace_native(empty_pf, temp_dir / "empty.json", 1048576); }
    catch (const std::exception&) { threw_empty = true; }
    require_test(threw_empty, "empty pftrace must be rejected");

    // Negative test: existing output file must not be overwritten.
    bool threw_exists = false;
    try { convert_pftrace_native(pf, decoded, 16 * 1024 * 1024); }
    catch (const std::exception&) { threw_exists = true; }
    require_test(threw_exists, "existing output file must be rejected");

    // Regression test: sequence-scoped incremental clock (id=64, is_incremental=1, unit_multiplier_ns=1000)
    // must accumulate monotonically so sub-millisecond deltas never reorder events!
    {
      std::string inc_trace;
      // Packet A: ClockSnapshot (clk 3=500000000 ns, clk 64=500000 ticks, is_inc=1, mult=1000) + TracePacketDefaults (timestamp_clock_id=64)
      {
        std::string c3, c64, snap, pdef, pkt;
        push_u64(c3, 1, 3); push_u64(c3, 2, 500000000ULL);
        push_u64(c64, 1, 64); push_u64(c64, 2, 500000ULL); push_u64(c64, 3, 1); push_u64(c64, 4, 1000);
        push_len(snap, 1, c3); push_len(snap, 1, c64);
        push_u64(pdef, 58, 64);
        push_u64(pkt, 8, 0);
        push_u64(pkt, 10, 9);
        push_u64(pkt, 13, 1);
        push_len(pkt, 6, snap);
        push_len(pkt, 59, pdef);
        push_len(inc_trace, 1, pkt);
      }
      // Packet B (delta=69 us), Packet C (delta=32 us), Packet D (delta=24 us) -> must become 500069, 500101, 500125 us!
      const uint64_t deltas[3] = {69, 32, 24};
      for (int i = 0; i < 3; ++i) {
        std::string te, pkt;
        push_len(te, 22, "disabled-by-default-v8.http");
        push_len(te, 23, "ev" + std::to_string(i));
        push_u64(te, 9, 3);
        push_u64(pkt, 8, deltas[i]);
        push_u64(pkt, 10, 9);
        push_len(pkt, 11, te);
        push_len(inc_trace, 1, pkt);
      }
      const auto inc_pf = temp_dir / "inc_clock.pftrace";
      const auto inc_dec = temp_dir / "inc_clock.json";
      write_file(inc_pf, inc_trace, true);
      convert_pftrace_native(inc_pf, inc_dec, 16 * 1024 * 1024);
      auto inc_doc = load_json(inc_dec, 1048576);
      const auto& ievs = inc_doc.at("traceEvents");
      require_test(ievs.size() == 3, "incremental clock event count mismatch");
      require_test(ievs[0].at("ts").get<uint64_t>() == 500069ULL &&
                   ievs[1].at("ts").get<uint64_t>() == 500101ULL &&
                   ievs[2].at("ts").get<uint64_t>() == 500125ULL,
                   "incremental clock timestamps must accumulate monotonically");
    }

    // Regression test: dropped packet losing SEQ_INCREMENTAL_STATE_CLEARED followed by colliding InternedData iids
    // must reset stale sequence interning tables before decoding events.
    {
      auto intern_pair = [&](uint64_t iid, std::string_view val) {
        std::string entry;
        push_u64(entry, 1, iid);
        push_len(entry, 2, val);
        return entry;
      };
      std::string drop_trace;
      // Packet 1 (seq=11, cleared=1): old epoch interns names[1]="V8TraceFilter", names[4]="V8TraceDetail", anames[1]="record", anames[17]="dataJson"
      {
        std::string interned, pkt;
        push_len(interned, 1, intern_pair(1, "disabled-by-default-v8.detail"));
        push_len(interned, 2, intern_pair(1, "V8TraceFilter"));
        push_len(interned, 2, intern_pair(4, "V8TraceDetail"));
        push_len(interned, 3, intern_pair(1, "record"));
        push_len(interned, 3, intern_pair(17, "dataJson"));
        push_u64(pkt, 8, 1000);
        push_u64(pkt, 10, 11);
        push_u64(pkt, 13, 1);
        push_len(pkt, 12, interned);
        push_len(drop_trace, 1, pkt);
      }
      // Packet 2 (seq=11, previous_packet_dropped=1, cleared=0): clear packet was lost; new epoch interns names[2]="V8TraceFilter", anames[17]="record"
      {
        std::string interned, dbg, te, pkt;
        push_len(interned, 1, intern_pair(2, "disabled-by-default-v8.detail"));
        push_len(interned, 2, intern_pair(2, "V8TraceFilter"));
        push_len(interned, 3, intern_pair(17, "record"));
        push_u64(dbg, 1, 17);
        push_len(dbg, 6, "{\"protocol\":\"v8trace/detail-filter/1\"}");
        push_u64(te, 3, 2);
        push_u64(te, 10, 2);
        push_u64(te, 9, 3);
        push_len(te, 4, dbg);
        push_u64(pkt, 8, 2000);
        push_u64(pkt, 10, 11);
        push_u64(pkt, 42, 1);
        push_len(pkt, 12, interned);
        push_len(pkt, 11, te);
        push_len(drop_trace, 1, pkt);
      }
      // Packet 3 (seq=11): event referencing old epoch names[4] must NOT resurrect "V8TraceDetail" after reset!
      {
        std::string te, pkt;
        push_u64(te, 3, 2);
        push_u64(te, 10, 4);
        push_u64(te, 9, 3);
        push_u64(pkt, 8, 3000);
        push_u64(pkt, 10, 11);
        push_len(pkt, 11, te);
        push_len(drop_trace, 1, pkt);
      }
      const auto drop_pf = temp_dir / "drop_collision.pftrace";
      const auto drop_dec = temp_dir / "drop_collision.json";
      write_file(drop_pf, drop_trace, true);
      convert_pftrace_native(drop_pf, drop_dec, 16 * 1024 * 1024);
      auto drop_doc = load_json(drop_dec, 1048576);
      const auto& devs = drop_doc.at("traceEvents");
      require_test(devs.size() == 2, "drop collision event count mismatch");
      require_test(str(devs[0], "name") == "V8TraceFilter" &&
                   str(devs[0].at("args"), "record") == "{\"protocol\":\"v8trace/detail-filter/1\"}",
                   "collided interned names/anames after dropped clear packet must resolve to new epoch");
      require_test(str(devs[1], "name").empty(),
                   "stale epoch name_iid=4 must be invalidated by reset");
    }

    fs::remove_all(temp_dir);
    std::cout << "pftrace_reader_tests PASSED\n";
    return 0;
  } catch (const std::exception& e) {
    std::error_code ignored;
    fs::remove_all(temp_dir, ignored);
    std::cerr << e.what() << "\n";
    return 1;
  }
}
