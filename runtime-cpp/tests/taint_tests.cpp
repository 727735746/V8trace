#include "v8trace/taint.h"
#include "v8trace/arsenal.h"
#include "v8trace/edition.h"
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace v8trace;

unsigned checks = 0;
void require_test(bool cond, const std::string& msg) {
  ++checks;
  if (!cond) throw std::runtime_error("taint_tests failed: " + msg);
}

Json num(int64_t v) { return {{"type", "number"}, {"value", v}}; }
Json strv(const std::string& s) { return {{"type", "string"}, {"value", s}}; }
Json heap_oid(const std::string& addr, const std::string& oid, uint64_t epoch = 1) {
  return {{"type", "heap-reference"}, {"address", addr}, {"objectId", oid}, {"gcEpoch", epoch}, {"identityScope", "gc-stable-object-id"}};
}
Json heap_addr_only(const std::string& addr, uint64_t epoch) {
  return {{"type", "heap-reference"}, {"address", addr}, {"gcEpoch", epoch}, {"identityScope", "address-at-observation"}};
}
Json typed_view(const std::string& addr, const std::string& oid, const std::string& backing, uint64_t byte_off, uint64_t byte_len, uint32_t elem_size) {
  return {
      {"type", "heap-reference"},
      {"address", addr},
      {"objectId", oid},
      {"gcEpoch", 1},
      {"identityScope", "gc-stable-object-id"},
      {"bufferView", {{"backingStore", backing}, {"byteOffset", byte_off}, {"byteLength", byte_len}, {"elementSize", elem_size}, {"isTypedArray", true}}},
  };
}

struct OpcodeEmitter {
  std::string out;
  uint64_t pseq = 0;
  uint64_t outer = 0;
  std::string frame = "0x1000";
  std::string bc = "0x2000";
  std::string script_id = "101";
  std::string script_url = "https://target.example/vmp.js";
  int64_t fn_start = 0;
  uint64_t gc_epoch = 1;

  void emit_pair(uint64_t offset, const std::string& op, const Json& entry_acc, const Json& exit_acc,
                 const Json& entry_regs = Json::array(), const Json& exit_regs = Json::array(),
                 const Json& operands = Json::array(), const Json& ctx_access = nullptr) {
    Json e{
        {"schema", "v8trace/opcode/1"},
        {"producerSeq", ++pseq},
        {"phase", "entry"},
        {"engine", "Ignition"},
        {"isolateId", "iso1"},
        {"gcEpoch", gc_epoch},
        {"frameAddress", frame},
        {"bytecodeAddress", bc},
        {"scriptId", script_id},
        {"scriptUrl", script_url},
        {"functionStart", fn_start},
        {"instructionOffset", offset},
        {"semanticOpcode", op},
        {"opcode", op},
        {"accumulator", entry_acc},
        {"registers", entry_regs},
        {"operands", operands},
    };
    if (ctx_access.is_object()) e["contextAccess"] = ctx_access;
    out += dump(Json{{"seq", ++outer}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", e}}) + "\n";

    Json x = e;
    x["producerSeq"] = ++pseq;
    x["phase"] = "exit";
    x["accumulator"] = exit_acc;
    x["registers"] = exit_regs;
    x.erase("operands");
    x.erase("contextAccess");
    out += dump(Json{{"seq", ++outer}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", x}}) + "\n";
  }

  void emit_vmp_fetch_step(int64_t pc_val, int64_t vop_val) {
    Json code_arr = heap_oid("0x9000", "9001", gc_epoch);
    // r0 = vPC, r1 = vOpcode
    emit_pair(10, "Ldar", num(0), num(pc_val), Json::array({Json{{"name", "r0"}, {"index", 0}, {"value", num(pc_val)}}}));
    emit_pair(12, "GetKeyedProperty", num(pc_val), num(vop_val), Json::array({Json{{"name", "r8"}, {"index", 8}, {"value", code_arr}}}));
    emit_pair(16, "Star1", num(vop_val), num(vop_val), Json::array(), Json::array({Json{{"name", "r1"}, {"index", 1}, {"value", num(vop_val)}}}));
    emit_pair(18, "SwitchOnSmiNoFeedback", num(vop_val), num(vop_val));
    // Increment vPC (dispatcher bookkeeping)
    emit_pair(20, "Ldar", num(0), num(pc_val), Json::array({Json{{"name", "r0"}, {"index", 0}, {"value", num(pc_val)}}}));
    emit_pair(22, "Inc", num(pc_val), num(pc_val + 1));
    emit_pair(24, "Star0", num(pc_val + 1), num(pc_val + 1), Json::array(), Json::array({Json{{"name", "r0"}, {"index", 0}, {"value", num(pc_val + 1)}}}));
  }
};

void build_vmp_capture(const fs::path& dir, const std::vector<int64_t>& vop_table) {
  fs::create_directories(dir / "events");
  write_json(dir / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});

  // 7 env accesses: only navigator.userAgent actually flows into the signature!
  std::string env_lines;
  auto add_env = [&](uint64_t seq, const std::string& target, const std::string& prop, const std::string& type, const std::string& val) {
    env_lines += dump(Json{{"seq", seq}, {"category", "env"}, {"payload", {{"target", target}, {"property", prop}, {"valueType", type}, {"valuePreview", val}, {"scriptUrl", "https://target.example/vmp.js"}}}}) + "\n";
  };
  add_env(1, "navigator", "userAgent", "string", "Chrome/151");
  add_env(2, "navigator", "languages", "string", "en-US,en");
  add_env(3, "navigator", "webdriver", "boolean", "false");
  add_env(4, "navigator", "hardwareConcurrency", "number", "8");
  add_env(5, "screen", "colorDepth", "number", "24");
  add_env(6, "window", "devicePixelRatio", "number", "1");
  add_env(7, "document", "title", "string", "Test");
  write_file(dir / "events/env.jsonl", env_lines, true);

  // HTTP request carrying final signature
  write_file(dir / "events/http.jsonl",
             dump(Json{{"seq", 9999}, {"category", "http"}, {"payload", {
                 {"requestId", "req-vmp-1"},
                 {"request", {{"method", "POST"}, {"url", "https://target.example/api/sign"}, {"headers", {{"X-Sign", "sig-vmp-9e37"}}}}},
                 {"response", {{"status", 200}, {"headers", Json::object()}}},
             }}}) + "\n",
             true);

  OpcodeEmitter em;
  // 1) Inject 80 dead/unrelated junk instructions (r10/r11 noise)
  for (int i = 0; i < 40; ++i) {
    em.emit_pair(200, "LdaSmi", num(0), num(i));
    em.emit_pair(202, "Star10", num(i), num(i), Json::array(), Json::array({Json{{"name", "r10"}, {"index", 10}, {"value", num(i)}}}));
  }

  // 2) VMP Step 0: read navigator.userAgent -> store into virtual stack vstack[0] (objectId=1001, gcEpoch=1)
  em.emit_vmp_fetch_step(0, vop_table[0]);
  Json nav_obj = heap_oid("0x5000", "5001", 1);
  Json vstack_gc1 = heap_oid("0xaa00", "1001", 1);
  em.emit_pair(40, "GetNamedProperty", num(0), strv("Chrome/151"),
               Json::array({Json{{"name", "r2"}, {"index", 2}, {"value", nav_obj}}}),
               Json::array(),
               Json::array({Json{{"index", 1}, {"kind", "const"}, {"value", strv("userAgent")}}}));
  em.emit_pair(44, "SetKeyedProperty", strv("Chrome/151"), strv("Chrome/151"),
               Json::array({Json{{"name", "r3"}, {"index", 3}, {"value", vstack_gc1}}, Json{{"name", "r4"}, {"index", 4}, {"value", num(0)}}}));
  em.emit_pair(90, "JumpLoop", num(0), num(0));

  // 3) GC happens! gcEpoch 1 -> 2, vstack physical address moves 0xaa00 -> 0xbb00 (objectId remains "1001"!)
  em.gc_epoch = 2;
  Json vstack_gc2 = heap_oid("0xbb00", "1001", 2);

  // VMP Step 1: load vstack[0], XOR with TEA magic constant 0x9e3779b9, store in vstack[1]
  em.emit_vmp_fetch_step(1, vop_table[1]);
  em.emit_pair(50, "GetKeyedProperty", num(0), strv("Chrome/151"),
               Json::array({Json{{"name", "r3"}, {"index", 3}, {"value", vstack_gc2}}}));
  em.emit_pair(54, "Star5", strv("Chrome/151"), strv("Chrome/151"), Json::array(),
               Json::array({Json{{"name", "r5"}, {"index", 5}, {"value", strv("Chrome/151")}}}));
  em.emit_pair(56, "LdaConstant", num(0), num(0x9e3779b9LL), Json::array(), Json::array(),
               Json::array({Json{{"index", 0}, {"kind", "const"}, {"value", num(0x9e3779b9LL)}}}));
  em.emit_pair(58, "BitwiseXor", num(0x9e3779b9LL), num(17),
               Json::array({Json{{"name", "r5"}, {"index", 5}, {"value", strv("Chrome/151")}}}));
  em.emit_pair(60, "SetKeyedProperty", num(17), num(17),
               Json::array({Json{{"name", "r3"}, {"index", 3}, {"value", vstack_gc2}}, Json{{"name", "r4"}, {"index", 4}, {"value", num(1)}}}));
  em.emit_pair(90, "JumpLoop", num(0), num(0));

  // 4) VMP Step 2 & Step 3: S-Box lookups (two tainted reads from objectId=2002) -> Add -> final signature
  Json sbox = heap_oid("0xcc00", "2002", 2);
  em.emit_vmp_fetch_step(2, vop_table[2]);
  em.emit_pair(64, "GetKeyedProperty", num(1), num(17),
               Json::array({Json{{"name", "r3"}, {"index", 3}, {"value", vstack_gc2}}}));
  em.emit_pair(68, "GetKeyedProperty", num(17), num(211),
               Json::array({Json{{"name", "r6"}, {"index", 6}, {"value", sbox}}}));
  em.emit_pair(70, "Star7", num(211), num(211), Json::array(),
               Json::array({Json{{"name", "r7"}, {"index", 7}, {"value", num(211)}}}));
  em.emit_pair(90, "JumpLoop", num(0), num(0));

  em.emit_vmp_fetch_step(3, vop_table[3]);
  em.emit_pair(72, "Ldar", num(0), num(211),
               Json::array({Json{{"name", "r7"}, {"index", 7}, {"value", num(211)}}}));
  em.emit_pair(74, "GetKeyedProperty", num(211), strv("sig-vmp-9e37"),
               Json::array({Json{{"name", "r6"}, {"index", 6}, {"value", sbox}}}));
  em.emit_pair(78, "Return", strv("sig-vmp-9e37"), strv("sig-vmp-9e37"));

  write_file(dir / "events/opcode.jsonl", em.out, true);
}

}  // namespace

int main() {
  const auto root = fs::temp_directory_path() / ("v8trace-taint-test-" + uuid());
  fs::create_directories(root);
  try {
    const auto cap_a = root / "vmp-a";
    build_vmp_capture(cap_a, {17, 33, 49, 65});

    if (!professional_edition()) {
      bool rejected = false;
      try { analyze_backward_taint(cap_a); } catch (const std::exception&) { rejected = true; }
      require_test(rejected, "Community build must reject analyze_backward_taint");
      fs::remove_all(root);
      std::cout << "taint_tests PASSED (community, " << checks << " checks)\n";
      return 0;
    }

    // === TEST 1: All 4 effective capabilities on JSVMP + GC move + HTTP signature sink ===
    auto res_a = analyze_backward_taint(cap_a, {
        {"sinkKind", "http"},
        {"sinkUrl", "/api/sign"},
        {"sinkHeader", "X-Sign"},
        {"output", utf8(root / "taint-a.json")},
    });
    require_test(str(res_a, "protocol") == "v8trace/taint/1", "protocol must be v8trace/taint/1");
    require_test(res_a.at("byteDataflowProven") == true, "expected byteDataflowProven=true with GC-stable objectId");
    require_test(res_a.at("criticalGapCount").get<uint64_t>() == 0, "expected 0 critical gaps");
    require_test(fs::is_regular_file(root / "taint-a.json"), "output JSON must be written");

    // 1. Noise reduction
    const auto& nr = res_a.at("noiseReduction");
    require_test(nr.at("compressionRatio").get<double>() >= 0.70, "expected >=70% noise compression");
    require_test(nr.at("deadOrUnrelatedFiltered").get<uint64_t>() >= 75, "expected dead junk filtered");
    require_test(nr.at("slicedInstructions").get<uint64_t>() < nr.at("totalInstructions").get<uint64_t>(), "slice must be smaller than total");

    // 2. VMP dispatcher penetration
    const auto& vp = res_a.at("vmpPenetration");
    require_test(vp.at("dispatcherClustersDetected").get<uint64_t>() == 1, "expected 1 VMP dispatcher cluster");
    require_test(vp.at("dispatcherOpsFiltered").get<uint64_t>() >= 15, "expected dispatcher fetch/switch/jump ops filtered");
    require_test(vp.at("ssaNodeCount").get<uint64_t>() >= 5, "expected de-virtualized SSA nodes");
    require_test(vp.at("dagEdgeCount").get<uint64_t>() >= 4, "expected dataflow DAG edges");
    for (const auto& s : res_a.at("ssa")) {
      require_test(str(s, "op") != "JumpLoop" && str(s, "op") != "SwitchOnSmiNoFeedback", "dispatcher control flow must not pollute SSA");
    }

    // 3. Polymorphic / dynamic VMP opcode immunity + magic constant + S-Box detection
    const auto& poly_a = res_a.at("polymorphicAnalysis");
    require_test(poly_a.at("hostEngineIndependentOfVmOpcodes") == true, "must be independent of VM opcode numbering");
    bool found_tea = false;
    for (const auto& mc : poly_a.at("magicConstants")) {
      if (str(mc, "recognizedAs") == "TEA/XXTEA Golden Ratio Delta") found_tea = true;
    }
    require_test(found_tea, "expected 0x9e3779b9 recognized as TEA/XXTEA magic constant");
    bool found_sbox = false;
    for (const auto& lt : poly_a.at("lookupTables")) {
      if (str(lt, "objectKey") == "oid:2002" && lt.at("likelySBoxOrTable") == true) found_sbox = true;
    }
    require_test(found_sbox, "expected oid:2002 recognized as S-Box lookup table");

    // Re-run with completely permuted VMP opcode numbers (polymorphic build): algorithmic result must match!
    const auto cap_b = root / "vmp-b-poly";
    build_vmp_capture(cap_b, {201, 99, 14, 7});
    auto res_b = analyze_backward_taint(cap_b, {{"sinkKind", "http"}, {"sinkUrl", "/api/sign"}, {"sinkHeader", "X-Sign"}});
    require_test(res_b.at("byteDataflowProven") == true, "polymorphic VMP trace must also prove dataflow");
    require_test(res_b.at("polymorphicAnalysis").at("operatorProfile") == poly_a.at("operatorProfile"), "operatorProfile must be invariant under VMP opcode permutation");
    require_test(res_b.at("minimalEnv").at("minimalEnvRequirements") == res_a.at("minimalEnv").at("minimalEnvRequirements"), "minimalEnvRequirements must be invariant under VMP opcode permutation");

    // 4. Minimal env convergence
    const auto& me = res_a.at("minimalEnv");
    require_test(me.at("totalObservedEnvAccesses").get<uint64_t>() == 7, "expected 7 observed env accesses");
    require_test(me.at("usedEnvAccesses").get<uint64_t>() == 1, "expected exactly 1 env access flowing into sink");
    require_test(me.at("unusedEnvAccesses").get<uint64_t>() == 6, "expected 6 noisy env accesses excluded");
    require_test(me.at("minimalEnvRequirements").size() == 1 &&
                 str(me.at("minimalEnvRequirements")[0], "target") == "navigator" &&
                 str(me.at("minimalEnvRequirements")[0], "property") == "userAgent",
                 "minimalEnvRequirements must converge to navigator.userAgent only");

    // === TEST 2: Confirmed VMP spec masking + Closure ContextSlot propagation ===
    {
      const auto cap_ctx = root / "ctx-vmp";
      fs::create_directories(cap_ctx / "events");
      OpcodeEmitter em;
      Json ctx_acc{{"depth", 0}, {"slot", 3}, {"contextAddress", "0xc000"}, {"contextObjectId", "7001"}};
      em.emit_pair(10, "LdaConstant", num(0), num(0x67452301LL), Json::array(), Json::array(),
                   Json::array({Json{{"index", 0}, {"kind", "const"}, {"value", num(0x67452301LL)}}}));
      em.emit_pair(12, "StaCurrentContextSlot", num(0x67452301LL), num(0x67452301LL), Json::array(), Json::array(),
                   Json::array({Json{{"index", 0}, {"kind", "context-slot"}, {"slot", 3}}}), ctx_acc);
      em.emit_pair(20, "LdaCurrentContextSlot", num(0), num(0x67452301LL), Json::array(), Json::array(),
                   Json::array({Json{{"index", 0}, {"kind", "context-slot"}, {"slot", 3}}}), ctx_acc);
      em.emit_pair(22, "AddSmi", num(0x67452301LL), num(0x67452302LL), Json::array(), Json::array(),
                   Json::array({Json{{"index", 0}, {"kind", "imm"}, {"value", 1}}}));
      em.emit_pair(24, "Return", num(0x67452302LL), num(0x67452302LL));
      write_file(cap_ctx / "events/opcode.jsonl", em.out, true);

      Json vmp_spec{{"functionStart", 0}, {"bindings", {{"pc", {{"kind", "register"}, {"index", 4}}}, {"opcode", {{"kind", "register"}, {"index", 5}}}}}};
      auto res_ctx = analyze_backward_taint(cap_ctx, {{"vmpProbeSpec", vmp_spec}});
      require_test(res_ctx.at("byteDataflowProven") == true, "context slot propagation must succeed");
      require_test(res_ctx.at("vmpPenetration").at("confirmedVmpSpecUsed") == true, "confirmed VMP spec flag must be set");
      bool found_md5 = false;
      for (const auto& mc : res_ctx.at("polymorphicAnalysis").at("magicConstants")) {
        if (str(mc, "recognizedAs") == "MD5/SHA-1 H0") found_md5 = true;
      }
      require_test(found_md5, "expected 0x67452301 traced across context slot and recognized as MD5/SHA-1 H0");
    }

    // === TEST 3: TypedArray cross-view byte aliasing (Uint32Array write -> Uint8Array byte read) ===
    {
      const auto cap_buf = root / "typed-alias";
      fs::create_directories(cap_buf / "events");
      OpcodeEmitter em;
      Json u32 = typed_view("0x7100", "7101", "0xdeadbeef", 0, 16, 4);
      Json u8 = typed_view("0x7200", "7201", "0xdeadbeef", 0, 16, 1);
      em.emit_pair(10, "LdaConstant", num(0), num(0x6a09e667LL), Json::array(), Json::array(),
                   Json::array({Json{{"index", 0}, {"kind", "const"}, {"value", num(0x6a09e667LL)}}}));
      em.emit_pair(14, "SetKeyedProperty", num(0x6a09e667LL), num(0x6a09e667LL),
                   Json::array({Json{{"name", "r0"}, {"index", 0}, {"value", u32}}, Json{{"name", "r1"}, {"index", 1}, {"value", num(0)}}}));
      // Read byte 3 via Uint8Array view over SAME backingStore!
      em.emit_pair(20, "GetKeyedProperty", num(3), num(0x6a),
                   Json::array({Json{{"name", "r2"}, {"index", 2}, {"value", u8}}}));
      em.emit_pair(24, "Return", num(0x6a), num(0x6a));
      write_file(cap_buf / "events/opcode.jsonl", em.out, true);

      auto res_buf = analyze_backward_taint(cap_buf);
      require_test(res_buf.at("byteDataflowProven") == true, "TypedArray cross-view byte aliasing must prove dataflow");
      bool found_sha256 = false;
      for (const auto& mc : res_buf.at("polymorphicAnalysis").at("magicConstants")) {
        if (str(mc, "recognizedAs") == "SHA-256 H0") found_sha256 = true;
      }
      require_test(found_sha256, "expected SHA-256 H0 traced across Uint32Array -> Uint8Array backingStore alias");
    }

    // === TEST 4: DrumBrake WASM linear memory backward taint (store -> memory.copy -> load -> xor) ===
    {
      const auto cap_wasm = root / "wasm-taint";
      fs::create_directories(cap_wasm / "events");
      std::string wlines;
      uint64_t seq = 0;
      auto emit_w = [&](uint32_t pc, const std::string& op, const Json& state) {
        wlines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
            {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
            {"producerSeq", seq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", pc}, {"opcode", 1}, {"opcodeName", op}, {"state", state},
        }}}) + "\n";
      };
      auto emit_wm = [&](uint32_t pc, const std::string& kind, uint64_t addr, uint32_t width, uint64_t src_addr = 0) {
        Json p{
            {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "memory-access"}, {"engine", "DrumBrake"},
            {"producerSeq", ++seq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", pc}, {"kind", kind},
            {"memoryIndex", 0}, {"memoryBase", "0x500000"}, {"effectiveAddress", addr}, {"width", width},
        };
        if (kind == "copy") { p["srcMemoryIndex"] = 0; p["srcMemoryBase"] = "0x500000"; p["srcAddress"] = src_addr; }
        wlines += dump(Json{{"seq", seq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", p}}) + "\n";
      };
      emit_w(1, "i32.const", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "67e6096a"}, {"value", 0x6a09e667LL}}}));
      emit_w(2, "i32.store", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "67e6096a"}, {"value", 0x6a09e667LL}}}));
      emit_wm(2, "store", 64, 4);
      emit_w(3, "memory.copy", Json::array());
      emit_wm(3, "copy", 128, 4, 64);
      emit_w(4, "i32.load", Json::array({Json{{"index", 1}, {"role", "s"}, {"type", "i32"}, {"rawHex", "67e6096a"}, {"value", 0x6a09e667LL}}}));
      emit_wm(4, "load", 128, 4);
      emit_w(5, "i32.xor", Json::array({
          Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "ff000000"}, {"value", 255}},
          Json{{"index", 1}, {"role", "s"}, {"type", "i32"}, {"rawHex", "98e6096a"}, {"value", 0x6a09e698LL}},
      }));
      write_file(cap_wasm / "events/wasm.jsonl", wlines, true);

      auto res_w = analyze_backward_taint(cap_wasm, {{"sinkKind", "wasm"}});
      require_test(res_w.at("byteDataflowProven") == true, "WASM linear memory taint across memory.copy must succeed");
      require_test(res_w.at("noiseReduction").at("totalWasmInstructions").get<uint64_t>() == 5, "expected 5 WASM instructions");
      bool found_w_sha256 = false;
      for (const auto& mc : res_w.at("polymorphicAnalysis").at("magicConstants")) {
        if (str(mc, "recognizedAs") == "SHA-256 H0") found_w_sha256 = true;
      }
      require_test(found_w_sha256, "expected SHA-256 H0 traced across WASM store -> memory.copy -> load -> xor");
    }

    // === TEST 5: Honest gap provenance (no objectId across GC move / missing property name / missing sink) ===
    {
      const auto cap_gap = root / "gap-honesty";
      fs::create_directories(cap_gap / "events");
      OpcodeEmitter em;
      Json obj_ep1 = heap_addr_only("0xaa00", 1);
      Json obj_ep2 = heap_addr_only("0xaa00", 2);
      em.gc_epoch = 1;
      em.emit_pair(10, "SetKeyedProperty", num(42), num(42),
                   Json::array({Json{{"name", "r0"}, {"index", 0}, {"value", obj_ep1}}, Json{{"name", "r1"}, {"index", 1}, {"value", num(0)}}}));
      em.gc_epoch = 2;
      em.emit_pair(20, "GetKeyedProperty", num(0), num(42),
                   Json::array({Json{{"name", "r0"}, {"index", 0}, {"value", obj_ep2}}}));
      // Missing operands on GetNamedProperty -> must report opcode-missing-property-name
      em.emit_pair(24, "GetNamedProperty", num(42), num(99),
                   Json::array({Json{{"name", "r0"}, {"index", 0}, {"value", obj_ep2}}}));
      em.emit_pair(28, "Return", num(99), num(99));
      write_file(cap_gap / "events/opcode.jsonl", em.out, true);

      auto res_gap = analyze_backward_taint(cap_gap);
      require_test(res_gap.at("byteDataflowProven") == false, "missing property name / unstabilized GC must keep byteDataflowProven=false");
      require_test(res_gap.at("criticalGapCount").get<uint64_t>() >= 1, "expected at least 1 critical gap");
      bool saw_missing_prop = false;
      for (const auto& g : res_gap.at("gaps")) {
        if (str(g, "reason") == "opcode-missing-property-name") saw_missing_prop = true;
      }
      require_test(saw_missing_prop, "expected explicit opcode-missing-property-name gap");

      // Non-existent sink must report sink-not-found
      auto res_nosink = analyze_backward_taint(cap_gap, {{"sinkKind", "opcode"}, {"sinkSeq", 999999}});
      require_test(res_nosink.at("byteDataflowProven") == false && res_nosink.at("sink").at("matched") == false, "missing sink must fail honestly");
    }

    // === TEST 6: Same-memory WASM memory.copy without srcMemoryBase + JsCall sink without frameAddress ===
    {
      const auto cap_edge = root / "edge-fixes";
      fs::create_directories(cap_edge / "events");
      std::string wlines;
      uint64_t seq = 0;
      wlines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", seq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 1}, {"opcode", 1}, {"opcodeName", "i32.const"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "b979379e"}, {"value", 0x9e3779b9LL}}})},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", seq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 2}, {"opcode", 1}, {"opcodeName", "i32.store"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "b979379e"}, {"value", 0x9e3779b9LL}}})},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "memory-access"}, {"engine", "DrumBrake"},
          {"producerSeq", seq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 2}, {"kind", "store"},
          {"memoryIndex", 0}, {"memoryBase", "0x600000"}, {"effectiveAddress", 16}, {"width", 4},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", seq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 3}, {"opcode", 1}, {"opcodeName", "memory.copy"},
          {"state", Json::array()},
      }}}) + "\n";
      // Intentionally omit srcMemoryBase / srcMemoryIndex on same-memory copy
      wlines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "memory-access"}, {"engine", "DrumBrake"},
          {"producerSeq", seq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 3}, {"kind", "copy"},
          {"memoryIndex", 0}, {"memoryBase", "0x600000"}, {"effectiveAddress", 32}, {"width", 4}, {"srcAddress", 16},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", seq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 4}, {"opcode", 1}, {"opcodeName", "i32.load"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "b979379e"}, {"value", 0x9e3779b9LL}}})},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "memory-access"}, {"engine", "DrumBrake"},
          {"producerSeq", seq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 4}, {"kind", "load"},
          {"memoryIndex", 0}, {"memoryBase", "0x600000"}, {"effectiveAddress", 32}, {"width", 4},
      }}}) + "\n";
      write_file(cap_edge / "events/wasm.jsonl", wlines, true);
      auto res_mem = analyze_backward_taint(cap_edge, {{"sinkKind", "wasm"}});
      require_test(res_mem.at("byteDataflowProven") == true, "same-memory copy omitting srcMemoryBase must still propagate");
      bool saw_tea_copy = false;
      for (const auto& mc : res_mem.at("polymorphicAnalysis").at("magicConstants")) {
        if (str(mc, "recognizedAs") == "TEA/XXTEA Golden Ratio Delta") saw_tea_copy = true;
      }
      require_test(saw_tea_copy, "expected TEA magic constant traced across same-memory copy without srcMemoryBase");

      // JsCall sink without frameAddress must emit SSA node & edge to SINK
      const auto cap_call = root / "jscall-noframe";
      fs::create_directories(cap_call / "events");
      std::string clines;
      clines += dump(Json{{"seq", 1}, {"pid", 1}, {"tid", 1}, {"category", "jscall"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "jscall"}, {"phase", "entry"}, {"callId", "101"},
          {"functionName", "signPayload"}, {"scriptUrl", "https://target.example/app.js"},
          {"arguments", Json::array({strv("payload-in")})},
      }}}) + "\n";
      clines += dump(Json{{"seq", 2}, {"pid", 1}, {"tid", 1}, {"category", "jscall"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "jscall"}, {"phase", "return"}, {"callId", "101"},
          {"functionName", "signPayload"}, {"result", strv("sig-out-xyz")},
      }}}) + "\n";
      write_file(cap_call / "events/jscall.jsonl", clines, true);
      auto res_call = analyze_backward_taint(cap_call, {{"sinkKind", "jscall"}, {"sinkFunction", "signPayload"}});
      require_test(res_call.at("byteDataflowProven") == true, "JsCall sink without frameAddress must prove match");
      require_test(res_call.at("ssa").size() >= 2 && res_call.at("dag").at("edges").size() >= 1, "JsCall sink without frameAddress must emit call SSA node and DAG edge");
    }

    // === TEST 6: Stage 6 SSA Algebraic Simplification, Rotate Fusion & Runnable JS/Python Codegen ===
    {
      const auto cap_ssa = root / "ssa-codegen";
      fs::create_directories(cap_ssa / "events");
      OpcodeEmitter em;
      Json obj = heap_oid("0x8000", "8001", 1);
      // t0 = obj.seed (input 0x12345678)
      em.emit_pair(10, "GetNamedProperty", num(0), num(0x12345678LL),
                   Json::array({Json{{"name", "r0"}, {"index", 0}, {"value", obj}}}),
                   Json::array(),
                   Json::array({Json{{"index", 1}, {"kind", "const"}, {"value", strv("seed")}}}));
      // Identity noise: t0 ^ 0 -> should fold away!
      em.emit_pair(14, "BitwiseXorSmi", num(0x12345678LL), num(0x12345678LL), Json::array(), Json::array(),
                   Json::array({Json{{"index", 0}, {"kind", "imm"}, {"value", 0}}}));
      em.emit_pair(16, "Star1", num(0x12345678LL), num(0x12345678LL), Json::array(),
                   Json::array({Json{{"name", "r1"}, {"index", 1}, {"value", num(0x12345678LL)}}}));
      // left = r1 << 5
      em.emit_pair(20, "ShiftLeftSmi", num(0x12345678LL), num(0x468acf00LL), Json::array(), Json::array(),
                   Json::array({Json{{"index", 0}, {"kind", "imm"}, {"value", 5}}}));
      em.emit_pair(22, "Star2", num(0x468acf00LL), num(0x468acf00LL), Json::array(),
                   Json::array({Json{{"name", "r2"}, {"index", 2}, {"value", num(0x468acf00LL)}}}));
      // right = r1 >>> 27
      em.emit_pair(24, "Ldar", num(0), num(0x12345678LL),
                   Json::array({Json{{"name", "r1"}, {"index", 1}, {"value", num(0x12345678LL)}}}));
      em.emit_pair(26, "ShiftRightLogicalSmi", num(0x12345678LL), num(2LL), Json::array(), Json::array(),
                   Json::array({Json{{"index", 0}, {"kind", "imm"}, {"value", 27}}}));
      // rot = left | right -> should fuse into rotl32(x, 5)!
      em.emit_pair(28, "BitwiseOr", num(2LL), num(0x468acf02LL),
                   Json::array({Json{{"name", "r2"}, {"index", 2}, {"value", num(0x468acf00LL)}}}));
      // final = rot ^ 0x9e3779b9
      em.emit_pair(30, "Star3", num(0x468acf02LL), num(0x468acf02LL), Json::array(),
                   Json::array({Json{{"name", "r3"}, {"index", 3}, {"value", num(0x468acf02LL)}}}));
      em.emit_pair(32, "LdaConstant", num(0), num(0x9e3779b9LL), Json::array(), Json::array(),
                   Json::array({Json{{"index", 0}, {"kind", "const"}, {"value", num(0x9e3779b9LL)}}}));
      em.emit_pair(34, "BitwiseXor", num(0x9e3779b9LL), num(0xd8bdb6bbLL),
                   Json::array({Json{{"name", "r3"}, {"index", 3}, {"value", num(0x468acf02LL)}}}));
      em.emit_pair(36, "Return", num(0xd8bdb6bbLL), num(0xd8bdb6bbLL));
      write_file(cap_ssa / "events/opcode.jsonl", em.out, true);

      auto res_ssa = analyze_backward_taint(cap_ssa, {{"sinkKind", "opcode"}, {"emitCode", "both"}});
      require_test(res_ssa.at("byteDataflowProven") == true, "SSA codegen fixture must prove dataflow");
      require_test(res_ssa.contains("ssaOptimization"), "report must include ssaOptimization metrics");
      const auto& opt = res_ssa.at("ssaOptimization");
      require_test(opt.at("identitiesFolded").get<uint64_t>() >= 1, "expected x^0 algebraic identity folded");
      require_test(opt.at("rotatesFused").get<uint64_t>() >= 1, "expected (x<<5)|(x>>>27) fused to rotl32");
      require_test(opt.at("optimizedNodes").get<uint64_t>() < opt.at("originalNodes").get<uint64_t>(), "SSA optimization must shrink node count");
      require_test(res_ssa.contains("generatedCode"), "report must include generatedCode");
      const auto js_code = str(res_ssa.at("generatedCode"), "javascript");
      const auto py_code = str(res_ssa.at("generatedCode"), "python");
      require_test(js_code.find("function rotl32") != std::string::npos && js_code.find("rotl32(") != std::string::npos &&
                   js_code.find("function reconstruct_signature") != std::string::npos,
                   "emitted JS must contain rotl32 and reconstruct_signature");
      require_test(py_code.find("def rotl32") != std::string::npos && py_code.find("rotl32(") != std::string::npos &&
                   py_code.find("def reconstruct_signature") != std::string::npos,
                   "emitted Python must contain rotl32 and reconstruct_signature");

      auto res_none = analyze_backward_taint(cap_ssa, {{"sinkKind", "opcode"}, {"emitCode", "none"}});
      require_test(!res_none.at("generatedCode").contains("javascript") && !res_none.at("generatedCode").contains("python"),
                   "emitCode=none must omit javascript and python code");
    }

    // === TEST 7: Stage 6.5 Loop Rolling (4 repeated round ops -> structured JS/Python for loop + round constant table) ===
    {
      const auto cap_loop = root / "loop-rolling";
      fs::create_directories(cap_loop / "events");
      OpcodeEmitter em;
      Json obj = heap_oid("0x8500", "8501", 1);
      int64_t cur = 0x11223344LL;
      em.emit_pair(10, "GetNamedProperty", num(0), num(cur),
                   Json::array({Json{{"name", "r0"}, {"index", 0}, {"value", obj}}}),
                   Json::array(),
                   Json::array({Json{{"index", 1}, {"kind", "const"}, {"value", strv("seed")}}}));
      const int64_t round_keys[4] = {0x11111111LL, 0x22222222LL, 0x33333333LL, 0x44444444LL};
      for (int r = 0; r < 4; ++r) {
        em.emit_pair(20, "Star1", num(cur), num(cur), Json::array(),
                     Json::array({Json{{"name", "r1"}, {"index", 1}, {"value", num(cur)}}}));
        em.emit_pair(22, "LdaConstant", num(0), num(round_keys[r]), Json::array(), Json::array(),
                     Json::array({Json{{"index", 0}, {"kind", "const"}, {"value", num(round_keys[r])}}}));
        int64_t xored = (cur ^ round_keys[r]) & 0xffffffffLL;
        em.emit_pair(24, "BitwiseXor", num(round_keys[r]), num(xored),
                     Json::array({Json{{"name", "r1"}, {"index", 1}, {"value", num(cur)}}}));
        int64_t added = (xored + 7) & 0xffffffffLL;
        em.emit_pair(26, "AddSmi", num(xored), num(added), Json::array(), Json::array(),
                     Json::array({Json{{"index", 0}, {"kind", "imm"}, {"value", 7}}}));
        cur = added;
      }
      em.emit_pair(40, "Return", num(cur), num(cur));
      write_file(cap_loop / "events/opcode.jsonl", em.out, true);

      auto res_loop = analyze_backward_taint(cap_loop, {{"sinkKind", "opcode"}, {"emitCode", "both"}});
      require_test(res_loop.at("byteDataflowProven") == true, "loop-rolling fixture must prove dataflow");
      require_test(res_loop.at("ssaOptimization").at("loopsRolled").get<uint64_t>() >= 1, "Stage 6.5 must roll >=1 repeated round loop");
      const auto js_l = str(res_loop.at("generatedCode"), "javascript");
      const auto py_l = str(res_loop.at("generatedCode"), "python");
      require_test(js_l.find("for (let __r = 0;") != std::string::npos, "loop-rolled JS must emit structured for loop");
      require_test(py_l.find("for __r in range(") != std::string::npos, "loop-rolled Python must emit structured for loop");
    }

    // === TEST 8: Stage 6.8 Dual-Sample Differential Taint (input-dependent vs constant-or-key) ===
    {
      auto make_diff_cap = [&](const fs::path& dir, int64_t seed_val) {
        fs::create_directories(dir / "events");
        OpcodeEmitter em;
        Json obj = heap_oid("0x8600", "8601", 1);
        em.emit_pair(10, "GetNamedProperty", num(0), num(seed_val),
                     Json::array({Json{{"name", "r0"}, {"index", 0}, {"value", obj}}}),
                     Json::array(),
                     Json::array({Json{{"index", 1}, {"kind", "const"}, {"value", strv("nonce")}}}));
        em.emit_pair(12, "Star1", num(seed_val), num(seed_val), Json::array(),
                     Json::array({Json{{"name", "r1"}, {"index", 1}, {"value", num(seed_val)}}}));
        em.emit_pair(14, "LdaConstant", num(0), num(0x9e3779b9LL), Json::array(), Json::array(),
                     Json::array({Json{{"index", 0}, {"kind", "const"}, {"value", num(0x9e3779b9LL)}}}));
        int64_t out = (seed_val ^ 0x9e3779b9LL) & 0xffffffffLL;
        em.emit_pair(16, "BitwiseXor", num(0x9e3779b9LL), num(out),
                     Json::array({Json{{"name", "r1"}, {"index", 1}, {"value", num(seed_val)}}}));
        em.emit_pair(20, "Return", num(out), num(out));
        write_file(dir / "events/opcode.jsonl", em.out, true);
      };
      const auto cap_d1 = root / "diff-1";
      const auto cap_d2 = root / "diff-2";
      make_diff_cap(cap_d1, 0x10101010LL);
      make_diff_cap(cap_d2, 0x20202020LL);
      auto res_diff = analyze_backward_taint(cap_d1, {{"sinkKind", "opcode"}, {"compareCapture", utf8(cap_d2)}});
      require_test(res_diff.contains("differentialTaint") && res_diff.at("differentialTaint").is_object(), "differentialTaint section must be emitted");
      const auto& dt = res_diff.at("differentialTaint");
      require_test(str(dt, "protocol") == "v8trace/taint-diff/1", "differentialTaint protocol mismatch");
      require_test(dt.at("inputDependentCount").get<uint64_t>() >= 1, "expected >=1 input-dependent node");
      require_test(dt.at("constantOrKeyCount").get<uint64_t>() >= 1, "expected >=1 constant-or-key node");
    }

    // === TEST 9: Automatic JS TypedArray <-> WASM Linear Memory Bridging across memory.grow + global.set ===
    {
      const auto cap_bridge = root / "js-wasm-bridge";
      fs::create_directories(cap_bridge / "events");
      OpcodeEmitter em;
      // JS writes SHA-256 H0 (0x6a09e667) into Uint32Array backed by WASM memory initial base 0x700000
      Json wasm_u32 = typed_view("0x7900", "7901", "0x700000", 0, 65536, 4);
      em.emit_pair(10, "LdaConstant", num(0), num(0x6a09e667LL), Json::array(), Json::array(),
                   Json::array({Json{{"index", 0}, {"kind", "const"}, {"value", num(0x6a09e667LL)}}}));
      em.emit_pair(14, "SetKeyedProperty", num(0x6a09e667LL), num(0x6a09e667LL),
                   Json::array({Json{{"name", "r0"}, {"index", 0}, {"value", wasm_u32}}, Json{{"name", "r1"}, {"index", 1}, {"value", num(0)}}}));
      write_file(cap_bridge / "events/opcode.jsonl", em.out, true);

      // WASM linear memory grows (0x700000 -> 0x800000), then reads offset 0, writes global.set #0, xors with 0xff
      std::string wlines;
      uint64_t wseq = 100;
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 1}, {"opcode", 1}, {"opcodeName", "memory.grow"},
          {"state", Json::array()},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/wasm-state/1"}, {"channel", "wasm"}, {"phase", "state-access"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 1}, {"kind", "memory-grow"},
          {"index", 0}, {"oldMemoryBase", "0x700000"}, {"memoryBase", "0x800000"}, {"value", 1}, {"aux", 1},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 2}, {"opcode", 1}, {"opcodeName", "i32.load"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "67e6096a"}, {"value", 0x6a09e667LL}}})},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "memory-access"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 2}, {"kind", "load"},
          {"memoryIndex", 0}, {"memoryBase", "0x800000"}, {"effectiveAddress", 0}, {"width", 4},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 3}, {"opcode", 1}, {"opcodeName", "global.set"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "67e6096a"}, {"value", 0x6a09e667LL}}})},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/wasm-state/1"}, {"channel", "wasm"}, {"phase", "state-access"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 3}, {"kind", "global-set"},
          {"index", 0}, {"value", 0x6a09e667LL}, {"aux", 4},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 4}, {"opcode", 1}, {"opcodeName", "i32.xor"},
          {"state", Json::array({
              Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "ff000000"}, {"value", 255}},
              Json{{"index", 1}, {"role", "s"}, {"type", "i32"}, {"rawHex", "98e6096a"}, {"value", 0x6a09e698LL}},
          })},
      }}}) + "\n";
      write_file(cap_bridge / "events/wasm.jsonl", wlines, true);

      auto res_bridge = analyze_backward_taint(cap_bridge, {{"sinkKind", "wasm"}});
      require_test(res_bridge.at("byteDataflowProven") == true, "JS TypedArray -> WASM memory.grow -> i32.load bridge must prove dataflow");
      bool saw_bridged_sha = false;
      for (const auto& mc : res_bridge.at("polymorphicAnalysis").at("magicConstants")) {
        if (str(mc, "recognizedAs") == "SHA-256 H0") saw_bridged_sha = true;
      }
      require_test(saw_bridged_sha, "expected JS SHA-256 H0 constant bridged into WASM linear memory across memory.grow");
    }

    // 7. v2.8.0 Async Promise + WebCrypto Causality Bridge across microtask & SubtleCrypto boundaries
    {
      const auto cap_async = root / "cap-async-bridge";
      fs::create_directories(cap_async / "events");
      write_json(cap_async / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      // Producer frame 0x5000 computes 0x6a09e667 ^ 0x55 into input buffer 0xaaa000, triggers WebCrypto SHA-256 into 0xbbb000,
      // then settled Promise hands off from 0x5000 -> consumer frame 0x6000 which XORs result with 0x11 into sink.
      OpcodeEmitter em;
      em.frame = "0x5000";
      em.emit_pair(0, "LdaConstant", num(0), num(0x6a09e667LL));
      em.emit_pair(4, "Star0", num(0x6a09e667LL), num(0x6a09e667LL), {}, {Json{{"name", "r0"}, {"value", num(0x6a09e667LL)}}});
      em.emit_pair(8, "LdaSmi", num(0x6a09e667LL), num(0x55));
      em.emit_pair(12, "BitwiseXor", num(0x55), num(0x6a09e632LL),
                   {Json{{"name", "r0"}, {"value", num(0x6a09e667LL)}}}, {},
                   {Json{{"kind", "register"}, {"name", "r0"}}});
      em.emit_pair(16, "SetKeyedProperty", num(0x6a09e632LL), num(0x6a09e632LL),
                   {Json{{"name", "r1"}, {"value", typed_view("0x9101", "oid-in", "0xaaa000", 0, 16, 1)}},
                    Json{{"name", "r2"}, {"value", num(0)}}},
                   {}, {Json{{"kind", "register"}, {"name", "r1"}}, Json{{"kind", "register"}, {"name", "r2"}}});
      em.frame = "0x6000";
      em.emit_pair(20, "GetKeyedProperty", num(0), num(0x12345678LL),
                   {Json{{"name", "r1"}, {"value", typed_view("0x9201", "oid-out", "0xbbb000", 0, 32, 1)}},
                    Json{{"name", "r2"}, {"value", num(0)}}},
                   {}, {Json{{"kind", "register"}, {"name", "r1"}}, Json{{"kind", "register"}, {"name", "r2"}}});
      em.emit_pair(24, "Star0", num(0x12345678LL), num(0x12345678LL), {}, {Json{{"name", "r0"}, {"value", num(0x12345678LL)}}});
      em.emit_pair(28, "LdaSmi", num(0x12345678LL), num(0x11));
      em.emit_pair(32, "BitwiseXor", num(0x11), num(0x12345669LL),
                   {Json{{"name", "r0"}, {"value", num(0x12345678LL)}}}, {},
                   {Json{{"kind", "register"}, {"name", "r0"}}});
      write_file(cap_async / "events/opcode.jsonl", em.out, true);
      write_file(cap_async / "events/crypto.jsonl",
                 dump(Json{{"seq", 200}, {"category", "causality"}, {"kind", "crypto-copied-input"},
                           {"payload", {{"kind", "crypto-copied-input"}, {"operationId", "op-sha-1"}, {"algorithm", "SHA-256"},
                                        {"inputBackingStore", "0xaaa000"}, {"inputByteOffset", 0}, {"inputByteLength", 16}, {"frameAddress", "0x5000"}}}}) + "\n" +
                 dump(Json{{"seq", 201}, {"category", "causality"}, {"kind", "crypto-result"},
                           {"payload", {{"kind", "crypto-result"}, {"operationId", "op-sha-1"}, {"algorithm", "SHA-256"},
                                        {"resultBackingStore", "0xbbb000"}, {"resultByteOffset", 0}, {"resultByteLength", 32}}}}) + "\n",
                 true);
      write_file(cap_async / "events/causality.jsonl",
                 dump(Json{{"seq", 202}, {"category", "causality"}, {"kind", "promise-settlement"},
                           {"payload", {{"kind", "promise-settlement"}, {"promiseId", "p-77"}, {"producerFrame", "0x5000"}, {"consumerFrame", "0x6000"}, {"settledValue", "digest-ok"}}}}) + "\n",
                 true);
      auto res_async = analyze_backward_taint(cap_async, {{"sinkKind", "opcode"}, {"sinkOffset", 32}});
      require_test(res_async.at("asyncBridgesCrossed").get<uint64_t>() >= 1, "expected async WebCrypto/Promise bridge crossed");
      require_test(res_async.at("byteDataflowProven") == true, "async WebCrypto/Promise taint slice must prove dataflow");
      bool saw_async_sha = false;
      for (const auto& mc : res_async.at("polymorphicAnalysis").at("magicConstants")) {
        if (str(mc, "recognizedAs") == "SHA-256 H0") saw_async_sha = true;
      }
      require_test(saw_async_sha, "expected taint to propagate backward across WebCrypto async bridge to SHA-256 H0 in producer frame");
    }

    // 8. v2.8.0 Explicit Proxy / Reflect Trap Forwarding (zero false unmodeled native gap)
    {
      const auto cap_proxy = root / "cap-proxy-trap";
      fs::create_directories(cap_proxy / "events");
      write_json(cap_proxy / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      OpcodeEmitter em;
      em.frame = "0x7000";
      em.emit_pair(0, "LdaConstant", num(0), num(0x9e3779b9LL));
      em.emit_pair(4, "SetNamedProperty", num(0x9e3779b9LL), num(0x9e3779b9LL),
                   Json::array({Json{{"name", "r0"}, {"value", heap_oid("0x7700", "oid-target")}}}), Json::array(),
                   Json::array({Json{{"kind", "register"}, {"name", "r0"}}, Json{{"kind", "const"}, {"value", strv("secret")}}}));
      const uint64_t trap_seq = em.outer + 1;
      em.outer += 2;
      em.emit_pair(12, "Star1", num(0x9e3779b9LL), num(0x9e3779b9LL), Json::array(), Json::array({Json{{"name", "r1"}, {"value", num(0x9e3779b9LL)}}}));
      em.emit_pair(16, "LdaSmi", num(0x9e3779b9LL), num(0x33));
      em.emit_pair(20, "BitwiseXor", num(0x33), num(0x9e37798aLL),
                   Json::array({Json{{"name", "r1"}, {"value", num(0x9e3779b9LL)}}}), Json::array(),
                   Json::array({Json{{"kind", "register"}, {"name", "r1"}}}));
      write_file(cap_proxy / "events/opcode.jsonl", em.out, true);
      write_file(cap_proxy / "events/native.jsonl",
                 dump(Json{{"seq", trap_seq}, {"pid", 1}, {"tid", 1}, {"category", "native"},
                           {"payload", {{"phase", "return"}, {"callId", "prx-1"}, {"frameAddress", "0x7000"},
                                        {"functionName", "Reflect.get"}, {"nativeKind", "api-interceptor"},
                                        {"receiver", {{"type", "heap-reference"}, {"address", "0x7800"}, {"objectId", "oid-proxy"}, {"isProxy", true}}},
                                        {"arguments", Json::array({heap_oid("0x7700", "oid-target"), strv("secret")})},
                                        {"returnValue", num(0x9e3779b9LL)}}}}) + "\n",
                 true);
      auto res_proxy = analyze_backward_taint(cap_proxy, {{"sinkKind", "opcode"}, {"sinkOffset", 20}});
      require_test(res_proxy.at("proxyTrapsCrossed").get<uint64_t>() >= 1, "expected ProxyTrap crossed >= 1");
      require_test(res_proxy.at("criticalGapCount").get<uint64_t>() == 0, "ProxyTrap must not emit unmodeled native gap");
      bool saw_tea = false;
      for (const auto& mc : res_proxy.at("polymorphicAnalysis").at("magicConstants")) {
        if (str(mc, "recognizedAs") == "TEA/XXTEA Golden Ratio Delta") saw_tea = true;
      }
      require_test(saw_tea, "expected ProxyTrap to forward taint to target object property secret (TEA Delta)");
    }

    // 9. v2.8.0 WASM v128 SIMD + memory.copy + memory.fill byte-range propagation
    {
      const auto cap_simd = root / "cap-wasm-simd";
      fs::create_directories(cap_simd / "events");
      write_json(cap_simd / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      std::string wlines;
      uint64_t wseq = 10;
      // memory.fill writes bytes [0..16) of 0x900000
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 2}, {"pc", 1}, {"opcode", 1}, {"opcodeName", "memory.fill"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "42000000"}, {"value", 0x42}}})},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "memory-access"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 2}, {"pc", 1}, {"kind", "fill"},
          {"memoryIndex", 0}, {"memoryBase", "0x900000"}, {"effectiveAddress", 0}, {"width", 16},
      }}}) + "\n";
      // memory.copy copies [0..16) -> [32..48)
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 2}, {"pc", 2}, {"opcode", 1}, {"opcodeName", "memory.copy"},
          {"state", Json::array()},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "memory-access"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 2}, {"pc", 2}, {"kind", "copy"},
          {"memoryIndex", 0}, {"memoryBase", "0x900000"}, {"effectiveAddress", 32}, {"srcMemoryIndex", 0}, {"srcMemoryBase", "0x900000"}, {"srcAddress", 0}, {"width", 16},
      }}}) + "\n";
      // v128.load at offset 32 (width 16)
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 2}, {"pc", 3}, {"opcode", 1}, {"opcodeName", "v128.load"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "v128"}, {"rawHex", "42424242424242424242424242424242"}, {"value", "v128"}}})},
      }}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "memory-access"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 2}, {"pc", 3}, {"kind", "load"},
          {"memoryIndex", 0}, {"memoryBase", "0x900000"}, {"effectiveAddress", 32}, {"width", 16},
      }}}) + "\n";
      // v128.xor
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 2}, {"pc", 4}, {"opcode", 1}, {"opcodeName", "v128.xor"},
          {"state", Json::array({
              Json{{"index", 0}, {"role", "s"}, {"type", "v128"}, {"rawHex", "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"}, {"value", "v128"}},
              Json{{"index", 1}, {"role", "s"}, {"type", "v128"}, {"rawHex", "4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d"}, {"value", "v128"}},
          })},
      }}}) + "\n";
      write_file(cap_simd / "events/wasm.jsonl", wlines, true);
      auto res_simd = analyze_backward_taint(cap_simd, {{"sinkKind", "wasm"}});
      require_test(res_simd.at("byteDataflowProven") == true, "WASM v128 SIMD + memory.copy + memory.fill must prove dataflow");
      require_test(res_simd.at("wasmSimdOpsSliced").get<uint64_t>() >= 2, "expected wasmSimdOpsSliced >= 2 (v128.xor + v128.load)");
      require_test(res_simd.at("wasmBulkMemOpsSliced").get<uint64_t>() >= 2, "expected wasmBulkMemOpsSliced >= 2 (memory.copy + memory.fill)");
    }

    // 10. v2.9.0 BigInt Precision Preservation (no int64 truncation in JS/Python codegen)
    {
      const auto cap_bi = root / "cap-bigint";
      fs::create_directories(cap_bi / "events");
      write_json(cap_bi / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      auto bi = [](const std::string& digits) { return Json{{"type", "bigint"}, {"value", digits}}; };
      OpcodeEmitter em;
      em.frame = "0x8000";
      em.emit_pair(0, "LdaConstant", bi("0"), bi("340282366920938463463374607431768211457"));
      em.emit_pair(4, "Star0", bi("340282366920938463463374607431768211457"), bi("340282366920938463463374607431768211457"),
                   {}, {Json{{"name", "r0"}, {"value", bi("340282366920938463463374607431768211457")}}});
      em.emit_pair(8, "LdaConstant", bi("340282366920938463463374607431768211457"), bi("255"));
      em.emit_pair(12, "BitwiseXor", bi("255"), bi("340282366920938463463374607431768211710"),
                   {Json{{"name", "r0"}, {"value", bi("340282366920938463463374607431768211457")}}}, {},
                   {Json{{"kind", "register"}, {"name", "r0"}}});
      write_file(cap_bi / "events/opcode.jsonl", em.out, true);
      auto res_bi = analyze_backward_taint(cap_bi, {{"sinkKind", "opcode"}, {"sinkOffset", 12}});
      require_test(res_bi.at("byteDataflowProven") == true && res_bi.at("bigintOpsSliced").get<uint64_t>() >= 1,
                   "BigInt taint slice must preserve BigInt ops");
      const auto js_bi = str(res_bi.at("generatedCode"), "javascript");
      const auto py_bi = str(res_bi.at("generatedCode"), "python");
      require_test(js_bi.find("340282366920938463463374607431768211457n") != std::string::npos &&
                   py_bi.find("340282366920938463463374607431768211457") != std::string::npos &&
                   py_bi.find("u32(v") == std::string::npos,
                   "BigInt codegen must emit full-precision BigInt literals without u32/int64 truncation");
    }

    // 11. v2.9.0 ArrayBuffer / DataView / Uint8Array Constructor Alias Tracking
    {
      const auto cap_dv = root / "cap-dv-alias";
      fs::create_directories(cap_dv / "events");
      write_json(cap_dv / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      // Construct Uint8Array(ab, 4, 8) -> oid-u8 and DataView(ab, 4, 8) -> oid-dv WITHOUT repeating bufferView on opcodes!
      std::string nat;
      nat += dump(Json{{"seq", 1}, {"pid", 1}, {"tid", 1}, {"category", "native"}, {"payload", {
          {"phase", "return"}, {"callId", "c1"}, {"frameAddress", "0x8100"}, {"functionName", "Uint8Array"},
          {"arguments", Json::array({heap_oid("0xab00", "oid-ab"), num(4), num(8)})},
          {"returnValue", heap_oid("0xaa01", "oid-u8")}}}}) + "\n";
      nat += dump(Json{{"seq", 2}, {"pid", 1}, {"tid", 1}, {"category", "native"}, {"payload", {
          {"phase", "return"}, {"callId", "c2"}, {"frameAddress", "0x8100"}, {"functionName", "DataView"},
          {"arguments", Json::array({heap_oid("0xab00", "oid-ab"), num(4), num(8)})},
          {"returnValue", heap_oid("0xaa02", "oid-dv")}}}}) + "\n";
      nat += dump(Json{{"seq", 20}, {"pid", 1}, {"tid", 1}, {"category", "native"}, {"payload", {
          {"phase", "return"}, {"callId", "c3"}, {"frameAddress", "0x8100"}, {"functionName", "DataView.prototype.getUint32"},
          {"receiver", heap_oid("0xaa02", "oid-dv")},
          {"arguments", Json::array({num(0), Json{{"type", "boolean"}, {"value", true}}})},
          {"returnValue", num(0x6a09e667LL)}}}}) + "\n";
      write_file(cap_dv / "events/native.jsonl", nat, true);
      OpcodeEmitter em;
      em.outer = 5;
      em.frame = "0x8100";
      em.emit_pair(0, "LdaConstant", num(0), num(0x6a09e667LL));
      em.emit_pair(4, "SetKeyedProperty", num(0x6a09e667LL), num(0x6a09e667LL),
                   {Json{{"name", "r0"}, {"value", heap_oid("0xaa01", "oid-u8")}},
                    Json{{"name", "r1"}, {"value", num(0)}}},
                   {}, {Json{{"kind", "register"}, {"name", "r0"}}, Json{{"kind", "register"}, {"name", "r1"}}});
      write_file(cap_dv / "events/opcode.jsonl", em.out, true);
      auto res_dv = analyze_backward_taint(cap_dv, {{"sinkKind", "jscall"}, {"sinkFunction", "getUint32"}});
      require_test(res_dv.at("byteDataflowProven") == true &&
                   res_dv.at("bufferViewAliasesResolved").get<uint64_t>() >= 2,
                   "DataView <-> Uint8Array constructor alias tracking must resolve backing store and prove dataflow");
      bool saw_dv_sha = false;
      for (const auto& mc : res_dv.at("polymorphicAnalysis").at("magicConstants")) {
        if (str(mc, "recognizedAs") == "SHA-256 H0") saw_dv_sha = true;
      }
      require_test(saw_dv_sha, "expected DataView.getUint32 taint to propagate through shared ArrayBuffer to Uint8Array store");
    }

    // 12. v2.9.0 Lexical ContextSlot Closure Chain Resolution (zero ctx-fallback gap)
    {
      const auto cap_ctx = root / "cap-closure-ctx";
      fs::create_directories(cap_ctx / "events");
      write_json(cap_ctx / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      write_file(cap_ctx / "events/closure.jsonl",
                 dump(Json{{"seq", 1}, {"category", "closure"}, {"payload", {
                     {"scriptId", "101"}, {"functionStart", 0}, {"contextObjectId", "ctx-secret-9"},
                     {"bindings", Json::array({Json{{"depth", 1}, {"slot", 3}, {"name", "secretSeed"}, {"value", num(0x9e3779b9LL)}}})}}}}) + "\n",
                 true);
      OpcodeEmitter em;
      em.frame = "0x8200";
      em.emit_pair(0, "LdaConstant", num(0), num(0x9e3779b9LL));
      em.emit_pair(4, "StaContextSlot", num(0x9e3779b9LL), num(0x9e3779b9LL), {}, {},
                   {Json{{"kind", "context-slot"}, {"slot", 3}}, Json{{"kind", "uimm"}, {"value", 1}}});
      em.frame = "0x8300";
      em.emit_pair(12, "LdaContextSlot", num(0), num(0x9e3779b9LL), {}, {},
                   {Json{{"kind", "context-slot"}, {"slot", 3}}, Json{{"kind", "uimm"}, {"value", 1}}});
      write_file(cap_ctx / "events/opcode.jsonl", em.out, true);
      auto res_ctx = analyze_backward_taint(cap_ctx, {{"sinkKind", "opcode"}, {"sinkOffset", 12}});
      require_test(res_ctx.at("byteDataflowProven") == true &&
                   res_ctx.at("criticalGapCount").get<uint64_t>() == 0 &&
                   res_ctx.at("contextSlotsResolved").get<uint64_t>() >= 2 &&
                   res_ctx.at("contextFallbacks").get<uint64_t>() == 0,
                   "Lexical ContextSlot resolution via events/closure.jsonl must eliminate ctx-fallback gap");
    }

    // 13. v2.9.0 WASM call_indirect Table Dispatch
    {
      const auto cap_ci = root / "cap-wasm-call-indirect";
      fs::create_directories(cap_ci / "events");
      write_json(cap_ci / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      std::string wlines;
      uint64_t wseq = 1;
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 1}, {"opcode", 1}, {"opcodeName", "table.set"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "07000000"}, {"value", 7}}})},
          {"stateAccess", {{"kind", "table-set"}, {"tableIndex", 0}, {"elemIndex", 2}, {"aux", 7}}}}}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 7}, {"pc", 10}, {"opcode", 1}, {"opcodeName", "i32.const"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "b979379e"}, {"value", 0x9e3779b9LL}}})}}}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 7}, {"pc", 12}, {"opcode", 1}, {"opcodeName", "return"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "b979379e"}, {"value", 0x9e3779b9LL}}})}}}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"functionIndex", 0}, {"pc", 20}, {"opcode", 1}, {"opcodeName", "call_indirect"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i32"}, {"rawHex", "b979379e"}, {"value", 0x9e3779b9LL}}})},
          {"stateAccess", {{"kind", "call-indirect"}, {"tableIndex", 0}, {"elemIndex", 2}, {"calleeFunctionIndex", 7}}}}}}) + "\n";
      write_file(cap_ci / "events/wasm.jsonl", wlines, true);
      auto res_ci = analyze_backward_taint(cap_ci, {{"sinkKind", "wasm"}});
      require_test(res_ci.at("byteDataflowProven") == true &&
                   res_ci.at("wasmIndirectCallsSliced").get<uint64_t>() >= 1,
                   "WASM call_indirect table dispatch must slice table + callee return cleanly");
    }

    // 14. v2.9.0 Multi-Stride Unrolled Crypto Round Loop Rolling (stride=10, 4 unrolled rounds across distinct PCs)
    {
      const auto cap_unroll = root / "cap-unrolled-rounds";
      fs::create_directories(cap_unroll / "events");
      write_json(cap_unroll / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      OpcodeEmitter em;
      em.frame = "0x8400";
      int64_t acc = 0x12345678LL;
      em.emit_pair(0, "LdaGlobal", num(0), num(acc), Json::array(), Json::array(), Json::array({Json{{"kind", "const"}, {"value", strv("inputSeed")}}}));
      uint64_t pc = 10;
      const char* round_ops[10] = {
          "BitwiseXorSmi", "AddSmi", "ShiftLeftSmi", "BitwiseXorSmi", "SubSmi",
          "BitwiseOrSmi", "AddSmi", "BitwiseAndSmi", "ShiftRightLogicalSmi", "BitwiseXorSmi"};
      for (int round = 0; round < 4; ++round) {
        // 10 distinct non-periodic ops per unrolled round (stride=10 > legacy max_stride=8!)
        for (int step = 0; step < 10; ++step) {
          const int64_t k = (step == 2 || step == 8) ? (1 + ((round + step) & 3)) : (11 + round * 17 + step);
          int64_t next_v = static_cast<int32_t>(static_cast<uint32_t>(acc) ^ static_cast<uint32_t>(k));
          em.emit_pair(pc, round_ops[step], num(acc), num(next_v), Json::array(), Json::array(), Json::array({Json{{"kind", "imm"}, {"value", k}}}));
          acc = next_v;
          pc += 4;
        }
      }
      write_file(cap_unroll / "events/opcode.jsonl", em.out, true);
      auto res_unroll = analyze_backward_taint(cap_unroll, {{"sinkKind", "opcode"}, {"sinkOffset", pc - 4}});
      require_test(res_unroll.at("ssaOptimization").at("loopsRolled").get<uint64_t>() >= 1 &&
                   res_unroll.at("ssaOptimization").at("unrolledLoopsFolded").get<uint64_t>() >= 1,
                   "Unrolled 10-op x 4-round crypto loop must fold via multi-stride unrolled loop rolling");
      const auto js_u = str(res_unroll.at("generatedCode"), "javascript");
      require_test(js_u.find("const __K_0_") != std::string::npos && js_u.find("for (let __r = 0; __r < 4") != std::string::npos,
                   "Unrolled crypto loop codegen must emit round constant schedule __K_0_* and structured for loop; got:\n" + js_u);
    }

    // 15. v2.10.0 Cross-Frame Call* Chronological Exit Bridge (callee Return + Ldar a0 -> caller arg reg)
    {
      const auto cap_cf = root / "cap-cross-frame-call";
      fs::create_directories(cap_cf / "events");
      write_json(cap_cf / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      // Caller 0x9000 loads SHA-256 H0 into r1, invokes CallUndefinedReceiver1(r0, r1) -> Callee 0x9100 runs BETWEEN entry and exit!
      // Callee loads a0, XORs with 0x55, Returns -> Caller CallUndefinedReceiver1 exit receives result -> Star2 -> sink XOR 0x11.
      std::string lines;
      uint64_t sq = 1;
      auto emit_raw = [&](const std::string& fr, uint64_t off, const std::string& op, const std::string& phase,
                          const Json& acc, const Json& regs = Json::array(), const Json& ops = Json::array()) {
        lines += dump(Json{{"seq", ++sq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", {
            {"schema", "v8trace/opcode/1"}, {"producerSeq", sq}, {"phase", phase}, {"engine", "Ignition"},
            {"frameAddress", fr}, {"bytecodeAddress", "0xbc" + fr.substr(2)}, {"scriptUrl", "https://t.test/cf.js"},
            {"instructionOffset", off}, {"opcode", op}, {"accumulator", acc}, {"registers", regs}, {"operands", ops}}}}) + "\n";
      };
      emit_raw("0x9000", 0, "LdaConstant", "entry", num(0));
      emit_raw("0x9000", 0, "LdaConstant", "exit", num(0x6a09e667LL));
      emit_raw("0x9000", 4, "Star1", "entry", num(0x6a09e667LL));
      emit_raw("0x9000", 4, "Star1", "exit", num(0x6a09e667LL), Json::array({Json{{"name", "r1"}, {"value", num(0x6a09e667LL)}}}));
      // Call entry BEFORE callee executes
      emit_raw("0x9000", 8, "CallUndefinedReceiver1", "entry", num(0x6a09e667LL),
               Json::array({Json{{"name", "r0"}, {"value", heap_oid("0xfe01", "fn-cal")}},
                            Json{{"name", "r1"}, {"value", num(0x6a09e667LL)}}}),
               Json::array({Json{{"kind", "register"}, {"name", "r0"}}, Json{{"kind", "register"}, {"name", "r1"}}}));
      // Callee 0x9100 executes chronologically between entry & exit
      emit_raw("0x9100", 0, "Ldar", "entry", num(0), Json::array({Json{{"name", "a0"}, {"value", num(0x6a09e667LL)}}}),
               Json::array({Json{{"kind", "register"}, {"name", "a0"}}}));
      emit_raw("0x9100", 0, "Ldar", "exit", num(0x6a09e667LL));
      emit_raw("0x9100", 4, "BitwiseXorSmi", "entry", num(0x6a09e667LL), Json::array(), Json::array({Json{{"kind", "imm"}, {"value", 0x55}}}));
      emit_raw("0x9100", 4, "BitwiseXorSmi", "exit", num(0x6a09e632LL));
      emit_raw("0x9100", 8, "Return", "entry", num(0x6a09e632LL));
      emit_raw("0x9100", 8, "Return", "exit", num(0x6a09e632LL));
      // Call exit AFTER callee finishes!
      emit_raw("0x9000", 8, "CallUndefinedReceiver1", "exit", num(0x6a09e632LL));
      emit_raw("0x9000", 12, "BitwiseXorSmi", "entry", num(0x6a09e632LL), Json::array(), Json::array({Json{{"kind", "imm"}, {"value", 0x11}}}));
      emit_raw("0x9000", 12, "BitwiseXorSmi", "exit", num(0x6a09e623LL));
      write_file(cap_cf / "events/opcode.jsonl", lines, true);
      auto res_cf = analyze_backward_taint(cap_cf, {{"sinkKind", "opcode"}, {"sinkOffset", 12}});
      require_test(res_cf.at("byteDataflowProven") == true, "Cross-frame Call* exit bridge must prove dataflow");
      bool saw_cf_sha = false;
      for (const auto& mc : res_cf.at("polymorphicAnalysis").at("magicConstants")) {
        if (str(mc, "recognizedAs") == "SHA-256 H0") saw_cf_sha = true;
      }
      require_test(saw_cf_sha, "Cross-frame Call* bridge must trace backward through callee Return & a0 into caller SHA-256 H0");
    }

    // 16. v2.10.0 WASM calleeFunctionIndex == 0 + i64 64-bit Codegen (u64/rotl64 without 32-bit truncation)
    {
      const auto cap_w64 = root / "cap-wasm-i64-fn0";
      fs::create_directories(cap_w64 / "events");
      write_json(cap_w64 / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      std::string wlines;
      uint64_t wseq = 1;
      // Function 0 computes i64.const 0x6a09e667f3bcc908 -> i64.rotl(..., 17) -> return
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"moduleAddress", "0xmodA"}, {"functionIndex", 0}, {"pc", 1}, {"opcode", 1}, {"opcodeName", "i64.const"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i64"}, {"value", "7640891576956012808"}}})}}}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"moduleAddress", "0xmodA"}, {"functionIndex", 0}, {"pc", 2}, {"opcode", 1}, {"opcodeName", "i64.const"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i64"}, {"value", "17"}}})}}}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"moduleAddress", "0xmodA"}, {"functionIndex", 0}, {"pc", 3}, {"opcode", 1}, {"opcodeName", "i64.rotl"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i64"}, {"value", "16535998500161303156"}}})}}}}) + "\n";
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"moduleAddress", "0xmodA"}, {"functionIndex", 0}, {"pc", 4}, {"opcode", 1}, {"opcodeName", "return"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i64"}, {"value", "16535998500161303156"}}})}}}}) + "\n";
      // Caller function 3 calls calleeFunctionIndex == 0
      wlines += dump(Json{{"seq", ++wseq}, {"pid", 1}, {"tid", 1}, {"category", "wasm"}, {"payload", {
          {"schema", "v8trace/detail/1"}, {"channel", "wasm"}, {"phase", "instruction"}, {"engine", "DrumBrake"},
          {"producerSeq", wseq}, {"isolateId", "iso1"}, {"moduleAddress", "0xmodA"}, {"functionIndex", 3}, {"pc", 10}, {"opcode", 1}, {"opcodeName", "call"},
          {"state", Json::array({Json{{"index", 0}, {"role", "s"}, {"type", "i64"}, {"value", "16535998500161303156"}}})},
          {"stateAccess", {{"kind", "call"}, {"calleeFunctionIndex", 0}}}}}}) + "\n";
      write_file(cap_w64 / "events/wasm.jsonl", wlines, true);
      auto res_w64 = analyze_backward_taint(cap_w64, {{"sinkKind", "wasm"}});
      require_test(res_w64.at("byteDataflowProven") == true, "WASM i64 + calleeFunctionIndex==0 must prove dataflow");
      const auto js_w64 = str(res_w64.at("generatedCode"), "javascript");
      const auto py_w64 = str(res_w64.at("generatedCode"), "python");
      require_test(js_w64.find("rotl64(") != std::string::npos && py_w64.find("rotl64(") != std::string::npos,
                   "WASM i64.rotl must emit 64-bit rotl64 codegen without 32-bit truncation");
    }

    // 17. v2.10.0 Embedded closure.scopes[].bindings in events/jscall.jsonl (real V8 trace format)
    {
      const auto cap_jc_cls = root / "cap-jscall-closure";
      fs::create_directories(cap_jc_cls / "events");
      write_json(cap_jc_cls / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      write_file(cap_jc_cls / "events/jscall.jsonl",
                 dump(Json{{"seq", 1}, {"category", "jscall"}, {"payload", {
                     {"phase", "entry"}, {"scriptId", "101"}, {"functionStart", 0},
                     {"closure", {{"scopes", Json::array({Json{
                         {"contextObjectId", "ctx-real-7"}, {"depth", 1},
                         {"bindings", Json::array({Json{{"slot", 2}, {"name", "hmacKey"}, {"value", num(0x6a09e667LL)}}})}}})}}}}}}) + "\n",
                 true);
      OpcodeEmitter em;
      em.frame = "0x9500";
      em.emit_pair(0, "LdaConstant", num(0), num(0x6a09e667LL));
      em.emit_pair(4, "StaContextSlot", num(0x6a09e667LL), num(0x6a09e667LL), {}, {},
                   {Json{{"kind", "context-slot"}, {"slot", 2}}, Json{{"kind", "uimm"}, {"value", 1}}});
      em.frame = "0x9600";
      em.emit_pair(12, "LdaContextSlot", num(0), num(0x6a09e667LL), {}, {},
                   {Json{{"kind", "context-slot"}, {"slot", 2}}, Json{{"kind", "uimm"}, {"value", 1}}});
      write_file(cap_jc_cls / "events/opcode.jsonl", em.out, true);
      auto res_cls = analyze_backward_taint(cap_jc_cls, {{"sinkKind", "opcode"}, {"sinkOffset", 12}});
      require_test(res_cls.at("byteDataflowProven") == true && res_cls.at("contextSlotsResolved").get<uint64_t>() >= 2 &&
                   res_cls.at("contextFallbacks").get<uint64_t>() == 0,
                   "Embedded closure.scopes[].bindings in events/jscall.jsonl must resolve ContextSlot without fallback");
    }

    // 18. v2.10.0 Async/Await SuspendGenerator <-> ResumeGenerator register bridging
    {
      const auto cap_gen = root / "cap-generator-await";
      fs::create_directories(cap_gen / "events");
      write_json(cap_gen / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      OpcodeEmitter em;
      em.frame = "0x9700";
      em.emit_pair(0, "LdaConstant", num(0), num(0x9e3779b9LL));
      em.emit_pair(4, "Star1", num(0x9e3779b9LL), num(0x9e3779b9LL), Json::array(), Json::array({Json{{"name", "r1"}, {"value", num(0x9e3779b9LL)}}}));
      em.emit_pair(8, "SuspendGenerator", num(0), num(0),
                   Json::array({Json{{"name", "r0"}, {"value", heap_oid("0x9999", "oid-gen1")}},
                                Json{{"name", "r1"}, {"value", num(0x9e3779b9LL)}}}));
      em.frame = "0x9800";
      em.emit_pair(16, "ResumeGenerator", num(0), num(0),
                   Json::array({Json{{"name", "r0"}, {"value", heap_oid("0x9999", "oid-gen1")}}}),
                   Json::array({Json{{"name", "r1"}, {"value", num(0x9e3779b9LL)}}}));
      em.emit_pair(20, "Ldar", num(0), num(0x9e3779b9LL),
                   Json::array({Json{{"name", "r1"}, {"value", num(0x9e3779b9LL)}}}), Json::array(),
                   Json::array({Json{{"kind", "register"}, {"name", "r1"}}}));
      em.emit_pair(24, "BitwiseXorSmi", num(0x9e3779b9LL), num(0x9e37799bLL), Json::array(), Json::array(),
                   Json::array({Json{{"kind", "imm"}, {"value", 0x22}}}));
      write_file(cap_gen / "events/opcode.jsonl", em.out, true);
      auto res_gen = analyze_backward_taint(cap_gen, {{"sinkKind", "opcode"}, {"sinkOffset", 24}});
      require_test(res_gen.at("byteDataflowProven") == true, "SuspendGenerator <-> ResumeGenerator bridge must prove dataflow");
      bool saw_gen_tea = false;
      for (const auto& mc : res_gen.at("polymorphicAnalysis").at("magicConstants")) {
        if (str(mc, "recognizedAs") == "TEA/XXTEA Golden Ratio Delta") saw_gen_tea = true;
      }
      require_test(saw_gen_tea, "Generator await bridge must trace r1 back to TEA Golden Ratio Delta");
    }

    // 19. v2.10.0 taint-slice generatedCode -> verify_purecalc end-to-end closed loop
    {
      const auto cap_e2e = root / "cap-taint-to-verify";
      fs::create_directories(cap_e2e / "events");
      write_json(cap_e2e / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      OpcodeEmitter em;
      em.frame = "0x9900";
      em.emit_pair(0, "LdaConstant", num(0), num(0x12345678LL));
      em.emit_pair(4, "BitwiseXorSmi", num(0x12345678LL), num(0x1234562dLL), Json::array(), Json::array(),
                   Json::array({Json{{"kind", "imm"}, {"value", 0x55}}}));
      write_file(cap_e2e / "events/opcode.jsonl", em.out, true);
      auto res_e2e = analyze_backward_taint(cap_e2e, {{"sinkKind", "opcode"}, {"sinkOffset", 4}, {"emitCode", "both"}});
      const auto py_gen = str(res_e2e.at("generatedCode"), "python");
      require_test(py_gen.find("def reconstruct_signature(inputs=None, env_profile=None):") != std::string::npos,
                   "taint_codegen must emit verify_purecalc-compatible reconstruct_signature signature");
      auto vp_e2e = verify_purecalc(cap_e2e, {
          {"code", py_gen}, {"language", "python"}, {"engine", "python"},
          {"samples", Json::array({Json{{"label", "taint-generated"}, {"input", Json::object()}, {"expected", std::to_string(0x1234562dLL)}}})}});
      require_test(vp_e2e.at("verified") == true && vp_e2e.at("matchedSamples").get<uint64_t>() == 1,
                   "taint-slice generatedCode must execute and pass verify_purecalc directly");
      const auto& gc = res_e2e.at("generatedCode");
      require_test(gc.at("purecalcReady") == true && str(gc, "moduleExportsEntry") == "reconstruct_signature" &&
                   gc.contains("suggestedVerifyPurecalcArgs"),
                   "taint_codegen must expose purecalcReady, moduleExportsEntry, and suggestedVerifyPurecalcArgs");
    }

    // 20. Composite literal materialization (arrays/elements, hex bytes, properties/preview instead of fallback 0)
    {
      const auto cap_lit = root / "cap-taint-composite-literals";
      fs::create_directories(cap_lit / "events");
      write_json(cap_lit / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      OpcodeEmitter em;
      em.frame = "0x9A00";
      em.emit_pair(0, "LdaConstant", Json{{"type", "heap-reference"}, {"hex", "de ad be ef"}}, Json{{"type", "heap-reference"}, {"hex", "deadbeef"}}, Json::array(), Json::array(), Json::array());
      em.emit_pair(4, "Star0", Json{{"elements", Json::array({1, 2, 3})}}, Json{{"elements", Json::array({1, 2, 3})}},
                   Json::array(), Json::array({Json{{"name", "r0"}, {"value", Json{{"properties", Json{{"k", "v"}, {"n", 7}}}}}}}));
      em.emit_pair(8, "LdaConstant", Json{{"properties", Json{{"a", "b"}}}}, Json{{"preview", "hello-preview"}},
                   Json::array({Json{{"name", "r0"}, {"value", Json{{"elements", Json::array({10, 20})}}}}}), Json::array(), Json::array());
      write_file(cap_lit / "events/opcode.jsonl", em.out, true);
      auto res_lit = analyze_backward_taint(cap_lit, {{"sinkKind", "opcode"}, {"sinkOffset", 8}, {"emitCode", "both"}});
      const auto& gc = res_lit.at("generatedCode");
      const auto js_lit = str(gc, "javascript");
      const auto py_lit = str(gc, "python");
      require_test(js_lit.find("\"hello-preview\"") != std::string::npos && py_lit.find("\"hello-preview\"") != std::string::npos,
                   "taint_codegen must materialize preview string literals instead of fallback 0");
      require_test(gc.at("purecalcReady") == true && str(gc, "moduleExportsEntry") == "reconstruct_signature",
                   "composite literal codegen reports purecalcReady metadata");
      // Also exercise hex bytes + elements materialization by targeting offset 0 and 4 directly
      auto res_hex = analyze_backward_taint(cap_lit, {{"sinkKind", "opcode"}, {"sinkOffset", 0}, {"emitCode", "both"}});
      require_test(str(res_hex.at("generatedCode"), "javascript").find("new Uint8Array([222, 173, 190, 239])") != std::string::npos &&
                   str(res_hex.at("generatedCode"), "python").find("bytes([222, 173, 190, 239])") != std::string::npos,
                   "taint_codegen must materialize observed hex buffers into Uint8Array / bytes");
      auto res_arr = analyze_backward_taint(cap_lit, {{"sinkKind", "opcode"}, {"sinkOffset", 4}, {"emitCode", "both"}});
      require_test(str(res_arr.at("generatedCode"), "javascript").find("[1, 2, 3]") != std::string::npos &&
                   str(res_arr.at("generatedCode"), "python").find("[1, 2, 3]") != std::string::npos,
                   "taint_codegen must materialize array elements instead of fallback 0");
    }

    // 21. HTTP URL query-parameter fallback when postBody & sinkHeader are empty + causality prefilter
    {
      const auto cap_q = root / "cap-http-query-sink";
      fs::create_directories(cap_q / "catalog");
      fs::create_directories(cap_q / "events");
      write_json(cap_q / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      write_file(cap_q / "catalog/resources.jsonl",
                 dump(Json{{"requestId", "q-1"}, {"request", {{"method", "POST"}, {"url", "https://api.example/check?sitekey=a5f74b19-test&v=1"}, {"headers", Json::object()}}}, {"response", {{"status", 200}}}}) + "\n",
                 true);
      write_file(cap_q / "events/causality.jsonl",
                 "{\"kind\":\"registered\",\"payload\":{\"id\":1}}\n{\"kind\":\"invocation-end\",\"payload\":{\"id\":2}}\n", true);
      OpcodeEmitter em;
      em.frame = "0x9B00";
      em.emit_pair(0, "LdaConstant", Json{{"type", "string"}, {"value", "a5f74b19-test"}}, Json{{"type", "string"}, {"value", "a5f74b19-test"}}, Json::array(), Json::array(), Json::array());
      write_file(cap_q / "events/opcode.jsonl", em.out, true);
      auto res_q = analyze_backward_taint(cap_q, {{"sinkKind", "http"}, {"sinkUrl", "/check"}});
      require_test(res_q.at("sink").at("matched") == true &&
                   res_q.at("sink").at("http").at("queryMatched") == true &&
                   str(res_q.at("sink").at("value"), "value") == "a5f74b19-test",
                   "taint_ingest must extract longest query parameter token when POST body and sinkHeader are empty");
    }

    fs::remove_all(root);
    std::cout << "taint_tests PASSED (professional, " << checks << " checks)\n";
    return 0;
  } catch (const std::exception& e) {
    std::error_code ignored;
    fs::remove_all(root, ignored);
    std::cerr << "FAIL: " << e.what() << "\n";
    return 1;
  }
}
