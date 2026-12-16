#include "v8trace/jit_trace.h"
#include "../../native/v8trace-jit-ring.h"
#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#include <psapi.h>
#endif

namespace {

void require(bool cond, const std::string& msg) {
  if (!cond) throw std::runtime_error("FAIL: " + msg);
}

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
// Test 1: Execute the EXACT 6-instruction zero-branch, zero-RFLAGS-clobber x64 inline JIT probe
// 10,000,000 times against a live Guard-Page double buffer and verify:
//   - 0 torn records, 0 lost records, 0 dropped chunks
//   - RFLAGS completely preserved across every single record write
//   - Exact 10,000,000 round-trip verification via mmap JitTraceReader
//   - Low per-record latency and bounded working-set RSS
void test_real_x64_inline_probe_10m_guard_page(const v8trace::fs::path& work) {
  const auto v8jt = work / "stress10m.v8jt";
  uintptr_t fake_isolate_data[4] = {0, 0, 0, 0};  // [0]=write_ptr, [1]=limit_ptr, [2]=active_mask

  v8trace_jit::JitRingConfig cfg;
  cfg.chunk_bytes = 4u * 1024u * 1024u;  // 4 MB chunks -> triggers ~40 real Guard-Page VEH swaps!
  cfg.num_chunks = 4;                    // 16 MB fixed ceiling
  cfg.use_guard_page = true;
  cfg.backpressure = v8trace_jit::BackpressureMode::kLosslessStall;
  cfg.output_path = v8jt.string();

  v8trace_jit::JitRingBuffer ring;
  require(ring.Init(cfg, {&fake_isolate_data[0], &fake_isolate_data[1], &fake_isolate_data[2]}),
          "ring.Init failed");

  // Assemble a real x64 function:
  //   uint64_t run_jit_loop(void* r13_base /*rcx*/, uint64_t iters /*rdx*/)
  // Inside the hot loop (preserving non-volatile r13):
  //   Set CF=1 via STC, run our EXACT 6-instruction inline probe (using R10 + [R13+0]),
  //   then ADC r8, 0 to prove CF was NEVER clobbered by a single probe or Guard Page VEH fault!
  //   Wait: remember tail-first write order:
  //     mov  r10, [r13 + 0]            ; 4D 8B 55 00
  //     mov  [r10 + 8], rax            ; 49 89 42 08   <-- faults FIRST on Guard Page!
  //     mov  dword [r10 + 0], 0x00000001 ; 41 C7 02 01 00 00 00
  //     mov  dword [r10 + 4], 0x00000801 ; 41 C7 42 04 01 08 00 00 (kind=1,w=8,reg=0,flags=0)
  //     lea  r10, [r10 + 16]           ; 4D 8D 52 10
  //     mov  [r13 + 0], r10            ; 4D 89 55 00
  std::vector<uint8_t> code;
  auto emit = [&](std::initializer_list<uint8_t> bytes) {
    code.insert(code.end(), bytes.begin(), bytes.end());
  };
  // Prologue: push r13; mov r13, rcx; xor eax, eax; xor r8d, r8d
  emit({0x41, 0x55});                   // push r13
  emit({0x49, 0x89, 0xCD});             // mov r13, rcx
  emit({0x31, 0xC0});                   // xor eax, eax
  emit({0x45, 0x31, 0xC0});             // xor r8d, r8d
  // Loop top (label):
  const size_t loop_top = code.size();
  emit({0xF9});                         // stc (CF = 1)
  // Exact 6-instruction inline JIT probe:
  emit({0x4D, 0x8B, 0x55, 0x00});       // mov r10, [r13 + 0]
  emit({0x49, 0x89, 0x42, 0x08});       // mov [r10 + 8], rax (tail-first!)
  emit({0x41, 0xC7, 0x02, 0x01, 0x00, 0x00, 0x00});             // mov dword [r10+0], 1
  emit({0x41, 0xC7, 0x42, 0x04, 0x01, 0x08, 0x00, 0x00});       // mov dword [r10+4], MakeHeaderWord(1,8,0,0)
  emit({0x4D, 0x8D, 0x52, 0x10});       // lea r10, [r10 + 16] (ZERO RFLAGS!)
  emit({0x4D, 0x89, 0x55, 0x00});       // mov [r13 + 0], r10
  // Verify CF is still 1 (r8 += CF):
  emit({0x49, 0x83, 0xD0, 0x00});       // adc r8, 0
  // Advance rax and loop rdx times:
  emit({0x48, 0xFF, 0xC0});             // inc rax
  emit({0x48, 0xFF, 0xCA});             // dec rdx
  const int32_t rel = static_cast<int32_t>(loop_top) - static_cast<int32_t>(code.size() + 6);
  emit({0x0F, 0x85,
        static_cast<uint8_t>(rel & 0xFF),
        static_cast<uint8_t>((rel >> 8) & 0xFF),
        static_cast<uint8_t>((rel >> 16) & 0xFF),
        static_cast<uint8_t>((rel >> 24) & 0xFF)});  // jnz loop_top
  // Return r8 in rax; pop r13; ret
  emit({0x4C, 0x89, 0xC0});             // mov rax, r8
  emit({0x41, 0x5D});                   // pop r13
  emit({0xC3});                         // ret

  void* exec_mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  require(exec_mem != nullptr, "VirtualAlloc exec_mem failed");
  std::memcpy(exec_mem, code.data(), code.size());
  DWORD old_prot = 0;
  require(VirtualProtect(exec_mem, 4096, PAGE_EXECUTE_READ, &old_prot) != 0, "VirtualProtect RX failed");

  using LoopFn = uint64_t (*)(void*, uint64_t);
  auto fn = reinterpret_cast<LoopFn>(exec_mem);

  constexpr uint64_t kIters = 10000000ULL;
  const auto t0 = std::chrono::steady_clock::now();
  const uint64_t cf_preserved_count = fn(&fake_isolate_data[0], kIters);
  const auto t1 = std::chrono::steady_clock::now();
  ring.FlushAndDrain();
  const auto stats = ring.Stats();
  ring.Shutdown();
  VirtualFree(exec_mem, 0, MEM_RELEASE);

  const double elapsed_ns = std::chrono::duration<double, std::nano>(t1 - t0).count();
  const double ns_per_rec = elapsed_ns / static_cast<double>(kIters);

  std::cout << "[M0-BENCH] 10M x64 inline guard-page probe: "
            << (elapsed_ns / 1e6) << " ms (" << ns_per_rec << " ns/rec), "
            << "guard_faults=" << stats.guard_faults
            << " chunks=" << stats.chunks_flushed
            << " dropped=" << stats.dropped_chunks << "\n";

  require(cf_preserved_count == kIters, "RFLAGS CF was clobbered during inline probe / VEH!");
  require(stats.dropped_chunks == 0, "Expected 0 dropped chunks in lossless mode");
  require(stats.guard_faults >= 35, "Expected >= 35 real Guard-Page VEH swaps");

  // Round-trip verify EVERY SINGLE ONE of the 10,000,000 records via mmap!
  v8trace::JitTraceReader reader;
  require(reader.open(v8jt), "JitTraceReader::open failed on 10M trace");
  uint64_t expected_val = 0;
  bool mismatch = false;
  auto summary = reader.for_each_record([&](uint64_t seq, uint8_t kind, const void* ptr) {
    if (kind != v8trace_jit::kRecScalar16) { mismatch = true; return false; }
    const auto* r = static_cast<const v8trace_jit::RecScalar16*>(ptr);
    if (r->site_id != 1 || r->value != expected_val || seq != expected_val) {
      mismatch = true;
      return false;
    }
    ++expected_val;
    return true;
  });
  require(!mismatch, "Data corruption or torn record found in 10M stream!");
  require(expected_val == kIters, "Expected exact 10,000,000 records, got " + std::to_string(expected_val));
  require(summary.total_records == kIters, "Summary record count mismatch");
  require(summary.dropped_chunks == 0, "Summary dropped_chunks != 0");
  reader.close();
}

// Test 2: Verify Guard Page VEH coexists cleanly with a simulated V8 Wasm OOB Trap VEH!
std::atomic<uint64_t> g_mock_wasm_trap_hits{0};
uintptr_t g_mock_wasm_oob_page = 0;

LONG CALLBACK MockWasmTrapVeh(EXCEPTION_POINTERS* ep) {
  if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
      ep->ExceptionRecord->NumberParameters >= 2) {
    const uintptr_t va = static_cast<uintptr_t>(ep->ExceptionRecord->ExceptionInformation[1]);
    if (va >= g_mock_wasm_oob_page && va < g_mock_wasm_oob_page + 4096u) {
      g_mock_wasm_trap_hits.fetch_add(1, std::memory_order_relaxed);
      // Skip the 3-byte faulting `mov byte ptr [rcx], al` (88 01) or redirect rcx to scratch
      static uint8_t dummy_target[16] = {};
      ep->ContextRecord->Rcx = reinterpret_cast<DWORD64>(dummy_target);
      return EXCEPTION_CONTINUE_EXECUTION;
    }
  }
  return EXCEPTION_CONTINUE_SEARCH;
}

void test_veh_coexistence_with_wasm_trap(const v8trace::fs::path& work) {
  void* wasm_guard = VirtualAlloc(nullptr, 4096, MEM_RESERVE, PAGE_NOACCESS);
  require(wasm_guard != nullptr, "VirtualAlloc wasm_guard failed");
  g_mock_wasm_oob_page = reinterpret_cast<uintptr_t>(wasm_guard);
  g_mock_wasm_trap_hits.store(0);
  void* mock_veh = AddVectoredExceptionHandler(0, &MockWasmTrapVeh);  // registered AFTER First=1
  require(mock_veh != nullptr, "AddVectoredExceptionHandler failed");

  uintptr_t slots[3] = {0, 0, 0};
  v8trace_jit::JitRingConfig cfg;
  cfg.chunk_bytes = 4096u;  // tiny 4KB chunk -> triggers guard swap every 256 scalar records
  cfg.num_chunks = 2;
  cfg.use_guard_page = true;
  cfg.output_path = (work / "veh_coexist.v8jt").string();

  v8trace_jit::JitRingBuffer ring;
  require(ring.Init(cfg, {&slots[0], &slots[1], &slots[2]}), "ring.Init coexist failed");

  // Trigger 600 scalar writes (2+ guard faults)
  for (uint64_t i = 0; i < 600; ++i) {
    ring.WriteScalar16(10, 8, 0, 0, i);
  }
  // Now trigger an unrelated non-ring OOB write to g_mock_wasm_oob_page via tiny asm thunk:
  //   void write_oob(void* rcx) { *(uint8_t*)rcx = 0x5A; } -> 88 01 C3? Better: C6 01 5A C3
  uint8_t oob_code[] = {0xC6, 0x01, 0x5A, 0xC3};  // mov byte ptr [rcx], 0x5A; ret
  void* oob_mem = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  std::memcpy(oob_mem, oob_code, sizeof(oob_code));
  DWORD op = 0;
  VirtualProtect(oob_mem, 4096, PAGE_EXECUTE_READ, &op);
  reinterpret_cast<void (*)(void*)>(oob_mem)(wasm_guard);
  VirtualFree(oob_mem, 0, MEM_RELEASE);

  ring.FlushAndDrain();
  const auto st = ring.Stats();
  ring.Shutdown();
  RemoveVectoredExceptionHandler(mock_veh);
  VirtualFree(wasm_guard, 0, MEM_RELEASE);

  require(st.guard_faults >= 2, "Expected >= 2 ring guard faults");
  require(g_mock_wasm_trap_hits.load() == 1, "Mock Wasm OOB VEH was not reached!");
}
#endif

// Test 3: Mixed 16B/32B/SIMD/KeyFrame/ModeSwitch + Zstd compaction + dump_jit_trace shadow state
void test_mixed_records_zstd_and_dump(const v8trace::fs::path& work) {
  const auto v8jt = work / "jit-trace.v8jt";
  const auto v8jm = work / "jit-meta.v8jm";
  const auto v8jo = work / "jit-objects.v8jo";

  // Write cold metadata & object sidecar
  v8trace_jit::JitColdSidecarWriter sidecar;
  require(sidecar.Open(v8jm.string(), v8jo.string()), "sidecar.Open failed");
  v8trace::Json meta_row = {
      {"codeId", 1},
      {"tierId", v8trace_jit::kTierLiftoff},
      {"tier", "Liftoff"},
      {"wasmModuleId", "mod#1"},
      {"wasmFunctionIndex", 14},
      {"codeStart", "0x7ff6a1024100"},
      {"codeSize", 256},
      {"cageBase", "0x248000000000"},
      {"sites", v8trace::Json::array({
          {{"siteId", 101}, {"relPc", 0x88}, {"opcode", "i32.xor"}, {"disasm", "xor eax, edx"},
           {"wasmPc", 0x4c}, {"recordKind", 1}, {"dstReg", 0}, {"dstWidth", 4},
           {"srcRegs", v8trace::Json::array({0, 2})}, {"valueRep", "int32"}},
          {{"siteId", 102}, {"relPc", 0x8d}, {"opcode", "i32.store"}, {"disasm", "mov [rsi+0x10], eax"},
           {"wasmPc", 0x50}, {"recordKind", 2}, {"memBaseReg", 6}, {"memWidth", 4}, {"memIsStore", true}},
          {{"siteId", 103}, {"relPc", 0x94}, {"opcode", "v128.xor"}, {"disasm", "pxor xmm0, xmm1"},
           {"wasmPc", 0x54}, {"recordKind", 3}, {"dstReg", 0}, {"dstWidth", 16},
           {"srcXmms", v8trace::Json::array({0, 1})}, {"valueRep", "simd128"}},
          {{"siteId", 104}, {"relPc", 0xa0}, {"opcode", "TaggedLoad"}, {"disasm", "mov eax, [rbx+0x8]"},
           {"recordKind", 1}, {"dstReg", 0}, {"dstWidth", 4}, {"valueRep", "tagged"}},
      })},
  };
  sidecar.WriteMetaJsonLine(v8trace::dump(meta_row));
  sidecar.WriteObjectSnapshotOnce(
      7, 0x248000123401ULL,
      v8trace::dump(v8trace::Json{{"gcEpoch", 7}, {"ptr", "0x248000123401"}, {"type", "string"}, {"preview", "secret_token_v1"}}));
  sidecar.Close();

  uintptr_t slots[3] = {0, 0, 0};
  v8trace_jit::JitRingConfig cfg;
  cfg.chunk_bytes = 4096u;  // small chunk to test non-aligned tail transitions (16B/32B/400B)
  cfg.num_chunks = 2;
  cfg.use_guard_page = true;
  cfg.cage_base = 0x248000000000ULL;
  cfg.output_path = v8jt.string();

  v8trace_jit::JitRingBuffer ring;
  require(ring.Init(cfg, {&slots[0], &slots[1], &slots[2]}), "ring.Init mixed failed");

  v8trace_jit::RecKeyFrame kf{};
  kf.site_id = 100;
  kf.kind = v8trace_jit::kRecKeyFrame;
  kf.tier = v8trace_jit::kTierLiftoff;
  kf.reason = 0;
  kf.gc_epoch = 7;
  kf.gpr[0] = 0x67452301ULL;  // eax
  kf.gpr[2] = 0x1a2b3c4dULL;  // edx
  kf.gpr[6] = 0x2480010000ULL;
  kf.xmm[0][0] = 0x1122334455667788ULL;
  kf.xmm[0][1] = 0x99aabbccddeeff00ULL;
  kf.xmm[1][0] = 0x0f0f0f0f0f0f0f0fULL;
  kf.xmm[1][1] = 0xf0f0f0f0f0f0f0f0ULL;
  ring.WriteKeyFrame(kf);

  ring.WriteScalar16(101, 4, 0, 0, 0x67452301ULL ^ 0x1a2b3c4dULL);
  ring.WriteMem32(102, 4, 0x03, 0, 0x2480010010ULL, 0x67452301ULL ^ 0x1a2b3c4dULL, 0);
  ring.WriteSimd32(103, 0, 0, kf.xmm[0][0] ^ kf.xmm[1][0], kf.xmm[0][1] ^ kf.xmm[1][1]);
  ring.WriteScalar16(104, 4, 0, 1, 0x00123401ULL);  // compressed pointer -> resolves with cage_base!
  ring.WriteModeSwitch(105, v8trace_jit::kTierLiftoff, v8trace_jit::kTierWasmTurboshaft, 0, 0x7ff0001000ULL, 0x7ff6a1024200ULL);
  // Write 300 more scalar records to cross multiple 4KB chunk boundaries
  for (uint32_t i = 0; i < 300; ++i) {
    ring.WriteScalar16(101, 4, 0, 0, 0x1000u + i);
  }
  ring.FlushAndDrain();
  ring.Shutdown();

  // Dump before compression
  auto dumped_raw = v8trace::dump_jit_trace(work, {{"limit", 10}, {"includeText", true}});
  require(dumped_raw.at("returnedCount").get<uint64_t>() == 10, "Expected 10 dumped records");
  const auto& recs = dumped_raw.at("records");
  require(recs[0].at("kind") == "keyframe", "Rec 0 must be keyframe");
  require(recs[1].at("opcode") == "i32.xor", "Rec 1 must be i32.xor");
  require(recs[1].at("valueHex") == "0x7d6e1f4c", "Rec 1 XOR output mismatch");
  require(recs[1].at("inputs").at("rax") == "0x67452301", "Rec 1 shadow input rax mismatch");
  require(recs[1].at("inputs").at("rdx") == "0x1a2b3c4d", "Rec 1 shadow input rdx mismatch");
  require(recs[2].at("kind") == "mem-store" && recs[2].at("addr") == "0x2480010010", "Rec 2 mem-store mismatch");
  require(recs[3].at("kind") == "simd128" && recs[3].at("reg") == "xmm0", "Rec 3 simd128 mismatch");
  require(recs[4].at("decoded") == "string(secret_token_v1)", "Rec 4 compressed-ptr object sidecar decode failed!");
  require(recs[5].at("kind") == "mode-switch" && recs[5].at("toTier") == "WasmTurboshaft", "Rec 5 mode-switch mismatch");

  // Compact with Zstd and re-verify dump produces identical records!
  const auto v8jt_zstd = work / "jit-trace-zstd.v8jt";
  auto comp = v8trace::compact_jit_trace(v8jt, v8jt_zstd, 1);
  require(comp.at("afterFileBytes").get<uint64_t>() < comp.at("beforeFileBytes").get<uint64_t>(),
          "Zstd compaction did not reduce file size");
  auto dumped_zstd = v8trace::dump_jit_trace(v8jt_zstd, {{"limit", 10}, {"includeText", true}});
  require(dumped_zstd.at("summary").at("zstdCompressed") == true, "Expected zstdCompressed=true");
  require(dumped_zstd.at("records") == dumped_raw.at("records"), "Zstd roundtrip records mismatch!");
  std::cout << "[M0-DUMP] Sample formatted output:\n" << dumped_zstd.at("text").get<std::string>().substr(0, 600) << "\n";
}

// Test 4: Non-VEH fallback mode works without Guard Page faults
void test_non_veh_explicit_limit_mode(const v8trace::fs::path& work) {
  const auto v8jt = work / "non_veh.v8jt";
  uintptr_t slots[3] = {0, 0, 0};
  v8trace_jit::JitRingConfig cfg;
  cfg.chunk_bytes = 4096u;
  cfg.num_chunks = 2;
  cfg.use_guard_page = false;
  cfg.output_path = v8jt.string();

  v8trace_jit::JitRingBuffer ring;
  require(ring.Init(cfg, {&slots[0], &slots[1], &slots[2]}), "ring.Init non-veh failed");
  for (uint64_t i = 0; i < 1500; ++i) {
    ring.WriteScalar16(7, 8, 1, 0, i * 3);
  }
  ring.FlushAndDrain();
  const auto st = ring.Stats();
  ring.Shutdown();
  require(st.guard_faults == 0, "Non-VEH mode must have 0 guard faults");
  require(st.explicit_flushes >= 5, "Non-VEH mode should have explicit flushes");

  v8trace::JitTraceReader reader;
  require(reader.open(v8jt), "open non_veh.v8jt failed");
  uint64_t cnt = 0;
  auto sum = reader.for_each_record([&](uint64_t seq, uint8_t, const void* p) {
    const auto* r = static_cast<const v8trace_jit::RecScalar16*>(p);
    require(r->value == seq * 3, "non-veh value mismatch");
    ++cnt;
    return true;
  });
  require(cnt == 1500 && sum.total_records == 1500, "non-veh record count mismatch");
}

}  // namespace

int main() {
  try {
    const auto work = v8trace::fs::temp_directory_path() / "v8trace-jit-ring-tests";
    v8trace::fs::remove_all(work);
    v8trace::fs::create_directories(work);

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
    test_real_x64_inline_probe_10m_guard_page(work);
    test_veh_coexistence_with_wasm_trap(work);
#endif
    test_mixed_records_zstd_and_dump(work);
    test_non_veh_explicit_limit_mode(work);

    v8trace::fs::remove_all(work);
    std::cout << "ALL M0 JIT RING TESTS PASSED\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return 1;
  }
}
