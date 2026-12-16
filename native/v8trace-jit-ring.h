#ifndef V8_RUNTIME_V8TRACE_JIT_RING_H_
#define V8_RUNTIME_V8TRACE_JIT_RING_H_

// Zero-allocation per-Isolate binary JIT instruction & value ring buffer.
// Designed for zero-branch, zero-RFLAGS-clobber x64 inline probes using
// VirtualAlloc double/multi-buffering + trailing PAGE_NOACCESS Guard Page VEH,
// with a non-VEH explicit limit-check fallback and background async disk flush.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <fstream>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#ifdef Yield
#undef Yield
#endif
#ifdef GetObject
#undef GetObject
#endif
#ifdef CreateEvent
#undef CreateEvent
#endif
#ifdef MemoryBarrier
#undef MemoryBarrier
#endif
#ifdef ERROR
#undef ERROR
#endif
#ifdef DELETE
#undef DELETE
#endif
#ifdef STRICT
#undef STRICT
#endif
#ifdef IGNORE
#undef IGNORE
#endif
#ifdef CopyFile
#undef CopyFile
#endif
#ifdef SendMessage
#undef SendMessage
#endif
#ifdef GetMessage
#undef GetMessage
#endif
#endif

namespace v8trace_jit {

// ---- Binary wire format constants (shared with host runtime-cpp) ----

inline constexpr char kFileMagic[8] = {'V', '8', 'J', 'T', '0', '0', '0', '1'};
inline constexpr uint32_t kFormatVersion = 1;
inline constexpr uint32_t kChunkMagic = 0x544A3856u;  // 'V8JT'

enum FileFlags : uint32_t {
  kFileFlagZstdChunks = 1u << 0,
  kFileFlagGuardPage = 1u << 1,
  kFileFlagRingWindow = 1u << 2,
};

enum CompressionKind : uint32_t {
  kCompressionNone = 0,
  kCompressionZstd = 1,
};

enum RecordKind : uint8_t {
  kRecPad = 0,          // 16B NOP/padding at chunk tail (site_id = 0)
  kRecScalar16 = 1,     // 16B scalar register/stack output
  kRecMem32 = 2,        // 32B memory load/store with eff_addr + value
  kRecSimd32 = 3,       // 32B 128-bit XMM/v128 register output
  kRecKeyFrame = 4,     // 400B full 16 GPR + 16 XMM snapshot
  kRecModeSwitch = 5,   // 32B tier transition (Ignition/Sparkplug/Maglev/TurboFan/Liftoff/Turboshaft)
};

enum TierId : uint8_t {
  kTierUnknown = 0,
  kTierIgnition = 1,
  kTierSparkplug = 2,
  kTierMaglev = 3,
  kTierTurboFan = 4,
  kTierTurboshaft = 5,
  kTierDrumBrake = 6,
  kTierLiftoff = 7,
  kTierWasmLiftoff = 7,
  kTierWasmTurboshaft = 8,
};

enum SwitchReason : uint8_t {
  kSwitchOsr = 0,
  kSwitchDeopt = 1,
  kSwitchCall = 2,
  kSwitchReturn = 3,
};

enum ActiveMaskBits : uint64_t {
  kActiveJsJit = 1ull << 0,
  kActiveWasmJit = 1ull << 1,
  kActiveMem = 1ull << 2,
  kActiveSimd = 1ull << 3,
  kActiveAll = 0xFull,
};

enum class BackpressureMode : uint8_t {
  kLosslessStall = 0,
  kRingWindow = 1,
};

#pragma pack(push, 1)
struct FileHeader {
  char magic[8];
  uint32_t version;
  uint32_t flags;
  uint32_t pid;
  uint32_t tid;
  uint64_t cage_base;
};

struct ChunkHeader {
  uint32_t magic;
  uint32_t compression;
  uint32_t raw_bytes;
  uint32_t stored_bytes;
  uint64_t seq_start;
  uint64_t dropped_before;
};

struct RecScalar16 {
  uint32_t site_id;
  uint8_t kind;    // kRecScalar16 (1) or kRecPad (0)
  uint8_t width;   // 1, 2, 4, 8
  uint8_t reg_id;  // x64 GPR code (0..15) or 0xFF for stack
  uint8_t flags;   // bit0=tagged, bit1=float, bit2=unsigned
  uint64_t value;
};

struct RecMem32 {
  uint32_t site_id;
  uint8_t kind;     // kRecMem32 (2)
  uint8_t width;    // 1..16
  uint8_t rw_flags; // bit0=is_store, bit1=wasm_mem, bit2=atomic
  uint8_t reg_id;
  uint64_t eff_addr;
  uint64_t val_lo;
  uint64_t val_hi;
};

struct RecSimd32 {
  uint32_t site_id;
  uint8_t kind;    // kRecSimd32 (3)
  uint8_t width;   // 16
  uint8_t xmm_id;  // 0..15
  uint8_t flags;
  uint64_t lo;
  uint64_t hi;
  uint64_t aux;
};

struct RecKeyFrame {
  uint32_t site_id;
  uint8_t kind;     // kRecKeyFrame (4)
  uint8_t tier;     // TierId
  uint16_t reason;  // 0=entry, 1=call_ret, 2=deopt, 3=osr, 4=periodic
  uint64_t gc_epoch;
  uint64_t gpr[16];
  uint64_t xmm[16][2];
};

struct RecModeSwitch {
  uint32_t site_id;
  uint8_t kind;      // kRecModeSwitch (5)
  uint8_t from_tier; // TierId
  uint8_t to_tier;   // TierId
  uint8_t reason;    // 0=osr, 1=deopt, 2=call, 3=return
  uint64_t frame_fp;
  uint64_t target_pc;
  uint64_t aux;
};
#pragma pack(pop)

static_assert(sizeof(FileHeader) == 32, "FileHeader must be 32 bytes");
static_assert(sizeof(ChunkHeader) == 32, "ChunkHeader must be 32 bytes");
static_assert(sizeof(RecScalar16) == 16, "RecScalar16 must be 16 bytes");
static_assert(sizeof(RecMem32) == 32, "RecMem32 must be 32 bytes");
static_assert(sizeof(RecSimd32) == 32, "RecSimd32 must be 32 bytes");
static_assert(sizeof(RecKeyFrame) == 400, "RecKeyFrame must be 400 bytes");
static_assert(sizeof(RecModeSwitch) == 32, "RecModeSwitch must be 32 bytes");

inline constexpr uint32_t MakeHeaderWord(uint8_t kind, uint8_t width, uint8_t reg_id, uint8_t flags = 0) {
  return static_cast<uint32_t>(kind) |
         (static_cast<uint32_t>(width) << 8) |
         (static_cast<uint32_t>(reg_id) << 16) |
         (static_cast<uint32_t>(flags) << 24);
}

inline size_t RecordByteSize(uint8_t kind) {
  switch (kind) {
    case kRecPad:
    case kRecScalar16: return sizeof(RecScalar16);
    case kRecMem32: return sizeof(RecMem32);
    case kRecSimd32: return sizeof(RecSimd32);
    case kRecKeyFrame: return sizeof(RecKeyFrame);
    case kRecModeSwitch: return sizeof(RecModeSwitch);
    default: return 16;
  }
}

struct JitRingConfig {
  size_t chunk_bytes = 32u * 1024u * 1024u;  // 32 MB per chunk (must be multiple of 4096)
  size_t num_chunks = 2;                     // 2 x 32 MB = 64 MB fixed ceiling
  bool use_guard_page = true;                // Trailing 64KB PAGE_NOACCESS + VEH
  BackpressureMode backpressure = BackpressureMode::kLosslessStall;
  uint32_t stall_timeout_ms = 5000;
  uint64_t cage_base = 0;
  uint64_t active_mask = kActiveAll;
  std::string output_path;                   // jit-trace.v8jt (empty => memory-sink / discard)
};

struct JitRingStats {
  uint64_t chunks_flushed = 0;
  uint64_t bytes_written = 0;
  uint64_t dropped_chunks = 0;
  uint64_t guard_faults = 0;
  uint64_t explicit_flushes = 0;
};

// External cursor slots bound directly to IsolateData fields (or standalone struct in tests).
struct JitCursorBinding {
  uintptr_t* write_ptr_slot = nullptr;
  uintptr_t* limit_ptr_slot = nullptr;
  uint64_t* active_mask_slot = nullptr;
};

// ---- Pre-allocated Guard-Page Chunk ----
struct GuardChunk {
  uint8_t* base = nullptr;
  size_t usable_bytes = 0;
  size_t guard_bytes = 64u * 1024u;  // 64KB guard catches any record up to 400B cleanly
  size_t filled_bytes = 0;
  size_t synced_bytes = 0;
  uint64_t seq_start = 0;
  uint64_t dropped_before = 0;
  std::atomic<uint8_t> state{0};     // 0=free, 1=active, 2=queued_for_io

  bool Allocate(size_t bytes, bool protect_guard) {
    usable_bytes = (bytes + 4095u) & ~size_t(4095u);
    if (usable_bytes < 4096u) usable_bytes = 4096u;
#if defined(_WIN32)
    const size_t total = usable_bytes + guard_bytes;
    void* mem = VirtualAlloc(nullptr, total, MEM_RESERVE, PAGE_NOACCESS);
    if (!mem) return false;
    if (!VirtualAlloc(mem, usable_bytes, MEM_COMMIT, PAGE_READWRITE)) {
      VirtualFree(mem, 0, MEM_RELEASE);
      return false;
    }
    if (!protect_guard) {
      if (!VirtualAlloc(static_cast<uint8_t*>(mem) + usable_bytes, guard_bytes, MEM_COMMIT, PAGE_READWRITE)) {
        VirtualFree(mem, 0, MEM_RELEASE);
        return false;
      }
    }
    base = static_cast<uint8_t*>(mem);
    return true;
#else
    base = new uint8_t[usable_bytes + guard_bytes];
    return base != nullptr;
#endif
  }

  void Free() {
    if (!base) return;
#if defined(_WIN32)
    VirtualFree(base, 0, MEM_RELEASE);
#else
    delete[] base;
#endif
    base = nullptr;
    usable_bytes = 0;
  }

  bool IsInGuard(uintptr_t addr) const {
    if (!base) return false;
    const uintptr_t g_start = reinterpret_cast<uintptr_t>(base) + usable_bytes;
    return addr >= g_start && addr < g_start + guard_bytes;
  }

  bool IsInUsable(uintptr_t addr) const {
    if (!base) return false;
    const uintptr_t start = reinterpret_cast<uintptr_t>(base);
    return addr >= start && addr <= start + usable_bytes;
  }
};

class JitRingBuffer;

// Global lock-free-friendly VEH registry mapping guard addresses -> owning JitRingBuffer.
// Uses a fixed-capacity atomic slot table so the VEH handler performs ZERO heap allocs and ZERO mutex locks!
class JitVehRegistry {
 public:
  static constexpr size_t kMaxRings = 128;

  struct Entry {
    std::atomic<uintptr_t> guard_start{0};
    std::atomic<uintptr_t> guard_end{0};
    std::atomic<JitRingBuffer*> owner{nullptr};
  };

  static JitVehRegistry& Instance() {
    static JitVehRegistry* instance = new JitVehRegistry();
    return *instance;
  }

  void RegisterGuardRange(uintptr_t start, uintptr_t end, JitRingBuffer* owner) {
    EnsureHandlerInstalled();
    std::lock_guard<std::mutex> lock(reg_mu_);
    for (size_t i = 0; i < kMaxRings; ++i) {
      if (entries_[i].owner.load(std::memory_order_relaxed) == nullptr) {
        entries_[i].guard_start.store(start, std::memory_order_relaxed);
        entries_[i].guard_end.store(end, std::memory_order_relaxed);
        entries_[i].owner.store(owner, std::memory_order_release);
        return;
      }
    }
  }

  void UnregisterOwner(JitRingBuffer* owner) {
    std::lock_guard<std::mutex> lock(reg_mu_);
    for (size_t i = 0; i < kMaxRings; ++i) {
      if (entries_[i].owner.load(std::memory_order_relaxed) == owner) {
        entries_[i].owner.store(nullptr, std::memory_order_release);
        entries_[i].guard_start.store(0, std::memory_order_relaxed);
        entries_[i].guard_end.store(0, std::memory_order_relaxed);
      }
    }
  }

  JitRingBuffer* LookupNoLock(uintptr_t fault_addr) const {
    for (size_t i = 0; i < kMaxRings; ++i) {
      JitRingBuffer* owner = entries_[i].owner.load(std::memory_order_acquire);
      if (!owner) continue;
      const uintptr_t gs = entries_[i].guard_start.load(std::memory_order_relaxed);
      const uintptr_t ge = entries_[i].guard_end.load(std::memory_order_relaxed);
      if (fault_addr >= gs && fault_addr < ge) return owner;
    }
    return nullptr;
  }

 private:
  JitVehRegistry() = default;

  void EnsureHandlerInstalled();

#if defined(_WIN32)
  static LONG CALLBACK VehCallback(EXCEPTION_POINTERS* ep);
  void* veh_handle_ = nullptr;
#endif
  std::mutex reg_mu_;
  Entry entries_[kMaxRings];
};

// ---- Per-Isolate / Per-Thread Zero-Allocation Ring Buffer ----
class JitRingBuffer {
 public:
  JitRingBuffer() = default;
  ~JitRingBuffer() { Shutdown(); }

  JitRingBuffer(const JitRingBuffer&) = delete;
  JitRingBuffer& operator=(const JitRingBuffer&) = delete;

  bool Init(const JitRingConfig& cfg, JitCursorBinding binding) {
    Shutdown();
    cfg_ = cfg;
    if (cfg_.num_chunks < 2) cfg_.num_chunks = 2;
    if (cfg_.chunk_bytes < 4096u) cfg_.chunk_bytes = 4096u;
    cfg_.chunk_bytes = (cfg_.chunk_bytes + 4095u) & ~size_t(4095u);
    binding_ = binding;
    if (!binding_.write_ptr_slot) binding_.write_ptr_slot = &local_write_ptr_;
    if (!binding_.limit_ptr_slot) binding_.limit_ptr_slot = &local_limit_ptr_;
    if (!binding_.active_mask_slot) binding_.active_mask_slot = &local_active_mask_;

    // Allocate dummy sink chunk (used when paused/shutdown so stale JIT code never derefs nullptr)
    if (!dummy_chunk_.Allocate(65536u, cfg_.use_guard_page)) return false;

    chunks_ = std::make_unique<GuardChunk[]>(cfg_.num_chunks);
    num_chunks_ = cfg_.num_chunks;
    for (size_t i = 0; i < num_chunks_; ++i) {
      if (!chunks_[i].Allocate(cfg_.chunk_bytes, cfg_.use_guard_page)) {
        Shutdown();
        return false;
      }
      chunks_[i].state.store(0, std::memory_order_relaxed);
    }

    if (cfg_.use_guard_page) {
      for (size_t i = 0; i < num_chunks_; ++i) {
        const uintptr_t gs = reinterpret_cast<uintptr_t>(chunks_[i].base) + chunks_[i].usable_bytes;
        JitVehRegistry::Instance().RegisterGuardRange(gs, gs + chunks_[i].guard_bytes, this);
      }
      const uintptr_t dgs = reinterpret_cast<uintptr_t>(dummy_chunk_.base) + dummy_chunk_.usable_bytes;
      JitVehRegistry::Instance().RegisterGuardRange(dgs, dgs + dummy_chunk_.guard_bytes, this);
    }

    // Open output file and write 32B FileHeader
    if (!cfg_.output_path.empty()) {
#if defined(_WIN32)
      file_handle_ = CreateFileA(cfg_.output_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                 CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
      if (file_handle_ == INVALID_HANDLE_VALUE) {
        Shutdown();
        return false;
      }
#else
      out_stream_.open(cfg_.output_path, std::ios::binary | std::ios::trunc);
      if (!out_stream_) {
        Shutdown();
        return false;
      }
#endif
      FileHeader fh{};
      std::memcpy(fh.magic, kFileMagic, 8);
      fh.version = kFormatVersion;
      fh.flags = (cfg_.use_guard_page ? kFileFlagGuardPage : 0u) |
                 (cfg_.backpressure == BackpressureMode::kRingWindow ? kFileFlagRingWindow : 0u);
#if defined(_WIN32)
      fh.pid = static_cast<uint32_t>(GetCurrentProcessId());
      fh.tid = static_cast<uint32_t>(GetCurrentThreadId());
#else
      fh.pid = 0;
      fh.tid = 0;
#endif
      fh.cage_base = cfg_.cage_base;
      if (!WriteRaw(&fh, sizeof(fh))) {
        Shutdown();
        return false;
      }
    }

    // Activate chunk 0
    active_chunk_idx_.store(0, std::memory_order_relaxed);
    chunks_[0].state.store(1, std::memory_order_relaxed);
    chunks_[0].filled_bytes = 0;
    chunks_[0].seq_start = 0;
    chunks_[0].dropped_before = 0;
    seq_cursor_ = 0;
    stats_ = {};

    const uintptr_t base0 = reinterpret_cast<uintptr_t>(chunks_[0].base);
    *binding_.write_ptr_slot = base0;
    // Leave 512B margin for explicit non-VEH checks so largest record (400B KeyFrame) fits cleanly
    *binding_.limit_ptr_slot = base0 + chunks_[0].usable_bytes - 512u;
    *binding_.active_mask_slot = cfg_.active_mask;

    stop_io_.store(false, std::memory_order_relaxed);
    io_thread_ = std::thread([this] { IoWorkerLoop(); });
    initialized_.store(true, std::memory_order_release);
    return true;
  }

  void Pause() {
    if (!initialized_.load(std::memory_order_acquire)) return;
    *binding_.active_mask_slot = 0;
    if (dummy_chunk_.base) {
      const uintptr_t dbase = reinterpret_cast<uintptr_t>(dummy_chunk_.base);
      *binding_.write_ptr_slot = dbase;
      *binding_.limit_ptr_slot = dbase + dummy_chunk_.usable_bytes - 512u;
    }
  }

  void Resume(uint64_t active_mask = kActiveAll) {
    if (!initialized_.load(std::memory_order_acquire)) return;
    const size_t idx = active_chunk_idx_.load(std::memory_order_relaxed);
    const uintptr_t base = reinterpret_cast<uintptr_t>(chunks_[idx].base);
    *binding_.write_ptr_slot = base;
    *binding_.limit_ptr_slot = base + chunks_[idx].usable_bytes - 512u;
    *binding_.active_mask_slot = active_mask;
  }

  // Explicit flush called either from non-VEH slow path or at trace shutdown.
  // Returns new write_ptr (never nullptr while initialized).
  uintptr_t SwapAndFlushFrom(uintptr_t cur_write_ptr, bool is_guard_fault) {
    if (!initialized_.load(std::memory_order_acquire)) {
      return reinterpret_cast<uintptr_t>(dummy_chunk_.base);
    }
    if (is_guard_fault) {
      guard_faults_.fetch_add(1, std::memory_order_relaxed);
    } else {
      explicit_flushes_.fetch_add(1, std::memory_order_relaxed);
    }

    // If the fault occurred on the dummy sink chunk (tracing paused), simply rewind dummy_chunk_!
    if (dummy_chunk_.IsInUsable(cur_write_ptr) || dummy_chunk_.IsInGuard(cur_write_ptr)) {
      const uintptr_t dbase = reinterpret_cast<uintptr_t>(dummy_chunk_.base);
      *binding_.write_ptr_slot = dbase;
      *binding_.limit_ptr_slot = dbase + dummy_chunk_.usable_bytes - 512u;
      return dbase;
    }

    const size_t cur_idx = active_chunk_idx_.load(std::memory_order_relaxed);
    GuardChunk& cur = chunks_[cur_idx];
    const uintptr_t cur_base = reinterpret_cast<uintptr_t>(cur.base);
    size_t filled = 0;
    if (cur_write_ptr >= cur_base && cur_write_ptr <= cur_base + cur.usable_bytes) {
      filled = static_cast<size_t>(cur_write_ptr - cur_base);
    } else {
      filled = cur.usable_bytes;
    }

    // Acquire next free chunk before queuing cur
    size_t next_idx = FindOrWaitFreeChunk(cur_idx);
    if (next_idx == cur_idx) {
      // Backpressure triggered in kRingWindow mode (or stall timeout): overwrite cur_idx and account drop!
      dropped_chunks_.fetch_add(1, std::memory_order_relaxed);
      cur.filled_bytes = 0;
      cur.dropped_before = dropped_chunks_.load(std::memory_order_relaxed);
      *binding_.write_ptr_slot = cur_base;
      *binding_.limit_ptr_slot = cur_base + cur.usable_bytes - 512u;
      return cur_base;
    }

    // Submit current chunk to background I/O thread
    if (filled > 0) {
      cur.filled_bytes = filled;
      cur.seq_start = seq_cursor_;
      seq_cursor_ += filled;  // byte-stream sequence offset
      cur.dropped_before = dropped_chunks_.load(std::memory_order_relaxed);
      cur.state.store(2, std::memory_order_release);
      {
        std::lock_guard<std::mutex> lk(io_mu_);
        io_queue_.push_back(cur_idx);
      }
      io_cv_.notify_one();
    } else {
      cur.state.store(0, std::memory_order_release);
    }

    // Activate next chunk
    GuardChunk& nxt = chunks_[next_idx];
    nxt.filled_bytes = 0;
    nxt.synced_bytes = 0;
    nxt.state.store(1, std::memory_order_release);
    active_chunk_idx_.store(next_idx, std::memory_order_relaxed);
    const uintptr_t next_base = reinterpret_cast<uintptr_t>(nxt.base);
    *binding_.write_ptr_slot = next_base;
    *binding_.limit_ptr_slot = next_base + nxt.usable_bytes - 512u;
    return next_base;
  }

  // Drain remaining bytes in active chunk and wait for background I/O to finish.
  void FlushAndDrain() {
    if (!initialized_.load(std::memory_order_acquire)) return;
    const uintptr_t cur_ptr = *binding_.write_ptr_slot;
    const size_t cur_idx = active_chunk_idx_.load(std::memory_order_relaxed);
    if (chunks_[cur_idx].IsInUsable(cur_ptr)) {
      const uintptr_t cur_base = reinterpret_cast<uintptr_t>(chunks_[cur_idx].base);
      if (cur_ptr > cur_base) {
        SwapAndFlushFrom(cur_ptr, false);
      }
    }
    // Wait until io_queue_ is empty and no chunk is in state 2
    std::unique_lock<std::mutex> lk(io_mu_);
    io_done_cv_.wait(lk, [this] {
      if (!io_queue_.empty() || io_busy_) return false;
      return true;
    });
  }

  static uintptr_t ImmortalDummySink() {
    static uintptr_t sink = []() -> uintptr_t {
#if defined(_WIN32)
      void* p = VirtualAlloc(nullptr, 65536u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
      return reinterpret_cast<uintptr_t>(p);
#else
      return reinterpret_cast<uintptr_t>(std::calloc(1, 65536u));
#endif
    }();
    return sink;
  }

  void Shutdown() {
    if (initialized_.exchange(false, std::memory_order_acq_rel)) {
      if (binding_.active_mask_slot) *binding_.active_mask_slot = 0;
      if (binding_.write_ptr_slot && dummy_chunk_.base) {
        const size_t cur_idx = active_chunk_idx_.load(std::memory_order_relaxed);
        const uintptr_t cur_ptr = *binding_.write_ptr_slot;
        // Flush any partial final active chunk before stopping I/O
        if (cur_idx < num_chunks_ && chunks_[cur_idx].IsInUsable(cur_ptr)) {
          const uintptr_t base = reinterpret_cast<uintptr_t>(chunks_[cur_idx].base);
          const size_t filled = static_cast<size_t>(cur_ptr - base);
          if (filled > 0) {
            chunks_[cur_idx].filled_bytes = filled;
            chunks_[cur_idx].seq_start = seq_cursor_;
            seq_cursor_ += filled;
            chunks_[cur_idx].dropped_before = dropped_chunks_.load(std::memory_order_relaxed);
            chunks_[cur_idx].state.store(2, std::memory_order_release);
            {
              std::lock_guard<std::mutex> lk(io_mu_);
              io_queue_.push_back(cur_idx);
            }
            io_cv_.notify_one();
          }
        }
        const uintptr_t sink = ImmortalDummySink();
        *binding_.write_ptr_slot = sink;
        if (binding_.limit_ptr_slot) *binding_.limit_ptr_slot = sink + 65024u;
      }
      stop_io_.store(true, std::memory_order_release);
      io_cv_.notify_all();
      if (io_thread_.joinable()) io_thread_.join();
    }
    JitVehRegistry::Instance().UnregisterOwner(this);
#if defined(_WIN32)
    if (file_handle_ != INVALID_HANDLE_VALUE) {
      FlushFileBuffers(file_handle_);
      CloseHandle(file_handle_);
      file_handle_ = INVALID_HANDLE_VALUE;
    }
#else
    if (out_stream_.is_open()) {
      out_stream_.flush();
      out_stream_.close();
    }
#endif
    for (size_t i = 0; i < num_chunks_; ++i) chunks_[i].Free();
    chunks_.reset();
    num_chunks_ = 0;
    dummy_chunk_.Free();
  }

  JitRingStats Stats() const {
    JitRingStats s;
    s.chunks_flushed = chunks_flushed_.load(std::memory_order_relaxed);
    s.bytes_written = bytes_written_.load(std::memory_order_relaxed);
    s.dropped_chunks = dropped_chunks_.load(std::memory_order_relaxed);
    s.guard_faults = guard_faults_.load(std::memory_order_relaxed);
    s.explicit_flushes = explicit_flushes_.load(std::memory_order_relaxed);
    return s;
  }

  // Convenience C++ writers (used for ModeSwitch / KeyFrame / non-JIT tests; hot JIT writes directly via asm).
  inline void WriteScalar16(uint32_t site_id, uint8_t width, uint8_t reg_id, uint8_t flags, uint64_t val) {
    uintptr_t p = *binding_.write_ptr_slot;
    if (!cfg_.use_guard_page && p >= *binding_.limit_ptr_slot) {
      p = SwapAndFlushFrom(p, false);
    }
    // Touch tail field first so guard-page fault happens BEFORE partial write!
    volatile uint64_t* tail = reinterpret_cast<volatile uint64_t*>(p + 8);
    *tail = val;
    // Reload p in case VEH moved the active buffer on the tail write!
    p = *binding_.write_ptr_slot;
    auto* rec = reinterpret_cast<RecScalar16*>(p);
    rec->site_id = site_id;
    rec->kind = kRecScalar16;
    rec->width = width;
    rec->reg_id = reg_id;
    rec->flags = flags;
    rec->value = val;
    *binding_.write_ptr_slot = p + sizeof(RecScalar16);
  }

  inline void WriteMem32(uint32_t site_id, uint8_t width, uint8_t rw_flags, uint8_t reg_id,
                         uint64_t eff_addr, uint64_t val_lo, uint64_t val_hi = 0) {
    uintptr_t p = *binding_.write_ptr_slot;
    if (!cfg_.use_guard_page && p >= *binding_.limit_ptr_slot) {
      p = SwapAndFlushFrom(p, false);
    }
    volatile uint64_t* tail = reinterpret_cast<volatile uint64_t*>(p + 24);
    *tail = val_hi;
    p = *binding_.write_ptr_slot;
    auto* rec = reinterpret_cast<RecMem32*>(p);
    rec->site_id = site_id;
    rec->kind = kRecMem32;
    rec->width = width;
    rec->rw_flags = rw_flags;
    rec->reg_id = reg_id;
    rec->eff_addr = eff_addr;
    rec->val_lo = val_lo;
    rec->val_hi = val_hi;
    *binding_.write_ptr_slot = p + sizeof(RecMem32);
  }

  inline void WriteSimd32(uint32_t site_id, uint8_t xmm_id, uint8_t flags, uint64_t lo, uint64_t hi, uint64_t aux = 0) {
    uintptr_t p = *binding_.write_ptr_slot;
    if (!cfg_.use_guard_page && p >= *binding_.limit_ptr_slot) {
      p = SwapAndFlushFrom(p, false);
    }
    volatile uint64_t* tail = reinterpret_cast<volatile uint64_t*>(p + 24);
    *tail = aux;
    p = *binding_.write_ptr_slot;
    auto* rec = reinterpret_cast<RecSimd32*>(p);
    rec->site_id = site_id;
    rec->kind = kRecSimd32;
    rec->width = 16;
    rec->xmm_id = xmm_id;
    rec->flags = flags;
    rec->lo = lo;
    rec->hi = hi;
    rec->aux = aux;
    *binding_.write_ptr_slot = p + sizeof(RecSimd32);
  }

  inline void WriteModeSwitch(uint32_t site_id, uint8_t from_tier, uint8_t to_tier, uint8_t reason,
                              uint64_t frame_fp, uint64_t target_pc, uint64_t aux = 0) {
    uintptr_t p = *binding_.write_ptr_slot;
    if (!cfg_.use_guard_page && p >= *binding_.limit_ptr_slot) {
      p = SwapAndFlushFrom(p, false);
    }
    volatile uint64_t* tail = reinterpret_cast<volatile uint64_t*>(p + 24);
    *tail = aux;
    p = *binding_.write_ptr_slot;
    auto* rec = reinterpret_cast<RecModeSwitch*>(p);
    rec->site_id = site_id;
    rec->kind = kRecModeSwitch;
    rec->from_tier = from_tier;
    rec->to_tier = to_tier;
    rec->reason = reason;
    rec->frame_fp = frame_fp;
    rec->target_pc = target_pc;
    rec->aux = aux;
    *binding_.write_ptr_slot = p + sizeof(RecModeSwitch);
  }

  inline void WriteKeyFrame(const RecKeyFrame& kf) {
    uintptr_t p = *binding_.write_ptr_slot;
    if (!cfg_.use_guard_page && p + sizeof(RecKeyFrame) > *binding_.limit_ptr_slot + 512u) {
      p = SwapAndFlushFrom(p, false);
    }
    volatile uint64_t* tail = reinterpret_cast<volatile uint64_t*>(p + sizeof(RecKeyFrame) - 8);
    *tail = kf.xmm[15][1];
    p = *binding_.write_ptr_slot;
    std::memcpy(reinterpret_cast<void*>(p), &kf, sizeof(RecKeyFrame));
    *binding_.write_ptr_slot = p + sizeof(RecKeyFrame);
  }

#if defined(_WIN32)
  // Called directly from JitVehRegistry::VehCallback with zero heap allocations!
  bool HandleGuardFault(CONTEXT* ctx, uintptr_t fault_addr) {
    if (!initialized_.load(std::memory_order_acquire)) return false;
#if defined(_M_X64) || defined(__x86_64__)
    // Verify fault_addr belongs to one of our chunks' guard pages
    bool ours = dummy_chunk_.IsInGuard(fault_addr);
    if (!ours) {
      for (size_t i = 0; i < num_chunks_; ++i) {
        if (chunks_[i].IsInGuard(fault_addr)) { ours = true; break; }
      }
    }
    if (!ours) return false;
    // The faulting instruction used our write cursor (either in R10 for JIT inline probes,
    // or in *binding_.write_ptr_slot for C++ helpers). Determine exact pre-record cursor:
    const uintptr_t old_slot = *binding_.write_ptr_slot;
    const uintptr_t new_base = SwapAndFlushFrom(old_slot, true);
    // Update both register(s) that hold the old cursor (in JIT probes R10 holds write_ptr;
    // in C++ tail-touch probes a general register holds old_slot + offset).
    auto rebase_if_matching = [&](DWORD64& reg) {
      if (reg >= old_slot && reg <= fault_addr && (fault_addr - old_slot) < 4096u) {
        reg = static_cast<DWORD64>(new_base + (reg - old_slot));
      }
    };
    rebase_if_matching(ctx->Rax);
    rebase_if_matching(ctx->Rbx);
    rebase_if_matching(ctx->Rcx);
    rebase_if_matching(ctx->Rdx);
    rebase_if_matching(ctx->Rsi);
    rebase_if_matching(ctx->Rdi);
    rebase_if_matching(ctx->R8);
    rebase_if_matching(ctx->R9);
    rebase_if_matching(ctx->R10);
    rebase_if_matching(ctx->R11);
    rebase_if_matching(ctx->R12);
    rebase_if_matching(ctx->R14);
    rebase_if_matching(ctx->R15);
    return true;
#else
    (void)ctx;
    (void)fault_addr;
    return false;
#endif
  }
#endif

 private:
  size_t FindOrWaitFreeChunk(size_t cur_idx) {
    for (size_t step = 1; step < num_chunks_; ++step) {
      const size_t cand = (cur_idx + step) % num_chunks_;
      if (chunks_[cand].state.load(std::memory_order_acquire) == 0) return cand;
    }
    if (cfg_.backpressure == BackpressureMode::kRingWindow) {
      return cur_idx;
    }
    // kLosslessStall: wait for background I/O thread to release a chunk
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(cfg_.stall_timeout_ms);
    std::unique_lock<std::mutex> lk(io_mu_);
    while (!stop_io_.load(std::memory_order_relaxed)) {
      for (size_t step = 1; step < num_chunks_; ++step) {
        const size_t cand = (cur_idx + step) % num_chunks_;
        if (chunks_[cand].state.load(std::memory_order_acquire) == 0) return cand;
      }
      if (io_done_cv_.wait_until(lk, deadline) == std::cv_status::timeout) {
        break;
      }
    }
    for (size_t step = 1; step < num_chunks_; ++step) {
      const size_t cand = (cur_idx + step) % num_chunks_;
      if (chunks_[cand].state.load(std::memory_order_acquire) == 0) return cand;
    }
    return cur_idx;
  }

  bool WriteRaw(const void* data, size_t bytes) {
    if (bytes == 0) return true;
#if defined(_WIN32)
    if (file_handle_ == INVALID_HANDLE_VALUE) return true;
    const uint8_t* ptr = static_cast<const uint8_t*>(data);
    size_t rem = bytes;
    while (rem > 0) {
      DWORD to_write = static_cast<DWORD>(rem > 0x40000000u ? 0x40000000u : rem);
      DWORD written = 0;
      if (!WriteFile(file_handle_, ptr, to_write, &written, nullptr) || written == 0) return false;
      ptr += written;
      rem -= written;
    }
    return true;
#else
    if (!out_stream_.is_open()) return true;
    out_stream_.write(static_cast<const char*>(data), static_cast<std::streamsize>(bytes));
    return static_cast<bool>(out_stream_);
#endif
  }

  void IoWorkerLoop() {
    while (true) {
      size_t idx = SIZE_MAX;
      {
        std::unique_lock<std::mutex> lk(io_mu_);
        io_cv_.wait_for(lk, std::chrono::milliseconds(200),
                        [this] { return !io_queue_.empty() || stop_io_.load(std::memory_order_acquire); });
        if (!io_queue_.empty()) {
          idx = io_queue_.front();
          io_queue_.pop_front();
          io_busy_ = true;
        } else if (stop_io_.load(std::memory_order_acquire)) {
          break;
        }
      }

      if (idx != SIZE_MAX) {
        GuardChunk& ch = chunks_[idx];
        const size_t start_off = ch.synced_bytes;
        const size_t rem = (ch.filled_bytes > start_off) ? (ch.filled_bytes - start_off) : 0;
        if (rem > 0) {
          ChunkHeader hdr{};
          hdr.magic = kChunkMagic;
          hdr.compression = kCompressionNone;
          hdr.raw_bytes = static_cast<uint32_t>(rem);
          hdr.stored_bytes = static_cast<uint32_t>(rem);
          hdr.seq_start = io_seq_cursor_;
          hdr.dropped_before = ch.dropped_before;
          if (WriteRaw(&hdr, sizeof(hdr)) && WriteRaw(ch.base + start_off, rem)) {
            io_seq_cursor_ += rem;
            chunks_flushed_.fetch_add(1, std::memory_order_relaxed);
            bytes_written_.fetch_add(sizeof(hdr) + rem, std::memory_order_relaxed);
          }
        }
        ch.filled_bytes = 0;
        ch.synced_bytes = 0;
        ch.state.store(0, std::memory_order_release);

        {
          std::lock_guard<std::mutex> lk(io_mu_);
          io_busy_ = false;
        }
        io_done_cv_.notify_all();
        continue;
      }

      // Crash/TerminateProcess-resilient periodic tail sync for the active chunk (kLosslessStall only).
      if (cfg_.backpressure == BackpressureMode::kLosslessStall &&
          initialized_.load(std::memory_order_acquire) &&
          binding_.write_ptr_slot != nullptr && num_chunks_ >= 2) {
        const size_t active_idx = active_chunk_idx_.load(std::memory_order_acquire);
        if (active_idx < num_chunks_) {
          GuardChunk& ch = chunks_[active_idx];
          if (ch.state.load(std::memory_order_acquire) == 1 && ch.base != nullptr) {
            const uintptr_t cur_ptr = *reinterpret_cast<const volatile uintptr_t*>(binding_.write_ptr_slot);
            const uintptr_t base = reinterpret_cast<uintptr_t>(ch.base);
            if (cur_ptr > base && cur_ptr <= base + ch.usable_bytes) {
              const size_t avail = static_cast<size_t>(cur_ptr - base);
              if (avail > ch.synced_bytes && ((avail - ch.synced_bytes) & 15u) == 0u) {
                const size_t delta = avail - ch.synced_bytes;
                ChunkHeader hdr{};
                hdr.magic = kChunkMagic;
                hdr.compression = kCompressionNone;
                hdr.raw_bytes = static_cast<uint32_t>(delta);
                hdr.stored_bytes = static_cast<uint32_t>(delta);
                hdr.seq_start = io_seq_cursor_;
                hdr.dropped_before = dropped_chunks_.load(std::memory_order_relaxed);
                if (WriteRaw(&hdr, sizeof(hdr)) && WriteRaw(ch.base + ch.synced_bytes, delta)) {
                  ch.synced_bytes = avail;
                  io_seq_cursor_ += delta;
                  chunks_flushed_.fetch_add(1, std::memory_order_relaxed);
                  bytes_written_.fetch_add(sizeof(hdr) + delta, std::memory_order_relaxed);
#if defined(_WIN32)
                  if (file_handle_ != INVALID_HANDLE_VALUE) FlushFileBuffers(file_handle_);
#else
                  if (out_stream_.is_open()) out_stream_.flush();
#endif
                }
              }
            }
          }
        }
      }
    }
  }

  JitRingConfig cfg_;
  JitCursorBinding binding_;
  uintptr_t local_write_ptr_ = 0;
  uintptr_t local_limit_ptr_ = 0;
  uint64_t local_active_mask_ = 0;

  std::unique_ptr<GuardChunk[]> chunks_;
  size_t num_chunks_ = 0;
  GuardChunk dummy_chunk_;
  std::atomic<size_t> active_chunk_idx_{0};
  uint64_t seq_cursor_ = 0;
  uint64_t io_seq_cursor_ = 0;

  std::atomic<bool> initialized_{false};
  std::atomic<bool> stop_io_{false};
  std::mutex io_mu_;
  std::condition_variable io_cv_;
  std::condition_variable io_done_cv_;
  std::deque<size_t> io_queue_;
  bool io_busy_ = false;
  std::thread io_thread_;

  std::atomic<uint64_t> chunks_flushed_{0};
  std::atomic<uint64_t> bytes_written_{0};
  std::atomic<uint64_t> dropped_chunks_{0};
  std::atomic<uint64_t> guard_faults_{0};
  std::atomic<uint64_t> explicit_flushes_{0};
  JitRingStats stats_{};

#if defined(_WIN32)
  HANDLE file_handle_ = INVALID_HANDLE_VALUE;
#else
  std::ofstream out_stream_;
#endif
};

inline void JitVehRegistry::EnsureHandlerInstalled() {
#if defined(_WIN32)
  std::lock_guard<std::mutex> lock(reg_mu_);
  if (!veh_handle_) {
    // First=1 ensures our exact guard-range check runs swiftly and passes all non-matching
    // faults immediately to subsequent handlers (e.g., V8 Wasm OOB Trap Handler).
    veh_handle_ = AddVectoredExceptionHandler(1, &JitVehRegistry::VehCallback);
  }
#endif
}

#if defined(_WIN32)
inline LONG CALLBACK JitVehRegistry::VehCallback(EXCEPTION_POINTERS* ep) {
  if (!ep || !ep->ExceptionRecord || !ep->ContextRecord) return EXCEPTION_CONTINUE_SEARCH;
  if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
  if (ep->ExceptionRecord->NumberParameters < 2) return EXCEPTION_CONTINUE_SEARCH;
  // ExceptionInformation[0]: 1 == write violation; ExceptionInformation[1]: faulting VA
  if (ep->ExceptionRecord->ExceptionInformation[0] != 1) return EXCEPTION_CONTINUE_SEARCH;
  const uintptr_t fault_addr = static_cast<uintptr_t>(ep->ExceptionRecord->ExceptionInformation[1]);
  JitRingBuffer* owner = Instance().LookupNoLock(fault_addr);
  if (!owner) return EXCEPTION_CONTINUE_SEARCH;
  if (owner->HandleGuardFault(ep->ContextRecord, fault_addr)) {
    return EXCEPTION_CONTINUE_EXECUTION;
  }
  return EXCEPTION_CONTINUE_SEARCH;
}
#endif

// ---- Cold Compile-Time Metadata Writer (jit-meta.v8jm) & Object Sidecar (jit-objects.v8jo) ----
class JitColdSidecarWriter {
 public:
  bool Open(const std::string& meta_path, const std::string& obj_path = "") {
    std::lock_guard<std::mutex> lk(mu_);
    meta_out_.open(meta_path, std::ios::binary | std::ios::trunc);
    if (!meta_out_) return false;
    if (!obj_path.empty()) {
      obj_out_.open(obj_path, std::ios::binary | std::ios::trunc);
    }
    return true;
  }

  void WriteMetaJsonLine(std::string_view json_line) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!meta_out_) return;
    meta_out_.write(json_line.data(), static_cast<std::streamsize>(json_line.size()));
    meta_out_.put('\n');
    meta_out_.flush();
  }

  // Deduplicates by (gc_epoch, tagged_ptr) so each HeapObject is snapshotted at most once per GC epoch.
  void WriteObjectSnapshotOnce(uint64_t gc_epoch, uint64_t ptr, std::string_view json_line) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!obj_out_) return;
    const uint64_t key = (gc_epoch << 44) ^ (ptr & 0xFFFFFFFFFFFull);
    if (seen_objs_.size() > 262144u) seen_objs_.clear();
    if (!seen_objs_.insert(key).second) return;
    obj_out_.write(json_line.data(), static_cast<std::streamsize>(json_line.size()));
    obj_out_.put('\n');
  }

  void Flush() {
    std::lock_guard<std::mutex> lk(mu_);
    if (meta_out_) meta_out_.flush();
    if (obj_out_) obj_out_.flush();
  }

  void Close() {
    std::lock_guard<std::mutex> lk(mu_);
    if (meta_out_.is_open()) { meta_out_.flush(); meta_out_.close(); }
    if (obj_out_.is_open()) { obj_out_.flush(); obj_out_.close(); }
    seen_objs_.clear();
  }

  uint32_t AllocSiteId() {
    return next_site_id_.fetch_add(1, std::memory_order_relaxed);
  }

  uint32_t AllocCodeId() {
    return next_code_id_.fetch_add(1, std::memory_order_relaxed);
  }

 private:
  std::mutex mu_;
  std::ofstream meta_out_;
  std::ofstream obj_out_;
  std::unordered_set<uint64_t> seen_objs_;
  std::atomic<uint32_t> next_site_id_{1};
  std::atomic<uint32_t> next_code_id_{1};
};

}  // namespace v8trace_jit

#endif  // V8_RUNTIME_V8TRACE_JIT_RING_H_
