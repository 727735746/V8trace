#pragma once
#include "v8trace/core.h"
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

namespace v8trace {

struct JitSiteMeta {
  uint32_t site_id = 0;
  uint32_t code_id = 0;
  uint32_t rel_pc = 0;
  uint64_t abs_pc = 0;
  uint8_t tier = 0;
  std::string tier_name;
  std::string opcode;
  std::string disasm;
  std::string script_id;
  std::string script_url;
  std::string function_name;
  int64_t function_start = -1;
  int64_t source_position = -1;
  uint32_t wasm_fn_index = 0;
  uint32_t wasm_pc = 0;
  std::string wasm_module_id;
  uint8_t record_kind = 1;
  uint8_t dst_reg = 0xFF;
  uint8_t dst_width = 8;
  std::vector<uint8_t> src_regs;
  std::vector<uint8_t> src_xmms;
  uint8_t mem_base_reg = 0xFF;
  uint8_t mem_index_reg = 0xFF;
  uint8_t mem_width = 0;
  bool mem_is_store = false;
  std::string value_rep;  // int32, uint32, int64, float32, float64, simd128, tagged, smi
  std::vector<uint8_t> machine_bytes;
};

struct JitCodeUnitMeta {
  uint32_t code_id = 0;
  uint8_t tier = 0;
  std::string tier_name;
  std::string script_id;
  std::string script_url;
  std::string function_name;
  int64_t function_start = -1;
  uint32_t wasm_fn_index = 0;
  std::string wasm_module_id;
  uint64_t code_start = 0;
  uint32_t code_size = 0;
  uint64_t cage_base = 0;
};

struct JitObjectSnap {
  uint64_t gc_epoch = 0;
  uint64_t ptr = 0;
  std::string type;
  std::string preview;
  std::string object_id;
  std::string backing_store;
  uint64_t byte_offset = 0;
  uint64_t byte_length = 0;
  uint32_t element_size = 1;
};

struct JitMetaCatalog {
  std::vector<JitSiteMeta> sites_by_id;  // direct O(1) lookup by site_id
  std::vector<JitCodeUnitMeta> codes;
  std::unordered_map<uint64_t, JitObjectSnap> objects;  // keyed by (gc_epoch<<44)^(ptr&0xFFFFFFFFFFF)
  uint64_t cage_base = 0;

  const JitSiteMeta* find_site(uint32_t site_id) const {
    if (site_id < sites_by_id.size() && sites_by_id[site_id].site_id == site_id) {
      return &sites_by_id[site_id];
    }
    return nullptr;
  }

  const JitObjectSnap* find_object(uint64_t gc_epoch, uint64_t ptr) const {
    const uint64_t k = (gc_epoch << 44) ^ (ptr & 0xFFFFFFFFFFFull);
    auto it = objects.find(k);
    if (it != objects.end()) return &it->second;
    const uint64_t k0 = (ptr & 0xFFFFFFFFFFFull);
    auto it0 = objects.find(k0);
    return it0 == objects.end() ? nullptr : &it0->second;
  }
};

struct JitStreamSummary {
  uint32_t version = 0;
  uint32_t flags = 0;
  uint32_t pid = 0;
  uint32_t tid = 0;
  uint64_t cage_base = 0;
  uint64_t total_chunks = 0;
  uint64_t total_records = 0;
  uint64_t scalar_records = 0;
  uint64_t mem_records = 0;
  uint64_t simd_records = 0;
  uint64_t keyframe_records = 0;
  uint64_t modeswitch_records = 0;
  uint64_t raw_payload_bytes = 0;
  uint64_t stored_file_bytes = 0;
  uint64_t dropped_chunks = 0;
  bool zstd_compressed = false;
};

// Load jit-meta.v8jm and optional jit-objects.v8jo into O(1) catalog.
JitMetaCatalog load_jit_meta(const fs::path& meta_path, const fs::path& obj_path = {});

// Read-only memory-mapped streaming reader for jit-trace.v8jt (supports raw & Zstd chunks).
class JitTraceReader {
 public:
  JitTraceReader() = default;
  ~JitTraceReader();

  JitTraceReader(const JitTraceReader&) = delete;
  JitTraceReader& operator=(const JitTraceReader&) = delete;

  bool open(const fs::path& trace_path);
  void close();
  bool is_open() const { return mapped_ != nullptr; }

  const JitStreamSummary& header_info() const { return summary_; }

  // Streams every decoded record in order. Return false from cb to stop early.
  // rec_ptr points to RecScalar16 / RecMem32 / RecSimd32 / RecKeyFrame / RecModeSwitch.
  JitStreamSummary for_each_record(
      const std::function<bool(uint64_t seq, uint8_t kind, const void* rec_ptr)>& cb) const;

 private:
  const uint8_t* mapped_ = nullptr;
  size_t mapped_size_ = 0;
  JitStreamSummary summary_{};
#if defined(_WIN32)
  void* file_handle_ = nullptr;
  void* mapping_handle_ = nullptr;
#else
  std::vector<uint8_t> fallback_buf_;
#endif
};

// Compress raw jit-trace.v8jt into Zstd-framed jit-trace.v8jt (or separate output).
Json compact_jit_trace(const fs::path& input_v8jt, const fs::path& output_v8jt, int zstd_level = 1);

// Resolve a directory or .v8jt file, reconstruct shadow GPR/XMM state, and format
// per-instruction disassembly + concrete values.
Json dump_jit_trace(const fs::path& source_path, const Json& options = Json::object(),
                    const std::atomic_bool* stop = nullptr);

// Canonical x64 register name helper (0=rax..15=r15).
const char* x64_gpr_name(uint8_t reg_id, uint8_t width = 8);
const char* jit_tier_name(uint8_t tier);

}  // namespace v8trace
