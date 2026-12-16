#pragma once
#include "v8trace/core.h"

namespace v8trace {
// Offline semantic backward taint & VMP dataflow slicing engine (Professional).
// Works on finalized V8Trace capture directories (events/*.jsonl + events/jit-trace.v8jt)
// and raw Chrome trace JSON files, supporting Ignition Opcode, DrumBrake WASM,
// x64/Wasm JIT binary traces, JSCall/Native summaries, VMP dispatcher masking,
// and minimal env convergence.
Json analyze_backward_taint(const fs::path& source_path,
                            const Json& options = Json::object(),
                            const std::atomic_bool* stop = nullptr);

// Sound bit-level / byte-level / string-range / multi-source forward taint engine (Professional).
// Covers all 657 V8 151 Wasm opcodes, 212 Ignition bytecodes, and 569 x64/Maglev ops.
Json analyze_forward_taint(const fs::path& source_path,
                           const Json& options = Json::object(),
                           const std::atomic_bool* stop = nullptr);

// Forward ∩ Backward bidirectional intersection algorithm extractor (Professional).
// Strips both input-independent constants/VMP-dispatchers and output-independent dead code,
// outputting compact core algorithm steps, multi-source influence matrix, and JS/Python skeletons.
Json analyze_intersect_taint(const fs::path& source_path,
                             const Json& options = Json::object(),
                             const std::atomic_bool* stop = nullptr);
}
