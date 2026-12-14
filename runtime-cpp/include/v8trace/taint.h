#pragma once
#include "v8trace/core.h"

namespace v8trace {
// Offline semantic backward taint & VMP dataflow slicing engine (Professional).
// Works on both finalized V8Trace capture directories (events/*.jsonl) and raw
// Chrome trace JSON files, supporting Ignition Opcode, DrumBrake WASM,
// JSCall/Native summaries, VMP dispatcher masking, and minimal env convergence.
Json analyze_backward_taint(const fs::path& source_path,
                            const Json& options = Json::object(),
                            const std::atomic_bool* stop = nullptr);
}
