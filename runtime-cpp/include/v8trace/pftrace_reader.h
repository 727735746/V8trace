#pragma once
#include "v8trace/core.h"

namespace v8trace {
// Pure C++20 streaming Perfetto .pftrace protobuf wire decoder that converts
// Chrome TrackEvent + TrackDescriptor + InternedData + TraceStats directly
// into Chrome Trace JSON without launching external trace_processor_shell.exe.
Json convert_pftrace_native(const fs::path& input, const fs::path& output,
                            uint64_t maximum_bytes,
                            const std::atomic_bool* stop = nullptr,
                            const Sink& progress = {});
}
