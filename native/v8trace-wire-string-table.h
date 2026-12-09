#ifndef V8TRACE_WIRE_STRING_TABLE_H_
#define V8TRACE_WIRE_STRING_TABLE_H_

#include <string>
#include <string_view>
#include <utility>
#include "v8trace-sha256.h"
#include "v8trace-script-intern-cache.h"
#include "perfetto/tracing/event_context.h"
#include "perfetto/tracing/internal/track_event_interned_fields.h"
#include "perfetto/tracing/track_event_interned_data_index.h"
#include "protos/perfetto/trace/interned_data/interned_data.pbzero.h"
#include "protos/perfetto/trace/profiling/profile_common.pbzero.h"

namespace v8trace_wire {

struct StringInternedData
    : perfetto::TrackEventInternedDataIndex<StringInternedData,
          perfetto::protos::pbzero::InternedData::kDebugAnnotationStringValuesFieldNumber,
          std::pair<std::string, std::size_t>, v8trace_script_intern::CacheTraits> {
  static void Add(perfetto::protos::pbzero::InternedData* data, std::size_t iid,
                  const std::pair<std::string, std::size_t>&, std::string_view source) {
    auto* value = data->add_debug_annotation_string_values();
    value->set_iid(iid);
    value->set_str(reinterpret_cast<const uint8_t*>(source.data()), source.size());
  }
};

inline void StringAnnotation(perfetto::EventContext& context, const char* name,
                             std::string_view value) {
  std::string key;
  if (value.size() <= 4096) {
    key.reserve(value.size() + 1);
    key.push_back('v');
    key.append(value.data(), value.size());
  } else {
    v8trace_sha256::Hash hash;
    for (unsigned char byte : value) hash.Add(byte);
    key = hash.Finish();
  }
  const auto iid = StringInternedData::Get(
      &context, std::make_pair(std::move(key), value.size()), value);
  const auto name_iid = perfetto::internal::InternedDebugAnnotationName::Get(&context, name);
  auto* annotation = context.event()->add_debug_annotations();
  annotation->set_name_iid(name_iid);
  annotation->set_string_value_iid(iid);
}

}
#endif
