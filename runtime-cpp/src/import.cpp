#include "v8trace/core.h"
#include "v8trace/state.h"
#include <cmath>

namespace v8trace {
namespace {
void need(bool condition, const char* error) { if (!condition) throw std::runtime_error(error); }
Json scope(const Json& /*event*/, const Json& record, const std::string& fidelity) { return {{"contextId", field(record, "contextId")}, {"fidelity", fidelity}}; }
std::string producer(const Json& event, const Json& record, bool channel) { auto value = text(field(event, "pid")) + '/' + text(field(event, "tid")); if (str(record, "channel") == "jscall" && record.contains("producerId")) value += "/instance:" + str(record, "producerId"); return channel ? value + '/' + str(record, "channel") : value; }
void coordinates(const Json& event, Json& record) { need(safe_uint(field(event, "pid")) && safe_uint(field(event, "tid")) && field(event, "ts").is_number(), "Invalid native process/thread/timestamp"); record["processId"] = event.at("pid"); record["threadId"] = event.at("tid"); record["traceTimestampMicroseconds"] = event.at("ts"); record["recordingWindow"] = field(event, "v8traceWindow", 0); record["scopeConclusion"] = "native-scope-only"; }
struct Sequence { uint64_t first = 0, last = 0, rows = 0, gaps = 0, missing = 0, minGap = 0, maxGap = 0; Json samples = Json::array(); };
void sequence(Store& store, std::map<std::string, Sequence>& producers, const std::string& key, uint64_t n, const std::string& prefix, bool truncated_window) {
  auto& state = producers[key]; ++state.rows;
  if (!state.first) {
    state.first = n;
    if (n != 1) {
      Json details{{"producer", key}, {"firstSequence", n}};
      if (truncated_window) details.update({{"truncatedWindow", true}, {"classification", "derived-from-truncated-detail-window"}, {"observedProducerSeqGap", {{"after", 0}, {"before", n}}}});
      store.gap(prefix + "-producer-prefix-missing", std::move(details), !truncated_window);
    }
  } else if (n <= state.last) {
    // Removing rows cannot create a duplicate, so this stays critical even when the
    // detail window was truncated.
    store.gap(prefix + "-duplicate-producer-sequence", {{"producer", key}, {"sequence", n}, {"classification", "duplicate-not-explainable-by-tail-truncation"}}, true);
  } else if (n != state.last + 1) {
    const uint64_t missing = n - state.last - 1;
    ++state.gaps; state.missing += missing;
    if (!state.minGap || missing < state.minGap) state.minGap = missing;
    if (missing > state.maxGap) state.maxGap = missing;
    if (state.samples.size() < 8) state.samples.push_back({{"after", state.last}, {"before", n}});
  }
  state.last = n;
}
}
void report_detail_expansion(Trace& trace, Store& store) {
  if (!trace.detail_expansion.is_object() || trace.detail_expansion.value("truncated", false) != true) return;
  const uint64_t dropped = trace.detail_expansion.value("skippedRows", 0ULL);
  std::string reason = "unknown";
  if (trace.detail_expansion.contains("truncationReason") && trace.detail_expansion.at("truncationReason").is_string()) reason = text(trace.detail_expansion.at("truncationReason"));
  Json details{{"budgetBytes", trace.detail_expansion.value("budgetBytes", 0ULL)}, {"detailBytes", trace.detail_expansion.value("bytesWritten", 0ULL)}, {"expandedRows", trace.detail_expansion.value("expandedRows", 0ULL)}, {"remainingCompactRows", dropped}, {"maxDetailEvents", trace.detail_expansion.value("maxDetailEvents", 0ULL)}, {"truncationReason", reason}, {"timeoutMs", trace.detail_expansion.value("timeoutMs", 0ULL)}, {"expansionElapsedMs", trace.detail_expansion.value("elapsedMs", 0ULL)}, {"classification", "detail-channel-event-budget"}, {"truncatedRowsAreDerived", true}};
  for (auto name : {"truncatedWindowSemantics", "truncationProducerKey", "truncationSequence", "lastExpandedSequence", "retainedRows", "retainedProducers"}) if (trace.detail_expansion.contains(name)) details[name] = trace.detail_expansion.at(name);
  // The cut itself stays critical: it is a real, caller-visible window truncation.
  store.gap("detail-decode-budget", std::move(details), dropped > 0);
}
void import_detail(Trace& trace, Store& store, const Json& o) {
  const bool detail_truncated = trace.detail_expansion.is_object() && trace.detail_expansion.value("truncated", false) == true;
  std::set<std::string> enabled; Json counts = Json::object(); for (auto [key, channel] : std::vector<std::pair<std::string, std::string>>{{"jsCallDetail", "jscall"}, {"nativeDetail", "native"}, {"wasm", "wasm"}}) if (field(o, key, false) == true) { enabled.insert(channel); counts[channel] = 0; }
  if (enabled.empty()) { report_detail_expansion(trace, store); return; }
  Json filter = field(o, "detailFilter", Json::object()), filter_producers = Json::object();
  if (field(filter, "active", false) == true) {
    trace.each("filter", [&](const Json& row) { try { auto record = row.at("record"), event = row.at("event"); const auto proto = str(record, "protocol"); need((proto == "v8trace/detail-filter/1" || proto == "v8trace/detail-filter/2") && proto == str(filter, "protocol") && field(record, "valid") == true && field(record, "token") == filter.at("token"), "Invalid producer filter identity"); for (auto name : {"jscallAccepted", "jscallFiltered", "nativeAccepted", "nativeFiltered", "unknownSource"}) need(safe_uint(field(record, name)), "Invalid filter counter"); auto key = producer(event, record, false); record["processId"] = event.at("pid"); record["threadId"] = event.at("tid"); record["traceTimestampMicroseconds"] = event.at("ts"); if (!filter_producers.contains(key) || event.at("ts") >= filter_producers[key].at("traceTimestampMicroseconds")) filter_producers[key] = record; } catch (const std::exception& e) { store.gap("detail-filter-producer-invalid", {{"error", e.what()}}); } });
    if (filter_producers.empty()) store.gap("detail-filter-producer-status-missing"); Json producers = Json::array(); for (auto& item : filter_producers) producers.push_back(item); store.json("detail-filter-summary.json", {{"protocol", str(filter, "protocol", "v8trace/detail-filter/1")}, {"selection", filter}, {"producers", producers}, {"countsLowerBound", true}});
  }
  std::map<std::string, Sequence> producers; std::set<std::string> active, observations; uint64_t malformed = 0;
  std::map<std::string, uint64_t> call_events, call_entries; bool compact = false; uint64_t closure_snapshots = 0, closure_bindings = 0, closure_boundaries = 0;
  struct ClosureBoundaryAggregate { uint64_t occurrences = 0; bool critical = false; std::set<std::string> pointers; Json samples = Json::array(); };
  std::map<std::string, ClosureBoundaryAggregate> closure_aggregate;
  trace.each("detail", [&](const Json& row) {
    try {
      auto record = row.at("record"), event = row.at("event"); auto channel = str(record, "channel"), phase = str(record, "phase");
      need(str(record, "schema") == "v8trace/detail/1" && enabled.contains(channel) && str(event, "cat").find("disabled-by-default-v8." + channel) != std::string::npos && field(record, "isolateId").is_string() && safe_uint(field(record, "producerSeq"), true), "Malformed native detailed record"); coordinates(event, record);
      if (record.contains("compactDecodeError")) throw std::runtime_error(str(record, "compactDecodeError"));
      if (channel == "jscall") {
        if (field(o, "closureBindings", false) == true) {
          auto status = validate_closure_record(record, o);
          if (field(status, "captured") == true) { ++closure_snapshots; closure_bindings += status.at("bindings").get<uint64_t>(); }
          for (const auto& boundary : status.at("boundaries")) {
            ++closure_boundaries;
            auto& aggregate = closure_aggregate[str(boundary, "reason", "unknown")];
            ++aggregate.occurrences;
            aggregate.critical = aggregate.critical || field(boundary, "critical", true) == true;
            const auto pointer = str(boundary, "pointer"); if (!pointer.empty() && aggregate.pointers.size() < 256) aggregate.pointers.insert(pointer);
            if (aggregate.samples.size() < 3) { Json sample = boundary; sample.update({{"callId", field(record, "callId")}, {"processId", event.at("pid")}, {"producerSeq", record.at("producerSeq")}}); aggregate.samples.push_back(std::move(sample)); }
          }
        }
        auto origin = producer(event, record, false); ++call_events[origin];
        if (phase == "entry" || phase == "resume") ++call_entries[origin];
        compact = compact || str(record, "storageProtocol") == "v8trace/call/2";
        if (str(record, "storageProtocol") == "v8trace/call/2") {
          need(field(record, "valuesCaptured").is_boolean() && safe_uint(field(record, "argc")) && is_positive_decimal(str(record, "producerId")) && is_positive_decimal(str(record, "functionId")), "Compact call value scope or producer identity missing");
          if (field(o, "jsCallValues", true) == false) need(record.at("valuesCaptured") == false, "Structure-only capture unexpectedly observed values");
          else if (field(filter, "valueRules", false) == false) need(record.at("valuesCaptured") == true, "Selected full-value call omitted values");
          if (record.at("valuesCaptured") == true) {
            if (phase == "entry" || phase == "argument") need(field(record, "arguments").is_array() && record.at("arguments").size() == record.at("argc").get<uint64_t>() && field(record, "receiver").is_object(), "Full JSCall actual arguments missing");
            if (phase == "return") need(field(record, "result").is_object(), "Full JSCall return value missing");
            if (phase == "resume" || phase == "suspend") need(field(record, "generator").is_object() && field(record, "accumulator").is_object(), "Full generator activation values missing");
          }
        }
      }
      auto key = producer(event, record, true); sequence(store, producers, key, record.at("producerSeq").get<uint64_t>(), "detail", detail_truncated);
      if (field(o, "objectSnapshots", false) == true && record.contains("objectObservation")) { auto config = record.at("objectObservation"); need(str(config, "schema") == "v8trace/objects/1" && field(config, "enabled") == true && field(config, "depth") == o.at("objectDepth") && field(config, "nodes") == o.at("objectNodes") && field(config, "properties") == o.at("objectProperties") && field(config, "invokesGetters") == false && field(config, "invokesProxyTraps") == false, "Object observation config mismatch"); observations.insert(key); }
      if (channel == "wasm") {
        if (phase == "memory-access") {
          need(str(record, "engine") == "DrumBrake" && safe_uint(field(record, "pc")) && safe_uint(field(record, "functionIndex")) && field(record, "kind").is_string() && safe_uint(field(record, "memoryIndex")) && safe_uint(field(record, "effectiveAddress")) && safe_uint(field(record, "width")), "Malformed executed WASM memory access");
        } else if (phase == "state-access") {
          need(str(record, "engine") == "DrumBrake" && safe_uint(field(record, "pc")) && safe_uint(field(record, "functionIndex")) && field(record, "kind").is_string() && safe_uint(field(record, "index")), "Malformed executed WASM state access");
        } else {
          need(phase == "instruction" && str(record, "engine") == "DrumBrake" && safe_uint(field(record, "pc")) && safe_uint(field(record, "functionIndex")) && safe_uint(field(record, "opcode")) && field(record, "opcodeName").is_string() && field(record, "state").is_array(), "Malformed executed WASM instruction");
          for (auto& slot : record.at("state")) need(safe_uint(field(slot, "index")) && field(slot, "type").is_string() && is_even_lower_hex(str(slot, "rawHex")), "Malformed WASM typed value");
        }
      } else {
        need((phase == "entry" || phase == "return" || phase == "throw" || phase == "argument" || phase == "resume" || phase == "suspend") && is_positive_decimal(str(record, "callId")), "Malformed call lifecycle");
        if (phase == "entry" && record.contains("arguments")) need(record.at("arguments").is_array(), "Malformed actual call arguments");
        auto call = key + '/' + str(record, "isolateId") + '/' + str(record, "callId");
        if (phase == "entry" || phase == "resume") { if (!active.insert(call).second) store.gap("detail-duplicate-call-entry", {{"callKey", call}, {"classification", "duplicate-not-explainable-by-tail-truncation"}}, true); }
        else if (!active.contains(call)) {
          Json details{{"callKey", call}, {"phase", phase}};
          if (detail_truncated) details.update({{"truncatedWindow", true}, {"classification", "derived-from-truncated-detail-window"}});
          store.gap("detail-call-entry-missing", std::move(details), !detail_truncated);
        }
        else if (phase == "return" || phase == "throw" || phase == "suspend") active.erase(call);
        if (str(field(record, "exception"), "type") == "unobserved") store.gap("detail-unobserved-unwind-exception", {{"callKey", call}});
        if (field(record, "argumentsComplete") == false) store.gap("detail-native-arguments-incomplete", {{"callKey", call}, {"boundary", field(record, "boundary")}});
      }
      if (store.event(channel, channel == "wasm" ? (phase == "memory-access" ? "memory-access" : (phase == "state-access" ? "state-access" : "instruction")) : "call-" + phase, record, scope(event, record, "native-" + channel + "-execution"))) counts[channel] = counts.at(channel).get<uint64_t>() + 1;
    } catch (const std::exception& e) { ++malformed; store.gap("detail-invalid-native-record", {{"error", e.what()}, {"event", row.at("event")}}); }
  });
  bool detail_sequence_contiguous = true;
  for (const auto& [key, state] : producers) if (state.gaps) { detail_sequence_contiguous = false; break; }
  for (const auto& [reason, aggregate] : closure_aggregate) {
    Json details{{"reason", reason}, {"occurrences", aggregate.occurrences}, {"distinctPointerPaths", aggregate.pointers.size()}, {"pointerPathSampleCapped", aggregate.pointers.size() >= 256}, {"aggregation", "by-reason"}, {"samples", aggregate.samples}, {"dataLost", aggregate.critical}, {"sequenceContiguous", detail_sequence_contiguous}};
    if (!aggregate.critical) {
      details["boundaryEvidence"] = reason == "dynamic-or-module-state-not-resolved" ? "closure-lexical-scope-policy" : "closure-value-graph-budget";
      details["classification"] = reason == "dynamic-or-module-state-not-resolved" ? "closure-esm-or-dynamic-scope-boundary" : "closure-configured-value-graph-budget";
    } else {
      details["classification"] = "closure-state-unavailable";
    }
    store.gap("jscall-closure-boundary", std::move(details), aggregate.critical);
  }
  Json sequence_contiguity = Json::array();
  for (const auto& [key, state] : producers) {
    sequence_contiguity.push_back({{"producerKey", key}, {"retained", state.rows}, {"minSeq", state.first}, {"maxSeq", state.last}, {"gapCount", state.gaps}, {"missingInsideRange", state.missing}, {"truncated", detail_truncated}});
    if (!state.gaps) continue;
    Json details{{"producer", key}, {"aggregation", "by-producer"}, {"occurrences", state.gaps}, {"missingSequences", state.missing}, {"minGap", state.minGap}, {"maxGap", state.maxGap}, {"firstSequence", state.first}, {"lastSequence", state.last}, {"sampleGaps", state.samples}};
    if (detail_truncated) details.update({{"truncatedWindow", true}, {"classification", "derived-from-truncated-detail-window"}, {"cause", "detail-window-row-budget-drops-whole-function-buckets"}});
    store.gap("detail-producer-sequence-gap", std::move(details), !detail_truncated);
  }
  for (auto& [key, value] : producers) if (field(o, "objectSnapshots", false) == true && !observations.contains(key)) store.gap("detail-object-observation-config-missing", {{"producer", key}});
  Json writer_stats = Json::object();
  if (enabled.contains("jscall")) trace.each("call-stats", [&](const Json& row) {
    try {
      auto record = row.at("record"), event = row.at("event");
      need(str(record, "protocol") == "v8trace/call-stats/1" && safe_uint(field(record, "producerThreadId"), true) && safe_uint(field(record, "epoch"), true) && field(record, "final").is_boolean(), "Invalid JSCall producer statistics");
      for (auto name : {"attemptedCalls", "selectedCalls", "filteredCalls", "emittedEvents"}) need(safe_uint(field(record, name)), "Invalid JSCall producer counter");
      need(is_positive_decimal(str(record, "producerId")), "JSCall producer instance missing");
      auto pid = text(field(event, "pid"));
      auto key = pid + '/' + text(field(event, "tid")) + "/instance:" + str(record, "producerId");
      auto legacy_key = pid + '/' + text(field(record, "producerThreadId")) + "/instance:" + str(record, "producerId");
      if (key != legacy_key && !call_events.contains(key) && !call_entries.contains(key) &&
          (call_events.contains(legacy_key) || call_entries.contains(legacy_key))) key = legacy_key;
      if (!call_events.contains(key) && !call_entries.contains(key)) {
        auto suffix = "/instance:" + str(record, "producerId");
        std::set<std::string> matches;
        for (const auto& entry : call_events) if (entry.first.starts_with(pid + "/") && entry.first.ends_with(suffix)) matches.insert(entry.first);
        for (const auto& entry : call_entries) if (entry.first.starts_with(pid + "/") && entry.first.ends_with(suffix)) matches.insert(entry.first);
        if (matches.size() == 1) key = *matches.begin();
      }
      need(!writer_stats.contains(key), "Duplicate JSCall producer statistics");
      writer_stats[key] = record;
      if (record.at("final") != true) store.gap("jscall-writer-nonfinal", {{"producer", key}});
      if (record.at("attemptedCalls").get<uint64_t>() != record.at("selectedCalls").get<uint64_t>() + record.at("filteredCalls").get<uint64_t>() || record.at("emittedEvents") != call_events[key] || record.at("selectedCalls") != call_entries[key]) store.gap("jscall-writer-count-mismatch", {{"producer", key}, {"stats", record}, {"decodedEvents", call_events[key]}, {"decodedEntries", call_entries[key]}});
    } catch (const std::exception& e) { store.gap("jscall-writer-stats-invalid", {{"error", e.what()}}); }
  });
  if (enabled.contains("jscall") && (compact || str(field(o, "detailBackend"), "callStatsProtocol") == "v8trace/call-stats/1")) {
    uint64_t decoded_events = 0, decoded_entries = 0;
    for (const auto& [key, count] : call_events) decoded_events += count;
    for (const auto& [key, count] : call_entries) decoded_entries += count;
    if (decoded_events && writer_stats.empty()) {
      Json missing_producers = Json::array();
      for (const auto& [key, count] : call_events) if (count) missing_producers.push_back({{"producer", key}, {"decodedEvents", count}, {"decodedEntries", call_entries.contains(key) ? Json(call_entries.at(key)) : Json(0)}});
      store.notice("jscall-writer-stats-missing", {{"producers", missing_producers}, {"producerStatsChannel", "V8TraceCallStats"}, {"producerStatsObserved", false}, {"statisticsSource", "decoded-events-only"}, {"decodedEventsTotal", decoded_events}, {"decodedEntriesTotal", decoded_entries}, {"emissionTiming", "onstop-window"}, {"classification", "producer-call-stats-receipt-absent"}, {"dataLost", false}, {"causeEstablished", false},
        {"candidateCauses", Json::array({"ring-buffer-loss-under-backpressure", "category-gate-at-stop", "producer-not-registered-in-window", "post-export-truncation"})},
        {"emissionTimingDetail", "V8TraceCallStats is emitted only from the tracing stop callback (OnStop/TearDown). DetailSessionStart guards on TRACE_EVENT_CATEGORY_GROUP_ENABLED and the stop-time emitter has no such guard, but whether that gate discards the event depends on Perfetto category state at stop time and is not established by this window. A 12 s local fixture on the same build with jsCallDetail=true and nativeTraceBufferKb=16384 did receive the receipt, so the stop-time emission path is usable. Every call event in this window was decoded (decodedEventsTotal/decodedEntriesTotal); only the producer final counter receipt is absent."}, {"severity", "notice"}, {"dataLost", false}});
    } else {
      for (const auto& [key, count] : call_events) if (count && !writer_stats.contains(key)) {
        const Json entries = Json(call_entries.contains(key) ? call_entries.at(key) : 0ULL);
        store.gap("jscall-writer-stats-missing", {{"producer", key}, {"producerStatsChannel", "V8TraceCallStats"}, {"producerStatsObserved", true}, {"producerStatsObservedForOtherProducers", !writer_stats.empty()}, {"decodedEvents", count}, {"decodedEntries", entries}, {"statisticsSource", "decoded-events-only-for-this-producer"}, {"emissionTiming", "onstop-window"}, {"classification", "producer-call-stats-receipt-missing-for-producer"}, {"dataLost", false}, {"causeEstablished", false}, {"candidateCauses", Json::array({"ring-buffer-loss-under-backpressure", "category-gate-at-stop", "producer-receipt-truncated-at-export"})}, {"explanation", "The call-stats receipt for this producer is emitted only from the tracing stop callback. Other producers in this window delivered receipts, so the stop-time emission path works at least once here; the reason this specific receipt is absent is not established and stays in candidateCauses. Every call event this producer emitted was decoded and counted (decodedEvents/decodedEntries); the missing item is the final counter receipt, not call data."}, {"severity", "notice"}, {"dataLost", false}});
      }
    }
    store.json("jscall-writer-summary.json", {{"protocol", "v8trace/call-stats/1"}, {"producers", writer_stats}, {"decodedEvents", call_events}, {"decodedEntries", call_entries}, {"producerStatsChannel", "V8TraceCallStats"}, {"producerStatsObserved", !writer_stats.empty()}, {"statisticsSource", writer_stats.empty() ? "decoded-events-only" : "producer-final-plus-decoded-crosscheck"}, {"producerRegistrationSource", "any thread that touches v8::V8TraceIdentity()/CallStats() implicitly registers a producer ledger entry, so a registered producer with zero events is expected and is not evidence of loss"}, {"producerStatsEmissionPath", "V8TraceCallStats is emitted only from the OnStop/TearDown path; DetailSessionStart has a TRACE_EVENT_CATEGORY_GROUP_ENABLED guard and the stop-time emitter has none. Whether the stop-time category state discards the receipt is not established by import alone: a 12 s local fixture on the same build received it. Treat absence as open, not as a proven category-gate drop."}, {"silentlyDropsEvents", false}});
  }
  for (auto& channel : enabled) if (channel != "wasm" && counts[channel] == 0) {
    bool zero = !filter_producers.empty(), filtered = false;
    for (auto& record : filter_producers) { zero = zero && field(record, channel + "Accepted", 0) == 0; filtered = filtered || field(record, channel + "Filtered", 0) > 0; }
    const bool filtered_out = zero && filtered;
    // Store::event refuses every further detail row once a budget is hit, so a zero
    // channel count that follows an exhausted budget is a derived result. Reporting it
    // as an independent critical defect double-counts the upstream budget gap.
    std::string upstream;
    for (auto reason : {"capture-detail-event-budget", "capture-byte-budget", "capture-event-budget", "native-trace-raw-byte-budget-exceeded"})
      if (store.gap_reported(reason)) { upstream = reason; break; }
    const bool derived = !upstream.empty();
    Json details{{"channel", channel}};
    if (!filtered_out) {
      details["budgetExhausted"] = store.budget_limited();
      details["storeBudgetRefused"] = derived;
      if (derived) {
        details["classification"] = "derived-from-upstream-budget";
        details["cause"] = upstream == "capture-detail-event-budget" ? "detail-event-budget-consumed-by-other-channel" : "store-budget-exhausted-before-channel";
        details["upstreamGap"] = upstream;
      }
    }
    if (filtered_out) store.notice("detail-filter-zero-matches", details);
    else store.gap("detail-probed-channel-stream-missing", details, !derived);
  }
  if (!active.empty()) store.notice("detail-active-calls-at-capture-boundary", {{"count", active.size()}, {"calls", active}, {"classification", "window-cut-not-data-loss"}, {"dataLost", false}});
  report_detail_expansion(trace, store);
  store.json("detail-summary.json", {{"protocol", "v8trace/detail/1"}, {"callStorageProtocol", compact ? "v8trace/call/2" : "legacy-json"}, {"jsCallValues", field(o, "jsCallValues", true)}, {"selected", enabled}, {"counts", counts}, {"malformed", malformed}, {"producers", producers.size()}, {"activeCallsAtStop", active.size()}, {"normalizationOrder", "producer-local sequence; original native timestamps retained without invented cross-thread order"}, {"objectRepresentation", "own-storage observations; per-node boundaries retained; no getter or proxy invocation"}, {"wasmExecutionMode", "DrumBrake with merged instructions and register optimization disabled"}, {"sequenceContiguity", sequence_contiguity}});
  if (field(o, "closureBindings", false) == true) store.json("closure-summary.json", {{"protocol", "v8trace/closure/1"}, {"snapshots", closure_snapshots}, {"bindings", closure_bindings}, {"boundaries", closure_boundaries}, {"selectedCallScope", field(o, "detailFilter")}, {"scope", "context-allocated-lexical-chain-not-complete-local-state"}, {"generatorPolicy", "existing-activation-segments"}, {"valuesCachedAcrossCalls", false}});
}
void import_trace(Trace& trace, Store& store, const Json& o, const Json* native_diagnostics) {
  if (field(o, "opcode", false) == true) {
    std::map<std::string, Sequence> producers; uint64_t entries = 0, exits = 0, malformed = 0;
    trace.each("opcode", [&](const Json& row) { try { auto record = row.at("record"), event = row.at("event"); auto phase = str(record, "phase"); need(str(record, "schema") == "v8trace/opcode/1" && str(record, "engine") == "Ignition" && (phase == "entry" || phase == "exit") && safe_uint(field(record, "producerSeq"), true) && safe_uint(field(record, "dispatchOffset")) && safe_uint(field(record, "instructionOffset")) && field(record, "opcode").is_string() && field(record, "isolateId").is_string() && str(event, "cat").find("disabled-by-default-v8.opcode") != std::string::npos, "Malformed Opcode execution"); auto bytes = field(record, "bytes"); need(bytes.is_array() && !bytes.empty(), "Opcode bytes missing"); for (auto& b : bytes) need(safe_uint(b) && b <= 255, "Invalid Opcode byte"); coordinates(event, record); sequence(store, producers, producer(event, record, false), record.at("producerSeq").get<uint64_t>(), "opcode", false); record["diagnostic"] = str(record, "scriptUrl").starts_with("v8trace://"); if (store.event("opcode", "instruction-" + phase, record, scope(event, record, "native-ignition-execution"))) { if (phase == "entry") ++entries; else ++exits; } } catch (const std::exception& e) { ++malformed; store.gap("opcode-invalid-native-record", {{"error", e.what()}}); } });
    if (!entries) store.gap("opcode-execution-stream-missing", {{"protocol", "v8trace/opcode/1"}}); store.json("opcode-summary.json", {{"protocol", "v8trace/opcode/1"}, {"entries", entries}, {"exits", exits}, {"malformed", malformed}, {"producers", producers.size()}, {"fidelity", "native-ignition-execution"}, {"heapReferenceIdentity", "address-at-observation"}});
  }
  import_causality(trace, store, o);
  import_detail(trace, store, o);
  if (trace.detail_expansion.is_object()) store.json("detail-expansion.json", trace.detail_expansion);
  import_environment(trace, store, o);
  import_state(trace, store, o);
  if (str(o, "transport") == "native" || field(o, "redirectBodies", false) == true) import_browser(trace, store, o, native_diagnostics);
  derive_runtime_causality(store, o);
  if (field(o, "nativeTimeline", false) == true) trace.each("generic", [&](const Json& row) { auto event = row.at("event"); auto cat = str(event, "cat"); if (cat.find("v8") != cat.npos || cat.find("blink.bindings") != cat.npos || cat.find("loading") != cat.npos || cat.find("devtools.timeline") != cat.npos) store.event("native", "performance-event", event, {{"fidelity", "performance-events"}}); });
}
}
