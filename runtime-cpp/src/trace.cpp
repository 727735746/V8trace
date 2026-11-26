#include "v8trace/core.h"
#include <algorithm>
#include <array>
#include <cmath>
#include <queue>
#include <regex>

namespace v8trace {
namespace {
Json decoded(Json event, uint64_t index) {
  Json record;
  try { auto args = field(event, "args", Json::object()); auto raw = field(args, "record"); record = raw.is_string() ? parse(text(raw)) : raw; } catch (...) {}
  auto name = str(event, "name");
  if (name == "V8TraceFunction" || name == "V8TraceCall" || name == "V8TraceCallStats") record = field(event, "args", Json::object());
  if (name == "V8TraceCausalEvent") {
    record = field(event, "args", Json::object());
    for (auto key : {"epoch", "sequence", "taskId", "operationId", "resourceId", "relatedTaskId", "tid"}) {
      auto value = field(record, key);
      if (value.is_number_unsigned() || (value.is_number_integer() && value.get<int64_t>() >= 0))
        record[key] = std::to_string(value.get<uint64_t>());
    }
  }

  if (name == "V8TraceBrowser") {
    const auto args = field(event, "args", Json::object());
    const bool declared = record.is_object() && record.contains("nativeSourceProtocol");
    if (declared || args.contains("v8traceSourceJson")) {
      if (!declared || str(record, "nativeSourceProtocol") != "v8trace/native-script-interning/1" ||
          str(record, "channel") != "script" || record.contains("source") ||
          !field(args, "v8traceSourceJson").is_string() ||
          !safe_uint(field(record, "nativeSourceJsonBytes")))
        throw std::runtime_error("Invalid native script interning envelope");
      const auto literal = str(args, "v8traceSourceJson");
      if (record.at("nativeSourceJsonBytes").get<uint64_t>() != literal.size() ||
          str(record, "nativeSourceJsonSha256") != sha256(literal))
        throw std::runtime_error("Native script interned source byte/hash mismatch");
      auto source = parse(literal);
      if (!source.is_string()) throw std::runtime_error("Native interned source is not a JSON string");
      record["source"] = std::move(source);
    }
  }
  std::string producer = text(field(event, "pid")) + '/' + text(field(event, "tid"));
  if ((name == "V8TraceDetail" && str(record, "channel") == "jscall") || name == "V8TraceFunction" || name == "V8TraceCall") if (record.contains("producerId")) producer += "/instance:" + str(record, "producerId");
  if (name == "V8TraceDetail") producer += '/' + str(record, "channel");
  if (name == "V8TraceFunction" || name == "V8TraceCall") producer += '/' + str(record, "isolateId") + '/' + str(record, "functionId");
  if (name == "V8TraceBrowser") producer += '/' + str(record, "producer") + '/' + str(record, "channel");
  if (name == "V8TraceEnv") producer += "/env/" + str(record, "producerId") + '/' + text(field(record, "epoch"));
  if (name == "V8TraceState" || name == "V8TraceAux") producer += "/state/" + str(record, "producerId") + '/' + str(record, "epoch");
  Json sequence = field(record, "producerSeq", 0); uint64_t seq = 0;
  try { if (sequence.is_string()) seq = decimal(text(sequence)); else if (safe_uint(sequence)) seq = sequence.get<uint64_t>(); } catch (...) {}
  if (name == "V8TraceCausalEvent") {
    producer = text(field(event, "pid")) + "/causal/" + str(record, "producerId") + '/' + str(record, "epoch");
    try { seq = decimal(str(record, "sequence")); } catch (...) {}
  }
  return {{"event", std::move(event)}, {"record", std::move(record)}, {"index", index}, {"producer", producer}, {"sequence", seq}};
}
bool compare(const Json& a, const Json& b, std::string_view group) {
  auto aw = field(a.at("event"), "v8traceWindow", 0), bw = field(b.at("event"), "v8traceWindow", 0);
  if (aw != bw) return aw < bw;
  if (group == "browser") {
    auto at = field(a.at("event"), "ts", 0.0), bt = field(b.at("event"), "ts", 0.0);
    if (at != bt) return at < bt;
    // Cross-producer ties keep arrival order; inventing a process order implies causality.
    return a.at("index") < b.at("index");
  }
  if (a.at("producer") != b.at("producer")) return a.at("producer") < b.at("producer");
  if (a.at("sequence") != b.at("sequence")) return a.at("sequence") < b.at("sequence");
  return a.at("index") < b.at("index");
}
Json sort_projection(const Json& row) {
  const auto& event = row.at("event");
  return {{"event", {{"v8traceWindow", field(event, "v8traceWindow", 0)}, {"ts", field(event, "ts", 0.0)}}},
          {"producer", row.at("producer")}, {"sequence", row.at("sequence")}, {"index", row.at("index")}};
}
void sort_file(const fs::path& directory, const std::string& group) {
  auto source = directory / (group + ".jsonl"); if (!fs::exists(source)) return;
  // Run generation writes one 64 MiB block per input segment and the merge pass
  // writes a second full copy before deleting the runs. Require about 2x the
  // spool plus one block of headroom on the destination volume so a nearly full
  // disk fails with a dedicated gap instead of an ENOSPC mid-merge.
  {
    const uint64_t input_bytes = fs::file_size(source);
    const Json disk = platform_disk_free(directory);
    if (field(disk, "supported", false) == true) {
      const uint64_t available = field(disk, "availBytes", 0ULL).get<uint64_t>();
      const uint64_t required = input_bytes * 2 + 64ULL * 1024 * 1024;
      if (available < required) throw SortDiskSpaceShortage(group, input_bytes, required, available);
    }
  }
  struct Row { std::string line; Json key; };
  std::vector<fs::path> runs; std::vector<Row> batch; uint64_t bytes = 0;
  constexpr uint64_t run_bytes = 64ULL * 1024 * 1024;
  auto save = [&] {
    if (batch.empty()) return;
    std::stable_sort(batch.begin(), batch.end(), [&](const Row& a, const Row& b) { return compare(a.key, b.key, group); });
    auto name = directory / (group + "-run-" + std::to_string(runs.size()));
    std::ofstream out(name, std::ios::binary); if (!out) throw std::runtime_error("Sort run open failed");
    // Spool lines are already one compact JSON object each: pass the original
    // bytes through and keep only the sort projection in memory. Re-serializing
    // every row here cost 2.8 GB of churn on a 1.1 GB jscall detail stream.
    for (const auto& row : batch) { out << row.line; out.put('\n'); }
    out.flush(); if (!out) throw std::runtime_error("Sort run write failed");
    runs.push_back(name); batch.clear(); bytes = 0;
  };
  {
    std::ifstream input(source, std::ios::binary); if (!input) throw std::runtime_error("Sort source open failed");
    std::string line;
    while (std::getline(input, line)) {
      if (trim(line).empty()) continue;
      auto key = sort_projection(parse(line));
      bytes += line.size() + 1; batch.push_back({std::move(line), std::move(key)});
      if (bytes >= run_bytes) save();
    }
    if (input.bad()) throw std::runtime_error("Sort source read failed");
  }
  save();
  if (runs.empty()) return;
  unsigned pass = 0;
  while (runs.size() > 1) {
    std::vector<fs::path> next;
    for (size_t start = 0; start < runs.size(); start += 16) {
      auto end = std::min<size_t>(start + 16, runs.size()); std::vector<std::ifstream> inputs; std::vector<Row> heads; std::vector<bool> live;
      for (size_t i = start; i < end; ++i) {
        inputs.emplace_back(runs[i], std::ios::binary); if (!inputs.back()) throw std::runtime_error("Sort merge input failed");
        std::string line; bool got = static_cast<bool>(std::getline(inputs.back(), line));
        if (!got && inputs.back().bad()) throw std::runtime_error("Sort merge read failed");
        Json key = got ? sort_projection(parse(line)) : Json();
        live.push_back(got); heads.push_back(Row{std::move(line), std::move(key)});
      }
      auto target = directory / (group + "-pass-" + std::to_string(pass) + "-" + std::to_string(start)); std::ofstream out(target, std::ios::binary); if (!out) throw std::runtime_error("Sort merge output failed");
      while (true) {
        size_t best = heads.size();
        for (size_t i = 0; i < heads.size(); ++i) if (live[i] && (best == heads.size() || compare(heads[i].key, heads[best].key, group))) best = i;
        if (best == heads.size()) break;
        out << heads[best].line; out.put('\n');
        std::string line;
        if (std::getline(inputs[best], line)) { heads[best].line = std::move(line); heads[best].key = sort_projection(parse(heads[best].line)); }
        else { if (inputs[best].bad()) throw std::runtime_error("Sort merge read failed"); live[best] = false; }
      }
      out.flush(); if (!out) throw std::runtime_error("Sort merge write failed");
      inputs.clear(); for (size_t i = start; i < end; ++i) fs::remove(runs[i]); next.push_back(target);
    }
    runs = std::move(next); ++pass;
  }
  fs::remove(source); fs::rename(runs[0], source);
}
Json expand_calls(const fs::path& directory, uint64_t budget_bytes, uint64_t max_detail_events = 0, uint64_t timeout_ms = 0) {
  Json report{{"enabled", false}, {"budgetBytes", budget_bytes}, {"maxDetailEvents", max_detail_events}, {"timeoutMs", timeout_ms}, {"bytesWritten", 0ULL}, {"compactRows", 0ULL}, {"expandedRows", 0ULL}, {"skippedRows", 0ULL}, {"retainedRows", 0ULL}, {"retainedProducers", 0ULL}, {"retainedSequenceRanges", Json::object()}, {"truncated", false}, {"truncationReason", nullptr}, {"truncationProducerKey", nullptr}, {"truncationSequence", nullptr}, {"lastExpandedSequence", nullptr}, {"truncatedWindowSemantics", "compact rows are sorted by producer key (pid/tid/instance/isolate/functionId) then producerSeq; a row budget keeps a per-function prefix, so holes inside the retained seq range are expected and are not evidence of native drops"}, {"elapsedMs", 0ULL}};
  if (!fs::exists(directory / "compact.jsonl")) return report;
  report["enabled"] = true;
  uint64_t written = fs::exists(directory / "detail.jsonl") ? fs::file_size(directory / "detail.jsonl") : 0;
  if (budget_bytes == 0) budget_bytes = UINT64_MAX;
  const auto expansion_started = std::chrono::steady_clock::now();
  auto expansion_elapsed_ms = [&] { return uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - expansion_started).count()); };
  // A row budget keeps a per-function prefix of the producer-sorted compact stream.
  // Record which producer/sequence the cut stopped at and how much of each producer
  // survived, so the importer can tell a derived hole from a real native drop.
  Json last_sequence = nullptr, retained_ranges = Json::object();
  uint64_t retained_rows = 0;
  auto row_sequence = [](const Json& record) -> Json {
    auto slot = record.find("producerSeq");
    if (slot == record.end()) return Json();
    if (slot->is_number_unsigned() || slot->is_number_integer()) return *slot;
    if (slot->is_string()) { try { return Json(decimal(text(*slot))); } catch (...) {} }
    return Json();
  };
  auto retain = [&](const std::string& producer_key, const Json& sequence) {
    ++retained_rows; last_sequence = sequence;
    if (!sequence.is_number()) return;
    auto& range = retained_ranges[producer_key];
    if (!range.is_object()) range = {{"min", sequence}, {"max", sequence}, {"count", 0ULL}};
    if (sequence < range["min"]) range["min"] = sequence;
    if (sequence > range["max"]) range["max"] = sequence;
    range["count"] = range["count"].get<uint64_t>() + 1;
  };
  auto truncate = [&](const char* reason, const std::string& producer_key, const Json& sequence) {
    report["truncated"] = true; report["truncationReason"] = reason;
    report["truncationProducerKey"] = producer_key;
    report["truncationSequence"] = sequence;
  };
  std::ofstream output(directory / "detail.jsonl", std::ios::binary | std::ios::app);
  if (!output) throw std::runtime_error("Compact call decoder output open failed");
  std::ifstream input(directory / "compact.jsonl", std::ios::binary);
  if (!input) throw std::runtime_error("Compact call decoder input open failed");
  std::string previous;
  Json metadata;
  bool conflicting = false;
  uint64_t compact_rows = 0, expanded = 0, skipped = 0;
  auto expand_row = [&](const Json& row) {
    const auto& event = row.at("event"); const auto& raw = row.at("record");
    auto key = str(row, "producer");
    if (key != previous) { previous = key; metadata = nullptr; conflicting = false; }
    if (str(event, "name") == "V8TraceFunction") {
      try {
        if (str(raw, "protocol") != "v8trace/function/1") throw std::runtime_error("Function dictionary protocol mismatch");
        auto value = parse(str(raw, "metadata"));
        if (!value.is_object() || !field(value, "functionName").is_string() || !field(value, "functionStart").is_number_integer() || !field(value, "scriptId").is_number_integer() || !field(value, "source").is_object()) throw std::runtime_error("Malformed function dictionary");
        if (!metadata.is_null() && value != metadata) conflicting = true;
        metadata = std::move(value);
      } catch (...) { conflicting = true; }
      return true;
    }
    Json record = metadata.is_object() ? metadata : Json::object();
    std::string error;
    try {
      if (metadata.is_null() || conflicting) throw std::runtime_error(conflicting ? "Conflicting or malformed function dictionary" : "Function dictionary missing");
      if (str(raw, "protocol") != "v8trace/call/2" || !field(raw, "valuesCaptured").is_boolean()) throw std::runtime_error("Compact call protocol mismatch");
      if (raw.at("valuesCaptured") == true) {
        auto values = parse(str(raw, "values")); if (!values.is_object()) throw std::runtime_error("Malformed call values");
        constexpr std::array<std::string_view, 6> value_fields{"receiver", "arguments", "result", "generator", "accumulator", "boundary"};
        for (auto it = values.begin(); it != values.end(); ++it) if (std::find(value_fields.begin(), value_fields.end(), it.key()) == value_fields.end()) throw std::runtime_error("Reserved field in call value payload");
        record.update(values);
      } else if (raw.contains("values")) throw std::runtime_error("Values present in structure-only call");
      if (raw.contains("objectObservation")) record["objectObservation"] = parse(str(raw, "objectObservation"));
      if (raw.contains("closure")) record["closure"] = parse(str(raw, "closure"));
      if (raw.contains("causal")) {
        auto causal=raw.at("causal").is_string()?parse(text(raw.at("causal"))):raw.at("causal");
        if(!causal.is_object() || str(causal,"protocol")!="v8trace/causality/1") throw std::runtime_error("Invalid compact causal context");
        record["causal"]=std::move(causal);
      }
      if (!field(metadata, "functionValue").is_object() || !field(raw, "functionAddress").is_string() || !safe_uint(field(raw, "functionInstanceType"))) throw std::runtime_error("Function identity observation missing");
      record["function"] = metadata.at("functionValue");
      record["function"]["address"] = raw.at("functionAddress");
      record["function"]["instanceType"] = raw.at("functionInstanceType");
      record.erase("functionValue");
    } catch (const std::exception& e) { error = e.what(); }
    for (auto key_name : {"phase", "callId", "functionId", "frameAddress", "isolateId", "producerSeq", "producerId", "contextId", "valuesCaptured", "boundary", "argc", "parentCallId", "parentExact"}) if (raw.contains(key_name)) record[key_name] = raw.at(key_name);
    // Import validates producerSeq/argc/functionInstanceType as JSON integers, and every
    // native writer emits them as numbers. A compact spool may still carry the decimal
    // string form, so canonicalise here instead of letting the consumer reject the row.
    for (auto key_name : {"producerSeq", "argc", "functionInstanceType"}) {
      auto slot = record.find(key_name);
      if (slot == record.end() || slot->is_number()) continue;
      if (slot->is_string()) { try { *slot = decimal(text(*slot)); } catch (...) {} }
    }
    record["schema"] = "v8trace/detail/1"; record["channel"] = "jscall"; record["storageProtocol"] = "v8trace/call/2";
    if (!record.contains("contextId")) record["contextId"] = nullptr;
    if (!error.empty()) record["compactDecodeError"] = error;
    auto normalized = event; normalized["name"] = "V8TraceDetail"; normalized["args"] = {{"record", record}};
    auto detail_row = decoded(std::move(normalized), row.at("index").get<uint64_t>());
    // decoded() moved the expanded record to the top level. The same object stayed
    // under event.args.record, which doubled every detail line and exhausted the
    // decode budget before a large jscall stream finished expanding.
    if (detail_row.contains("event") && detail_row["event"].is_object()) {
      auto& detail_event = detail_row["event"];
      if (detail_event.contains("args") && detail_event["args"].is_object()) detail_event["args"].erase("record");
    }
    auto line = dump(detail_row);
    // Three independent guards bound a runaway expansion: the per-row count from the
    // capture budget, a wall-clock budget so a value-heavy stream cannot outrun the
    // caller, and the byte guard that protects the destination volume. Whichever
    // trips first is recorded so the truncation can be reported as a gap instead of
    // the process being killed without a summary.
    if (max_detail_events && expanded >= max_detail_events) { truncate("maxDetailEvents", key, row_sequence(record)); return false; }
    if (timeout_ms && expansion_elapsed_ms() > timeout_ms) { truncate("detail-expansion-timeout", key, row_sequence(record)); return false; }
    if (written + line.size() + 1 > budget_bytes) { truncate("detailDecodeBudgetBytes", key, row_sequence(record)); return false; }
    output << line; output.put('\n');
    if (!output) throw std::runtime_error("Compact call decoder write failed");
    written += line.size() + 1; ++expanded; retain(key, row_sequence(record));
    return true;
  };
  std::string line;
  while (std::getline(input, line)) {
    if (trim(line).empty()) continue;
    ++compact_rows;
    if (!expand_row(parse(line))) { report["truncated"] = true; ++skipped; break; }
  }
  if (input.bad()) throw std::runtime_error("Compact call decoder read failed");
  if (report["truncated"] == true) while (std::getline(input, line)) if (!trim(line).empty()) ++skipped;
  output.flush(); if (!output) throw std::runtime_error("Compact call decoder flush failed");
  report["bytesWritten"] = written; report["compactRows"] = compact_rows; report["expandedRows"] = expanded; report["skippedRows"] = skipped; report["elapsedMs"] = expansion_elapsed_ms();
  report["retainedRows"] = retained_rows; report["retainedProducers"] = retained_ranges.size(); report["retainedSequenceRanges"] = retained_ranges;
  report["lastExpandedSequence"] = last_sequence;
  return report;
}
}
Trace::Trace(const fs::path& file, std::string array_key, uint64_t detail_budget_bytes, uint64_t decode_timeout_ms,
             std::function<void(uint64_t, uint64_t, uint64_t)> progress, uint64_t max_detail_events) {
  directory_ = file.parent_path() / ("decode-cpp-" + uuid()); if (!fs::create_directory(directory_)) throw std::runtime_error("Create decoder temporary directory failed");
  try {
    std::ifstream input(file, std::ios::binary); if (!input) throw std::runtime_error("Open trace failed"); JsonReader reader(input); reader.expect('{'); std::map<std::string, std::ofstream> outputs; std::set<std::string> keys; reader.white();
    const auto decode_started = std::chrono::steady_clock::now(); auto last_report_at = decode_started;
    auto decode_guard = [&](bool force) {
      const auto point = std::chrono::steady_clock::now();
      const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(point - decode_started).count();
      if (decode_timeout_ms && elapsed > static_cast<long long>(decode_timeout_ms)) throw std::runtime_error("Native trace decode exceeded decodeTimeout " + std::to_string(decode_timeout_ms) + " ms after " + std::to_string(event_count) + " events and " + std::to_string(reader.consumed()) + " bytes");
      if (progress && (force || point - last_report_at >= std::chrono::milliseconds(1000))) { last_report_at = point; progress(event_count, reader.consumed(), uint64_t(elapsed)); }
    };
    std::map<std::string, Json> previous_keys; std::map<std::string, bool> ordered; std::map<std::string, uint64_t> raw_rows;
    if (reader.peek() != '}') while (true) {
      auto key = reader.value(); if (!key.is_string()) throw std::runtime_error("Trace root key must be string"); auto name = text(key); if (!keys.insert(name).second) throw std::runtime_error("Duplicate trace root key"); reader.expect(':');
      if (name == array_key) {
        has_array = true; reader.expect('['); reader.white();
        if (reader.peek() != ']') while (true) {
          auto event = reader.value(); auto event_name = str(event, "name"); std::string group = (event_name == "V8TraceState" || event_name == "V8TraceAux") ? "state" : (event_name == "V8TraceStateStats" || event_name == "V8TraceAuxStats") ? "state-stats" : (event_name == "V8TraceStateSession" || event_name == "V8TraceAuxSession") ? "state-session" : event_name == "V8TraceEnv" ? "env-probe" : event_name == "V8TraceEnvStats" ? "env-stats" : (event_name == "V8TraceCall" || event_name == "V8TraceFunction") ? "compact" : event_name == "V8TraceCallStats" ? "call-stats" : event_name == "V8TraceDetail" ? "detail" : event_name == "V8TraceCausality" ? "causality" : event_name == "V8TraceBrowser" ? "browser" : event_name == "V8TraceOpcode" ? "opcode" : event_name == "V8TraceFilter" ? "filter" : "generic";
          if (event_name == "V8TraceCausalEvent") group = "causality";
          auto it = outputs.find(group); if (it == outputs.end()) it = outputs.emplace(group, std::ofstream(directory_ / (group + ".jsonl"), std::ios::binary)).first;
          auto row = decoded(std::move(event), event_count++); auto projection = sort_projection(row); auto previous = previous_keys.find(group);
          if (previous == previous_keys.end()) ordered[group] = true;
          else if (compare(projection, previous->second, group)) ordered[group] = false;
          previous_keys[group] = std::move(projection); ++raw_rows[group];
          it->second << dump(row) << '\n'; if (!it->second) throw std::runtime_error("Trace spool write failed"); decode_guard(false);
          reader.white(); if (reader.peek() == ']') break; reader.expect(',');
        }
        reader.expect(']'); decode_guard(true);
      } else properties[name] = reader.value();
      reader.white(); if (reader.peek() == '}') break; reader.expect(',');
    }
    reader.expect('}'); if (!reader.ended()) throw std::runtime_error("Trailing trace JSON");
    for (auto& [key, output] : outputs) { output.flush(); if (!output) throw std::runtime_error("Trace spool flush failed"); } outputs.clear();
    auto sort_group = [&](const std::string& group, bool force = false) {
      if (!fs::exists(directory_ / (group + ".jsonl"))) return;
      bool skip = !force && ordered[group];
      sort_statistics[group] = {{"rawRows", raw_rows[group]}, {"sourceOrderValidated", ordered[group]}, {"sortSkipped", skip}, {"expandedCallsRequireSort", force}};
      if (!skip) sort_file(directory_, group);
    };
    sort_group("compact");
    bool compact = fs::exists(directory_ / "compact.jsonl");
    // Expansion is the expensive phase when call values are captured: a long window
    // spools compact calls whose expanded rows cost far more than the decode itself.
    // Bound it to half the decode budget (hard ceiling 7 min) so the forced second
    // sort still fits inside one capture cell, and report the truncation as a gap.
    const uint64_t expansion_timeout_ms = decode_timeout_ms ? std::min<uint64_t>(decode_timeout_ms / 2, 420000ULL) : 0;
    detail_expansion = expand_calls(directory_, detail_budget_bytes, max_detail_events, expansion_timeout_ms);
    detail_expansion["compactStream"] = compact;
    // Expanded detail rows are appended after any native detail rows, and their producer
    // key drops functionId (pid/tid/instance:<id>/jscall), so compact grouping order can
    // never prove detail order: sequences interleave across functions and restart below
    // the native tail. Any compact spool therefore forces the detail sort; expansion
    // order itself is never claimed to preserve it.
    detail_expansion["expansionOrderPreservesSort"] = false;
    detail_expansion["secondSortRequired"] = compact;
    detail_expansion["detailStreamRows"] = raw_rows["detail"];
    for (auto group : {"detail", "browser", "causality", "opcode", "env-probe", "state"}) sort_group(group, group == std::string("detail") && compact);
  } catch (...) { fs::remove_all(directory_); throw; }
}
Trace::~Trace() { std::error_code error; fs::remove_all(directory_, error); }
void Trace::each(std::string_view group, const Sink& visit) const { lines(directory_ / (std::string(group) + ".jsonl"), visit); }
Json diagnostics(const Json& properties) {
  auto metadata = field(properties, "metadata", Json::object()); auto stats = field(metadata, "trace_processor_stats"); Json losses = Json::array(), global = Json::array();
  // traced_buf is the perfetto tracing-service ring. chunks_discarded records
  // producer chunk commits that the service rejected because the SMB slice was
  // full; the producer retries, so the counter alone is backpressure, not proof
  // of missing events. Measured on this host 2026-11-24 (nopecha
  // jscall-structure): traced_buf.0.chunks_discarded=610294,
  // chunks_written=65536, chunks_read=65533, bytes_overwritten=0,
  // chunks_overwritten=0, and the decoded jscall stream held 1,423,508 rows
  // with zero sequence holes. Loss is proven only by an overwrite counter or a
  // ring that wrote chunks and drained none of them. The whole traced_buf block
  // goes to globalCounters and record_global_counters decides attribution and
  // severity.
  const std::regex loss("^(data_loss_.*|.*packet_loss|packet_skipped_seq_needs_incremental_state_invalid|traced_(flushes_failed|final_flush_failed|invalid_packets)|json_(parser|tokenizer)_failure|track_event_(parser_errors|tokenizer_errors))$");
  auto lifetime_counter = [](const std::string& name) {
    return name == "traced_chunks_discarded" || name == "traced_patches_discarded"
        || name == "chunks_discarded" || name == "chunks_overwritten" || name == "bytes_overwritten"
        || name == "patches_failed" || name == "abi_violations" || name == "incremental_sequences_dropped"
        || name == "chunks_committed_out_of_order" || name == "chunks_rewritten";
  };
  std::function<void(const Json&, std::string, std::string)> visit = [&](const Json& value, std::string location, std::string name) {
    if (value.is_array()) { for (size_t i = 0; i < value.size(); ++i) visit(value[i], location + '.' + std::to_string(i), name); return; }
    if (value.is_object()) { for (auto it = value.begin(); it != value.end(); ++it) visit(it.value(), location.empty() ? it.key() : location + '.' + it.key(), it.key()); return; }
    if (!value.is_number() || value <= 0) return;
    // Older Perfetto builds expose per-buffer ring accounting as flat
    // "traced_buf_<metric>" arrays instead of the nested traced_buf array. Map
    // every ring metric onto the same traced_buf.<index>.<metric> coordinate so
    // record_global_counters can rebuild the ring and apply one severity rule.
    // A flat scalar (no index) keeps its name and stays unattributed evidence.
    std::string flat_metric, flat_index;
    if (name.starts_with("traced_buf_")) {
      flat_metric = name.substr(std::string_view("traced_buf_").size());
      if (location.size() > name.size() + 1 && location.compare(0, name.size(), name) == 0 && location[name.size()] == '.') flat_index = location.substr(name.size() + 1);
    }
    const bool ring_metric_name = flat_metric == "buffer_size" || flat_metric == "bytes_written" || flat_metric == "bytes_read"
        || flat_metric == "bytes_overwritten" || flat_metric == "chunks_written" || flat_metric == "chunks_read"
        || flat_metric == "chunks_discarded" || flat_metric == "chunks_overwritten" || flat_metric == "write_wrap_count";
    bool flat_index_digits = !flat_index.empty();
    for (char c : flat_index) if (c < '0' || c > '9') { flat_index_digits = false; break; }
    if (ring_metric_name) {
      const auto flat_stat = flat_index_digits ? "traced_buf." + flat_index + "." + flat_metric : name;
      global.push_back({{"stat", flat_stat}, {"value", value}, {"scope", "tracing-service-lifetime"}, {"attributedToThisRecordingWindow", false}});
      return;
    }
    // Loss families outside the ring accounting (packet loss, writer failures,
    // patch failures) must keep their indexed coordinates in losses. The rest
    // of the traced_* family is a lifetime counter, never a window loss.
    const bool buffer_stat_loss = name.starts_with("traced_buf_") && (name.find("discard") != std::string::npos || name.find("loss") != std::string::npos || name.ends_with("_failed"));
    if (std::regex_match(name, loss) || buffer_stat_loss) losses.push_back({{"stat", location}, {"value", value}});
    else if (location.starts_with("traced_buf.") || lifetime_counter(name) || (name.starts_with("traced_") && name != "traced_final_flush_succeeded")) global.push_back({{"stat", location}, {"value", value}, {"scope", "tracing-service-lifetime"}, {"attributedToThisRecordingWindow", false}});
  }; visit(stats, "", "");
  auto final = field(stats, "traced_final_flush_succeeded", 0);
  return {{"statsAvailable", stats.is_object()}, {"finalFlushSucceeded", safe_uint(final) && final.get<uint64_t>() > 0}, {"losses", losses}, {"globalCounters", global}};
}
uint64_t counter_value(const Json& counter) {
  const auto value = field(counter, "value");
  if (value.is_string()) return decimal(text(value));
  if (safe_uint(value)) return value.get<uint64_t>();
  if (value.is_number()) {
    const double number = value.get<double>();
    if (number >= 0 && number <= 9007199254740991.0 && number == std::floor(number)) return static_cast<uint64_t>(number);
  }
  throw std::runtime_error("Invalid tracing counter value: " + dump(value));
}

namespace {
struct RingCounters {
  uint64_t bufferSize = 0, bytesWritten = 0, bytesRead = 0, bytesOverwritten = 0;
  uint64_t chunksWritten = 0, chunksRead = 0, chunksDiscarded = 0, chunksOverwritten = 0;
  uint64_t writeWrapCount = 0;
};
bool ring_metric(std::string_view stat, std::string& index, std::string& metric) {
  constexpr std::string_view prefix = "traced_buf.";
  if (!stat.starts_with(prefix)) return false;
  const auto dot = stat.find('.', prefix.size());
  if (dot == std::string_view::npos) return false;
  index.assign(stat.substr(prefix.size(), dot - prefix.size()));
  if (index.empty()) return false;
  for (char c : index) if (c < '0' || c > '9') return false;
  metric.assign(stat.substr(dot + 1));
  return true;
}
Json ring_json(const RingCounters& r) {
  return Json{{"bufferSize", std::to_string(r.bufferSize)},
              {"bytesWritten", std::to_string(r.bytesWritten)},
              {"bytesRead", std::to_string(r.bytesRead)},
              {"bytesOverwritten", std::to_string(r.bytesOverwritten)},
              {"chunksWritten", std::to_string(r.chunksWritten)},
              {"chunksRead", std::to_string(r.chunksRead)},
              {"chunksDiscarded", std::to_string(r.chunksDiscarded)},
              {"chunksOverwritten", std::to_string(r.chunksOverwritten)},
              {"writeWrapCount", std::to_string(r.writeWrapCount)},
              {"unreadChunks", std::to_string(r.chunksWritten > r.chunksRead ? r.chunksWritten - r.chunksRead : 0)}};
}
// A perfetto tracing-service ring records producer chunk commits that were rejected
// because the SMB slice was full as chunks_discarded. The producer retries, and the
// retry normally lands, so the counter alone is backpressure rather than data loss.
// Loss is proven only by an overwrite counter, a data_loss_* family (promoted in
// diagnostics losses), or a ring that wrote chunks and drained none of them.
// Measured 2026-11-24 on nopecha jscall-structure: chunks_discarded=610294 with
// chunks_written=65536, chunks_read=65533, no bytes_overwritten, and the decoded
// jscall stream held 1,423,508 rows with zero sequence holes.
bool ring_lost(const RingCounters& r) {
  return r.bytesOverwritten > 0 || r.chunksOverwritten > 0
      || (r.chunksWritten > 0 && r.chunksRead == 0);
}
// chunks_discarded alone is not ring evidence: without at least one write-side
// or read-side metric the ring cannot say whether anything was drained, so the
// record stays unattributed instead of claiming backpressure.
bool ring_observed(const RingCounters& r) {
  return r.bufferSize > 0 || r.bytesWritten > 0 || r.bytesRead > 0 || r.bytesOverwritten > 0
      || r.chunksWritten > 0 || r.chunksRead > 0 || r.chunksOverwritten > 0 || r.writeWrapCount > 0;
}
}

void record_global_counters(Store& store, const Json& stats) {
  const auto counters = field(stats, "globalCounters", Json::array());
  if (!counters.is_array() || counters.empty()) return;
  std::map<std::string, Json> aggregate;
  std::vector<std::string> order;
  std::map<std::string, RingCounters> rings;
  std::vector<std::string> ring_order;
  uint64_t window = 0;
  for (const auto& counter : counters) {
    const auto stat = str(counter, "stat");
    if (stat.empty()) { ++window; continue; }
    const auto value = counter_value(counter);
    std::string index, metric;
    if (ring_metric(stat, index, metric)) {
      auto it = rings.find(index);
      if (it == rings.end()) { ring_order.push_back(index); it = rings.emplace(index, RingCounters{}).first; }
      auto& ring = it->second;
      if (metric == "buffer_size") ring.bufferSize = value;
      else if (metric == "bytes_written") ring.bytesWritten = value;
      else if (metric == "bytes_read") ring.bytesRead = value;
      else if (metric == "bytes_overwritten") ring.bytesOverwritten = value;
      else if (metric == "chunks_written") ring.chunksWritten = value;
      else if (metric == "chunks_read") ring.chunksRead = value;
      else if (metric == "chunks_discarded") ring.chunksDiscarded = value;
      else if (metric == "chunks_overwritten") ring.chunksOverwritten = value;
      else if (metric == "write_wrap_count") ring.writeWrapCount = value;
    }
    auto found = aggregate.find(stat);
    if (found == aggregate.end()) {
      order.push_back(stat);
      found = aggregate.emplace(stat, Json{{"stat", stat}, {"scope", "tracing-service-lifetime"}, {"attributedToThisRecordingWindow", false}, {"firstWindow", window}, {"lastWindow", window}, {"observedCount", 0ULL}, {"firstObservedValue", std::to_string(value)}, {"totalDelta", 0ULL}, {"finalValue", std::to_string(value)}, {"perWindowDelta", Json::array()}, {"windowIndexBasis", "globalCounters-array-order"}, {"perWindowDeltaSemantics", "observed-absolute-value"}, {"aggregationSemantics", "last-minus-first-observation"}}).first;
    }
    auto& slot = found->second;
    slot["lastWindow"] = window;
    slot["observedCount"] = slot["observedCount"].get<uint64_t>() + 1;
    slot["finalValue"] = std::to_string(value);
    const auto first = decimal(slot["firstObservedValue"].get<std::string>());
    slot["totalDelta"] = std::to_string(value >= first ? value - first : 0);
    slot["perWindowDelta"].push_back({{"window", window}, {"value", std::to_string(value)}});
    ++window;
  }
  // A tracing service that only ever ran one session has no lifetime history
  // besides this capture, so its counters are attributable to this window.
  uint64_t sessions = 0; bool sessions_observed = false;
  for (const auto& counter : counters) if (str(counter, "stat") == "traced_tracing_sessions") { try { sessions = counter_value(counter); sessions_observed = true; } catch (const std::exception&) {} }
  // No sessions counter means no evidence of a single session, so the values
  // stay unattributed instead of being promoted to this-window loss.
  const bool single_session = sessions_observed && sessions <= 1;
  for (const auto& stat : order) {
    // traced_tracing_sessions is the attribution basis, not a loss counter; it is
    // already reflected in every other record's scope/classification fields.
    if (stat == "traced_tracing_sessions") continue;
    Json summary = aggregate.at(stat);
    summary["attributedToThisRecordingWindow"] = single_session;
    summary["scope"] = single_session ? "this-capture-single-tracing-session" : "tracing-service-lifetime";
    summary["classification"] = single_session ? "single-session-tracing-counter" : "tracing-service-lifetime-counter";
    const bool discard_stat = stat.find("chunks_discarded") != std::string::npos;
    std::string index, metric;
    const bool indexed = ring_metric(stat, index, metric);
    const RingCounters* ring = nullptr;
    if (indexed) { auto it = rings.find(index); if (it != rings.end()) ring = &it->second; }
    // The counter is attributed to this window only when the tracing service ran a
    // single session, so its final absolute value is the window total; totalDelta
    // stays last-minus-first and would be zero for a one-observation capture.
    const bool positive = decimal(summary.at("finalValue").get<std::string>()) > 0;
    // Severity rule: a discarded-chunk counter proves missing events only when
    // the same ring reports overwritten bytes/chunks, or when it wrote chunks
    // and drained none of them. A ring with write/read evidence and no
    // overwrite is backpressure: the producer retried and the retry landed.
    // Without any per-buffer evidence the capture can neither prove nor rule
    // out loss, so the gap asks for the per-buffer statistics and stays
    // non-critical instead of asserting either outcome.
    bool critical = false;
    std::string reason = "native-trace-service-global-counter-aggregated";
    if (discard_stat && single_session && positive) {
      if (ring != nullptr && ring_lost(*ring)) {
        critical = true;
        reason = "native-trace-chunks-discarded";
        summary["chunksDiscardedSemantics"] = "ring-overwrite-observed";
        summary["interpretation"] = "the tracing ring recorded overwritten chunks, so producer events from this window are absent from trace.json";
      } else if (ring != nullptr && ring_observed(*ring)) {
        reason = "native-trace-chunks-discarded-backpressure";
        summary["chunksDiscardedSemantics"] = "producer-backpressure-retried";
        summary["interpretation"] = "producer chunk commits hit a full SMB slice and were retried; the ring reports no overwrite, so the decoded stream is expected to be complete";
      } else {
        reason = "native-trace-chunks-discarded-unattributed";
        summary["chunksDiscardedSemantics"] = "no-per-buffer-evidence";
        summary["interpretation"] = "the tracing service reported discarded chunks without per-buffer statistics, so this capture can neither prove nor rule out missing events";
        summary["requiresPerBufferEvidence"] = true;
      }
      summary["dataLossObserved"] = critical;
      Json accounting = Json{{"scope", ring_order.empty() ? "service-without-per-buffer-stats" : "per-buffer"}, {"chunksDiscardedSemantics", summary["chunksDiscardedSemantics"]}};
      if (!ring_order.empty()) {
        Json per = Json::object();
        for (const auto& ring_index : ring_order) per[ring_index] = ring_json(rings.at(ring_index));
        accounting["perBuffer"] = per;
      }
      if (indexed) accounting["bufferIndex"] = index;
      summary["ringAccounting"] = accounting;
    }
    if (positive) {
      Json evidence = Json::object();
      if (ring != nullptr) {
        evidence["ring"] = ring_json(*ring);
        evidence["ringOverwritten"] = ring->bytesOverwritten > 0 || ring->chunksOverwritten > 0;
        evidence["ringWroteButNeverDrained"] = ring->chunksWritten > 0 && ring->chunksRead == 0;
      } else {
        evidence["ringBinding"] = "unindexed-service-counter";
      }
      if (indexed) evidence["bufferIndex"] = index;
      summary["ringEvidence"] = evidence;
    }
    // Lifetime counters and producer backpressure carry no missing-evidence
    // claim; only overwrite-proven loss and unattributed discard counters stay
    // gaps.
    const bool informational = !critical && (reason == "native-trace-service-global-counter-aggregated" || reason == "native-trace-chunks-discarded-backpressure");
    if (informational) store.notice(std::move(reason), std::move(summary));
    else store.gap(std::move(reason), std::move(summary), critical);
  }
}
}
