#include "v8trace/core.h"
#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cmath>
#include <queue>
#include <regex>

namespace v8trace {
namespace {
void check_trace_cancel(const std::atomic_bool* stop) {
  if (stop && stop->load(std::memory_order_relaxed)) throw std::runtime_error("Native trace decode cancelled");
}
struct SortKey {
  int64_t window = 0;
  double ts = 0.0;
  uint64_t sequence = 0;
  uint64_t index = 0;
  std::string producer;
};
bool compare_sort_key(const SortKey& a, const SortKey& b, bool browser_group) noexcept {
  if (a.window != b.window) return a.window < b.window;
  if (browser_group) {
    if (a.ts != b.ts) return a.ts < b.ts;
    return a.index < b.index;
  }
  if (a.producer != b.producer) return a.producer < b.producer;
  if (a.sequence != b.sequence) return a.sequence < b.sequence;
  return a.index < b.index;
}
SortKey extract_sort_key(const Json& row) {
  SortKey key;
  const auto& event = row.at("event");
  if (const auto* w = find_field(event, "v8traceWindow")) {
    if (w->is_number_unsigned()) key.window = static_cast<int64_t>(w->get<uint64_t>());
    else if (w->is_number_integer()) key.window = w->get<int64_t>();
  }
  if (const auto* t = find_field(event, "ts"); t && t->is_number()) {
    key.ts = t->get<double>();
  }
  if (const auto* p = find_field(row, "producer"); p && p->is_string()) {
    key.producer = p->get_ref<const std::string&>();
  }
  if (const auto* s = find_field(row, "sequence"); s && (s->is_number_unsigned() || s->is_number_integer())) {
    key.sequence = s->get<uint64_t>();
  }
  if (const auto* idx = find_field(row, "index"); idx && (idx->is_number_unsigned() || idx->is_number_integer())) {
    key.index = idx->get<uint64_t>();
  }
  return key;
}
std::string escape_producer_header(std::string_view p) {
  if (p.find_first_of("\r\n%") == std::string_view::npos) return std::string(p);
  std::string out;
  out.reserve(p.size() + 8);
  for (char c : p) {
    if (c == '%') out += "%25";
    else if (c == '\n') out += "%0A";
    else if (c == '\r') out += "%0D";
    else out += c;
  }
  return out;
}
std::string unescape_producer_header(std::string_view p) {
  if (p.find('%') == std::string_view::npos) return std::string(p);
  std::string out;
  out.reserve(p.size());
  for (size_t i = 0; i < p.size(); ++i) {
    if (p[i] == '%' && i + 2 < p.size()) {
      const auto code = p.substr(i + 1, 2);
      if (code == "25") { out += '%'; i += 2; continue; }
      if (code == "0A") { out += '\n'; i += 2; continue; }
      if (code == "0D") { out += '\r'; i += 2; continue; }
    }
    out += p[i];
  }
  return out;
}
std::string format_spool_prefix(const SortKey& key) {
  const auto escaped = escape_producer_header(key.producer);
  const uint64_t ts_bits = std::bit_cast<uint64_t>(key.ts);
  char num_buf[128];
  char* p = num_buf;
  auto put_int = [&](auto val, char sep) {
    auto res = std::to_chars(p, num_buf + sizeof(num_buf), val);
    p = res.ptr;
    *p++ = sep;
  };
  *p++ = '#';
  put_int(key.window, '\t');
  put_int(ts_bits, '\t');
  put_int(key.sequence, '\t');
  put_int(key.index, '\t');
  put_int(escaped.size(), ':');
  std::string prefix;
  prefix.reserve(size_t(p - num_buf) + escaped.size() + 1);
  prefix.append(num_buf, size_t(p - num_buf));
  prefix.append(escaped);
  prefix.push_back('\t');
  return prefix;
}
bool parse_spool_header(std::string_view line, SortKey& key, size_t& json_offset) {
  if (line.empty() || line[0] != '#') return false;
  size_t pos = 1;
  auto next_num = [&](auto& out, char term) -> bool {
    const auto end = line.find(term, pos);
    if (end == std::string_view::npos) return false;
    const auto res = std::from_chars(line.data() + pos, line.data() + end, out);
    if (res.ec != std::errc{} || res.ptr != line.data() + end) return false;
    pos = end + 1;
    return true;
  };
  uint64_t ts_bits = 0;
  size_t prod_len = 0;
  if (!next_num(key.window, '\t') || !next_num(ts_bits, '\t') || !next_num(key.sequence, '\t') ||
      !next_num(key.index, '\t') || !next_num(prod_len, ':')) {
    return false;
  }
  if (pos + prod_len >= line.size() || line[pos + prod_len] != '\t') return false;
  key.ts = std::bit_cast<double>(ts_bits);
  key.producer = unescape_producer_header(line.substr(pos, prod_len));
  json_offset = pos + prod_len + 1;
  return true;
}
std::string_view strip_spool_header(std::string_view line) {
  if (line.empty() || line[0] != '#') return line;
  size_t pos = 1;
  for (int tab = 0; tab < 4; ++tab) {
    const auto next = line.find('\t', pos);
    if (next == std::string_view::npos) return line;
    pos = next + 1;
  }
  const auto colon = line.find(':', pos);
  if (colon == std::string_view::npos) return line;
  size_t prod_len = 0;
  const auto res = std::from_chars(line.data() + pos, line.data() + colon, prod_len);
  if (res.ec != std::errc{} || res.ptr != line.data() + colon) return line;
  const size_t json_pos = colon + 1 + prod_len + 1;
  if (json_pos > line.size() || line[colon + 1 + prod_len] != '\t') return line;
  return line.substr(json_pos);
}

std::string_view canonical_name_for_record(std::string_view current_name, const Json& record, bool from_outer_args) {
  if (!record.is_object()) return current_name;
  const auto proto = str(record, "protocol");
  const auto schema = str(record, "schema");
  if (proto == "v8trace/detail-filter/1" || proto == "v8trace/detail-filter/2") return "V8TraceFilter";
  if (proto == "v8trace/call-stats/1") return "V8TraceCallStats";
  if (proto == "v8trace/call/2") return "V8TraceCall";
  if (proto == "v8trace/function/1") return "V8TraceFunction";
  if (schema == "v8trace/detail/1") return "V8TraceDetail";
  if (schema == "v8trace/opcode/1") return "V8TraceOpcode";
  if (proto == "v8trace/env/1") return "V8TraceEnv";
  if (proto == "v8trace/env-stats/1") return "V8TraceEnvStats";
  if (proto == "v8trace/state/1") return current_name == "V8TraceAux" ? "V8TraceAux" : "V8TraceState";
  if (proto == "v8trace/state-stats/1") return current_name == "V8TraceAuxStats" ? "V8TraceAuxStats" : "V8TraceStateStats";
  if (proto == "v8trace/state-session/1") return current_name == "V8TraceAuxSession" ? "V8TraceAuxSession" : "V8TraceStateSession";
  if (proto == "v8trace/causality/1") {
    if (from_outer_args || current_name == "V8TraceCausalEvent" || str(record, "storageProtocol") == "v8trace/causal-event/2") {
      return "V8TraceCausalEvent";
    }
    return schema == "v8trace/browser/1" ? "V8TraceBrowser" : "V8TraceCausality";
  }
  if (schema == "v8trace/browser/1") return "V8TraceBrowser";
  return current_name;
}

std::string_view group_for_event_name(std::string_view event_name) {
  if (event_name == "V8TraceState" || event_name == "V8TraceAux") return "state";
  if (event_name == "V8TraceStateStats" || event_name == "V8TraceAuxStats") return "state-stats";
  if (event_name == "V8TraceStateSession" || event_name == "V8TraceAuxSession") return "state-session";
  if (event_name == "V8TraceEnv") return "env-probe";
  if (event_name == "V8TraceEnvStats") return "env-stats";
  if (event_name == "V8TraceCall" || event_name == "V8TraceFunction") return "compact";
  if (event_name == "V8TraceCallStats") return "call-stats";
  if (event_name == "V8TraceDetail") return "detail";
  if (event_name == "V8TraceCausality" || event_name == "V8TraceCausalEvent") return "causality";
  if (event_name == "V8TraceBrowser") return "browser";
  if (event_name == "V8TraceOpcode") return "opcode";
  if (event_name == "V8TraceFilter") return "filter";
  return "generic";
}

Json decoded(Json event, uint64_t index) {
  Json record;
  const auto outer_args = field(event, "args", Json::object());
  try { auto raw = field(outer_args, "record"); record = raw.is_string() ? parse(text(raw)) : raw; } catch (...) {}
  auto name = str(event, "name");
  bool from_outer_args = false;
  if (record.is_null() && outer_args.is_object()) {
    const auto outer_proto = str(outer_args, "protocol");
    if (outer_proto == "v8trace/function/1" || outer_proto == "v8trace/call/2" ||
        outer_proto == "v8trace/call-stats/1" || outer_proto == "v8trace/causality/1") {
      record = outer_args;
      from_outer_args = true;
    } else {
      // Recover record payload if Perfetto TrackEvent incremental-state resets collide annotation name_iid=1 ("record" -> "schema"/"dataJson").
      for (const auto& [k, v] : outer_args.items()) {
        if (k == "v8traceSourceJson" || k == "metadata" || k == "values" || k == "closure" || !v.is_string()) continue;
        const auto& sv = v.get_ref<const std::string&>();
        if (sv.size() < 2 || sv.front() != '{') continue;
        try {
          auto candidate = parse(sv);
          if (candidate.is_object() &&
              (str(candidate, "schema").starts_with("v8trace/") || str(candidate, "protocol").starts_with("v8trace/"))) {
            record = std::move(candidate);
            break;
          }
        } catch (...) {}
      }
      if (record.is_null() &&
          (name == "V8TraceFunction" || name == "V8TraceCall" || name == "V8TraceCallStats" || name == "V8TraceCausalEvent")) {
        record = outer_args;
        from_outer_args = true;
      }
    }
  }
  const auto canonical = canonical_name_for_record(name, record, from_outer_args);
  if (!canonical.empty() && canonical != name) {
    name = std::string(canonical);
    event["name"] = name;
  }
  if (name == "V8TraceCausalEvent") {
    if (!record.is_object()) record = outer_args;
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

void sort_file(const fs::path& directory, const std::string& group, const std::atomic_bool* stop) {
  auto source = directory / (group + ".jsonl"); if (!fs::exists(source)) return;
  {
    const uint64_t input_bytes = fs::file_size(source);
    const Json disk = platform_disk_free(directory);
    if (field(disk, "supported", false) == true) {
      const uint64_t available = field(disk, "availBytes", 0ULL).get<uint64_t>();
      const uint64_t required = input_bytes * 2 + 64ULL * 1024 * 1024;
      if (available < required) throw SortDiskSpaceShortage(group, input_bytes, required, available);
    }
  }
  const bool browser_group = group == "browser";
  struct Row { std::string line; SortKey key; };
  std::vector<fs::path> runs; std::vector<Row> batch; uint64_t bytes = 0;
  constexpr uint64_t run_bytes = 64ULL * 1024 * 1024;
  auto read_sort_row = [&](std::string&& line) -> Row {
    SortKey key;
    size_t json_offset = 0;
    if (!parse_spool_header(line, key, json_offset)) {
      key = extract_sort_key(parse(line));
      line = format_spool_prefix(key) + line;
    }
    return Row{std::move(line), std::move(key)};
  };
  auto save = [&] {
    if (batch.empty()) return;
    check_trace_cancel(stop);
    std::stable_sort(batch.begin(), batch.end(), [&](const Row& a, const Row& b) { return compare_sort_key(a.key, b.key, browser_group); });
    check_trace_cancel(stop);
    auto name = directory / (group + "-run-" + std::to_string(runs.size()));
    std::ofstream out(name, std::ios::binary); if (!out) throw std::runtime_error("Sort run open failed");
    for (const auto& row : batch) { out.write(row.line.data(), std::streamsize(row.line.size())); out.put('\n'); }
    out.flush(); if (!out) throw std::runtime_error("Sort run write failed");
    runs.push_back(name); batch.clear(); bytes = 0;
  };
  {
    std::ifstream input(source, std::ios::binary); if (!input) throw std::runtime_error("Sort source open failed");
    std::string line;
    uint64_t scanned = 0;
    while (std::getline(input, line)) {
      if ((++scanned & 4095ULL) == 0) check_trace_cancel(stop);
      if (line.find_first_not_of(" \r\n\t") == std::string::npos) continue;
      bytes += line.size() + 1;
      batch.push_back(read_sort_row(std::move(line)));
      if (bytes >= run_bytes) save();
    }
    if (input.bad()) throw std::runtime_error("Sort source read failed");
  }
  save();
  if (runs.empty()) return;
  unsigned pass = 0;
  constexpr size_t merge_fan_in = 32;
  while (runs.size() > 1) {
    std::vector<fs::path> next;
    for (size_t start = 0; start < runs.size(); start += merge_fan_in) {
      check_trace_cancel(stop);
      const auto end = std::min<size_t>(start + merge_fan_in, runs.size());
      const size_t width = end - start;
      std::vector<std::ifstream> inputs;
      inputs.reserve(width);
      std::vector<Row> heads(width);
      for (size_t i = 0; i < width; ++i) {
        inputs.emplace_back(runs[start + i], std::ios::binary);
        if (!inputs.back()) throw std::runtime_error("Sort merge input failed");
      }
      struct HeapItem { size_t stream; };
      auto heap_greater = [&](const HeapItem& left, const HeapItem& right) {
        if (compare_sort_key(heads[left.stream].key, heads[right.stream].key, browser_group)) return false;
        if (compare_sort_key(heads[right.stream].key, heads[left.stream].key, browser_group)) return true;
        return left.stream > right.stream;
      };
      std::priority_queue<HeapItem, std::vector<HeapItem>, decltype(heap_greater)> heap(heap_greater);
      for (size_t i = 0; i < width; ++i) {
        std::string line;
        while (std::getline(inputs[i], line)) {
          if (line.find_first_not_of(" \r\n\t") == std::string::npos) continue;
          heads[i] = read_sort_row(std::move(line));
          heap.push(HeapItem{i});
          break;
        }
        if (inputs[i].bad()) throw std::runtime_error("Sort merge read failed");
      }
      auto target = directory / (group + "-pass-" + std::to_string(pass) + "-" + std::to_string(start));
      std::ofstream out(target, std::ios::binary); if (!out) throw std::runtime_error("Sort merge output failed");
      uint64_t merged_rows = 0;
      while (!heap.empty()) {
        if ((++merged_rows & 4095ULL) == 0) check_trace_cancel(stop);
        const size_t best = heap.top().stream;
        heap.pop();
        out.write(heads[best].line.data(), std::streamsize(heads[best].line.size()));
        out.put('\n');
        std::string line;
        while (std::getline(inputs[best], line)) {
          if (line.find_first_not_of(" \r\n\t") == std::string::npos) continue;
          heads[best] = read_sort_row(std::move(line));
          heap.push(HeapItem{best});
          break;
        }
        if (inputs[best].bad()) throw std::runtime_error("Sort merge read failed");
      }
      out.flush(); if (!out) throw std::runtime_error("Sort merge write failed");
      inputs.clear();
      for (size_t i = start; i < end; ++i) fs::remove(runs[i]);
      next.push_back(target);
    }
    runs = std::move(next); ++pass;
  }
  fs::remove(source); fs::rename(runs[0], source);
}

Json expand_calls(const fs::path& directory, uint64_t budget_bytes, uint64_t max_detail_events, uint64_t timeout_ms,
                  uint64_t initial_detail_bytes, const std::atomic_bool* stop) {
  Json report{{"enabled", false}, {"budgetBytes", budget_bytes}, {"maxDetailEvents", max_detail_events}, {"timeoutMs", timeout_ms}, {"bytesWritten", 0ULL}, {"compactRows", 0ULL}, {"expandedRows", 0ULL}, {"skippedRows", 0ULL}, {"retainedRows", 0ULL}, {"retainedProducers", 0ULL}, {"retainedSequenceRanges", Json::object()}, {"truncated", false}, {"truncationReason", nullptr}, {"truncationProducerKey", nullptr}, {"truncationSequence", nullptr}, {"lastExpandedSequence", nullptr}, {"truncatedWindowSemantics", "compact rows are sorted by producer key (pid/tid/instance/isolate/functionId) then producerSeq; a row budget keeps a per-function prefix, so holes inside the retained seq range are expected and are not evidence of native drops"}, {"elapsedMs", 0ULL}};
  if (!fs::exists(directory / "compact.jsonl")) return report;
  report["enabled"] = true;
  uint64_t written = initial_detail_bytes;
  if (budget_bytes == 0) budget_bytes = UINT64_MAX;
  const auto expansion_started = std::chrono::steady_clock::now();
  auto expansion_elapsed_ms = [&] { return uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - expansion_started).count()); };
  Json last_sequence = nullptr, retained_ranges = Json::object();
  uint64_t retained_rows = 0;
  auto row_sequence = [](const Json& record) -> Json {
    const auto* slot = find_field(record, "producerSeq");
    if (!slot) return Json();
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
    if (detail_row.contains("event") && detail_row["event"].is_object()) {
      auto& detail_event = detail_row["event"];
      if (detail_event.contains("args") && detail_event["args"].is_object()) detail_event["args"].erase("record");
    }
    const auto detail_key = extract_sort_key(detail_row);
    const auto prefix = format_spool_prefix(detail_key);
    auto line = dump(detail_row);
    if (max_detail_events && expanded >= max_detail_events) { truncate("maxDetailEvents", key, row_sequence(record)); return false; }
    if (timeout_ms && expansion_elapsed_ms() > timeout_ms) { truncate("detail-expansion-timeout", key, row_sequence(record)); return false; }
    if (written + line.size() + 1 > budget_bytes) { truncate("detailDecodeBudgetBytes", key, row_sequence(record)); return false; }
    output.write(prefix.data(), std::streamsize(prefix.size()));
    output.write(line.data(), std::streamsize(line.size()));
    output.put('\n');
    if (!output) throw std::runtime_error("Compact call decoder write failed");
    written += line.size() + 1; ++expanded; retain(key, row_sequence(record));
    return true;
  };
  std::string line;
  while (std::getline(input, line)) {
    if ((compact_rows & 1023ULL) == 0) check_trace_cancel(stop);
    if (line.find_first_not_of(" \r\n\t") == std::string::npos) continue;
    ++compact_rows;
    if (!expand_row(parse(strip_spool_header(line)))) { report["truncated"] = true; ++skipped; break; }
  }
  if (input.bad()) throw std::runtime_error("Compact call decoder read failed");
  if (report["truncated"] == true) {
    while (std::getline(input, line)) {
      if ((skipped & 4095ULL) == 0) check_trace_cancel(stop);
      if (line.find_first_not_of(" \r\n\t") != std::string::npos) ++skipped;
    }
  }
  output.flush(); if (!output) throw std::runtime_error("Compact call decoder flush failed");
  report["bytesWritten"] = written; report["compactRows"] = compact_rows; report["expandedRows"] = expanded; report["skippedRows"] = skipped; report["elapsedMs"] = expansion_elapsed_ms();
  report["retainedRows"] = retained_rows; report["retainedProducers"] = retained_ranges.size(); report["retainedSequenceRanges"] = retained_ranges;
  report["lastExpandedSequence"] = last_sequence;
  return report;
}
}
Trace::Trace(const fs::path& file, std::string array_key, uint64_t detail_budget_bytes, uint64_t decode_timeout_ms,
             std::function<void(uint64_t, uint64_t, uint64_t)> progress, uint64_t max_detail_events,
             const std::atomic_bool* stop) {
  directory_ = file.parent_path() / ("decode-cpp-" + uuid()); if (!fs::create_directory(directory_)) throw std::runtime_error("Create decoder temporary directory failed");
  try {
    std::ifstream input(file, std::ios::binary); if (!input) throw std::runtime_error("Open trace failed"); JsonReader reader(input); reader.expect('{'); std::map<std::string, std::ofstream> outputs; std::set<std::string> keys; reader.white();
    const auto decode_started = std::chrono::steady_clock::now(); auto last_report_at = decode_started;
    auto decode_guard = [&](bool force) {
      check_trace_cancel(stop);
      const auto point = std::chrono::steady_clock::now();
      const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(point - decode_started).count();
      if (decode_timeout_ms && elapsed > static_cast<long long>(decode_timeout_ms)) throw std::runtime_error("Native trace decode exceeded decodeTimeout " + std::to_string(decode_timeout_ms) + " ms after " + std::to_string(event_count) + " events and " + std::to_string(reader.consumed()) + " bytes");
      if (progress && (force || point - last_report_at >= std::chrono::milliseconds(1000))) { last_report_at = point; progress(event_count, reader.consumed(), uint64_t(elapsed)); }
    };
    std::map<std::string, SortKey> previous_keys; std::map<std::string, bool> ordered; std::map<std::string, uint64_t> raw_rows;
    uint64_t initial_detail_bytes = 0;
    if (reader.peek() != '}') while (true) {
      auto key = reader.value(); if (!key.is_string()) throw std::runtime_error("Trace root key must be string"); auto name = text(key); if (!keys.insert(name).second) throw std::runtime_error("Duplicate trace root key"); reader.expect(':');
      if (name == array_key) {
        has_array = true; reader.expect('['); reader.white();
        if (reader.peek() != ']') while (true) {
          auto event = reader.value();
          auto row = decoded(std::move(event), event_count++);
          const auto group = std::string(group_for_event_name(str(row.at("event"), "name")));
          auto it = outputs.find(group); if (it == outputs.end()) it = outputs.emplace(group, std::ofstream(directory_ / (group + ".jsonl"), std::ios::binary)).first;
          auto projection = extract_sort_key(row);
          const auto prefix = format_spool_prefix(projection);
          const auto json_line = dump(row);
          if (group == "detail") initial_detail_bytes += json_line.size() + 1;
          auto previous = previous_keys.find(group);
          if (previous == previous_keys.end()) ordered[group] = true;
          else if (compare_sort_key(projection, previous->second, group == "browser")) ordered[group] = false;
          previous_keys[group] = std::move(projection); ++raw_rows[group];
          it->second.write(prefix.data(), std::streamsize(prefix.size()));
          it->second.write(json_line.data(), std::streamsize(json_line.size()));
          it->second.put('\n');
          if (!it->second) throw std::runtime_error("Trace spool write failed");
          if ((event_count & 255ULL) == 0) decode_guard(false);
          reader.white(); if (reader.peek() == ']') break; reader.expect(',');
        }
        reader.expect(']'); decode_guard(true);
      } else properties[name] = reader.value();
      reader.white(); if (reader.peek() == '}') break; reader.expect(',');
    }
    reader.expect('}'); if (!reader.ended()) throw std::runtime_error("Trailing trace JSON");
    for (auto& [key, output] : outputs) { output.flush(); if (!output) throw std::runtime_error("Trace spool flush failed"); } outputs.clear();
    auto sort_group = [&](const std::string& group, bool force = false) {
      check_trace_cancel(stop);
      if (!fs::exists(directory_ / (group + ".jsonl"))) return;
      bool skip = !force && ordered[group];
      sort_statistics[group] = {{"rawRows", raw_rows[group]}, {"sourceOrderValidated", ordered[group]}, {"sortSkipped", skip}, {"expandedCallsRequireSort", force}};
      if (!skip) sort_file(directory_, group, stop);
    };
    sort_group("compact");
    bool compact = fs::exists(directory_ / "compact.jsonl");
    const uint64_t expansion_timeout_ms = decode_timeout_ms ? std::min<uint64_t>(decode_timeout_ms / 2, 420000ULL) : 0;
    detail_expansion = expand_calls(directory_, detail_budget_bytes, max_detail_events, expansion_timeout_ms, initial_detail_bytes, stop);
    detail_expansion["compactStream"] = compact;
    detail_expansion["expansionOrderPreservesSort"] = false;
    detail_expansion["secondSortRequired"] = compact;
    detail_expansion["detailStreamRows"] = raw_rows["detail"];
    for (auto group : {"detail", "browser", "causality", "opcode", "env-probe", "state"}) sort_group(group, group == std::string("detail") && compact);
  } catch (...) { std::error_code ec; fs::remove_all(directory_, ec); throw; }
}
Trace::~Trace() { std::error_code error; fs::remove_all(directory_, error); }
void Trace::each(std::string_view group, const Sink& visit) const {
  const auto file = directory_ / (std::string(group) + ".jsonl");
  if (!fs::exists(file)) return;
  std::ifstream input(file, std::ios::binary);
  if (!input) throw std::runtime_error("Open JSONL failed: " + utf8(file));
  std::string line;
  while (std::getline(input, line)) {
    if (line.find_first_not_of(" \r\n\t") != std::string::npos) visit(parse(strip_spool_header(line)));
  }
  if (input.bad()) throw std::runtime_error("JSONL read failed");
}
Json diagnostics(const Json& properties) {
  auto metadata = field(properties, "metadata", Json::object()); auto stats = field(metadata, "trace_processor_stats"); Json losses = Json::array(), global = Json::array();
  static const std::regex loss("^(data_loss_.*|.*packet_loss|packet_skipped_seq_needs_incremental_state_invalid|traced_(flushes_failed|final_flush_failed|invalid_packets)|json_(parser|tokenizer)_failure|track_event_(parser_errors|tokenizer_errors))$");
  auto lifetime_counter = [](const std::string& name) {
    return name == "traced_chunks_discarded" || name == "traced_patches_discarded"
        || name == "chunks_discarded" || name == "chunks_overwritten" || name == "bytes_overwritten"
        || name == "patches_failed" || name == "readaheads_failed" || name == "readaheads_succeeded"
        || name == "abi_violations" || name == "incremental_sequences_dropped"
        || name == "chunks_committed_out_of_order" || name == "chunks_rewritten";
  };
  std::function<void(const Json&, std::string, std::string)> visit = [&](const Json& value, std::string location, std::string name) {
    if (value.is_array()) { for (size_t i = 0; i < value.size(); ++i) visit(value[i], location + '.' + std::to_string(i), name); return; }
    if (value.is_object()) { for (auto it = value.begin(); it != value.end(); ++it) visit(it.value(), location.empty() ? it.key() : location + '.' + it.key(), it.key()); return; }
    if (!value.is_number() || value <= 0) return;
    std::string flat_metric, flat_index;
    if (name.starts_with("traced_buf_")) {
      flat_metric = name.substr(std::string_view("traced_buf_").size());
      if (location.size() > name.size() + 1 && location.compare(0, name.size(), name) == 0 && location[name.size()] == '.') flat_index = location.substr(name.size() + 1);
    }
    const bool ring_metric_name = flat_metric == "buffer_size" || flat_metric == "bytes_written" || flat_metric == "bytes_read"
        || flat_metric == "bytes_overwritten" || flat_metric == "chunks_written" || flat_metric == "chunks_read"
        || flat_metric == "chunks_discarded" || flat_metric == "chunks_overwritten" || flat_metric == "write_wrap_count"
        || flat_metric == "readaheads_failed" || flat_metric == "readaheads_succeeded";
    bool flat_index_digits = !flat_index.empty();
    for (char c : flat_index) if (c < '0' || c > '9') { flat_index_digits = false; break; }
    if (ring_metric_name) {
      const auto flat_stat = flat_index_digits ? "traced_buf." + flat_index + "." + flat_metric : name;
      global.push_back({{"stat", flat_stat}, {"value", value}, {"scope", "tracing-service-lifetime"}, {"attributedToThisRecordingWindow", false}});
      return;
    }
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
  uint64_t writeWrapCount = 0, patchesFailed = 0, readaheadsFailed = 0;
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
std::string ring_record_mode(const Json& options) {
  if (options.is_object() && options.contains("nativeRecordMode") && options.at("nativeRecordMode").is_string()) return options.at("nativeRecordMode").get<std::string>();
  return "record-until-full";
}
bool ring_continuous(const std::string& mode) {
  return mode == "record-continuously" || mode == "record-as-much-as-possible";
}
Json ring_json(const RingCounters& r, const std::string& record_mode, bool continuous) {
  return Json{{"bufferSize", std::to_string(r.bufferSize)},
              {"bytesWritten", std::to_string(r.bytesWritten)},
              {"bytesRead", std::to_string(r.bytesRead)},
              {"bytesOverwritten", std::to_string(r.bytesOverwritten)},
              {"chunksWritten", std::to_string(r.chunksWritten)},
              {"chunksRead", std::to_string(r.chunksRead)},
              {"chunksDiscarded", std::to_string(r.chunksDiscarded)},
              {"chunksOverwritten", std::to_string(r.chunksOverwritten)},
              {"writeWrapCount", std::to_string(r.writeWrapCount)},
              {"patchesFailed", std::to_string(r.patchesFailed)},
              {"readaheadsFailed", std::to_string(r.readaheadsFailed)},
              {"ringUsagePermille", r.bufferSize == 0 ? std::string("0") : std::to_string(r.bytesWritten >= r.bufferSize ? 1000ULL : r.bytesWritten * 1000 / r.bufferSize)},
              {"recordMode", record_mode},
              {"ringWrapped", r.writeWrapCount > 0 || (r.bufferSize > 0 && r.bytesWritten >= r.bufferSize)},
              {"ringTruncated", r.patchesFailed > 0 || r.bytesOverwritten > 0 || r.chunksOverwritten > 0 || (!continuous && (r.writeWrapCount > 0 || (r.bufferSize > 0 && r.bytesWritten >= r.bufferSize))) || (r.chunksWritten > 0 && r.chunksRead == 0)},
              {"unreadChunks", std::to_string(r.chunksWritten > r.chunksRead ? r.chunksWritten - r.chunksRead : 0)}};
}
bool ring_lost(const RingCounters& r, bool continuous) {
  const bool wrapped = r.writeWrapCount > 0 || (r.bufferSize > 0 && r.bytesWritten >= r.bufferSize);
  const bool replaced = r.bytesOverwritten > 0 || r.chunksOverwritten > 0;
  const bool read_failed = r.patchesFailed > 0;
  return replaced || read_failed || (!continuous && wrapped)
      || (r.chunksWritten > 0 && r.chunksRead == 0);
}
bool ring_observed(const RingCounters& r) {
  return r.bufferSize > 0 || r.bytesWritten > 0 || r.bytesRead > 0 || r.bytesOverwritten > 0
      || r.chunksWritten > 0 || r.chunksRead > 0 || r.chunksOverwritten > 0 || r.writeWrapCount > 0;
}
}

void record_global_counters(Store& store, const Json& stats, const Json& options) {
  const std::string record_mode = ring_record_mode(options);
  const bool continuous = ring_continuous(record_mode);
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
      else if (metric == "patches_failed") ring.patchesFailed = value;
      else if (metric == "readaheads_failed") ring.readaheadsFailed = value;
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
  uint64_t sessions = 0; bool sessions_observed = false;
  for (const auto& counter : counters) if (str(counter, "stat") == "traced_tracing_sessions") { try { sessions = counter_value(counter); sessions_observed = true; } catch (const std::exception&) {} }
  const bool single_session = sessions_observed && sessions <= 1;
  std::map<std::string, std::string> ring_truncation;
  for (const auto& ring_index : ring_order) {
    const auto& ring = rings.at(ring_index);
    if (!ring_lost(ring, continuous)) continue;
    if (!continuous && ring.writeWrapCount > 0) ring_truncation[ring_index] = "write_wrap_count";
    else if (!continuous && ring.bufferSize > 0 && ring.bytesWritten >= ring.bufferSize) ring_truncation[ring_index] = "bytes_written_reached_buffer_size";
    else if (ring.patchesFailed > 0) ring_truncation[ring_index] = "patches_failed";
    else if (ring.bytesOverwritten > 0) ring_truncation[ring_index] = "bytes_overwritten";
    else if (ring.chunksOverwritten > 0) ring_truncation[ring_index] = "chunks_overwritten";
    else ring_truncation[ring_index] = "chunks_written_without_read";
  }
  std::set<std::string> truncation_reported;
  for (const auto& stat : order) {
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
    if (single_session && indexed && ring != nullptr) {
      auto truncation = ring_truncation.find(index);
      if (truncation != ring_truncation.end()) {
        if (truncation_reported.insert(index).second) {
          Json evidence = summary;
          evidence["ringTruncationCause"] = truncation->second;
          evidence["ring"] = ring_json(*ring, record_mode, continuous);
          evidence["dataLossObserved"] = true;
          evidence["interpretation"] = continuous ? "the trace ring replaced a chunk the reader had not drained, or the reader failed patches, so events from this window are absent from trace.json" : "the record-until-full ring filled or wrapped, or the reader failed patches, so events after the truncation point are absent from trace.json";
          store.gap("native-trace-ring-truncated", std::move(evidence), true);
        }
        continue;
      }
    }
    const bool positive = decimal(summary.at("finalValue").get<std::string>()) > 0;
    bool critical = false;
    std::string reason = "native-trace-service-global-counter-aggregated";
    if (discard_stat && single_session && positive) {
      if (ring != nullptr && ring_lost(*ring, continuous)) {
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
        for (const auto& ring_index : ring_order) per[ring_index] = ring_json(rings.at(ring_index), record_mode, continuous);
        accounting["perBuffer"] = per;
      }
      if (indexed) accounting["bufferIndex"] = index;
      summary["ringAccounting"] = accounting;
    }
    if (positive) {
      Json evidence = Json::object();
      if (ring != nullptr) {
        evidence["ring"] = ring_json(*ring, record_mode, continuous);
        evidence["ringOverwritten"] = ring->bytesOverwritten > 0 || ring->chunksOverwritten > 0;
        evidence["ringWroteButNeverDrained"] = ring->chunksWritten > 0 && ring->chunksRead == 0;
      } else {
        evidence["ringBinding"] = "unindexed-service-counter";
      }
      if (indexed) evidence["bufferIndex"] = index;
      summary["ringEvidence"] = evidence;
    }
    const bool informational = !critical && (reason == "native-trace-service-global-counter-aggregated" || reason == "native-trace-chunks-discarded-backpressure");
    if (informational) store.notice(std::move(reason), std::move(summary));
    else store.gap(std::move(reason), std::move(summary), critical);
  }
  if (!ring_order.empty()) {
    Json per = Json::object();
    for (const auto& ring_index : ring_order) per[ring_index] = ring_json(rings.at(ring_index), record_mode, continuous);
    store.notice("native-trace-record-mode", Json{{"recordMode", record_mode}, {"continuous", continuous}, {"perBuffer", per}, {"interpretation", continuous ? "record-continuously keeps the ring accepting writes after wrap; wrap counters are the designed steady state and only replaced chunks or reader failures count as loss" : "record-until-full stops accepting events once the ring is full or wrapped"}});
  }
}
}
