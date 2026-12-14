#include "v8trace/core.h"
#include <algorithm>
#include <array>
#include <zlib.h>
#include <brotli/decode.h>
#include <zstd.h>

namespace v8trace {
namespace {
void need(bool value, const char* error) { if (!value) throw std::runtime_error(error); }
std::string header(const Json& headers, std::string_view key) { if (headers.is_object()) for (auto it = headers.begin(); it != headers.end(); ++it) if (lower(it.key()) == key) return text(it.value()); return ""; }
std::string header_bytes(const Json& record, const char* key) {
  need(field(record, key).is_string(), "Wire header byte representation missing");
  auto encoded = str(record, key); need(encoded.size() % 2 == 0, "Wire header hex length differs");
  auto digit = [](char value) -> unsigned { if (value >= '0' && value <= '9') return value - '0'; if (value >= 'a' && value <= 'f') return value - 'a' + 10; if (value >= 'A' && value <= 'F') return value - 'A' + 10; throw std::runtime_error("Wire header hex digit invalid"); };
  std::string bytes; bytes.reserve(encoded.size() / 2);
  for (size_t at = 0; at < encoded.size(); at += 2) bytes += char((digit(encoded[at]) << 4) | digit(encoded[at + 1]));
  return bytes;
}
std::string decode_body(std::string data, const std::string& encodings, uint64_t maximum) {
  auto types = split(encodings.empty() ? "identity" : encodings, ','); std::reverse(types.begin(), types.end());
  for (auto type : types) {
    type = lower(trim(type)); if (type == "identity") continue;
    std::string output; std::array<char, 65536> chunk{};
    auto append = [&](size_t length) { if (length > maximum - output.size()) throw std::runtime_error("Decoded HTTP body exceeds byte budget"); output.append(chunk.data(), length); };
    if (type == "gzip" || type == "deflate") {
      z_stream stream{}; if (inflateInit2(&stream, type == "gzip" ? 31 : 15) != Z_OK) throw std::runtime_error("HTTP inflater initialization failed"); struct End { z_stream& value; ~End() { inflateEnd(&value); } } end{stream};
      size_t at = 0; int code = Z_OK;
      do {
        if (!stream.avail_in && at < data.size()) { auto size = std::min<size_t>(data.size() - at, 65536); stream.next_in = reinterpret_cast<Bytef*>(data.data() + at); stream.avail_in = uInt(size); at += size; }
        stream.next_out = reinterpret_cast<Bytef*>(chunk.data()); stream.avail_out = uInt(chunk.size()); code = inflate(&stream, Z_NO_FLUSH); append(chunk.size() - stream.avail_out);
        if (code == Z_STREAM_END && type == "gzip" && (stream.avail_in || at < data.size())) { if (inflateReset(&stream) != Z_OK) throw std::runtime_error("Gzip member reset failed"); code = Z_OK; }
        else if (code != Z_OK && code != Z_STREAM_END) throw std::runtime_error("Invalid or unfinished compressed HTTP body");
        if (code == Z_OK && !stream.avail_in && at == data.size() && stream.avail_out) throw std::runtime_error("Unfinished compressed HTTP body");
      } while (code != Z_STREAM_END);
      if (stream.avail_in || at != data.size()) throw std::runtime_error("Trailing compressed HTTP bytes");
    } else if (type == "br") {
      auto state = BrotliDecoderCreateInstance(nullptr, nullptr, nullptr); if (!state) throw std::runtime_error("Brotli initialization failed"); struct End { BrotliDecoderState* value; ~End() { BrotliDecoderDestroyInstance(value); } } end{state}; const uint8_t* input = reinterpret_cast<const uint8_t*>(data.data()); size_t available = data.size();
      while (true) { size_t out_size = chunk.size(); auto out = reinterpret_cast<uint8_t*>(chunk.data()); auto code = BrotliDecoderDecompressStream(state, &available, &input, &out_size, &out, nullptr); append(chunk.size() - out_size); if (code == BROTLI_DECODER_RESULT_SUCCESS) { if (available) throw std::runtime_error("Trailing Brotli bytes"); break; } if (code != BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) throw std::runtime_error("Invalid or unfinished Brotli body"); }
    } else if (type == "zstd") {
      auto state = ZSTD_createDStream(); if (!state) throw std::runtime_error("Zstd initialization failed"); struct End { ZSTD_DStream* value; ~End() { ZSTD_freeDStream(value); } } end{state}; ZSTD_initDStream(state); ZSTD_inBuffer input{data.data(), data.size(), 0}; size_t remaining = 1;
      while (input.pos < input.size || remaining) { ZSTD_outBuffer out{chunk.data(), chunk.size(), 0}; auto before = input.pos; remaining = ZSTD_decompressStream(state, &out, &input); if (ZSTD_isError(remaining)) throw std::runtime_error("Invalid Zstd HTTP body"); append(out.pos); if (before == input.pos && !out.pos && remaining) throw std::runtime_error("Unfinished Zstd HTTP body"); }
    } else throw std::runtime_error("Unsupported content encoding: " + type);
    data = std::move(output);
  }
  return data;
}
struct Sequence {
  uint64_t prefix = 0; std::set<uint64_t> pending; std::map<uint64_t, uint64_t> windows;
  bool insert(uint64_t n) { if (n <= prefix || pending.contains(n)) return false; if (n == prefix + 1) { prefix = n; while (pending.erase(prefix + 1)) ++prefix; } else pending.insert(n); return true; }
};
struct Request {
  std::string key;
  Json scope, request, response, completion, redirect, redirect_drain, response_end, request_end, upload, reuse, actual_headers, redirect_capture, redirect_end, upload_attempts, wire_headers;
  Json wire_header_attempts = Json::array();
  Json source_start, source_end;
  std::vector<std::string> errors;
  std::vector<std::string> rebound_upload_ids;
  bool body_overridden_exact = false;
  std::optional<double> started, finished;
  uint64_t request_bytes = 0, response_bytes = 0, source_bytes = 0;
  bool request_budget = false, response_budget = false, source_budget = false;
  fs::path request_file, response_file, source_file;
  Json trace_gaps = Json::array();
  uint64_t trace_gap_bytes = 0;
};
class BodySpool {
 public:
  explicit BodySpool(Store& store) : root(store.filename("native-output/body-cpp-" + uuid())) { if (!fs::create_directory(io_path(root))) throw std::runtime_error("Create body spool failed"); }
  ~BodySpool() { handles.clear(); std::error_code error; fs::remove_all(io_path(root), error); }
  void append(fs::path& file, const std::string& key, std::string_view bytes) { if (file.empty()) file = io_path(root / sha256(key)); auto name = utf8(file); auto it = handles.find(name); if (it == handles.end()) { if (handles.size() >= 32) handles.erase(handles.begin()); it = handles.emplace(name, std::ofstream(file, std::ios::binary | std::ios::app)).first; } it->second.write(bytes.data(), std::streamsize(bytes.size())); if (!it->second) throw std::runtime_error("HTTP body spool write failed"); }
  void flush() { for (auto& [name, handle] : handles) { handle.flush(); if (!handle) throw std::runtime_error("HTTP spool flush failed"); } handles.clear(); }
 private:
  fs::path root; std::map<std::string, std::ofstream> handles;
};
}
std::string net_error_name(int64_t code) {
  switch (code) {
    case 0: return "OK";
    case -2: return "ERR_FAILED";
    case -3: return "ERR_ABORTED";
    case -6: return "ERR_FILE_NOT_FOUND";
    case -7: return "ERR_TIMED_OUT";
    case -9: return "ERR_UNEXPECTED";
    case -21: return "ERR_NETWORK_CHANGED";
    case -100: return "ERR_CONNECTION_CLOSED";
    case -101: return "ERR_CONNECTION_RESET";
    case -102: return "ERR_CONNECTION_REFUSED";
    case -103: return "ERR_CONNECTION_ABORTED";
    case -104: return "ERR_CONNECTION_FAILED";
    case -105: return "ERR_NAME_NOT_RESOLVED";
    case -106: return "ERR_INTERNET_DISCONNECTED";
    case -107: return "ERR_SSL_PROTOCOL_ERROR";
    case -109: return "ERR_ADDRESS_UNREACHABLE";
    case -118: return "ERR_CONNECTION_TIMED_OUT";
    case -130: return "ERR_PROXY_CONNECTION_FAILED";
    case -137: return "ERR_NAME_RESOLUTION_FAILED";
    case -324: return "ERR_EMPTY_RESPONSE";
    case -337: return "ERR_HTTP2_PROTOCOL_ERROR";
    case -354: return "ERR_INCOMPLETE_CHUNKED_ENCODING";
    case -379: return "ERR_HTTP_RESPONSE_CODE_FAILURE";
    default: return std::string();
  }
}
void import_browser(Trace& trace, Store& store, const Json& o, const Json* native_diagnostics) {
  const bool cdp = str(o, "transport") == "cdp"; std::set<std::string> enabled; Json counts = Json::object();
  // A native env probe is selected by its own flags, not by hooks. Include the
  // env browser channel whenever either path is on; CDP still only carries http.
  for (auto [key, channel] : std::vector<std::pair<std::string, std::string>>{{"hooks", "env"}, {"http", "http"}, {"scripts", "script"}, {"consoleEvents", "console"}, {"exceptionEvents", "exception"}, {"contextEvents", "lifecycle"}}) if ((field(o, key, false) == true || (channel == "env" && env_selected(o))) && (!cdp || (channel == "http" && field(o, "redirectBodies", false) == true))) { enabled.insert(channel); counts[channel] = 0; }
  if (enabled.empty()) return;
  uint64_t browser_records = 0, disabled_channel_records = 0, cdp_filtered_records = 0, causality_records = 0, failed_requests = 0;
  std::map<std::string, uint64_t> native_channel_records;
  Json failed_request_list = Json::array(), failure_reasons = Json::object();
  std::map<std::string, Sequence> sequences, realm_sequences; std::map<std::string, std::string> last_isolate; std::map<std::string, std::pair<bool, bool>> realms;
  std::map<std::string, Request> requests; std::map<std::string, std::vector<std::string>> uploads; std::set<std::string> scripts, object_observers, body_overridden_urls, claimed_uploads; uint64_t invalid = 0;
  BodySpool spool(store); auto maximum = o.at("maxBodyBytes").get<uint64_t>();
  bool native_trace_loss = false; if (native_diagnostics) { const auto losses = field(*native_diagnostics, "losses"); native_trace_loss = losses.is_array() && !losses.empty(); }
  auto bad = [&](Request& value, const std::string& reason, Json details = Json::object(), bool critical = true) { value.errors.push_back(reason); details["requestId"] = value.key; store.gap(reason, std::move(details), critical); };
  auto origin_of = [](std::string value) -> std::string {
    value = lower(trim(std::move(value)));
    auto scheme = value.find("://");
    if (scheme == std::string::npos) return "";
    auto start = scheme + 3;
    auto end = value.find_first_of("/?#", start);
    auto origin = value.substr(0, end == std::string::npos ? value.size() : end);
    for (const auto* opaque : {"chrome://", "chrome-extension://", "devtools://", "data:", "about:", "blob:", "filesystem:"}) if (origin.starts_with(opaque)) return "";
    return origin;
  };
  auto open_scope = [&](const Request& value) -> Json {
    Json result = Json::object();
    const auto target = origin_of(str(o, "url"));
    const auto request_url = str(value.request, "url");
    const auto request_origin = origin_of(request_url);
    const auto headers = !value.actual_headers.is_null() ? value.actual_headers : field(value.request, "headers");
    const auto dest = lower(header(headers, "sec-fetch-dest"));
    const auto mode = lower(header(headers, "sec-fetch-mode"));
    const auto site = lower(header(headers, "sec-fetch-site"));
    const bool navigation = dest == "document" || dest == "iframe" || dest == "frame" || dest == "embed" || dest == "object";
    const bool cross_origin = !target.empty() && !request_origin.empty() && target != request_origin;
    const bool cross_origin_navigation = navigation && cross_origin;
    const bool background_dest = !dest.empty() && !navigation;
    result["targetOrigin"] = target;
    result["requestOrigin"] = request_origin;
    result["secFetchDest"] = dest;
    result["secFetchMode"] = mode;
    result["secFetchSite"] = site;
    result["method"] = str(value.request, "method");
    result["url"] = request_url;
    const bool bare_same_origin_resource = !navigation && !cross_origin && !background_dest && dest.empty() && mode.empty() && site.empty() && str(value.request, "layer") == "resource";
    result["openAtStopScope"] = cross_origin_navigation ? "background" : navigation ? "target" : cross_origin ? "background" : background_dest ? "background" : bare_same_origin_resource ? "subresource" : "target";
    result["openAtStopReason"] = cross_origin_navigation ? "cross-origin-navigation" : navigation ? "navigation-destination" : cross_origin ? "cross-origin" : background_dest ? "non-navigation-destination" : bare_same_origin_resource ? "same-origin-subresource-unclassified" : "unclassified";
    return result;
  };
  auto open_gap = [&](Request& value, const Json& boundary, const std::string& reason, Json details) {
    value.errors.push_back(reason);
    details["requestId"] = value.key;
    const bool target_document = str(boundary, "openAtStopScope") == "target" && str(boundary, "openAtStopReason") != "same-origin-subresource-unclassified";
    for (const auto* key : {"openAtStopScope", "openAtStopReason", "targetOrigin", "requestOrigin", "secFetchDest", "secFetchMode", "secFetchSite", "url", "method", "layer", "requestOpenAtStop"}) details[key] = field(boundary, key);
    details["criticalForTargetDocument"] = target_document;
    if (!target_document) {
      details["classification"] = str(boundary, "openAtStopScope") == "background" ? "background-request-open-at-flush" : "same-origin-subresource-open-at-flush";
      store.notice(reason, std::move(details));
      return;
    }
    store.gap(reason, std::move(details), true);
  };
  trace.each("browser", [&](const Json& row) {
    auto record = row.at("record"), event = row.at("event");
    ++browser_records;
    auto channel = str(record, "channel"), kind = str(record, "kind");
    ++native_channel_records[channel];
    if (channel == "causality") { ++causality_records; return; }
    try {
      need(str(record, "schema") == "v8trace/browser/1" && str(event, "cat").find("disabled-by-default-v8." + channel) != std::string::npos && (str(record, "producer") == "v8" || str(record, "producer") == "chromium") && safe_uint(field(event, "pid")) && safe_uint(field(event, "tid")) && field(event, "ts").is_number(), "Invalid native browser record");
      if (cdp && channel != "http") { ++cdp_filtered_records; return; }
      if (!enabled.contains(channel)) { ++disabled_channel_records; return; }
      auto sequence = decimal(str(record, "producerSeq")); need(sequence > 0, "Invalid browser sequence");
      auto owner = text(event.at("pid")) + '/' + text(event.at("tid")); auto base_key = owner + '/' + str(record, "producer") + '/' + channel;
      const auto isolate = str(record, "isolateId");
      auto key = base_key; if (!isolate.empty()) key += "/isolate:" + isolate;
      if (kind == "wasm-override-applied") key += "/wasm-override";
      auto& previous_isolate = last_isolate[base_key];
      if (!isolate.empty() && previous_isolate != isolate) { if (!previous_isolate.empty()) store.notice("browser-producer-isolate-epoch", {{"key", base_key}, {"isolateId", isolate}, {"previousIsolateId", previous_isolate}}); previous_isolate = isolate; }
      if (!sequences[key].insert(sequence)) store.gap("browser-duplicate-sequence", {{"key", key}, {"sequence", str(record, "producerSeq")}});
      if (safe_uint(field(event, "v8traceWindow"))) sequences[key].windows[sequence] = field(event, "v8traceWindow").get<uint64_t>();
      Json scope{{"processId", event.at("pid")}, {"threadId", event.at("tid")}, {"traceTimestampMicroseconds", event.at("ts")}, {"contextId", field(record, "contextId")}, {"isolateId", field(record, "isolateId")}, {"isolateAddress", field(record, "isolateAddress")}, {"realmId", field(record, "realmId")}, {"fidelity", "native-" + channel}, {"scopeConclusion", "native-scope-only"}};
      if (field(o, "objectSnapshots", false) == true && (channel == "console" || channel == "exception")) { auto config = field(record, "objectObservation"); need(str(config, "schema") == "v8trace/objects/1" && field(config, "enabled") == true && field(config, "depth") == o.at("objectDepth") && field(config, "nodes") == o.at("objectNodes") && field(config, "properties") == o.at("objectProperties") && field(config, "invokesGetters") == false && field(config, "invokesProxyTraps") == false, "Browser object observation config mismatch"); object_observers.insert(owner + '/' + channel); }
      if (channel == "console" && safe_uint(field(record, "typeCode"))) { static const std::vector<std::string> names{"log", "debug", "info", "error", "warn", "dir", "dirxml", "table", "trace", "startGroup", "startGroupCollapsed", "endGroup", "clear", "assert", "timeEnd", "count"}; auto code = record.at("typeCode").get<uint64_t>(); record["apiType"] = code < names.size() ? names[size_t(code)] : "unknown-" + std::to_string(code); }
      if (channel == "env") {
        if (kind == "hook-skipped") {
          const auto skipped_url = str(record, "url");
          const bool privileged_scheme = skipped_url.starts_with("chrome://") || skipped_url.starts_with("chrome-untrusted://") || skipped_url.starts_with("chrome-extension://") || skipped_url.starts_with("devtools://");
          need(str(record, "reason") == "privileged-browser-realm" && field(record, "identityChanged") == false && privileged_scheme, "Unexpected hook scope exclusion");
        }
        else {
          auto realm = text(event.at("pid")) + '/' + text(field(record, "realmId")); auto& status = realms[realm];
          if (kind == "hook-install-failed") store.gap("env-native-install-failed", scope);
          if (kind == "hook-installed") status.first = true;
          if (kind == "hook") { auto hook = parse(str(record, "hookRecord")); need(safe_uint(field(hook, "producerSeq"), true) && field(hook, "kind").is_string(), "Invalid env hook payload"); if (!realm_sequences[realm].insert(hook.at("producerSeq").get<uint64_t>())) store.gap("env-duplicate-sequence", {{"realm", realm}}); auto hook_kind = str(hook, "kind"); if (hook_kind == "ready") status.second = true; if (hook_kind == "budget" || hook_kind == "gap" || hook_kind == "install-failed") store.gap("env-producer-gap", {{"scope", scope}, {"hook", hook}}); hook.update({{"url", field(record, "url")}, {"transport", "native"}, {"identityChanged", true}}); if (store.event("env", hook_kind, hook, scope)) counts["env"] = counts.at("env").get<uint64_t>() + 1; return; }
        }
      } else if (channel == "lifecycle") {
        need(kind == "context-created" || kind == "context-destroyed", "Invalid native lifecycle event kind");
        if (kind == "context-created") {
          Json ctx_row = scope;
          ctx_row["kind"] = kind;
          ctx_row["transport"] = "native";
          ctx_row["lifecycleProtocol"] = str(record, "lifecycleProtocol", "v8trace/lifecycle/1");
          ctx_row["context"] = {{"id", field(record, "contextId")}, {"url", field(record, "url")}, {"realmKind", field(record, "realmKind")}, {"isMainWorld", field(record, "isMainWorld")}, {"isMainFrame", field(record, "isMainFrame")}, {"worldId", field(record, "worldId")}};
          store.append("catalog/contexts.jsonl", std::move(ctx_row));
        }
      } else if (channel == "script") {
        if (kind == "script-override-applied") {
          need(field(record, "url").is_string() && field(record, "urlPattern").is_string(), "Native script override record missing url");
          store.notice("script-override-applied", record);
        } else if (kind == "wasm-override-applied") {
          need(field(record, "url").is_string() && field(record, "urlPattern").is_string(), "Native wasm override record missing url");
          store.notice("wasm-override-applied", record);
        } else {
          need(field(record, "source").is_string() && field(record, "url").is_string(), "Native script source missing"); auto source = str(record, "source"), units = utf16le(source); auto identity = text(event.at("pid")) + '/' + text(field(record, "isolateAddress")) + '/' + text(field(record, "scriptId")) + '/' + sha256(units) + '/' + kind;
          auto source_utf8 = store.blob(replacement_utf8(source), "native-script-source-utf8");
          auto source_utf16 = store.blob(units, "native-script-source-utf16le-lossless");
          if (scripts.insert(identity).second) { Json catalog = scope; for (auto name : {"scriptId", "url", "kind", "compilationKind", "isModule", "lineOffset", "columnOffset"}) catalog[name] = field(record, name); catalog["source"] = source_utf8; catalog["sourceUtf16"] = source_utf16; catalog["sourceCodeUnits"] = units.size() / 2; store.append("catalog/scripts.jsonl", catalog); }
          record["source"] = std::move(source_utf8); record["sourceUtf16"] = std::move(source_utf16);
          record["sourceCodeUnits"] = units.size() / 2; record["sourceStorageProtocol"] = "v8trace/native-script-source/2";
        }
      } else if (channel == "http") {
        if (kind == "network-override-applied" || kind == "ws-override-applied") {
          need(field(record, "url").is_string() && field(record, "urlPattern").is_string(), "Native network/WS override record missing url");
          if (kind == "network-override-applied" && str(record, "stage") == "request-body") {
            const auto rid = str(record, "requestId");
            const auto uid = str(record, "uploadStreamId");
            if (!rid.empty()) {
              auto rkey = text(event.at("pid")) + '/' + rid;
              auto& rval = requests[rkey];
              if (rval.key.empty()) { rval.key = rkey; rval.scope = scope; }
              rval.body_overridden_exact = true;
              if (!uid.empty()) rval.rebound_upload_ids.push_back(uid);
            } else {
              body_overridden_urls.insert(text(event.at("pid")) + '|' + str(record, "url"));
            }
          }
          store.notice(kind, record);
          return;
        }
        need(field(record, "requestId").is_string(), "HTTP request ID missing"); auto request_key = text(event.at("pid")) + '/' + str(record, "requestId"); auto& value = requests[request_key]; if (value.key.empty()) { value.key = request_key; value.scope = scope; }
        if (kind == "request") { value.request = record; value.started = event.at("ts").get<double>(); }
        else if (kind == "request-upload-rebind") {
          const auto new_uid = str(record, "uploadStreamId");
          value.body_overridden_exact = true;
          if (!new_uid.empty()) {
            value.rebound_upload_ids.push_back(new_uid);
            if (value.request.is_object()) {
              value.request["uploadStreamId"] = new_uid;
              value.request["requestBodyPresent"] = true;
            }
          }
        }
        else if (kind == "request-headers") value.actual_headers = field(record, "headers");
        else if (kind == "request-wire-headers") {
          need(str(record, "wireHeadersProtocol") == "v8trace/http-wire-headers/1", "Wire header protocol differs");
          need(decimal(str(record, "wireAttempt")) == value.wire_header_attempts.size() + 1, "Wire header attempt sequence differs");
          need(field(record, "headers").is_object() && field(record, "headerPairs").is_array() && field(record, "requestLine").is_string(), "Wire header fields missing");
          need(header_bytes(record, "requestLineBytesHex") == str(record, "requestLine"), "Wire request line byte representation differs");
          Json fields = Json::object();
          for (const auto& pair : record.at("headerPairs")) {
            need(field(pair, "name").is_string() && (field(pair, "value").is_string() || field(pair, "value").is_null()), "Wire header pair invalid");
            need(header_bytes(pair, "nameBytesHex") == str(pair, "name"), "Wire header name byte representation differs");
            auto bytes = header_bytes(pair, "valueBytesHex");
            if (field(pair, "value").is_string()) need(bytes == str(pair, "value"), "Wire header value byte representation differs");
            fields[str(pair, "name")] = pair.at("value");
          }
          const auto& headers = record.at("headers");
          need(fields.size() == headers.size(), "Wire header dictionary and ordered pairs differ");
          for (auto it = fields.begin(); it != fields.end(); ++it) need(headers.contains(it.key()) && headers.at(it.key()) == it.value(), "Wire header dictionary and ordered pairs differ");
          value.wire_headers = record; record["traceTimestampMicroseconds"] = event.at("ts"); value.wire_header_attempts.push_back(record);
        }
        else if (kind == "response") value.response = record;
        else if (kind == "redirect") value.redirect = record;
        else if (kind == "reuse-resource") value.reuse = record;
        else if (kind == "upload-init") { value.upload = record; value.started = event.at("ts").get<double>(); uploads[text(event.at("pid")) + '/' + str(record, "uploadStreamId")].push_back(request_key); }
        else if (kind == "redirect-body-start") { need(str(record, "bodyProtocol") == "v8trace/redirect-body/1" && field(record, "url").is_string() && str(record, "bodyRepresentation") == "encoded-network-bytes", "Invalid redirect body start"); if (!value.redirect_drain.is_null()) bad(value, "http-redirect-body-duplicate-start"); value.redirect_drain = record; }
        else if (kind == "request-source-start") {
          need(str(record, "bodyProtocol") == "v8trace/request-source/1" && field(record, "elements").is_array() && field(record, "allBytes").is_boolean(), "Invalid request source start");
          uint64_t total = 0, index = 0; bool all_bytes = true;
          for (const auto& element : record.at("elements")) {
            need(safe_uint(field(element, "index")) && element.at("index").get<uint64_t>() == index++, "Invalid request source element index");
            auto type = str(element, "type"); need(type == "bytes" || type == "file" || type == "data-pipe" || type == "chunked-data-pipe", "Invalid request source element type");
            if (type == "bytes") { auto bytes = decimal(str(element, "bytes")); need(bytes <= UINT64_MAX - total, "Request source length overflow"); total += bytes; } else all_bytes = false;
          }
          need(field(record, "allBytes") == all_bytes && (all_bytes ? decimal(str(record, "expectedBytes")) == total : field(record, "expectedBytes").is_null()), "Request source manifest differs");
          if (!value.source_start.is_null()) bad(value, "http-request-source-duplicate-start");
          value.source_start = record;
        } else if (kind == "request-source-end") {
          need(!value.source_start.is_null() && str(record, "bodyProtocol") == "v8trace/request-source/1" && field(record, "complete").is_boolean(), "Invalid request source end"); decimal(str(record, "bytes"));
          if (!value.source_end.is_null()) bad(value, "http-request-source-duplicate-end");
          value.source_end = record;
        } else if (kind == "body-chunk-gap") {
          auto direction = str(record, "direction"); need(direction == "request" || direction == "response" || direction == "request-source", "Invalid gap direction");
          auto begin = decimal(str(record, "offset")); auto lost = decimal(str(record, "lostBytes")); need(lost > 0, "Empty body gap");
          auto& count = direction == "request-source" ? value.source_bytes : direction == "request" ? value.request_bytes : value.response_bytes;
          if (begin != count) bad(value, "http-body-offset-gap", {{"direction", direction}, {"expected", count}, {"actual", begin}, {"via", "body-chunk-gap"}});
          need(begin <= UINT64_MAX - lost, "HTTP gap length overflow");
          count = begin + lost;
          value.trace_gap_bytes += lost;
          value.trace_gaps.push_back({{"direction", direction}, {"begin", begin}, {"bytes", lost}, {"layer", str(record, "layer")}});
          auto& budget = direction == "request-source" ? value.source_budget : direction == "request" ? value.request_budget : value.response_budget;
          if (count > maximum) { if (!budget) bad(value, "http-body-budget", {{"direction", direction}, {"limit", maximum}}); budget = true; }
        } else if (kind == "body-chunk") {
          auto direction = str(record, "direction"); need(direction == "request" || direction == "response" || direction == "request-source", "Invalid body direction");
          if (direction == "request-source") need(field(value.source_start, "allBytes") == true, "Request source chunks lack a bytes-only manifest"); auto bytes = unbase64(str(record, "base64")); auto offset = decimal(str(record, "offset")); need(safe_uint(field(record, "bytes")) && bytes.size() == record.at("bytes").get<uint64_t>(), "Body byte count mismatch");
          auto& count = direction == "request-source" ? value.source_bytes : direction == "request" ? value.request_bytes : value.response_bytes; auto& budget = direction == "request-source" ? value.source_budget : direction == "request" ? value.request_budget : value.response_budget; auto& file = direction == "request-source" ? value.source_file : direction == "request" ? value.request_file : value.response_file;
          if (offset != count) bad(value, "http-body-offset-gap", {{"direction", direction}, {"expected", count}, {"actual", offset}}); need(offset <= UINT64_MAX - bytes.size(), "HTTP offset overflow"); count = offset + bytes.size();
          if (count > maximum) { if (!budget) bad(value, "http-body-budget", {{"direction", direction}, {"limit", maximum}}); budget = true; }
          else if (!budget) spool.append(file, request_key + '/' + direction, bytes);
        } else if (kind == "request-body-end") value.request_end = record;
        else if (kind == "response-body-end") { if (!value.redirect_drain.is_null()) { need(str(record, "bodyProtocol") == "v8trace/redirect-body/1" && field(record, "complete").is_boolean() && field(record, "errorCode").is_number_integer() && field(record, "reason").is_string(), "Invalid redirect body end"); decimal(str(record, "bytes")); if (!value.response_end.is_null()) bad(value, "http-redirect-body-duplicate-end"); } value.response_end = record; }
        else if (kind == "complete") { if (!value.completion.is_null()) bad(value, "http-duplicate-completion"); value.completion = record; value.finished = event.at("ts").get<double>(); }
        else if (kind == "body-tee-failed") bad(value, "http-native-tee-failed");
      }
      if (store.event(channel, kind, record, scope)) counts[channel] = counts.at(channel).get<uint64_t>() + 1;
    } catch (const std::exception& e) { ++invalid; store.gap("browser-normalization-error", {{"channel", field(record, "channel")}, {"kind", field(record, "kind")}, {"error", e.what()}}); }
  });
  spool.flush();
  Json auto_segment_windows = Json::array();
  try { auto windows_file = store.filename("recording-windows.json"); if (fs::exists(windows_file)) auto_segment_windows = field(load_json(windows_file), "autoSegmentWindows", Json::array()); } catch (const std::exception&) {}
  uint64_t derived_gaps = 0;
  for (auto& [key, state] : sequences) {
    uint64_t expected = state.prefix + 1;
    for (auto n : state.pending) {
      if (n != expected) {
        Json details{{"key", key}, {"expected", std::to_string(expected)}, {"actual", std::to_string(n)}};
        if (n > expected) details["missingCount"] = n - expected;
        const uint64_t from_window = state.windows.count(expected - 1) ? state.windows.at(expected - 1) : 0;
        const uint64_t to_window = state.windows.count(n) ? state.windows.at(n) : 0;
        if (from_window && to_window) { details["fromWindow"] = from_window; details["toWindow"] = to_window; }
        if (native_trace_loss) { details["derivedFromNativeTraceLoss"] = true; details["classification"] = "sequence-hole-consequence-of-native-trace-loss"; ++derived_gaps; store.gap("browser-producer-gap", std::move(details), false); }
        else if (n == expected + 1 && from_window != 0 && to_window == from_window + 1 && auto_segment_windows.is_array() && !auto_segment_windows.empty()) {
          details["classification"] = "auto-segment-pause-window";
          details["cause"] = "auto-segment-pause";
          details["gapAtAutoSegmentBoundary"] = true;
          details["autoSegmentWindows"] = auto_segment_windows;
          ++derived_gaps;
          store.gap("browser-producer-gap", std::move(details), false);
        }
        else store.gap("browser-producer-gap", std::move(details));
      }
      expected = n + 1;
    }
  }
  for (auto& [key, value] : requests) if (!value.reuse.is_null() && !value.response_bytes) {
    std::vector<Request*> candidates; for (auto& [other_key, other] : requests) if (field(other.scope, "processId") == field(value.scope, "processId") && str(other.request, "layer") == "resource" && field(other.request, "resourceIdentifier") == field(value.reuse, "sourceIdentifier") && field(other.completion, "success") == true) candidates.push_back(&other);
    if (candidates.size() == 1) { auto& original = *candidates[0]; value.response_file = original.response_file; value.response_bytes = original.response_bytes; value.response_budget = original.response_budget; if (field(original.completion, "pipe") == true) value.response_end = original.response_end; if (value.completion.is_null()) value.completion = Json::object(); value.completion["bytes"] = std::to_string(original.response_bytes); value.completion["pipe"] = field(original.completion, "pipe"); }
  }
  std::map<std::string, std::string> attached;
  auto attach = [&](Request& value, const std::string& drain_key, bool callback) {
    if (auto found = attached.find(drain_key); found != attached.end()) {
      if (found->second != value.key) bad(value, "http-redirect-body-multiple-parents");
      return;
    }
    if (!value.redirect_capture.is_null()) { bad(value, "http-redirect-body-multiple-streams"); return; }
    auto found = requests.find(drain_key); Request* drain = found == requests.end() ? nullptr : &found->second;
    const std::string drain_url = drain ? str(drain->redirect_drain, "url") : std::string{};
    const std::string parent_url = str(value.request, "url");
    const bool same_url = drain && drain_url == parent_url;
    const bool same_origin = drain && !origin_of(drain_url).empty() && origin_of(drain_url) == origin_of(parent_url);
    bool valid = drain && str(drain->redirect_drain, "bodyProtocol") == "v8trace/redirect-body/1"
        && (same_url || same_origin)
        && str(drain->response_end, "bodyProtocol") == "v8trace/redirect-body/1";
    if (drain && !same_url && same_origin)
      store.notice("http-redirect-body-url-drift", {{"requestId", value.key}, {"drainRequestId", drain_key}, {"drainUrl", drain_url}, {"requestUrl", parent_url}, {"classification", "chromium-redirect-hop-url-drift-id-linked"}, {"interpretation", "redirect body stream and parent request share the redirect-body id; Chromium reports a post-redirect URL on the parent record"}});
    if (callback) valid = valid && str(value.redirect, "redirectBodyProtocol") == "v8trace/redirect-body/1";
    if (drain && (drain->redirect_drain.contains("parentRequestId") || drain->redirect_drain.contains("parentRequestProtocol")))
      valid = valid && str(drain->redirect_drain, "parentRequestProtocol") == "v8trace/http-parent/1"
          && str(drain->redirect_drain, "parentRequestId") == str(value.request, "requestId");
    if (drain) attached.emplace(drain_key, value.key);
    value.redirect_capture = {{"requestId", drain_key}, {"protocol", "v8trace/redirect-body/1"}, {"attachment", callback ? "redirect-callback" : "native-parent-identity"},
        {"complete", false}, {"abortedByRequest", false}, {"reason", valid ? field(drain->response_end, "reason") : Json("missing-or-mismatched-stream")},
        {"errorCode", drain ? field(drain->response_end, "errorCode") : Json(nullptr)}};
    bool aborted = false;
    if (valid) {
      value.response_file = drain->response_file; value.response_bytes = drain->response_bytes; value.response_budget = drain->response_budget;
      value.redirect_end = drain->response_end; value.errors.insert(value.errors.end(), drain->errors.begin(), drain->errors.end());
      bool bytes_valid = decimal(str(drain->response_end, "bytes")) == drain->response_bytes && drain->errors.empty() && !drain->response_budget;
      value.redirect_capture["complete"] = bytes_valid && field(drain->response_end, "complete") == true
          && field(drain->response_end, "errorCode") == 0 && str(drain->response_end, "reason") == "eof";
      aborted = bytes_valid && field(value.completion, "success") == false && field(value.completion, "errorCode").is_number_integer()
          && field(value.completion, "errorCode").get<int64_t>() < 0 && field(drain->response_end, "complete") == false
          && field(drain->response_end, "errorCode") == -3 && str(drain->response_end, "reason") == "cancelled";
      value.redirect_capture["abortedByRequest"] = aborted;
      if (value.response.is_null() && field(drain->redirect_drain, "response").is_object()) value.response = drain->redirect_drain.at("response");
      if (!value.response.is_null()) value.response["bodyRepresentation"] = "encoded-network-bytes";
    }
    if (!callback && field(value.completion, "success") != false) bad(value, "http-redirect-notification-unobserved");
    if (field(value.redirect_capture, "complete") != true && !aborted) {
      const std::string hop_length = header(field(value.response, "headers"), "content-length");
      const Json hop_status = field(value.response, "status");
      const bool hop_empty_body = hop_length == "0" && !value.response_bytes
          && str(value.redirect_capture, "reason") == "missing-or-mismatched-stream"
          && field(value.redirect_capture, "errorCode").is_null()
          && hop_status.is_number_integer() && hop_status.get<int64_t>() >= 300 && hop_status.get<int64_t>() < 400;
      if (hop_empty_body) {
        value.redirect_capture["complete"] = true;
        value.redirect_capture["emptyBodyHop"] = true;
        store.notice("http-redirect-body-empty-body-hop", {{"requestId", value.key}, {"status", hop_status}, {"contentLength", hop_length}, {"classification", "declared-zero-body-redirect-hop"}, {"interpretation", "3xx hop declared content-length 0; Chromium emits no redirect body stream, so zero bytes is the complete hop body"}});
      } else bad(value, "http-redirect-body-capture-incomplete", {{"capture", value.redirect_capture}});
    }
  };
  for (auto& [key, value] : requests) if (str(value.request, "layer") == "network" && !str(value.redirect, "redirectBodyId").empty())
    attach(value, text(field(value.scope, "processId")) + '/' + str(value.redirect, "redirectBodyId"), true);
  for (auto& [key, value] : requests) if (!value.redirect_drain.is_null() && !str(value.redirect_drain, "parentRequestId").empty()) {
    auto parent_key = text(field(value.scope, "processId")) + '/' + str(value.redirect_drain, "parentRequestId"); auto parent = requests.find(parent_key);
    if (str(value.redirect_drain, "parentRequestProtocol") != "v8trace/http-parent/1" || parent == requests.end() || str(parent->second.request, "layer") != "network")
      bad(value, "http-redirect-parent-not-observed", {{"parentRequestId", parent_key}});
    else attach(parent->second, key, false);
  }
  auto errors_excluding_peer_gaps = [](const Request& value) {
    for (const auto& error : value.errors) if (error != "http-body-offset-gap" && error != "http-native-tee-pause-gap") return false;
    return true;
  };
  auto tee_pause_explains_body = [&](const Request& value, const std::string& reject) {
    if (!value.trace_gap_bytes) return false;
    if (reject != "stored-file-size-mismatch" && reject != "end-bytes-mismatch") return false;
    return errors_excluding_peer_gaps(value);
  };
  auto body = [&](Request& value, bool request, const Json& end, int64_t expected = -1, std::string* why = nullptr) -> std::optional<std::string> {
    auto note = [&](const char* reason) { if (why) *why = reason; };
    auto bytes = request ? value.request_bytes : value.response_bytes; auto budget = request ? value.request_budget : value.response_budget; auto file = request ? value.request_file : value.response_file;
    if (budget) { note("body-budget-exceeded"); return std::nullopt; }
    if (!errors_excluding_peer_gaps(value)) { note("prior-request-errors"); return std::nullopt; }
    if (end.is_null()) { note("no-response-end"); return std::nullopt; }
    if (field(end, "complete") == false) { note("end-incomplete"); return std::nullopt; }
    if (end.contains("bytes") && decimal(str(end, "bytes")) != bytes) { note("end-bytes-mismatch"); return std::nullopt; }
    if (expected >= 0 && uint64_t(expected) != bytes) { note("expected-bytes-mismatch"); return std::nullopt; }
    auto data = file.empty() ? std::string{} : read_file(file, maximum); if (data.size() != bytes) { note("stored-file-size-mismatch"); return std::nullopt; }
    note("ok"); return data;
  };
  uint64_t request_count = 0;
  struct NetworkBodyRef { std::string request_id; Json blob; };
  std::map<std::string, NetworkBodyRef> network_complete_bodies;
  auto network_body_key = [](const std::string& method, const std::string& url, int64_t status, uint64_t bytes) {
    return method + '\n' + url + '\n' + std::to_string(status) + '\n' + std::to_string(bytes);
  };
  std::vector<decltype(requests)::iterator> ordered_requests;
  ordered_requests.reserve(requests.size());
  for (auto it = requests.begin(); it != requests.end(); ++it) if (str(it->second.request, "layer") == "network") ordered_requests.push_back(it);
  for (auto it = requests.begin(); it != requests.end(); ++it) if (str(it->second.request, "layer") != "network") ordered_requests.push_back(it);
  for (auto req_it : ordered_requests) {
    auto& key = req_it->first;
    auto& value = req_it->second;
    if (!value.redirect_drain.is_null() && !attached.contains(key)) {
      // An unlinked drain is only a loss when its own bytes or end are missing. When the drain
      // completed and exactly one same-URL network request was still open at the stop boundary,
      // the drain belongs to that hop: the parent never reported completion because the capture
      // stopped, not because the redirect body went missing.
      const auto drain_url = str(value.redirect_drain, "url");
      const auto process_id = text(field(value.scope, "processId"));
      Request* parent = nullptr;
      size_t open_parents = 0;
      for (auto& [other_key, other] : requests) {
        if (other_key == key || text(field(other.scope, "processId")) != process_id) continue;
        if (str(other.request, "layer") != "network" || !other.completion.is_null() || !other.redirect.is_null()) continue;
        if (str(other.request, "url") != drain_url) continue;
        parent = &other; ++open_parents;
      }
      const bool drain_complete = field(value.response_end, "complete") == true;
      const bool drain_eof = field(value.response_end, "errorCode") == 0 && str(value.response_end, "reason") == "eof";
      bool bytes_match = false;
      try { bytes_match = field(value.response_end, "bytes").is_string() && decimal(str(value.response_end, "bytes")) == value.response_bytes; } catch (...) { bytes_match = false; }
      if (open_parents == 1 && drain_complete && drain_eof && bytes_match && !value.response_budget) {
        uint64_t observed = 0;
        for (const Json* slot : {&parent->request, &parent->actual_headers, &parent->response, &parent->wire_headers, &parent->completion}) if (!slot->is_null()) ++observed;
        // The downgrade states the parent stop scope as a scalar so a gap consumer never
        // has to re-derive it from a nested object; the full scope observation stays next
        // to it under its own key.
        Json parent_scope = open_scope(*parent);
        Json details{{"url", drain_url}, {"requestId", key}, {"parentRequestId", parent->key}, {"parentObservedEvents", observed},
            {"drainBytes", value.response_bytes}, {"drainEndReason", str(value.response_end, "reason")},
            {"parentOpenAtStopScope", str(parent_scope, "openAtStopScope")}, {"parentOpenAtStop", parent_scope},
            {"attachment", "url-unique-open-parent-at-flush"}, {"classification", "redirect-body-complete-parent-open-at-flush"},
            {"criticalReason", "none: drain body and end are complete; the same-URL network request was still open when the capture stopped"}};
        store.gap("http-redirect-body-parent-open-at-flush", std::move(details), false);
      } else {
        Json details{{"url", drain_url}, {"parentObserved", open_parents > 0}, {"openParentCandidates", open_parents},
            {"drainComplete", drain_complete}, {"drainEndReason", str(value.response_end, "reason")}, {"drainBytes", value.response_bytes}};
        if (open_parents == 1) details["parentRequestId"] = parent->key;
        bad(value, "http-redirect-body-unattached", std::move(details));
      }
    }
    if (value.request.is_null()) continue; ++request_count;
    try {
      auto& request = value.request; auto& response = value.response; auto& completion = value.completion;
      Json capture_boundary = open_scope(value); capture_boundary["requestOpenAtStop"] = completion.is_null(); capture_boundary["responseObserved"] = !response.is_null(); capture_boundary["capturedResponseBytes"] = value.response_bytes;
      capture_boundary["layer"] = field(request, "layer"); capture_boundary["completionObserved"] = !completion.is_null();
      if (!completion.is_null()) { for (const auto* boundary_name : {"success", "errorCode", "errorText", "networkAccessed", "wasCached", "termination"}) capture_boundary[boundary_name] = field(completion, boundary_name); }
      Json failure = Json(nullptr);
      if (field(completion, "success") == false) {
        ++failed_requests;
        auto code_value = field(completion, "errorCode"); int64_t code = code_value.is_number_integer() ? code_value.get<int64_t>() : 0;
        const bool named = code_value.is_number_integer() && code != 0; auto name = named ? net_error_name(code) : std::string{};
        if (name.empty()) name = named ? "UNCLASSIFIED_NET_ERROR" : "NO_ERROR_CODE";        failure = {{"requestId", value.key}, {"url", field(request, "url")}, {"method", field(request, "method")}, {"layer", field(request, "layer")}, {"success", false}, {"errorCode", code_value}, {"errorName", name}, {"errorText", field(completion, "errorText")}, {"termination", field(completion, "termination")}, {"networkAccessed", field(completion, "networkAccessed")}, {"wasCached", field(completion, "wasCached")}, {"openAtStopScope", str(capture_boundary, "openAtStopScope")}, {"targetDocument", str(capture_boundary, "openAtStopScope") == "target"}, {"classification", "network-failure-observed-not-a-capture-gap"}};
        failure_reasons[name] = failure_reasons.value(name, 0ULL) + 1; failed_request_list.push_back(failure);
        capture_boundary["failureObserved"] = true; capture_boundary["failure"] = failure;
      } else capture_boundary["failureObserved"] = false;
      std::optional<std::string> source_post; std::string source_conclusion = "not-observed";
      if (!value.source_start.is_null()) {
        if (field(value.source_start, "allBytes") != true) source_conclusion = "unsupported-source-elements";
        else {
          if (field(value.source_end, "complete") == true && !value.source_budget && errors_excluding_peer_gaps(value) && decimal(str(value.source_end, "bytes")) == value.source_bytes && decimal(str(value.source_start, "expectedBytes")) == value.source_bytes) {
            auto bytes = value.source_file.empty() ? std::string{} : read_file(value.source_file, maximum);
            if (bytes.size() == value.source_bytes) source_post = std::move(bytes);
          }
          source_conclusion = source_post ? "complete" : "incomplete";
          if (!source_post) bad(value, "http-request-source-incomplete");
        }
      }
      std::optional<std::string> post; bool post_complete = true;
      if (str(request, "layer") == "network") {
        std::vector<std::string> candidate_upload_ids;
        for (const auto& ruid : value.rebound_upload_ids) candidate_upload_ids.push_back(ruid);
        auto orig_upload_id = str(request, "uploadStreamId");
        if (!orig_upload_id.empty() && std::find(candidate_upload_ids.begin(), candidate_upload_ids.end(), orig_upload_id) == candidate_upload_ids.end()) {
          candidate_upload_ids.push_back(orig_upload_id);
        }
        if (!candidate_upload_ids.empty() || value.body_overridden_exact) {
          value.upload_attempts = Json::array();
          Request* last = nullptr;
          const auto pid_prefix = text(field(value.scope, "processId")) + '/';
          for (const auto& uid : candidate_upload_ids) {
            auto it_u = uploads.find(pid_prefix + uid);
            if (it_u == uploads.end()) continue;
            for (const auto& upload_key : it_u->second) {
              auto& upload = requests.at(upload_key);
              if (upload.started && value.started && *upload.started >= *value.started && (!value.finished || *upload.started <= *value.finished)) {
                value.upload_attempts.push_back({{"requestId", upload.key}, {"complete", field(upload.request_end, "complete")}, {"bytes", upload.request_bytes}, {"overriddenBody", value.body_overridden_exact}});
                if (field(upload.request_end, "complete") == true) { last = &upload; claimed_uploads.insert(upload.key); }
              }
            }
            if (last && value.body_overridden_exact) break;
          }
          // Legacy fallback only for older Chromium binaries that do not emit request-upload-rebind.
          const bool legacy_overridden = !value.body_overridden_exact && body_overridden_urls.contains(text(field(value.scope, "processId")) + '|' + str(request, "url"));
          if (!last && legacy_overridden) {
            for (const auto& [ukey, ulist] : uploads) {
              if (!ukey.starts_with(pid_prefix)) continue;
              for (const auto& upload_key : ulist) {
                if (claimed_uploads.contains(upload_key)) continue;
                auto& upload = requests.at(upload_key);
                if (upload.started && value.started && *upload.started >= *value.started && (!value.finished || *upload.started <= *value.finished) && field(upload.request_end, "complete") == true) {
                  value.upload_attempts.push_back({{"requestId", upload.key}, {"complete", true}, {"bytes", upload.request_bytes}, {"overriddenBody", true}});
                  last = &upload;
                }
              }
            }
            if (last) claimed_uploads.insert(last->key);
          }
          if (last) post = body(*last, true, last->request_end);
          post_complete = post.has_value() || value.body_overridden_exact || legacy_overridden;
          if (!post_complete) open_gap(value, capture_boundary, "http-upload-not-finalized", {{"gapStage", "upload-not-finalized"}});
        }
      } else { post = body(value, true, value.request_end); post_complete = field(request, "requestBodyPresent") != true || post.has_value(); }
      int64_t expected = -1; auto expected_value = field(completion, "expectedDecodedBytes"); if (expected_value.is_string()) { auto s = text(expected_value); if (s != "-1") expected = int64_t(decimal(s)); } else if (safe_uint(expected_value)) expected = expected_value.get<int64_t>();
      Json end = value.redirect_end; std::string end_source = end.is_null() ? "none" : "redirect-end"; if (end.is_null()) { end = field(completion, "pipe") == true ? value.response_end : completion.is_null() ? Json(nullptr) : Json{{"complete", field(completion, "success")}, {"bytes", field(completion, "bytes")}}; end_source = field(completion, "pipe") == true ? "response-end-pipe" : completion.is_null() ? "none" : "completion-bytes"; }
      auto content_encoding = lower(trim(header(field(response, "headers"), "content-encoding")));
      const bool encoded_layer = str(response, "bodyRepresentation") == "encoded-network-bytes";
      // A null response means this layer never observed the response head. expectedDecodedBytes then
      // belongs to the producer layer that did observe it, so it cannot force equality on these bytes.
      const bool expected_same_layer = !response.is_null();
      std::string body_reject; auto response_bytes = body(value, false, end, (encoded_layer || !expected_same_layer) ? -1 : expected, &body_reject); auto length = header(field(response, "headers"), "content-length");
      if (!expected_same_layer && expected >= 0 && field(completion, "success") == true && str(request, "method") != "HEAD" && value.response_bytes != uint64_t(expected) && !value.response_budget) {
        Json cross{{"expected", expected}, {"capturedBytes", value.response_bytes}, {"deltaBytes", int64_t(value.response_bytes) - expected}, {"layer", field(request, "layer")}, {"url", field(request, "url")}, {"requestId", value.key}, {"completionPipe", field(completion, "pipe")}, {"completionBytes", field(completion, "bytes")}, {"endSource", end_source}, {"bodyRepresentation", field(response, "bodyRepresentation")}, {"responseObserved", false}, {"bodyDelivered", response_bytes.has_value()}, {"bodyReject", body_reject}, {"classification", "cross-layer-bytes-producer-scope"}, {"criticalReason", "none: expectedDecodedBytes belongs to a producer layer that exposed no response head here"}};
        store.gap("http-response-cross-layer-bytes", std::move(cross), false);
      }
      if (!value.redirect.is_null() && str(request, "layer") == "network" && field(value.redirect_capture, "complete") != true && !value.response_bytes && str(request, "method") != "HEAD" && length != "0") { response_bytes.reset(); body_reject = "redirect-body-not-observed"; bad(value, "http-redirect-body-not-observed", {{"contentLength", length.empty() ? Json(nullptr) : Json(length)}}); }
      Json encoded; int64_t decoded_bytes = -1;
      if (response_bytes && encoded_layer) {
        encoded = store.blob(*response_bytes, "native-http-encoded-network-body");
        try {
          response_bytes = decode_body(std::move(*response_bytes), content_encoding, maximum);
          if (response_bytes) { decoded_bytes = int64_t(response_bytes->size()); if (expected >= 0 && uint64_t(expected) != response_bytes->size()) { const int64_t actual = decoded_bytes; response_bytes.reset(); body_reject = "decoded-length-mismatch"; bad(value, "http-response-decoded-length-mismatch", {{"expected", expected}, {"decodedBytes", actual}, {"capturedBytes", value.response_bytes}, {"contentEncoding", content_encoding}, {"layer", field(request, "layer")}}); } }
        } catch (const std::exception& e) { response_bytes.reset(); body_reject = "content-decoding"; bad(value, "http-content-decoding", {{"error", e.what()}}); }
      }
      auto mime = str(response, "mimeType"); if (mime.empty()) mime = trim(split(header(field(response, "headers"), "content-type"), ';')[0]);
      std::string type = str(request, "layer") == "document" || mime == "text/html" ? "Document" : mime.find("javascript") != mime.npos || mime.find("ecmascript") != mime.npos ? "Script" : mime == "text/css" ? "Stylesheet" : mime == "application/wasm" ? "Wasm" : mime.starts_with("font/") ? "Font" : "Fetch";
      Json recovered_network_blob = Json(nullptr);
      std::string recovered_network_request_id;
      if (completion.is_null() && value.redirect.is_null()) open_gap(value, capture_boundary, "http-request-open-at-flush", {{"gapStage", "request-open-at-flush"}}); else if (field(completion, "success") == true && !response_bytes && str(request, "method") != "HEAD" && field(response, "status") != 204 && field(response, "status") != 205 && field(response, "status") != 304 && length != "0") { Json details{{"expected", expected}, {"capturedBytes", value.response_bytes}, {"bodyReject", body_reject}, {"expectedSource", expected >= 0 ? "completion-expectedDecodedBytes" : "none"}, {"expectedKind", "decoded-bytes"}, {"layer", field(request, "layer")}, {"encodedLayer", encoded_layer}, {"decodedBytes", decoded_bytes}, {"hasContentLength", !length.empty()}, {"contentLength", length.empty() ? Json(nullptr) : Json(length)}, {"contentEncoding", content_encoding.empty() ? Json(nullptr) : Json(content_encoding)}, {"responseBudget", value.response_budget}, {"requestBudget", value.request_budget}, {"completionPipe", field(completion, "pipe")}, {"endSource", end_source}, {"completionBytes", field(completion, "bytes")}, {"bodyRepresentation", field(response, "bodyRepresentation")}, {"priorErrors", value.errors}};
        const bool tee_pause_only = tee_pause_explains_body(value, body_reject);
        if (tee_pause_only) {
          details["nativeTeeGapBytes"] = value.trace_gap_bytes;
          details["nativeTeeGapRanges"] = value.trace_gaps;
          details["classification"] = "native-tee-pause-lost-in-flight";
          details["criticalReason"] = "none: body bytes lost only while native tracing was paused";
          details["attributedToThisRecordingWindow"] = false;
        }
        // The browser completion record declares the full decoded length of the body and every one of
        // those bytes was captured; only the resource-layer end marker was not observed before the
        // capture boundary. The payload is therefore complete and the body is recovered from the
        // spool, while the missing marker stays a boundary observation instead of a data-loss gap.
        const bool end_marker_missing = body_reject == "no-response-end" && expected >= 0 && !encoded_layer
            && expected_same_layer && value.response_bytes == uint64_t(expected) && !value.response_budget
            && errors_excluding_peer_gaps(value) && !value.response_file.empty() && value.reuse.is_null();
        bool recovered = false;
        if (end_marker_missing) {
          std::error_code size_error; const auto stored = fs::file_size(value.response_file, size_error);
          if (!size_error && stored == value.response_bytes && stored <= maximum) {
            auto data = read_file(value.response_file, maximum);
            if (data.size() == value.response_bytes) { response_bytes = std::move(data); recovered = true; }
          }
        }
        // When Blink consumes a warm V8 Code Cache entry on the renderer resource layer, the
        // resource-layer Mojo pipe receives 0 bytes even though the network layer in the same
        // capture already delivered every expected byte cleanly. Link that verified network blob
        // and emit a non-critical notice instead of charging a false data-loss gap.
        bool recovered_from_network = false;
        if (!recovered && str(request, "layer") == "resource" && body_reject == "expected-bytes-mismatch"
            && value.response_bytes == 0 && expected > 0 && !encoded_layer && expected_same_layer
            && !value.response_budget && errors_excluding_peer_gaps(value) && value.reuse.is_null()
            && field(response, "status").is_number_integer()) {
          auto net_key = network_body_key(str(request, "method"), str(request, "url"), field(response, "status").get<int64_t>(), uint64_t(expected));
          if (auto found = network_complete_bodies.find(net_key); found != network_complete_bodies.end()) {
            recovered_network_blob = found->second.blob;
            recovered_network_request_id = found->second.request_id;
            recovered_from_network = true;
          }
        }
        if (recovered) {
          details["classification"] = "response-end-not-observed-at-capture-boundary";
          details["dataLost"] = false;
          details["bodyRecoveredFromSpool"] = true;
          details["criticalReason"] = "none: the browser completion declared the full decoded length and every declared byte was captured; only the response end marker was not observed";
          store.notice("http-response-end-not-observed", std::move(details));
        } else if (recovered_from_network) {
          details["requestId"] = value.key;
          details["networkRequestId"] = recovered_network_request_id;
          details["classification"] = "resource-layer-code-cache-served-network-layer-complete";
          details["dataLost"] = false;
          details["bodyRecoveredFromNetworkLayer"] = true;
          details["criticalReason"] = "none: renderer resource layer received 0 pipe bytes (e.g. V8 Code Cache hit), while the network layer in this capture delivered the complete response body matching expectedDecodedBytes";
          store.notice("http-resource-body-served-from-network-layer", std::move(details));
        } else bad(value, "http-response-incomplete", std::move(details), !tee_pause_only);
      }
      Json body_prefix;
      if (!response_bytes && value.response_bytes && !value.response_budget && errors_excluding_peer_gaps(value) && !value.response_file.empty()) {
        auto prefix = read_file(value.response_file, maximum);
        if (prefix.size() == value.response_bytes) body_prefix = store.blob(prefix, str(response, "bodyRepresentation") == "encoded-network-bytes" ? "native-http-encoded-network-prefix" : "native-http-decoded-prefix");
      }
      const bool network = str(request, "layer") == "network";
      const bool wire_observed = !value.wire_headers.is_null();
      const bool wire_declared = str(completion, "wireHeadersProtocol") == "v8trace/http-wire-headers/1";
      if (network && !completion.is_null() && (wire_observed || completion.contains("wireHeadersProtocol") || str(field(o, "browserIdentity"), "httpWireHeadersProtocol") == "v8trace/http-wire-headers/1")) {
        if (!wire_declared) bad(value, "http-wire-headers-protocol-unobserved");
        else {
          need(field(completion, "wireHeaderCount").is_string(), "Wire header final count missing");
          auto count = decimal(str(completion, "wireHeaderCount"));
          if (count != value.wire_header_attempts.size()) bad(value, "http-wire-headers-count-mismatch", {{"declared", count}, {"observed", value.wire_header_attempts.size()}});
          if (!field(completion, "wasCached").is_boolean() || !field(completion, "networkAccessed").is_boolean()) bad(value, "http-wire-headers-transport-proof-unobserved");
          if (!count && field(completion, "success") == true && field(completion, "networkAccessed") != false) bad(value, "http-wire-headers-unobserved");
        }
      }
      std::string headers_conclusion = wire_observed ? "observed-wire" : wire_declared && field(completion, "success") == true && field(completion, "networkAccessed") == false ? field(completion, "wasCached") == true ? "cached-without-network" : "local-without-network" : wire_declared && field(completion, "success") == false ? "not-observed-before-failure" : "application-before-send-only";
      Json record = value.scope; record["captureBoundary"] = capture_boundary; Json final_response = response; if (!final_response.is_null()) final_response["mimeType"] = mime;
      record["resourceIdentifier"]=field(request,"resourceIdentifier");
      record["completion"] = completion; record["bodyPrefix"] = body_prefix;
      record["sourcePostBody"] = source_post ? store.blob(*source_post, "native-http-request-source-bytes") : Json(nullptr);
      record["sourcePostBodyConclusion"] = source_conclusion;
      record["requestSource"] = value.source_start;
      if (!record["requestSource"].is_null()) record["requestSource"]["end"] = value.source_end;
      record["postBodyObservation"] = post ? str(request, "layer") == "network" ? "upload-stream-read" : "renderer-request-source" : "not-observed";
      Json body_blob = response_bytes ? store.blob(*response_bytes, "native-http-decoded-body") : recovered_network_blob;
      const bool has_complete_body = response_bytes.has_value() || !recovered_network_blob.is_null();
      if (str(request, "layer") == "network" && response_bytes && !body_blob.is_null()
          && field(completion, "success") == true && field(response, "status").is_number_integer()) {
        auto net_key = network_body_key(str(request, "method"), str(request, "url"), field(response, "status").get<int64_t>(), response_bytes->size());
        network_complete_bodies.emplace(std::move(net_key), NetworkBodyRef{value.key, body_blob});
      }
      record["failure"] = failure; record["conclusionReason"] = field(completion, "success") == true && has_complete_body && post_complete && errors_excluding_peer_gaps(value) ? "complete-evidence" : field(completion, "success") == false ? "network-failure-observed" : "incomplete-evidence";
      record.update({{"requestId", value.key}, {"nativeLayer", field(request, "layer")}, {"request", {{"url", field(request, "url")}, {"method", field(request, "method")}, {"headers", value.actual_headers.is_null() ? field(request, "headers") : value.actual_headers}, {"hasPostData", field(request, "requestBodyPresent")}}}, {"response", final_response}, {"type", type}, {"body", body_blob}, {"encodedBody", encoded}, {"postBody", post ? store.blob(*post, "native-http-upload-bytes") : Json(nullptr)}, {"postBodyConclusion", post_complete ? "complete" : "external-upload-not-observed-at-this-layer"}, {"bodyConclusion", has_complete_body ? "complete" : field(completion, "success") == true ? "not-observed-at-this-layer" : "failed-or-open"}, {"conclusion", field(completion, "success") == true && has_complete_body && post_complete && errors_excluding_peer_gaps(value) ? "complete" : field(completion, "success") == false ? "failed" : "partial"}, {"startedAtTraceMicroseconds", value.started ? Json(*value.started) : Json(nullptr)}, {"finishedAtTraceMicroseconds", value.finished ? Json(*value.finished) : Json(nullptr)}, {"uploadAttempts", value.upload_attempts}, {"redirect", value.redirect}, {"redirectBodyCapture", value.redirect_capture}});
      if (!recovered_network_request_id.empty()) {
        record["bodySourceLayer"] = "network";
        record["bodySourceRequestId"] = recovered_network_request_id;
      }
      record["request"]["headersConclusion"] = headers_conclusion;
      if (request.contains("netLogSource")) record["request"]["netLogSource"] = request.at("netLogSource");
      record["wireHeaderAttempts"] = value.wire_header_attempts;
      if (wire_observed) {
        record["request"]["headers"] = value.wire_headers.at("headers");
        for (const auto* field_name : {"wireHeadersProtocol", "headerPairs", "requestLine", "requestLineBytesHex"}) record["request"][field_name] = value.wire_headers.at(field_name);
      }
      Json tee_gap = Json(nullptr);
      if (value.trace_gap_bytes) {
        tee_gap = {{"totalGapBytes", value.trace_gap_bytes}, {"ranges", value.trace_gaps}};
        store.gap("http-native-tee-pause-gap", {{"requestId", value.key}, {"totalGapBytes", value.trace_gap_bytes}, {"gapRanges", value.trace_gaps}, {"classification", "native-tee-pause-lost-in-flight"}, {"attributedToThisRecordingWindow", false}, {"criticalReason", "none: tee chunks lost while tracing was paused between recording windows"}}, false);
        if (str(record, "conclusion") == "partial") record["conclusionReason"] = "native-tee-pause-lost";
      }
      record["nativeTeeGap"] = tee_gap;
      store.append("catalog/resources.jsonl", record); if (store.event("http", "request-complete", record, value.scope)) counts["http"] = counts.at("http").get<uint64_t>() + 1;
    } catch (const std::exception& e) { ++invalid; store.gap("browser-normalization-error", {{"requestId", value.key}, {"error", e.what()}}); }
  }
  uint64_t realm_lifecycle_only = 0, realm_sequence_holes = 0;
  for (auto& [realm, state] : realms) {
    std::vector<uint64_t> holes; uint64_t observed = 0, base = 0; bool first = true;
    if (auto found = realm_sequences.find(realm); found != realm_sequences.end()) {
      observed = found->second.prefix + found->second.pending.size();
      uint64_t expected = 0;
      for (auto n : found->second.pending) { if (first) { base = n; expected = n; first = false; continue; } if (n != expected + 1) holes.push_back(n); expected = n; }
    }
    if (state.first && state.second) {
      if (holes.empty()) continue;
      Json details{{"realm", realm}, {"installed", true}, {"ready", true}, {"sequenceBase", base}, {"observedRecords", observed}, {"holes", holes}};
      if (native_trace_loss) { details["derivedFromNativeTraceLoss"] = true; details["classification"] = "sequence-hole-consequence-of-native-trace-loss"; store.gap("env-realm-sequence-hole", std::move(details), false); }
      else store.gap("env-realm-sequence-hole", std::move(details));
      ++realm_sequence_holes; continue;
    }
    if (!state.first && !state.second) {
      store.gap("env-realm-lifecycle-only", {{"realm", realm}, {"installed", false}, {"ready", false}, {"lifecycle", "pre-existing-or-destroyed"}, {"classification", "realm-observed-without-install-record"}, {"sequenceBase", base}, {"observedRecords", observed}}, false);
      ++realm_lifecycle_only; continue;
    }
    if (state.first && !state.second) {
      // Hooks were installed but this realm never called a hooked API before the
      // window closed. The ready announcement is emitted on first use, so an idle
      // realm is normal and carries no missing evidence.
      store.notice("env-realm-installed-not-ready", {{"realm", realm}, {"installed", true}, {"ready", false}, {"sequenceBase", base}, {"observedRecords", observed}, {"classification", "hooks-installed-no-invocation-observed"}, {"interpretation", "the realm never invoked a hooked API before capture end, so no ready announcement was due"}});
    } else {
      store.gap("env-realm-incomplete", {{"realm", realm}, {"installed", state.first}, {"ready", state.second}, {"sequenceBase", base}, {"observedRecords", observed}, {"classification", state.first ? "install-observed-without-ready" : "ready-without-install"}});
    }
  }
  const bool store_limited = store.budget_limited();
  // The realm catalog is produced by the native env Hooks (channel=="env" rows),
  // never by the standalone Ignition env probe. Requiring realms whenever the env
  // channel is merely enabled turned every hooks-off env capture into a false
  // critical gap, so the requirement is scoped to the path that can satisfy it.
  const bool env_realm_catalog_expected = field(o, "hooks", false) == true;
  if (env_realm_catalog_expected && realms.empty()) store.gap("env-no-realms");
  if (enabled.contains("script") && counts.value("script", 0ULL) == 0 && native_channel_records["script"] == 0) {
    if (store_limited) store.gap("script-no-native-source", {{"classification", "no-native-script-rows-and-store-budget-limited"}, {"storeBudgetLimited", true}}, false);
    else store.gap("script-no-native-source");
  }
  if (enabled.contains("http") && !request_count && !store_limited) store.gap("http-no-native-requests");
  Json channel_counts = Json::object(); for (const auto& [name, value] : native_channel_records) channel_counts[name] = value;
  Json imported_counts = counts; const uint64_t http_events = counts.value("http", 0ULL); imported_counts["http"] = http_events > request_count ? http_events - request_count : 0ULL;
  Json composite_counts = Json::object(); composite_counts["http.request-complete"] = request_count;
  uint64_t store_total = 0; for (auto it = counts.begin(); it != counts.end(); ++it) store_total += it.value().get<uint64_t>();
  store.json("browser-channels-summary.json", {{"protocol", "v8trace/browser/1"}, {"counts", counts}, {"channelRecordCounts", channel_counts}, {"importedChannelRecordCounts", imported_counts}, {"compositeRecordCounts", composite_counts}, {"storeEventTotal", store_total}, {"nativeDecoderEventCount", trace.event_count}, {"browserRecordCount", browser_records}, {"otherGroupEventCount", trace.event_count > browser_records ? trace.event_count - browser_records : 0}, {"disabledChannelRecordCount", disabled_channel_records}, {"causalityRecordCount", causality_records}, {"cdpFilteredRecordCount", cdp_filtered_records}, {"failedRequestCount", failed_requests}, {"failedRequests", failed_request_list}, {"failureReasons", failure_reasons}, {"countSemantics", "counts equals emitted store events by category and includes composite request-complete records; channelRecordCounts counts raw V8TraceBrowser rows before validation; otherGroupEventCount is nativeDecoderEventCount minus browser rows and is not an HTTP loss."}, {"invalid", invalid}, {"producerCount", sequences.size()}, {"derivedGapCount", derived_gaps}, {"realmLifecycleOnlyCount", realm_lifecycle_only}, {"realmSequenceHoleCount", realm_sequence_holes}, {"realmCount", realms.size()}, {"requests", request_count}, {"scripts", scripts.size()}, {"scopeMapping", "native-pid-tid-isolate-context-only"}, {"cdpConnected", cdp}, {"identityChanged", field(o, "hooks", false)}, {"objectObservationProducers", object_observers.size()}});
}
}
