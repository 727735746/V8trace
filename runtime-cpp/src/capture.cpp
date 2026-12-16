#include "v8trace/core.h"
#include "v8trace/jit_trace.h"
#include "v8trace/recording.h"
#include <thread>
#include <algorithm>
#include <cmath>
#include <array>
#include <set>
#include <cctype>

namespace v8trace {
namespace {
using Clock = std::chrono::steady_clock;
void pause(unsigned milliseconds = 100) { std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds)); }
struct RawTraceBudgetExceeded : std::runtime_error {
  RawTraceBudgetExceeded(uint64_t raw, uint64_t maximum, uint64_t buffer_kb)
      : std::runtime_error("Raw native trace exceeds byte budget: " + std::to_string(raw) + " > " + std::to_string(maximum) + " bytes; native trace buffer " + std::to_string(buffer_kb) + " KB"),
        rawBytes(raw), maxBytes(maximum), bufferKb(buffer_kb) {}
  uint64_t rawBytes;
  uint64_t maxBytes;
  uint64_t bufferKb;
};
struct NativeTraceBufferNeverAllocated : std::runtime_error {
  NativeTraceBufferNeverAllocated(uint64_t buffer_kb, uint64_t wait_ms)
      : std::runtime_error("Native trace buffer never allocated: result file stayed at zero bytes for " + std::to_string(wait_ms) + " ms; native trace buffer " + std::to_string(buffer_kb) + " KB; see browser-stderr.log for the browser-side cause"),
        bufferKb(buffer_kb), waitMs(wait_ms) {}
  uint64_t bufferKb;
  uint64_t waitMs;
};
std::unique_ptr<Trace> await_trace(const fs::path& file, const Json& options, const Sink& progress, Store& store,
                                   const std::string& array_key = "traceEvents", Json* recovery = nullptr,
                                   const std::atomic_bool* stop = nullptr) {
  const uint64_t timeout_ms = options.at("traceFlushTimeout").get<uint64_t>();
  const uint64_t command_ms = safe_uint(field(options, "commandTimeout"), true) ? options.at("commandTimeout").get<uint64_t>() : 15000ULL;
  const uint64_t await_budget_ms = timeout_ms * 2 + std::max<uint64_t>(command_ms, 60000ULL);
  NativeTraceAwaitResult awaited;
  try {
    awaited = await_native_trace_file(file, await_budget_ms, [&](uint64_t bytes) {
      if (!progress) return;
      auto value = store.progress("draining");
      value["rawFile"] = utf8(file.filename());
      value["rawBytes"] = bytes;
      progress(value);
    }, stop);
  } catch (const std::exception&) {
    if (stop && stop->load(std::memory_order_relaxed)) throw;
    std::error_code ec;
    const auto final_size = fs::exists(file, ec) && !ec ? fs::file_size(file, ec) : 0;
    bool candidate_bytes = false;
    std::error_code iter_ec;
    for (fs::directory_iterator it(file.parent_path(), fs::directory_options::skip_permission_denied, iter_ec), last;
         !iter_ec && it != last; it.increment(iter_ec)) {
      std::error_code entry_ec;
      if (!it->is_regular_file(entry_ec) || entry_ec) continue;
      const auto name = utf8(it->path().filename());
      if (name != utf8(file.filename()) + ".tmp" && !is_uuid_tmp_name(name)) continue;
      const auto size = fs::file_size(it->path(), entry_ec);
      if (!entry_ec && size > 0) { candidate_bytes = true; break; }
    }
    if (!candidate_bytes && final_size == 0) throw NativeTraceBufferNeverAllocated(field(options, "nativeTraceBufferKb", 0), await_budget_ms);
    throw;
  }
  std::error_code size_ec;
  const auto size = fs::file_size(awaited.file, size_ec);
  if (size_ec) throw std::runtime_error("Native trace size failed: " + utf8(awaited.file) + ": " + sanitize_utf8(size_ec.message()));
  if (size > options.at("maxBytes").get<uint64_t>()) throw RawTraceBudgetExceeded(size, options.at("maxBytes").get<uint64_t>(), field(options, "nativeTraceBufferKb", 0));
  if (awaited.adopted_temporary && recovery) *recovery = Json{{"action", awaited.adopted_from == utf8(file.filename()) + ".tmp" ? "temporary-file-renamed" : "uuid-temporary-file-renamed"}, {"finalFile", utf8(awaited.file.filename())}, {"adoptedFrom", awaited.adopted_from}, {"bytes", size}, {"ignoredCandidates", awaited.ignored_candidates}};
  try {
    if (progress) { auto decoding = store.progress("decoding-native-trace"); decoding["rawFile"] = utf8(awaited.file.filename()); decoding["rawBytes"] = size; if (awaited.adopted_temporary) decoding["recoveredTemporaryFile"] = awaited.adopted_from; progress(decoding); }
    auto decode_progress = [&](uint64_t decoded_events, uint64_t consumed_bytes, uint64_t elapsed_ms) { if (!progress) return; auto value = store.progress("decoding-native-trace"); value["rawFile"] = utf8(awaited.file.filename()); value["rawBytes"] = size; value["decodedBytes"] = consumed_bytes; value["decodedEvents"] = decoded_events; value["decodeElapsedMs"] = elapsed_ms; value["decodeTimeoutMs"] = options.value("decodeTimeout", 0ULL); progress(value); };
    auto open_trace = [&]() { return std::make_unique<Trace>(awaited.file, array_key, detail_decode_budget_bytes(options), options.value("decodeTimeout", 0ULL), decode_progress, options.value("maxDetailEvents", 0ULL), stop); };
    std::unique_ptr<Trace> decoded_trace;
    const auto open_deadline = Clock::now() + std::chrono::seconds(120);
    uint64_t open_attempts = 0;
    while (true) {
      if (stop && stop->load(std::memory_order_relaxed)) throw std::runtime_error("Native trace decode cancelled");
      ++open_attempts;
      try { decoded_trace = open_trace(); break; }
      catch (const std::exception& e) {
        const std::string open_error = sanitize_utf8(e.what());
        if (open_error.find("Open trace failed") == std::string::npos || Clock::now() >= open_deadline) throw;
        if (progress) { auto waiting = store.progress("waiting-for-trace-file-release"); waiting["rawFile"] = utf8(awaited.file.filename()); waiting["rawBytes"] = size; waiting["openAttempts"] = open_attempts; waiting["lastOpenError"] = open_error; progress(waiting); }
        pause(500);
      }
    }
    if (recovery && open_attempts > 1) { if (recovery->is_null()) *recovery = Json::object(); (*recovery)["decodeOpenAttempts"] = open_attempts; }
    return decoded_trace;
  } catch (const SortDiskSpaceShortage&) { throw; } catch (const std::exception& e) { throw std::runtime_error("Native trace decode failed: " + utf8(awaited.file.filename()) + ": " + sanitize_utf8(e.what())); }
}
}
std::string source_service_at(const std::string& text, size_t at) {
  const auto line_begin = text.rfind('\n', at); const auto begin = line_begin == std::string::npos ? 0 : line_begin + 1;
  const auto line_end = text.find('\n', at); const auto stop = line_end == std::string::npos ? text.size() : line_end;
  const auto line = text.substr(begin, stop - begin);
  for (const std::string prefix : {"services\\", "services/"}) {
    const auto found = line.find(prefix); if (found == std::string::npos) continue;
    const auto service_begin = found + prefix.size();
    const auto service_end = line.find_first_of("\\/", service_begin);
    if (service_end == std::string::npos) continue;
    return line.substr(service_begin, service_end - service_begin);
  }
  return {};
}
// The ACK banner is a real native startup failure only when it begins a physical log line whose
// prefix is "[pid:tid:date/time:ERROR:services[/\\]tracing[/\\]perfetto[/\\]consumer_host.cc:N] ".
// Page console strings and unrelated browser errors that merely quote the sentence are ignored.
bool ack_banner_at_line_start(const std::string& text, size_t line_begin, size_t end) {
  size_t p = line_begin;
  const auto lit = [&](const char* word) {
    const size_t len = std::char_traits<char>::length(word);
    if (p + len > end || text.compare(p, len, word) != 0) return false;
    p += len; return true;
  };
  const auto digits = [&]() {
    const size_t start = p;
    while (p < end && std::isdigit(static_cast<unsigned char>(text[p]))) ++p;
    return p > start;
  };
  const auto separator = [&](const char* leaf) {
    if (p >= end || (text[p] != '\\' && text[p] != '/')) return false;
    ++p; return lit(leaf);
  };
  if (p >= end || text[p] != '[') return false; ++p;
  if (!digits() || !lit(":")) return false;
  if (!digits() || !lit(":")) return false;
  const size_t stamp = p;
  while (p < end && (std::isdigit(static_cast<unsigned char>(text[p])) || text[p] == '/' || text[p] == '.' || text[p] == ':')) ++p;
  if (p == stamp || p >= end || text[p] != 'E' || text[p - 1] != ':') return false;
  if (!lit("ERROR:") || !lit("services")) return false;
  if (!separator("tracing") || !separator("perfetto") || !separator("consumer_host.cc")) return false;
  if (!lit(":") || !digits() || !lit("]") || !lit(" ")) return false;
  return p == end;
}
Json import_browser_stdio(Store& store, uint64_t native_trace_bytes, bool native_flush_verified) {
  static const std::string ack_token = "Timed out waiting for processes to ack BeginTracing:";
  Json ack_report{{"timedOut", false}, {"timeoutLines", 0}, {"processIds", Json::array()},
      {"evidence", "native-output/browser-stderr.log"}, {"classification", "startup-handshake-unverified"},
      {"untracedStartupRisk", true},
      {"note", "the listed child processes never acknowledged BeginTracing; whatever they produced before the tracing service gave up is absent from trace.json"}};
  std::set<std::string> ack_lines;
  bool shm_reported = false;
  for (auto name : {"stdout", "stderr"}) {
    const auto evidence = "native-output/browser-" + std::string(name) + ".log";
    auto file = store.filename(evidence); if (!fs::exists(file)) continue;
    std::ifstream input(file, std::ios::binary); std::array<char, 65536> buffer{};
    std::string tail; uint64_t consumed = 0; bool ack_reported = false; std::set<uint64_t> disconnected; std::set<std::string> fatal_lines;
    while (input) {
      input.read(buffer.data(), buffer.size()); auto bytes = std::string(buffer.data(), size_t(input.gcount()));
      if (bytes.empty()) continue;
      store.append("browser-" + std::string(name) + ".jsonl", {{"observedAt", now()}, {"textBase64", base64(bytes)}, {"representation", "browser-stdio-original-bytes"}});
      auto combined = tail + bytes;
      for (const char* fatal_marker : {":FATAL:", "# Fatal error in "}) for (auto at = combined.find(fatal_marker); at != std::string::npos; at = combined.find(fatal_marker, at + 1)) {
          auto begin = combined.rfind('\n', at); begin = begin == std::string::npos ? 0 : begin + 1;
          auto stop = combined.find('\n', at); stop = stop == std::string::npos ? combined.size() : stop;
          auto line = sanitize_utf8(combined.substr(begin, stop - begin), 2048);
          if (!fatal_lines.insert(line).second) continue;
          const bool font_fallback_defect = line.find("font_fallback_list.cc") != std::string::npos && line.find("last_resort_fallback") != std::string::npos;
          Json detail{{"stream", name}, {"evidence", evidence}, {"byteOffset", consumed - tail.size() + uint64_t(at)}, {"rawLine", line},
              {"classification", font_fallback_defect ? "browser-build-defect" : "browser-process-fatal"},
              {"browserDefect", font_fallback_defect}, {"affectsTraceStream", !font_fallback_defect}};
          store.gap("native-browser-process-fatal", std::move(detail), !font_fallback_defect);
        }
      if (!shm_reported) {
        auto check = combined.find("PERFETTO_CHECK(");
        if (check != combined.npos && combined.find("shared_memory_abi.cc", check) != combined.npos) {
          auto begin = combined.rfind('\n', check); begin = begin == combined.npos ? 0 : begin + 1;
          auto stop = combined.find('\n', check); stop = stop == combined.npos ? combined.size() : stop;
          auto line = sanitize_utf8(combined.substr(begin, stop - begin), 512);
          store.gap("native-perfetto-shared-memory-check-failed", {{"stream", name}, {"evidence", evidence},
              {"byteOffset", consumed - tail.size() + uint64_t(check)}, {"rawLine", line},
              {"nativeTraceBytes", native_trace_bytes}, {"exportUsable", native_trace_bytes > 0}}, true);
          shm_reported = true;
        }
      }
      for (auto at = combined.find(ack_token); at != std::string::npos; at = combined.find(ack_token, at + ack_token.size())) {
        const auto line_break = combined.rfind('\n', at);
        const auto line_begin = line_break == std::string::npos ? size_t(0) : line_break + size_t(1);
        if (!ack_banner_at_line_start(combined, line_begin, at)) continue;
        const auto line_end = combined.find('\n', at);
        if (line_end == std::string::npos) break;
        const auto line = sanitize_utf8(combined.substr(at, line_end - at), 512);
        if (!ack_lines.insert(line).second) continue;
        ack_report["timedOut"] = true;
        ack_report["timeoutLines"] = ack_report["timeoutLines"].get<uint64_t>() + 1;
        size_t cursor = at + ack_token.size();
        for (size_t parsed = 0; cursor < line_end && parsed < 32; ++parsed) {
          while (cursor < line_end && (combined[cursor] == ' ' || combined[cursor] == '\t')) ++cursor;
          if (cursor >= line_end || !std::isdigit(static_cast<unsigned char>(combined[cursor]))) break;
          size_t end = cursor;
          while (end < line_end && std::isdigit(static_cast<unsigned char>(combined[end]))) ++end;
          const auto pid = std::stoull(combined.substr(cursor, end - cursor));
          bool seen = false;
          for (const auto& observed : ack_report["processIds"]) if (observed.get<uint64_t>() == pid) { seen = true; break; }
          if (!seen) ack_report["processIds"].push_back(pid);
          cursor = end;
        }
        if (!ack_reported) {
          // ACK timeout only means the BeginTracing boundary was not confirmed. When trace.json was
          // exported with bytes the observation is a notice, not missing evidence; hard export
          // failures stay gaps and are reported by native-trace-result-zero-bytes /
          // native-trace-flush-not-verified.
          Json ack_details{{"stream", name}, {"evidence", evidence},
              {"byteOffset", consumed - tail.size() + uint64_t(line_begin)},
              {"startupAcknowledgementVerified", false}, {"occurrence", "first-per-stream"},
              {"nativeTraceBytes", native_trace_bytes}, {"nativeFlushVerified", native_flush_verified},
              {"exportUsable", native_trace_bytes > 0},
              {"unacknowledgedProcessIds", ack_report["processIds"]}};
          if (native_trace_bytes > 0) {
            ack_details["classification"] = "startup-boundary-unverified";
            ack_details["impact"] = "trace.json is exported and usable; only the BeginTracing acknowledgement boundary is unverified";
            store.notice("native-tracing-start-ack-timeout", std::move(ack_details));
          } else {
            ack_details["classification"] = "export-unverified";
            store.gap("native-tracing-start-ack-timeout", std::move(ack_details), false);
          }
          ack_reported = true;
        }
      }
      static const std::string disconnect_token = "disconnected child process ";
      static const std::string memory_dump_failure = "Memory dump request failed due to ";
      static const std::set<std::string> trace_services{"tracing", "tracing_service", "trace_processor", "perfetto", "traced"};
      for (auto at = combined.find(disconnect_token); at != std::string::npos; at = combined.find(disconnect_token, at + 1)) {
        auto digits = at + disconnect_token.size(); size_t end = digits;
        while (end < combined.size() && std::isdigit(static_cast<unsigned char>(combined[end]))) ++end;
        if (end == digits) continue;
        auto pid = std::stoull(combined.substr(digits, end - digits));
        if (!disconnected.insert(pid).second) continue;
        const auto service = source_service_at(combined, at);
        const bool trace_path = service.empty() || trace_services.contains(service);
        const auto line_break = combined.rfind('\n', at);
        const auto line_begin = line_break == std::string::npos ? size_t(0) : line_break + size_t(1);
        const auto line_end = combined.find('\n', at);
        const auto line_stop = line_end == std::string::npos ? combined.size() : line_end;
        const auto line = sanitize_utf8(combined.substr(line_begin, line_stop - line_begin), 1024);
        // Chromium 151.x emits "Memory dump request failed due to disconnected child process <pid>"
        // from services/resource_coordinator/memory_instrumentation/coordinator_impl.cc. That line
        // reports a memory-instrumentation client leaving, not a tracing child disconnect, and the
        // perfetto trace stream is untouched by it. Matching it as a capture gap was a false
        // positive that made otherwise complete captures look lossy.
        if (line.find(memory_dump_failure) != std::string::npos) {
          Json detail{{"stream", name}, {"evidence", evidence}, {"byteOffset", consumed - tail.size() + uint64_t(at)},
              {"childProcessId", pid}, {"rawLine", line}, {"sourceService", service},
              {"classification", "memory-instrumentation-client-disconnect"},
              {"affectsTraceStream", false}, {"eventsAfterDisconnectMayBeMissing", false},
              {"impact", "memory instrumentation client left; the perfetto trace stream and captured payloads are unaffected"}};
          store.notice("native-browser-memory-dump-request-failed", std::move(detail));
          continue;
        }
        Json detail{{"stream", name}, {"evidence", evidence},
            {"byteOffset", consumed - tail.size() + uint64_t(at)}, {"childProcessId", pid},
            {"eventsAfterDisconnectMayBeMissing", trace_path}, {"affectsTraceStream", trace_path}};
        if (!service.empty()) detail["sourceService"] = service;
        if (!trace_path) detail["classification"] = "non-tracing-service-disconnect";
        store.gap("native-browser-child-disconnect", detail, trace_path);
      }
      consumed += bytes.size();
      tail = combined.substr(combined.size() > 4096 ? combined.size() - 4096 : 0);
    }
    if (!input.eof()) throw std::runtime_error("Browser stdio read failed: " + evidence);
  }
  return ack_report;
}
void apply_adaptive_ring(Json& options) {
  // Called once while planning and again immediately before every launch: the
  // planning reading can be taken while the machine still has headroom, then
  // Chrome startup itself eats it. Measured 2026-11-24: availPhys 2.66 GB at
  // plan time, 389 MB when the ring was allocated, 256 MiB request failed with
  // 0xe0000008 and a zero-byte trace. Inside one capture the ring only shrinks.
  const uint64_t current_kb = options.value("nativeTraceBufferKb", 0ULL);
  const uint64_t requested_kb = options.value("nativeTraceBufferKbRequested", current_kb);
  const Json memory = platform_memory_status();
  const bool measured = field(memory, "supported", false) == true;
  const uint64_t avail_phys = field(memory, "availPhys", 0ULL).get<uint64_t>();
  const uint64_t avail_page_file = field(memory, "availPageFile", 0ULL).get<uint64_t>();
  const Json fit = fit_native_trace_buffer_kb(current_kb, avail_phys, avail_page_file, measured);
  const uint64_t effective_kb = field(fit, "effectiveKb", current_kb).get<uint64_t>();
  Json adaptive = options.contains("nativeTraceBufferAdaptive") && options.at("nativeTraceBufferAdaptive").is_object()
      ? options.at("nativeTraceBufferAdaptive") : Json::object();
  Json measurements = field(adaptive, "measurements", Json::array());
  if (!measurements.is_array()) measurements = Json::array();
  const bool first = measurements.empty();
  measurements.push_back({{"sequence", measurements.size()}, {"stage", first ? "plan" : "pre-launch"},
      {"availPhys", avail_phys}, {"availPageFile", avail_page_file},
      {"headroomBytes", field(fit, "headroomBytes", 0ULL)},
      {"memoryLoad", field(memory, "memoryLoad", 0)},
      {"inputKb", current_kb}, {"effectiveKb", effective_kb},
      {"outcome", measured ? (effective_kb < current_kb ? "downgraded" : "unchanged") : "memory-status-unavailable"}});
  const uint64_t total_steps = field(adaptive, "downgradeSteps", 0ULL).get<uint64_t>() + field(fit, "downgradeSteps", 0ULL).get<uint64_t>();
  options["nativeTraceBufferKbRequested"] = requested_kb;
  options["nativeTraceBufferKb"] = effective_kb;
  const uint64_t ring_margin = field(fit, "ringMargin", native_trace_ring_margin).get<uint64_t>();
  const uint64_t minimum_kb = field(fit, "minimumKb", 65536ULL).get<uint64_t>();
  const std::string ring_policy = "re-fitted immediately before every launch; the ring only ever shrinks within one capture; " +
      std::to_string(ring_margin) + "x its size must fit the smaller of commit and physical headroom; floor " +
      std::to_string(minimum_kb) + " KiB; requested and effective values are both retained";
  options["nativeTraceBufferAdaptive"] = {
      {"reason", str(fit, "reason")},
      {"requestedKb", requested_kb}, {"effectiveKb", effective_kb},
      {"requestedSource", str(options, "nativeTraceBufferKbSource", "unknown")},
      {"downgradeSteps", total_steps},
      {"requiredCommitBytes", effective_kb * 1024ULL * ring_margin},
      {"ringMargin", ring_margin}, {"minimumKb", minimum_kb},
      {"availPageFile", avail_page_file}, {"availPhys", avail_phys},
      {"headroomBytes", field(fit, "headroomBytes", 0ULL)},
      {"memoryLoad", field(memory, "memoryLoad", 0)},
      {"measurementCount", measurements.size()},
      {"measurements", measurements},
      {"policy", ring_policy}};
}
Json capture(Json input, const fs::path& assets, std::atomic_bool& stop, Sink progress, Sink events, RecordingControl* control) {
  auto o = validate_options(std::move(input), assets); o["assets"] = utf8(assets); auto output = path(str(o, "output")); fs::create_directories(output.parent_path());
  if (str(o, "transport") == "native") apply_adaptive_ring(o);
  Store store(output, o, std::move(events)); LocalAuthProxy auth_proxy; Process process;
  const std::string raw_proxy_spec = str(o, "proxyServer");
  const bool auth_proxy_active = !raw_proxy_spec.empty() && auth_proxy.start_if_needed(raw_proxy_spec);
  auto redacted_options = [&](const Json& src) {
    if (!auth_proxy_active) return src;
    Json copy = src;
    copy["proxyServer"] = redact_proxy_credentials(raw_proxy_spec);
    copy["localAuthProxyBridge"] = true;
    return copy;
  };
  if (auth_proxy_active) {
    o["proxyServer"] = auth_proxy.local_proxy_url();
  }
  store.json("capture-options.json", {{"schemaVersion",1},{"protocol","v8trace/capture-options/1"},{"options",redacted_options(o)}});
  const bool native = str(o, "transport") == "native"; Json result{{"backend", o.at("backend")}, {"transport", o.at("transport")}, {"runtime", "cpp"}, {"runtimeVersion", V8TRACE_VERSION}, {"platform", platform_name()}, {"startedAt", now()}, {"url", o.at("url")}, {"stopReason", "duration"}, {"captureConclusion", "collected"}, {"capabilities", capabilities(o)}, {"selectedCategories", o.at("categories")}, {"profileRetained", true}, {"baselineEligible", false}, {"automaticFallback", false}, {"remoteDebugging", !native}, {"cdpConnected", false}, {"rawCdp", o.at("rawCdp")}, {"pageExpressionsExecuted", false}, {"envHooksInjected", o.at("hooks")}};
  for (auto key : {"causalityBackend", "scenario", "browserIdentity", "opcodeBackend", "detailBackend", "browserBackend", "envBackend", "environmentExecutionPolicy", "stateBackend"}) if (o.contains(key)) result[key] = o.at(key);
  if (o.contains("nativeTraceBufferAdaptive")) result["nativeTraceBufferAdaptive"] = o.at("nativeTraceBufferAdaptive");
  auto report = [&](const std::string& phase) { if (progress) progress(store.progress(phase)); };
  if(o.contains("vmpProbeConfig"))store.json("vmp-probe-spec.json",o.at("vmpProbeConfig"));
  RecordingControl local_control(o.at("startPaused") == true);
  if (o.at("recordingControl") == true && !control) control = &local_control;
  if (o.at("recordingControl") != true) control = nullptr;
  try {
    if (stop) throw std::runtime_error("Capture cancelled before browser launch"); report("permissions"); prepare_permissions(path(str(o, "chromePath"))); store.json("capabilities.json", {{"runtime", "cpp"}, {"capabilities", capabilities(o)}, {"transport", o.at("transport")}});
    if (stop) throw std::runtime_error("Capture cancelled before browser launch");
    if (!native) capture_cdp(o, store, process, stop, progress, result, control);
    else {
      // Second fit, immediately before the browser starts. Chrome startup is
      // what consumes the headroom the planning reading still saw.
      apply_adaptive_ring(o); store.refresh_diagnostic_options(o);
      if (o.contains("nativeTraceBufferAdaptive")) result["nativeTraceBufferAdaptive"] = o.at("nativeTraceBufferAdaptive");
      store.json("capture-options.json", {{"schemaVersion",1},{"protocol","v8trace/capture-options/1"},{"options",redacted_options(o)}});
      auto launch = launch_config(o, store); store.json("launch.json", {{"backend", o.at("backend")}, {"transport", "native"}, {"runtime", "cpp"}, {"executable", o.at("chromePath")}, {"args", launch.at("args")}, {"profileSeed", launch.at("profileSeed")}, {"options", redacted_options(o)}, {"remoteDebugging", false}, {"cdpConnected", false}, {"automaticFallback", false}});
      if (o.contains("deterministicSeed") && o["deterministicSeed"].is_object() && field(o["deterministicSeed"], "enabled", true) == true) {
        result["deterministicSeed"] = {{"active", true}, {"mode", "native-v8-blink"}, {"protocol", "v8trace/deterministic-seed/1"}, {"seed", o["deterministicSeed"].at("seed")}, {"baseEpochMs", o["deterministicSeed"].at("baseEpochMs")}, {"stepMs", o["deterministicSeed"].at("stepMs")}, {"freezePerformanceNow", field(o["deterministicSeed"], "freezePerformanceNow", true)}};
        store.notice("deterministic-seed-active", result["deterministicSeed"]);
      }
      if (o.contains("scriptOverrides") && o["scriptOverrides"].is_array() && !o["scriptOverrides"].empty()) {
        result["scriptOverrides"] = {{"active", true}, {"mode", "native-v8-compiler-bytecode"}, {"protocol", "v8trace/script-override/1"}, {"ruleCount", o["scriptOverrides"].size()}};
      }
      if (o.contains("wasmOverrides") && o["wasmOverrides"].is_array() && !o["wasmOverrides"].empty()) {
        result["wasmOverrides"] = {{"active", true}, {"mode", "native-v8-wasm-engine"}, {"protocol", "v8trace/wasm-override/1"}, {"ruleCount", o["wasmOverrides"].size()}};
      }
      if (o.contains("networkOverrides") && o["networkOverrides"].is_array() && !o["networkOverrides"].empty()) {
        result["networkOverrides"] = {{"active", true}, {"mode", "native-network-service-v3"}, {"protocol", "v8trace/network-override/3"}, {"ruleCount", o["networkOverrides"].size()}};
      }
      if (field(o, "normalizeHeadlessUa", false) == true || !str(o, "uaBrandProfile").empty()) {
        result["uaConsistency"] = {{"protocol", "v8trace/ua-consistency/1"}, {"normalizeHeadlessUa", field(o, "normalizeHeadlessUa", false) == true}, {"uaBrandProfile", str(o, "uaBrandProfile")}};
      }
      if (!str(o, "timezone").empty() || !str(o, "acceptLanguage").empty() || !str(o, "geoProfile").empty() || o.contains("viewport")) {
        result["envConsistency"] = {{"protocol", "v8trace/env-consistency/1"}, {"geoProfile", str(o, "geoProfile")}, {"timezone", str(o, "timezone")}, {"language", str(o, "language")}, {"acceptLanguage", str(o, "acceptLanguage")}, {"viewport", field(o, "viewport")}};
      }
      if (!str(o, "profileDir").empty()) {
        result["profileDir"] = str(o, "profileDir");
      }
      if (field(o, "disableQuic", true) == false) {
        result["http3"] = {{"enabled", true}, {"forceQuicOrigins", field(o, "forceQuicOrigins", Json::array())}};
      }
      if (o.contains("extensions") && o["extensions"].is_array() && !o["extensions"].empty()) {
        result["extensions"] = {{"count", o["extensions"].size()}, {"directories", o["extensions"]}};
      }
      report("launching"); process.start(path(str(o, "chromePath")), launch.at("args").get<std::vector<std::string>>(), store.root, store.filename("native-output/browser-stdout.log"), store.filename("native-output/browser-stderr.log")); store.json("browser.json", {{"executable", o.at("chromePath")}, {"processId", process.id()}, {"transport", "native"}, {"remoteDebugging", false}, {"runtime", "cpp"}, {"identity", field(o, "browserIdentity")}});
      if (launch.at("controlled") == true) {
        result["recordingControlRequested"] = o.at("recordingControl");
        result["nativeHttpDrainRequested"] = launch.at("httpDrain");
        auto recording_progress = [&](const Json& value) {
          if (progress && (control || str(value, "type") != "recording-state")) progress(value);
        };
        result["recording"] = capture_native_recording(o, store, process, stop, control ? *control : local_control, recording_progress);
        result["stopReason"] = result["recording"].at("stopReason");
        if (!str(result["recording"], "error").empty()) { result["captureConclusion"] = "failed"; result["error"] = result["recording"].at("error"); store.gap("recording-control-failed", {{"error", result["error"]}}); }
        else if (result["recording"].at("windowCount") == 0) result["captureConclusion"] = "no-recording-windows";
      } else {
        auto end = Clock::now() + std::chrono::seconds(o.at("durationSeconds").get<uint64_t>());
        PointerInjectionSession pointer(o, store, process);
        ActionScriptRunner action_runner(o, store, process, nullptr);
        while (Clock::now() < end) {
          report("capturing");
          if (stop) { result["stopReason"] = "interrupted"; process.close(); break; }
          if (!store.accepting) { result["stopReason"] = "budget"; process.close(); break; }
          if (auto exit = process.poll()) { result["browserExit"] = *exit; if (field(*exit, "code") != 0 || !field(*exit, "signal").is_null()) throw std::runtime_error("Chrome exited during native capture: " + dump(*exit)); result["stopReason"] = "browser-closed"; break; }
          if (pointer.enabled()) pointer.tick();
          if (action_runner.enabled() && !action_runner.done()) action_runner.tick();
          pause(200);
        }
        if (pointer.enabled()) {
          Json grace_exit;
          const auto grace_reason = pointer.finish(stop, {}, &grace_exit);
          if (!grace_exit.is_null()) result["browserExit"] = grace_exit;
          if (!grace_reason.empty()) result["stopReason"] = grace_reason;
        }
        result["gpu"] = {{"inProcess", launch.value("gpuInProcess", false)}, {"softwareComposite", launch.value("gpuSoftwareComposite", false)}, {"softwareCompositeForced", launch.value("gpuSoftwareCompositeForced", false)}};
        if (pointer.enabled()) result["pointerInjection"] = pointer.summary();
        if (action_runner.enabled()) result["actionScript"] = action_runner.summary();
        const auto grace = std::chrono::milliseconds(o.at("drainGraceMs").get<uint64_t>());
        if (grace.count() > 0) {
          report("draining");
          const auto grace_end = Clock::now() + grace;
          while (Clock::now() < grace_end) { if (stop) { result["stopReason"] = "interrupted"; break; } if (auto exit = process.poll()) { result["browserExit"] = *exit; break; } pause(100); }
        }
        result["httpDrainGrace"] = {{"requestedMs", o.at("drainGraceMs")}, {"appliedMs", o.at("drainGraceMs")},
            {"appliesTo", "tracing-window-extension"}, {"purpose", "let in-flight requests reach their terminal event before the trace is sealed"}};
      }
      if (str(result, "stopReason") == "interrupted") stop.store(false);
      report("draining");
      if (launch.at("tracing") == true && (launch.at("controlled") != true || result["recording"].contains("traceMerge"))) {
        Json trace_recovery; auto trace = await_trace(store.filename("native-output/trace.json"), o, progress, store, "traceEvents", &trace_recovery, &stop); if (!trace_recovery.is_null()) result["nativeTraceRecovery"] = trace_recovery; if (!trace->has_array) throw std::runtime_error("Native trace has no traceEvents array"); auto stats = diagnostics(trace->properties); result["traceDiagnostics"] = stats;
        if (field(stats, "statsAvailable") != true || field(stats, "finalFlushSucceeded") != true) store.gap("native-trace-flush-not-verified", stats); for (auto& loss : stats.at("losses")) store.gap("native-trace-data-loss", loss);
        record_global_counters(store, stats, o);
        auto blob = store.blob_file(store.filename("native-output/trace.json"), "chrome-native-startup-trace-json"); store.json("native-trace.json", {{"blob", blob}, {"transport", "native"}, {"rawFile", "native-output/trace.json"}, {"diagnostics", stats}}); import_trace(*trace, store, o, &stats); store.json("browser-metadata.json", field(trace->properties, "metadata", Json::object())); store.json("native-decoder.json", {{"runtime", "cpp"}, {"eventCount", trace->event_count}, {"streaming", true}, {"ordering", trace->sort_statistics}, {"externalSortMemoryBytes", 67108864}, {"sortRunBytes", 67108864}, {"mergeFanIn", 32}, {"rawLinePassthrough", true}, {"temporarySpoolCleanup", "RAII-owned-only"}});
      }
      if (o.at("netLog") == true && (launch.at("controlled") != true || result["recording"].contains("netLogMerge"))) { Json netlog_recovery; auto trace = await_trace(store.filename("native-output/netlog.json"), o, progress, store, "events", &netlog_recovery, &stop); if (!netlog_recovery.is_null()) result["netLogRecovery"] = netlog_recovery; if (!trace->has_array || !trace->properties.contains("constants")) throw std::runtime_error("NetLog events/constants missing"); auto blob = store.blob_file(store.filename("native-output/netlog.json"), "chrome-native-netlog-everything-json"); result["networkDiagnostic"] = {{"blob", blob}, {"events", trace->event_count}, {"decodedHttpBodiesCaptured", false}}; Json names = Json::object(); auto types = field(trace->properties["constants"], "logEventTypes", Json::object()); for (auto it = types.begin(); it != types.end(); ++it) names[text(it.value())] = it.key(); trace->each("generic", [&](const Json& row) { auto event = row.at("event"); auto type = text(field(event, "type")); event["eventName"] = field(names, type, type); event["decodedHttpBodiesCaptured"] = false; store.event("http", "netlog-event", event); }); store.json("netlog.json", result["networkDiagnostic"]); }
    }
  } catch (const NativeTraceBufferNeverAllocated& e) {
    const auto msg = sanitize_utf8(e.what());
    if (control) control->finish(true); result["captureConclusion"] = "failed"; result["error"] = msg;
    result["nativeTraceBufferAllocation"] = {{"bufferKb", e.bufferKb}, {"waitMs", e.waitMs}, {"maxBufferKb", max_native_trace_buffer_kb}, {"observedBytes", 0}};
    Json details = {{"error", msg}, {"bufferKb", e.bufferKb}, {"waitMs", e.waitMs}, {"occurredAt", now()}, {"maxBufferKb", max_native_trace_buffer_kb}, {"observedBytes", 0}, {"classification", "result-file-zero-bytes"}, {"browserStdioEvidence", "native-output/browser-stderr.log"}, {"previousGapId", "native-trace-buffer-never-allocated"}, {"transport", o.at("transport")}};
    if (o.contains("nativeTraceBufferAdaptive")) details["bufferAdaptive"] = o.at("nativeTraceBufferAdaptive");
    store.gap("native-trace-result-zero-bytes", details);
  } catch (const RawTraceBudgetExceeded& e) {
    const auto msg = sanitize_utf8(e.what());
    if (control) control->finish(true); result["captureConclusion"] = "failed"; result["error"] = msg;
    result["traceByteBudget"] = {{"rawBytes", e.rawBytes}, {"maxBytes", e.maxBytes}, {"bufferKb", e.bufferKb}};
    store.gap("native-trace-raw-byte-budget-exceeded", {{"error", msg}, {"rawBytes", e.rawBytes}, {"maxBytes", e.maxBytes}, {"bufferKb", e.bufferKb}, {"transport", o.at("transport")}});
  } catch (const SortDiskSpaceShortage& e) {
    const auto msg = sanitize_utf8(e.what());
    if (control) control->finish(true); result["captureConclusion"] = "failed"; result["error"] = msg;
    result["sortDiskRequirement"] = {{"group", e.group}, {"inputBytes", e.inputBytes}, {"requiredBytes", e.requiredBytes}, {"availableBytes", e.availableBytes}};
    store.gap("native-trace-sort-insufficient-disk", {{"error", msg}, {"group", e.group}, {"inputBytes", e.inputBytes}, {"requiredBytes", e.requiredBytes}, {"availableBytes", e.availableBytes}, {"classification", "insufficient-disk-space-for-sort"}, {"transport", o.at("transport")}});
  }
  catch (const std::exception& e) { const auto msg = sanitize_utf8(e.what()); if (control) control->finish(true); result["captureConclusion"] = "failed"; result["error"] = msg; store.gap("capture-error", {{"error", msg}, {"transport", o.at("transport")}}); }
  report("draining");
  if (process.id()) {
    try { process.close(); auto end = Clock::now() + std::chrono::seconds(20); while (!process.poll() && Clock::now() < end) pause(50); if (!process.poll()) { process.kill(); auto stats = field(result, "traceDiagnostics"); const bool trace_attempted = stats.is_object() && !stats.empty(); const bool flush_unverified = trace_attempted && field(stats, "finalFlushSucceeded") != true; Json close_details = {{"processId", process.id()}}; close_details["classification"] = !trace_attempted ? "consequence-of-pre-trace-failure" : (flush_unverified ? "flush-unverified" : "post-flush-cleanup"); if (!trace_attempted) close_details["note"] = "native trace never produced diagnostics; the buffer-allocation gap is the primary record"; if (native && flush_unverified) { close_details["severity"] = "gap"; store.gap("owned-browser-forced-close-after-flush", close_details, true); } else { close_details["severity"] = "notice"; close_details["dataLost"] = false; close_details["closeWaitSeconds"] = 20; close_details["explanation"] = "trace file was fully flushed before the forced close; process exit is cleanup-only and no captured byte depends on it"; store.notice("owned-browser-forced-close-after-flush", close_details); } end = Clock::now() + std::chrono::seconds(20); while (!process.poll() && Clock::now() < end) pause(50); } if (auto exit = process.poll()) result["browserExit"] = *exit; }
    catch (const std::exception& e) { store.gap("owned-browser-close-error", {{"error", sanitize_utf8(e.what())}}); }
  }
  if (auth_proxy_active) auth_proxy.stop();
  try {
    uint64_t native_trace_bytes = 0; bool native_flush_verified = false;
    if (native) { auto trace_file = store.filename("native-output/trace.json"); if (fs::exists(trace_file)) native_trace_bytes = fs::file_size(trace_file); native_flush_verified = field(field(result, "traceDiagnostics"), "finalFlushSucceeded") == true; }
    auto ack = import_browser_stdio(store, native_trace_bytes, native_flush_verified);
    if (field(ack, "timedOut") == true) result["browserBeginTracingAck"] = ack;
  } catch (const std::exception& e) {
    store.gap("browser-stdio-import-failed", {{"error", sanitize_utf8(e.what())}}, false);
  }
  if (o.at("correlations") == true) try { report("correlating"); correlate(store); result["evidenceCorrelations"] = load_json(store.filename("correlation-summary.json")); } catch (const std::exception& e) { store.gap("correlation-build-failed", {{"error", sanitize_utf8(e.what())}}); }
  try {
    auto ev_dir = store.filename("events");
    std::error_code jec;
    auto jit_raw = ev_dir / "jit-trace.v8jt";
    // If multiple renderer processes emitted jit-trace-pid*.v8jt and the canonical jit-trace.v8jt is header-only (<=64B),
    // promote the largest non-empty triplet so single-path consumers see the active page renderer immediately.
    const uint64_t canonical_sz = fs::is_regular_file(jit_raw, jec) ? fs::file_size(jit_raw, jec) : 0ULL;
    if (canonical_sz <= 64ULL && fs::is_directory(ev_dir, jec)) {
      fs::path best_trace;
      uint64_t best_sz = canonical_sz;
      std::string best_tag;
      for (const auto& ent : fs::directory_iterator(ev_dir, jec)) {
        if (!ent.is_regular_file(jec)) continue;
        const auto name = utf8(ent.path().filename());
        if (name.rfind("jit-trace-", 0) == 0 && name.size() > 15 && name.substr(name.size() - 5) == ".v8jt") {
          const uint64_t sz = ent.file_size(jec);
          if (sz > best_sz) {
            best_sz = sz;
            best_trace = ent.path();
            best_tag = name.substr(9, name.size() - 9 - 5);  // e.g. "-pid1234"
          }
        }
      }
      if (!best_trace.empty() && best_sz > 64ULL) {
        if (fs::is_regular_file(jit_raw, jec)) fs::remove(jit_raw, jec);
        fs::rename(best_trace, jit_raw, jec);
        auto best_meta = ev_dir / ("jit-meta" + best_tag + ".v8jm");
        auto best_obj = ev_dir / ("jit-objects" + best_tag + ".v8jo");
        if (fs::is_regular_file(best_meta, jec)) {
          fs::remove(ev_dir / "jit-meta.v8jm", jec);
          fs::rename(best_meta, ev_dir / "jit-meta.v8jm", jec);
        }
        if (fs::is_regular_file(best_obj, jec)) {
          fs::remove(ev_dir / "jit-objects.v8jo", jec);
          fs::rename(best_obj, ev_dir / "jit-objects.v8jo", jec);
        }
      }
    }
    if (fs::is_regular_file(jit_raw, jec) && fs::file_size(jit_raw, jec) > 64ULL) {
      auto jit_tmp = ev_dir / "jit-trace.v8jt.zst";
      auto comp = compact_jit_trace(jit_raw, jit_tmp, 1);
      if (fs::is_regular_file(jit_tmp, jec)) {
        fs::rename(jit_tmp, jit_raw, jec);
        if (jec) { fs::remove(jit_raw, jec); fs::rename(jit_tmp, jit_raw, jec); }
      }
      result["jitTrace"] = std::move(comp);
    }
  } catch (const std::exception& e) {
    store.gap("jit-trace-compact-failed", {{"error", sanitize_utf8(e.what())}}, false);
  }
  result["finishedAt"] = now(); auto summary = store.finalize(result); report(str(result, "captureConclusion") == "failed" ? "failed" : "completed"); return summary;
}
}
