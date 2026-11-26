#include "v8trace/core.h"
#include "v8trace/recording.h"
#include <thread>
#include <algorithm>
#include <cmath>
#include <array>
#include <regex>
#include <set>
#include <cctype>

namespace v8trace {
namespace {
using Clock = std::chrono::steady_clock;
void pause(unsigned milliseconds = 100) { std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds)); }
bool finalized(const fs::path& file) { if (!fs::exists(file) || !fs::file_size(file)) return false; std::ifstream input(file, std::ios::binary); auto size = fs::file_size(file); input.seekg(std::streamoff(size > 4096 ? size - 4096 : 0)); std::string tail((std::istreambuf_iterator<char>(input)), {}); auto at = tail.find_last_not_of(" \r\n\t"); return at != tail.npos && tail[at] == '}'; }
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
                                   const std::string& array_key = "traceEvents", Json* recovery = nullptr) {
  const uint64_t timeout_ms = options.at("traceFlushTimeout").get<uint64_t>();
  NativeTraceAwaitResult awaited;
  try {
    awaited = await_native_trace_file(file, timeout_ms, [&](uint64_t bytes) {
      if (!progress) return;
      auto value = store.progress("draining");
      value["rawFile"] = utf8(file.filename());
      value["rawBytes"] = bytes;
      progress(value);
    });
  } catch (const std::exception&) {
    // Zero bytes anywhere in the window stays the buffer-allocation gap. A
    // 654 MB UUID .tmp that never finalized is a different failure and keeps
    // its own message, so the old misclassification cannot come back.
    std::error_code ec;
    const auto final_size = fs::exists(file, ec) && !ec ? fs::file_size(file, ec) : 0;
    bool candidate_bytes = false;
    std::error_code iter_ec;
    for (fs::directory_iterator it(file.parent_path(), fs::directory_options::skip_permission_denied, iter_ec), last;
         !iter_ec && it != last; it.increment(iter_ec)) {
      std::error_code entry_ec;
      if (!it->is_regular_file(entry_ec) || entry_ec) continue;
      const auto name = utf8(it->path().filename());
      if (name != utf8(file.filename()) + ".tmp" && !std::regex_match(name, std::regex("^[0-9a-fA-F-]{36}\\.tmp$"))) continue;
      const auto size = fs::file_size(it->path(), entry_ec);
      if (!entry_ec && size > 0) { candidate_bytes = true; break; }
    }
    if (!candidate_bytes && final_size == 0) throw NativeTraceBufferNeverAllocated(field(options, "nativeTraceBufferKb", 0), timeout_ms);
    throw;
  }
  std::error_code size_ec;
  const auto size = fs::file_size(awaited.file, size_ec);
  if (size_ec) throw std::runtime_error("Native trace size failed: " + utf8(awaited.file) + ": " + size_ec.message());
  if (size > options.at("maxBytes").get<uint64_t>()) throw RawTraceBudgetExceeded(size, options.at("maxBytes").get<uint64_t>(), field(options, "nativeTraceBufferKb", 0));
  if (awaited.adopted_temporary && recovery) *recovery = Json{{"action", awaited.adopted_from == utf8(file.filename()) + ".tmp" ? "temporary-file-renamed" : "uuid-temporary-file-renamed"}, {"finalFile", utf8(awaited.file.filename())}, {"adoptedFrom", awaited.adopted_from}, {"bytes", size}, {"ignoredCandidates", awaited.ignored_candidates}};
  try {
    if (progress) { auto decoding = store.progress("decoding-native-trace"); decoding["rawFile"] = utf8(awaited.file.filename()); decoding["rawBytes"] = size; if (awaited.adopted_temporary) decoding["recoveredTemporaryFile"] = awaited.adopted_from; progress(decoding); }
    auto decode_progress = [&](uint64_t decoded_events, uint64_t consumed_bytes, uint64_t elapsed_ms) { if (!progress) return; auto value = store.progress("decoding-native-trace"); value["rawFile"] = utf8(awaited.file.filename()); value["rawBytes"] = size; value["decodedBytes"] = consumed_bytes; value["decodedEvents"] = decoded_events; value["decodeElapsedMs"] = elapsed_ms; value["decodeTimeoutMs"] = options.value("decodeTimeout", 0ULL); progress(value); };
    return std::make_unique<Trace>(awaited.file, array_key, detail_decode_budget_bytes(options), options.value("decodeTimeout", 0ULL), decode_progress, options.value("maxDetailEvents", 0ULL));
  } catch (const SortDiskSpaceShortage&) { throw; } catch (const std::exception& e) { throw std::runtime_error("Native trace decode failed: " + utf8(awaited.file.filename()) + ": " + e.what()); }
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
          auto line = combined.substr(begin, std::min<size_t>(stop - begin, 2048));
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
          auto line = combined.substr(begin, std::min<size_t>(stop - begin, 512));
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
        const auto line = combined.substr(at, std::min<size_t>(line_end - at, 512));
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
      static const std::set<std::string> trace_services{"tracing", "tracing_service", "trace_processor", "perfetto", "traced"};
      for (auto at = combined.find(disconnect_token); at != std::string::npos; at = combined.find(disconnect_token, at + 1)) {
        auto digits = at + disconnect_token.size(); size_t end = digits;
        while (end < combined.size() && std::isdigit(static_cast<unsigned char>(combined[end]))) ++end;
        if (end == digits) continue;
        auto pid = std::stoull(combined.substr(digits, end - digits));
        if (!disconnected.insert(pid).second) continue;
        const auto service = source_service_at(combined, at);
        const bool trace_path = service.empty() || trace_services.contains(service);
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
  Store store(output, o, std::move(events)); Process process;
  store.json("capture-options.json", {{"schemaVersion",1},{"protocol","v8trace/capture-options/1"},{"options",o}});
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
      store.json("capture-options.json", {{"schemaVersion",1},{"protocol","v8trace/capture-options/1"},{"options",o}});
      auto launch = launch_config(o, store); store.json("launch.json", {{"backend", o.at("backend")}, {"transport", "native"}, {"runtime", "cpp"}, {"executable", o.at("chromePath")}, {"args", launch.at("args")}, {"options", o}, {"remoteDebugging", false}, {"cdpConnected", false}, {"automaticFallback", false}});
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
        const bool pointer_enabled = launch.at("pointerInjection") == true;
        const auto pointer_begin = Clock::now();
        auto pointer_last_shot = pointer_begin;
        bool pointer_clicked = false, pointer_resolved = false, pointer_initial_shot = false, pointer_window_gap = false;
        // b87: a pixel success mark needs a witness. peet.ws b86 matched a green
        // 30x30 block at x=56 on the page edge and reported resolved=true with
        // clicks=0, so unwitnessed/unhinted matches stay evidence only.
        uint64_t pointer_success_probe_unwitnessed = 0, pointer_success_probe_rejected = 0;
        bool pointer_success_probe_gap = false;
        std::string pointer_resolved_witness;
        // A title diff is only release evidence when the run reached a challenge.
        // b84 peet.ws resolved at 4.4 s with clicks=0 because the baseline was the
        // launcher tab; keep the witness next to the click state it belongs to.
        bool pointer_challenge_seen = false;
        std::string pointer_last_method, pointer_last_file, pointer_last_effective, pointer_last_frame_hash; double pointer_last_nonwhite = 0.0, pointer_last_nonblank = 0.0, pointer_last_dominant = 0.0; bool pointer_foreground = false, pointer_last_blank = false, pointer_last_flat = false; uint64_t pointer_blank_shots = 0, pointer_flat_shots = 0; int pointer_last_rounds = 0;
        uint64_t pointer_stale_shots = 0; int pointer_last_stale_streak = 0; Json pointer_last_capture_attempts = Json::array();
        std::string pointer_last_title; auto pointer_ready_retry_at = Clock::now(); int pointer_ready_waits = 0;
        std::string pointer_click_title;
        std::string pointer_baseline_title;
        std::string pointer_resolved_source;
        Json pointer_last_success = Json::object();
        const auto pointer_challenge_title = [](const std::string& title) { return pointer_title_is_challenge(title); };
        // A launcher or start-page tab title is not a document the challenge can
        // release from. b84 peet.ws took "Untitled - Chromium" as the baseline at
        // t=1 s and then reported the real page title as a release at 4.4 s with
        // clicks=0 and attempts=0: the tab simply finished navigating.
        const auto pointer_placeholder_title = [](const std::string& title) { return pointer_title_is_placeholder(title); };
        // The baseline is the first non-placeholder document title. Seeding it from
        // the same one-second probe keeps a slow navigation from leaving it empty,
        // while a challenge title may itself be the baseline: a later title diff
        // still needs challengeSeen or a landed click to count as a release.
        const auto pointer_note_title = [&](const std::string& title) {
          if (pointer_placeholder_title(title)) return;
          if (pointer_baseline_title.empty()) pointer_baseline_title = title;
          if (pointer_challenge_title(title)) pointer_challenge_seen = true;
        };
    // A challenge page has two shapes: a managed spinner draws no square at all,
    // while a rendered widget still yields detector candidates. Recording which one
    // was observed keeps the hold/reload decision auditable after the fact.
    const auto pointer_interstitial_shape = [](const Json& response) {
      if (!response.contains("detected") || !response.at("detected").is_object()) return std::string("unknown");
      const Json& detected = response.at("detected");
      const bool found = field(detected, "found", false) == true;
      const Json candidates = field(detected, "candidates", 0);
      const bool saw_square = found || (candidates.is_number_integer() && candidates.get<int64_t>() > 0);
      return std::string(saw_square ? "checkbox-widget" : "managed-spinner");
    };
        const uint64_t pointer_attempt_limit = field(launch, "pointerClickAttempts", 1).get<uint64_t>();
        // Six consecutive 1.5 s misses is 9 s of a document that never drew a
        // checkbox. Past this point the gap names the render layer instead of the detector.
        const uint64_t pointer_widget_absent_threshold = 6;
        const uint64_t pointer_attempt_interval = field(launch, "pointerClickIntervalMs", 6000).get<uint64_t>();
        const uint64_t pointer_interstitial_limit = std::max<uint64_t>(1, pointer_attempt_limit);
        const uint64_t pointer_interstitial_interval = std::max<uint64_t>(4000, pointer_attempt_interval / 2);
        // b82 turnstile measurement: a reload restarts the managed-challenge
        // handshake, so a first click at 18 s spent the whole click budget on three
        // reloads and the hollow Turnstile checkbox never rendered. Holding one
        // document and polling on a 1.5 s cadence exposed the widget at ~35 s and the
        // click resolved. Hold is the default; reload stays opt-in per run.
        const bool pointer_interstitial_reload_enabled = field(launch, "pointerInterstitialReload", false) == true;
        uint64_t pointer_actions = 0, pointer_screenshots = 0, pointer_clicks = 0, pointer_attempts = 0, pointer_last_click_ms = 0;
        uint64_t pointer_probe_failures = 0, pointer_auto_waits = 0;
        uint64_t pointer_interstitial_reloads = 0; bool pointer_interstitial_gap = false;
        std::string pointer_interstitial_kind;

        bool pointer_probe_gap = false, pointer_auto_gap = false, pointer_widget_absent_gap = false;
        uint64_t pointer_probes = 0, pointer_grace_probes = 0, pointer_grace_wait_ms = 0, pointer_last_probe_ms = 0;
        std::string pointer_last_probe_title;
        auto pointer_last_probe_at = pointer_begin, pointer_last_release_probe = pointer_begin;
        const uint64_t pointer_release_grace_seconds = pointer_enabled ? launch.value("pointerReleaseGraceSeconds", uint64_t(60)) : 0;
        const auto pointer_title_probe_interval = std::chrono::milliseconds(1000);
        const auto pointer_release_probe_interval = std::chrono::milliseconds(std::max<uint64_t>(1000, launch.at("pointerScreenshotIntervalMs").get<uint64_t>()));
        auto pointer_elapsed = [&]() { return uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - pointer_begin).count()); };
        auto pointer_action = [&](std::string_view action, int x, int y) {
          const auto at_ms = pointer_elapsed();
          auto response = pointer_control(process.id(), action, x, y, store.filename("native-output/pointer/" + std::to_string(pointer_actions) + "-" + std::string(action) + ".bmp"));
          response["elapsedMs"] = at_ms;
          ++pointer_actions;
          if (field(response, "foreground") == true) pointer_foreground = true;
          if (response.contains("method") && response.at("method").is_string()) pointer_last_method = text(response.at("method"));
          if (response.contains("nonWhiteRatio")) pointer_last_nonwhite = field(response, "nonWhiteRatio", 0.0).get<double>();
          if (response.contains("lastNonBlankRatio")) pointer_last_nonblank = field(response, "lastNonBlankRatio", 0.0).get<double>();
          if (response.contains("frameBlank")) pointer_last_blank = field(response, "frameBlank", false) == true;
          if (response.contains("frameBlankShots")) pointer_blank_shots += field(response, "frameBlankShots", 0).get<uint64_t>();
          if (response.contains("frameFlat")) pointer_last_flat = field(response, "frameFlat", false) == true;
          if (response.contains("frameFlatShots")) pointer_flat_shots += field(response, "frameFlatShots", 0).get<uint64_t>();
          if (response.contains("dominantBucketRatio")) pointer_last_dominant = field(response, "dominantBucketRatio", 0.0).get<double>();
          if (response.contains("captureRounds")) pointer_last_rounds = field(response, "captureRounds", 0).get<int>();
          if (response.contains("file") && response.at("file").is_string()) pointer_last_file = text(response.at("file"));
          if (response.contains("captureMethodEffective") && response.at("captureMethodEffective").is_string()) pointer_last_effective = text(response.at("captureMethodEffective"));
          if (response.contains("frameHash") && response.at("frameHash").is_string()) pointer_last_frame_hash = text(response.at("frameHash"));
          if (response.contains("staleStreak")) pointer_last_stale_streak = field(response, "staleStreak", 0).get<int>();
          if (field(response, "frameStale", false) == true) ++pointer_stale_shots;
          if (response.contains("captureAttempts") && response.at("captureAttempts").is_array()) pointer_last_capture_attempts = response.at("captureAttempts");
          if (field(response, "ok") != true) {
            const std::string reason = "pointer-" + std::string(action) + "-failed";
            const bool transient_auto = action == std::string_view("click-auto")
                && text(field(response, "error", "")) == "pointer-auto-checkbox-not-found";
            if (!transient_auto) store.gap(reason, response, action == std::string_view("click"));
          }
          return response;
        };
        // Release detection is decoupled from the click schedule and from the
        // screenshot cadence. A title probe costs one window query and no frame copy;
        // the frame success probe needs a fresh bitmap and runs on the screenshot
        // cadence. b82 measurement: the same challenge released at 30.4 s on one run
        // and had not released by 74.2 s on another, so a fixed window cannot gate it.
        const auto pointer_title_released = [&](const std::string& title) {
          return pointer_title_is_release(title, pointer_baseline_title, pointer_click_title,
                                          pointer_challenge_seen, pointer_clicked);
        };
        const auto pointer_verify = [&](const char* phase, bool deep) {
          auto verify = pointer_control(process.id(), "probe", 0, 0, {});
          verify["elapsedMs"] = pointer_elapsed();
          ++pointer_probes; pointer_last_probe_ms = pointer_elapsed();
          const std::string verify_title = verify.contains("window") && verify.at("window").is_object() ? text(field(verify.at("window"), "title", "")) : std::string();
          if (!verify_title.empty()) pointer_last_probe_title = verify_title;
          pointer_note_title(verify_title);
          if (deep) {
            auto verify_mark = pointer_control(process.id(), "success-probe", 0, 0, {});
            verify_mark["elapsedMs"] = pointer_elapsed();
            const bool probe_ok = field(verify_mark, "ok") == true;
            const Json probe_detected = verify_mark.contains("detected") ? verify_mark.at("detected") : Json::object();
            const bool witnessed = pointer_clicked || pointer_challenge_seen;
            const bool anchored = field(probe_detected, "usedCheckboxHint") == true;
            if (probe_ok && witnessed && anchored) {
              pointer_last_success = probe_detected;
              pointer_resolved = true; pointer_last_title = verify_title; pointer_resolved_source = "frame-success-probe";
              pointer_resolved_witness = pointer_clicked ? "click" : "challenge";
              store.event("pointer", "resolved", verify_mark, Json{{"phase", phase}, {"title", verify_title}, {"source", "frame-success-probe"}, {"witness", pointer_resolved_witness}, {"deep", true}, {"elapsedMs", pointer_elapsed()}});
            } else if (probe_ok) {
              ++pointer_success_probe_unwitnessed;
              pointer_last_success = probe_detected;
              if (!pointer_success_probe_gap) {
                store.gap("pointer-success-probe-unwitnessed", Json{{"phase", phase}, {"detected", probe_detected}, {"clicks", pointer_clicks}, {"challengeSeen", pointer_challenge_seen}, {"witness", witnessed ? "present" : "absent"}, {"usedCheckboxHint", anchored}, {"elapsedMs", pointer_elapsed()}}, false);
                pointer_success_probe_gap = true;
              }
              store.event("pointer", "success-probe-rejected", verify_mark, Json{{"phase", phase}, {"reason", witnessed ? "detector-not-anchored-to-checkbox" : "no-click-no-challenge-witness"}, {"detected", probe_detected}, {"elapsedMs", pointer_elapsed()}});
              if (pointer_title_released(verify_title)) {
                pointer_resolved = true; pointer_last_title = verify_title; pointer_resolved_source = "periodic-title-change";
                store.event("pointer", "resolved", verify, Json{{"phase", phase}, {"title", verify_title}, {"baselineTitle", pointer_baseline_title}, {"source", "periodic-title-change"}, {"deep", true}, {"elapsedMs", pointer_elapsed()}});
              }
            } else if (pointer_title_released(verify_title)) {
              pointer_resolved = true; pointer_last_title = verify_title; pointer_resolved_source = "periodic-title-change";
              store.event("pointer", "resolved", verify, Json{{"phase", phase}, {"title", verify_title}, {"baselineTitle", pointer_baseline_title}, {"source", "periodic-title-change"}, {"deep", true}, {"elapsedMs", pointer_elapsed()}});
            }
          } else if (pointer_title_released(verify_title)) {
            pointer_resolved = true; pointer_last_title = verify_title; pointer_resolved_source = "periodic-title-change";
            store.event("pointer", "resolved", verify, Json{{"phase", phase}, {"title", verify_title}, {"baselineTitle", pointer_baseline_title}, {"source", "periodic-title-change"}, {"deep", false}, {"elapsedMs", pointer_elapsed()}});
          }
          if (!pointer_resolved && !verify_title.empty()) pointer_last_title = verify_title;
          store.event("pointer", "probe", verify, Json{{"phase", phase}, {"deep", deep}, {"title", verify_title}, {"baselineTitle", pointer_baseline_title}, {"resolved", pointer_resolved}, {"resolvedSource", pointer_resolved_source}, {"probeCount", pointer_probes}, {"elapsedMs", pointer_elapsed()}});
        };
        while (Clock::now() < end) {
          report("capturing");
          if (stop) { result["stopReason"] = "interrupted"; process.close(); break; }
          if (auto exit = process.poll()) { result["browserExit"] = *exit; if (field(*exit, "code") != 0 || !field(*exit, "signal").is_null()) throw std::runtime_error("Chrome exited during native capture: " + dump(*exit)); result["stopReason"] = "browser-closed"; break; }
          if (pointer_enabled) {
            const auto elapsed_ms = pointer_elapsed();
            if (!pointer_initial_shot && elapsed_ms >= 1000) {
              auto ready = pointer_control(process.id(), "probe", 0, 0, {});
              ready["elapsedMs"] = elapsed_ms;
              if (field(ready, "ok") == true && ready.contains("window") && ready.at("window").is_object()) {
                // Only a real document title can be a release baseline.
                pointer_note_title(text(field(ready.at("window"), "title", "")));
                auto shot = pointer_action("screenshot", 0, 0);
                store.event("pointer", "screenshot", shot, Json{{"phase", "initial"}, {"windowReady", true}});
                pointer_initial_shot = true; ++pointer_screenshots; pointer_last_shot = Clock::now();
              } else if (!pointer_window_gap && elapsed_ms >= 8000) {
                store.gap("pointer-window-not-ready", ready, false);
                pointer_window_gap = true;
              }
            }
            const uint64_t pointer_due_ms = launch.at("pointerClickDelayMs").get<uint64_t>() + pointer_attempts * pointer_attempt_interval;
            if (!pointer_resolved && pointer_attempts < pointer_attempt_limit && elapsed_ms >= pointer_due_ms && Clock::now() >= pointer_ready_retry_at) {
              const uint64_t attempt = pointer_attempts + 1;
              auto probe = pointer_control(process.id(), "probe", 0, 0, {});
              probe["elapsedMs"] = pointer_elapsed();
              store.event("pointer", "probe", probe, Json{{"phase", "before-click"}, {"attempt", attempt}});
              bool attempt_consumed = false;
              if (field(probe, "ok") == true && probe.contains("window") && probe.at("window").is_object()) {
                pointer_last_title = text(field(probe.at("window"), "title", ""));
                pointer_note_title(pointer_last_title);
                const bool target_ready = !pointer_placeholder_title(pointer_last_title);
                if (!target_ready) {
                  ++pointer_ready_waits;
                  store.event("pointer", "wait", probe, Json{{"reason", "target-not-ready"}, {"attempt", attempt}, {"title", pointer_last_title}, {"waits", pointer_ready_waits}});
                  pointer_ready_retry_at = Clock::now() + std::chrono::milliseconds(1000);
                  pointer_last_shot = Clock::now();
                } else {
                  const int width = field(probe.at("window"), "clientWidth", 0).get<int>();
                  const int height = field(probe.at("window"), "clientHeight", 0).get<int>();
                  const bool auto_click = launch.contains("pointerClickAuto") && text(launch.at("pointerClickAuto")) == "turnstile-checkbox";
                  const bool absolute = launch.contains("pointerClickClientX") && launch.contains("pointerClickClientY");
                  auto pre = pointer_action("frame", 0, 0);
                  store.event("pointer", "frame", pre, Json{{"phase", "pre-click"}, {"attempt", attempt}, {"title", pointer_last_title}});
                  if (pointer_clicks > 0 && !pointer_challenge_title(pointer_last_title)
                      && !pointer_placeholder_title(pointer_last_title)
                      && !pointer_click_title.empty() && pointer_last_title != pointer_click_title) {
                    pointer_resolved = true; pointer_resolved_source = "pre-click-title-probe";
                    store.event("pointer", "resolved", pre, Json{{"phase", "before-click"}, {"attempt", attempt}, {"title", pointer_last_title}, {"elapsedMs", pointer_elapsed()}, {"source", "pre-click-title-probe"}});
                  }
                  if (!pointer_resolved) {
                    const int target_x = absolute
                        ? std::max(0, std::min(width - 1, int(launch.at("pointerClickClientX").get<uint64_t>())))
                        : std::max(0, std::min(width - 1, int(std::lround(launch.at("pointerClickX").get<double>() * double(width)))));
                    const int target_y = absolute
                        ? std::max(0, std::min(height - 1, int(launch.at("pointerClickClientY").get<uint64_t>())))
                        : std::max(0, std::min(height - 1, int(std::lround(launch.at("pointerClickY").get<double>() * double(height)))));
                    auto click = auto_click ? pointer_action("click-auto", 0, 0) : pointer_action("click", target_x, target_y);
                    click["target"] = {{"clientWidth", width}, {"clientHeight", height}, {"clientX", target_x}, {"clientY", target_y}, {"mode", auto_click ? "auto-turnstile-checkbox" : (absolute ? "absolute-client" : "ratio")}};
                    if (!absolute) { click["target"]["ratioX"] = launch.at("pointerClickX"); click["target"]["ratioY"] = launch.at("pointerClickY"); }
                    if (click.contains("detected")) click["target"]["detected"] = click.at("detected");
                    click["attempt"] = attempt;
                    store.event("pointer", "click", click, Json{{"phase", "challenge"}, {"attempt", attempt}});
                    const bool clicked = field(click, "ok") == true;
                    if (clicked) {
                      attempt_consumed = true;
                      pointer_clicked = true; ++pointer_clicks;
                      // A landed click is itself proof the document was a challenge.
                      pointer_challenge_seen = true;
                      if (pointer_click_title.empty()) pointer_click_title = pointer_last_title;
                    } else if (auto_click) {
                      // Cloudflare may still be on its "Performing security verification"
                      // spinner, or the frame may only hold glyphs that merely look square.
                      // Neither is a click attempt: wait a beat and look again instead of
                      // burning the scheduled attempts before the widget exists.
                      ++pointer_auto_waits;
                      const std::string auto_error = text(field(click, "error", ""));
                      const bool not_found = auto_error == "pointer-auto-checkbox-not-found";
                      const bool interstitial = not_found
                          && (pointer_last_title.find("Just a moment") != std::string::npos
                              || pointer_last_title.find("Attention Required") != std::string::npos
                              || pointer_last_title.find("Verify you are human") != std::string::npos
                              || pointer_last_title.find("Checking your browser") != std::string::npos);
                      if (interstitial) {
                        pointer_challenge_seen = true;
                        // A managed-challenge interstitial can stay widget-less while its
                        // challenge script boots. Holding the same document (default) lets
                        // that handshake finish; an opt-in reload restarts it on a fresh
                        // document with a separate reload budget so a recovered page is
                        // still clicked.
                        if (!pointer_interstitial_gap) {
                          Json recorded = click;
                          recorded["title"] = pointer_last_title;
                          recorded["classification"] = "cloudflare-managed-challenge-interstitial";
                          recorded["interstitialKind"] = pointer_interstitial_shape(click);
                          pointer_interstitial_kind = recorded["interstitialKind"].get<std::string>();
                          recorded["reloadBudget"] = pointer_interstitial_limit;
                          store.gap("pointer-interstitial-detected", recorded, false);
                          pointer_interstitial_gap = true;
                        }
                        if (pointer_interstitial_reload_enabled && pointer_interstitial_reloads < pointer_interstitial_limit) {
                          ++pointer_interstitial_reloads;
                          auto reload = pointer_action("reload", 0, 0);
                          store.event("pointer", "reload", reload, Json{{"reason", "interstitial"}, {"attempt", attempt}, {"reloads", pointer_interstitial_reloads}, {"reloadBudget", pointer_interstitial_limit}, {"reloadEnabled", true}, {"title", pointer_last_title}, {"elapsedMs", pointer_elapsed()}});
                          pointer_ready_retry_at = Clock::now() + std::chrono::milliseconds(pointer_interstitial_interval);
                        } else if (pointer_interstitial_reload_enabled) {
                          pointer_ready_retry_at = Clock::now() + std::chrono::milliseconds(pointer_attempt_interval);
                        } else {
                          // Hold on the same document: the interstitial is the challenge
                          // script still booting, so a reload only restarts the handshake.
                          pointer_ready_retry_at = Clock::now() + std::chrono::milliseconds(pointer_interstitial_interval);
                          store.event("pointer", "wait", click, Json{{"reason", "interstitial-hold"}, {"attempt", attempt}, {"reloadEnabled", false}, {"reloads", pointer_interstitial_reloads}, {"title", pointer_last_title}, {"elapsedMs", pointer_elapsed()}});
                        }
                      } else {
                        if (!pointer_auto_gap) {
                          store.gap("pointer-auto-checkbox-wait", click, false);
                          pointer_auto_gap = true;
                        }
                        if (!pointer_widget_absent_gap && pointer_auto_waits >= pointer_widget_absent_threshold) {
                          int widget_candidates = 0;
                          if (click.contains("detected") && click.at("detected").is_object()) {
                            const Json c = field(click.at("detected"), "candidates", 0);
                            if (c.is_number_integer()) widget_candidates = int(c.get<int64_t>());
                          }
                          const std::string widget_shape = pointer_interstitial_shape(click);
                          if (widget_candidates == 0 && widget_shape == "managed-spinner") {
                            Json recorded = click;
                            recorded["title"] = pointer_last_title;
                            recorded["baselineTitle"] = pointer_baseline_title;
                            recorded["classification"] = "turnstile-widget-not-rendered";
                            recorded["interstitialKind"] = widget_shape;
                            recorded["consecutiveMisses"] = pointer_auto_waits;
                            recorded["candidates"] = widget_candidates;
                            recorded["frameHash"] = pointer_last_frame_hash;
                            recorded["contentNonWhiteRatio"] = pointer_last_nonwhite;
                            recorded["threshold"] = pointer_widget_absent_threshold;
                            store.gap("pointer-widget-absent", recorded, false);
                            pointer_widget_absent_gap = true;
                            store.event("pointer", "wait", click, Json{{"reason", "widget-absent-recorded"}, {"attempt", attempt}, {"waits", pointer_auto_waits}, {"interstitialKind", widget_shape}, {"elapsedMs", pointer_elapsed()}});
                          }
                        }
                        pointer_ready_retry_at = Clock::now() + std::chrono::milliseconds(1500);
                        store.event("pointer", "wait", click, Json{{"reason", "checkbox-not-rendered"}, {"attempt", attempt}, {"waits", pointer_auto_waits}, {"elapsedMs", pointer_elapsed()}});
                      }
                    }
                    if (clicked) {
                      std::this_thread::sleep_for(std::chrono::milliseconds(400));
                      auto post = pointer_action("frame", 0, 0);
                      const std::string post_title = post.contains("window") && post.at("window").is_object() ? text(field(post.at("window"), "title", "")) : std::string();
                      const bool challenge_title = pointer_challenge_title(post_title);
                      // Turnstile pages such as peet.ws keep an identical document title before
                      // and after the challenge, so a title diff alone never reports release.
                      // Read the release from the frame instead: the hollow checkbox is replaced
                      // by a filled green disc carrying a white check.
                      auto post_mark = pointer_control(process.id(), "success-probe", 0, 0, {});
                      post_mark["elapsedMs"] = pointer_elapsed();
                      const bool post_frame_success = field(post_mark, "ok") == true;
                      const Json post_detected = post_mark.contains("detected") ? post_mark.at("detected") : Json::object();
                      const bool post_anchored = field(post_detected, "usedCheckboxHint") == true;
                      if (post_frame_success && post_anchored) {
                        pointer_last_success = post_detected;
                        pointer_resolved = true; pointer_resolved_source = "frame-success-probe";
                        pointer_resolved_witness = "click";
                        store.event("pointer", "resolved", post_mark, Json{{"phase", "post-click"}, {"attempt", attempt}, {"title", post_title}, {"source", "frame-success-probe"}, {"witness", "click"}, {"elapsedMs", pointer_elapsed()}});
                      } else {
                        if (post_frame_success) {
                          ++pointer_success_probe_rejected;
                          pointer_last_success = post_detected;
                          store.event("pointer", "success-probe-rejected", post_mark, Json{{"phase", "post-click"}, {"attempt", attempt}, {"reason", "detector-not-anchored-to-checkbox"}, {"detected", post_detected}, {"elapsedMs", pointer_elapsed()}});
                        }
                        if (!challenge_title && !pointer_placeholder_title(post_title) && post_title != pointer_click_title) {
                          pointer_resolved = true; pointer_resolved_source = "post-click-title-change";
                          pointer_resolved_witness = "click";
                          store.event("pointer", "resolved", post, Json{{"phase", "post-click"}, {"attempt", attempt}, {"title", post_title}, {"source", "post-click-title-change"}, {"witness", "click"}, {"elapsedMs", pointer_elapsed()}});
                        }
                      }
                      store.event("pointer", "frame", post, Json{{"phase", "post-click"}, {"attempt", attempt}, {"title", post_title}, {"resolved", pointer_resolved}, {"resolvedSource", pointer_resolved_source}, {"successProbe", post_mark.contains("detected") ? post_mark.at("detected") : Json::object()}});
                      if (pointer_resolved) pointer_last_title = post_title;
                    }
                  }
                }
              } else {
                ++pointer_probe_failures;
                if (!pointer_probe_gap) {
                  store.gap("pointer-probe-retry", probe, false);
                  pointer_probe_gap = true;
                }
                pointer_ready_retry_at = Clock::now() + std::chrono::milliseconds(1500);
                store.event("pointer", "wait", probe, Json{{"reason", "window-not-found"}, {"attempt", attempt}, {"failures", pointer_probe_failures}, {"elapsedMs", pointer_elapsed()}});
              }
              if (attempt_consumed) {
                ++pointer_attempts;
                pointer_last_click_ms = pointer_elapsed();
              }
            }
            if (pointer_initial_shot && Clock::now() - pointer_last_shot >= std::chrono::milliseconds(launch.at("pointerScreenshotIntervalMs").get<uint64_t>())) {
              auto shot = pointer_action("screenshot", 0, 0);
              store.event("pointer", "screenshot", shot, Json{{"phase", "after-click"}, {"title", pointer_last_title}, {"resolved", pointer_resolved}});
              ++pointer_screenshots; pointer_last_shot = Clock::now();
            }
            if (pointer_initial_shot && !pointer_resolved && Clock::now() - pointer_last_probe_at >= pointer_title_probe_interval) {
              const bool deep = Clock::now() - pointer_last_release_probe >= pointer_release_probe_interval;
              pointer_verify(pointer_clicked ? "after-click" : "before-click", deep);
              pointer_last_probe_at = Clock::now();
              if (deep) pointer_last_release_probe = Clock::now();
            }
          }
          pause(200);
        }
        // Duration expiry is not the same thing as challenge release. Keep probing
        // (never clicking, never reloading) for a bounded grace so a slow managed
        // challenge is still recorded as released instead of ending as a gap.
        if (pointer_enabled && pointer_initial_shot && !pointer_resolved && !stop && pointer_release_grace_seconds > 0
            && (pointer_clicked || pointer_challenge_title(pointer_last_title))) {
          const auto grace_begin = Clock::now();
          const auto grace_end = grace_begin + std::chrono::seconds(pointer_release_grace_seconds);
          store.event("pointer", "grace", Json::object(), Json{{"phase", "start"}, {"graceSeconds", pointer_release_grace_seconds}, {"title", pointer_last_title}, {"clicked", pointer_clicked}, {"probeIntervalMs", pointer_title_probe_interval.count()}, {"elapsedMs", pointer_elapsed()}});
          while (Clock::now() < grace_end) {
            if (stop) { result["stopReason"] = "interrupted"; break; }
            if (auto exit = process.poll()) { result["browserExit"] = *exit; result["stopReason"] = "browser-closed"; break; }
            const bool deep = Clock::now() - pointer_last_release_probe >= pointer_release_probe_interval;
            pointer_verify("release-grace", deep);
            ++pointer_grace_probes;
            if (deep) pointer_last_release_probe = Clock::now();
            if (pointer_resolved) break;
            pause(1000);
          }
          pointer_grace_wait_ms = uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - grace_begin).count());
          store.event("pointer", "grace", Json::object(), Json{{"phase", "end"}, {"graceSeconds", pointer_release_grace_seconds}, {"graceProbes", pointer_grace_probes}, {"waitMs", pointer_grace_wait_ms}, {"resolved", pointer_resolved}, {"resolvedSource", pointer_resolved_source}, {"title", pointer_last_title}, {"elapsedMs", pointer_elapsed()}});
        }
        if (pointer_enabled && pointer_initial_shot) {
          auto shot = pointer_action("screenshot", 0, 0);
          store.event("pointer", "screenshot", shot, Json{{"phase", "final"}, {"afterClick", pointer_clicked}, {"resolved", pointer_resolved}});
          ++pointer_screenshots;
        }
        if (pointer_enabled && !pointer_resolved && !pointer_last_title.empty() && pointer_challenge_title(pointer_last_title)) {
          store.gap("pointer-challenge-not-released", Json{{"title", pointer_last_title}, {"baselineTitle", pointer_baseline_title}, {"baselinePlaceholder", pointer_placeholder_title(pointer_baseline_title)}, {"challengeSeen", pointer_challenge_seen}, {"clicked", pointer_clicked}, {"clicks", pointer_clicks}, {"attempts", pointer_attempts}, {"autoWaits", pointer_auto_waits}, {"interstitialReloads", pointer_interstitial_reloads}, {"interstitialReloadEnabled", pointer_interstitial_reload_enabled}, {"durationMs", o.at("durationSeconds").get<uint64_t>() * 1000}, {"elapsedMs", pointer_elapsed()}, {"lastScreenshotFile", pointer_last_file}, {"probeCount", pointer_probes}, {"lastProbeAtMs", pointer_last_probe_ms}, {"lastProbeTitle", pointer_last_probe_title}, {"graceSeconds", pointer_release_grace_seconds}, {"graceProbes", pointer_grace_probes}, {"graceWaitMs", pointer_grace_wait_ms}, {"classification", "challenge-not-released-within-duration-plus-grace"}}, false);
        }
        result["gpu"] = {{"inProcess", launch.value("gpuInProcess", false)}, {"softwareComposite", launch.value("gpuSoftwareComposite", false)}, {"softwareCompositeForced", launch.value("gpuSoftwareCompositeForced", false)}};
        if (pointer_enabled) result["pointerInjection"] = {{"requested", true}, {"actions", pointer_actions}, {"clicks", pointer_clicks}, {"clicked", pointer_clicked}, {"resolved", pointer_resolved}, {"attempts", pointer_attempts}, {"attemptLimit", pointer_attempt_limit}, {"probeFailures", pointer_probe_failures}, {"autoWaits", pointer_auto_waits}, {"interstitialReloads", pointer_interstitial_reloads}, {"interstitialReloadEnabled", pointer_interstitial_reload_enabled}, {"interstitialKind", pointer_interstitial_kind}, {"widgetAbsentReported", pointer_widget_absent_gap}, {"baselineTitle", pointer_baseline_title}, {"baselinePlaceholder", pointer_placeholder_title(pointer_baseline_title)}, {"challengeSeen", pointer_challenge_seen}, {"clickIntervalMs", pointer_attempt_interval}, {"lastClickAtMs", pointer_last_click_ms}, {"screenshots", pointer_screenshots}, {"clickDelayMs", launch.at("pointerClickDelayMs")}, {"clickRatio", {{"x", launch.at("pointerClickX")}, {"y", launch.at("pointerClickY")}}}, {"clickMode", launch.value("pointerClickAuto", std::string()) == "turnstile-checkbox" ? "auto-turnstile-checkbox" : (launch.contains("pointerClickClientX") ? "absolute-client" : "ratio")}, {"screenshotMethod", pointer_last_method}, {"screenshotMethodEffective", pointer_last_effective}, {"screenshotsStale", pointer_stale_shots}, {"lastFrameHash", pointer_last_frame_hash}, {"lastStaleStreak", pointer_last_stale_streak}, {"lastCaptureAttempts", pointer_last_capture_attempts}, {"lastNonWhiteRatio", pointer_last_nonwhite}, {"frameBlank", pointer_last_blank}, {"frameBlankShots", pointer_blank_shots}, {"frameFlat", pointer_last_flat}, {"frameFlatShots", pointer_flat_shots}, {"dominantBucketRatio", pointer_last_dominant}, {"lastNonBlankRatio", pointer_last_nonblank}, {"captureRounds", pointer_last_rounds}, {"foregroundObserved", pointer_foreground}, {"lastScreenshotFile", pointer_last_file}, {"lastTitle", pointer_last_title}, {"resolvedSource", pointer_resolved_source}, {"resolvedWitness", pointer_resolved_witness}, {"successProbeUnwitnessed", pointer_success_probe_unwitnessed}, {"successProbeRejected", pointer_success_probe_rejected}, {"lastSuccessProbe", pointer_last_success}, {"probes", pointer_probes}, {"lastProbeAtMs", pointer_last_probe_ms}, {"lastProbeTitle", pointer_last_probe_title}, {"graceSeconds", pointer_release_grace_seconds}, {"graceProbes", pointer_grace_probes}, {"graceWaitMs", pointer_grace_wait_ms}, {"pointerSchedule", {{"delayMs", launch.at("pointerClickDelayMs")}, {"attempts", pointer_attempt_limit}, {"intervalMs", pointer_attempt_interval}, {"durationMs", o.at("durationSeconds").get<uint64_t>() * 1000}, {"lastDueMs", launch.at("pointerClickDelayMs").get<uint64_t>() + (pointer_attempt_limit - 1) * pointer_attempt_interval}, {"graceSeconds", pointer_release_grace_seconds}}}};
        const auto grace = std::chrono::milliseconds(o.at("drainGraceMs").get<uint64_t>());
        if (grace.count() > 0) {
          report("draining");
          const auto grace_end = Clock::now() + grace;
          while (Clock::now() < grace_end) { if (stop) { result["stopReason"] = "interrupted"; break; } if (auto exit = process.poll()) { result["browserExit"] = *exit; break; } pause(100); }
        }
        result["httpDrainGrace"] = {{"requestedMs", o.at("drainGraceMs")}, {"appliedMs", o.at("drainGraceMs")},
            {"appliesTo", "tracing-window-extension"}, {"purpose", "let in-flight requests reach their terminal event before the trace is sealed"}};
      }
      report("draining");
      if (launch.at("tracing") == true && (launch.at("controlled") != true || result["recording"].contains("traceMerge"))) {
        Json trace_recovery; auto trace = await_trace(store.filename("native-output/trace.json"), o, progress, store, "traceEvents", &trace_recovery); if (!trace_recovery.is_null()) result["nativeTraceRecovery"] = trace_recovery; if (!trace->has_array) throw std::runtime_error("Native trace has no traceEvents array"); auto stats = diagnostics(trace->properties); result["traceDiagnostics"] = stats;
        if (field(stats, "statsAvailable") != true || field(stats, "finalFlushSucceeded") != true) store.gap("native-trace-flush-not-verified", stats); for (auto& loss : stats.at("losses")) store.gap("native-trace-data-loss", loss);
        record_global_counters(store, stats);
        auto blob = store.blob_file(store.filename("native-output/trace.json"), "chrome-native-startup-trace-json"); store.json("native-trace.json", {{"blob", blob}, {"transport", "native"}, {"rawFile", "native-output/trace.json"}, {"diagnostics", stats}}); import_trace(*trace, store, o, &stats); store.json("browser-metadata.json", field(trace->properties, "metadata", Json::object())); store.json("native-decoder.json", {{"runtime", "cpp"}, {"eventCount", trace->event_count}, {"streaming", true}, {"ordering", trace->sort_statistics}, {"externalSortMemoryBytes", 67108864}, {"sortRunBytes", 67108864}, {"mergeFanIn", 16}, {"rawLinePassthrough", true}, {"temporarySpoolCleanup", "RAII-owned-only"}});
      }
      if (o.at("netLog") == true && (launch.at("controlled") != true || result["recording"].contains("netLogMerge"))) { Json netlog_recovery; auto trace = await_trace(store.filename("native-output/netlog.json"), o, progress, store, "events", &netlog_recovery); if (!netlog_recovery.is_null()) result["netLogRecovery"] = netlog_recovery; if (!trace->has_array || !trace->properties.contains("constants")) throw std::runtime_error("NetLog events/constants missing"); auto blob = store.blob_file(store.filename("native-output/netlog.json"), "chrome-native-netlog-everything-json"); result["networkDiagnostic"] = {{"blob", blob}, {"events", trace->event_count}, {"decodedHttpBodiesCaptured", false}}; Json names = Json::object(); auto types = field(trace->properties["constants"], "logEventTypes", Json::object()); for (auto it = types.begin(); it != types.end(); ++it) names[text(it.value())] = it.key(); trace->each("generic", [&](const Json& row) { auto event = row.at("event"); auto type = text(field(event, "type")); event["eventName"] = field(names, type, type); event["decodedHttpBodiesCaptured"] = false; store.event("http", "netlog-event", event); }); store.json("netlog.json", result["networkDiagnostic"]); }
    }
  } catch (const NativeTraceBufferNeverAllocated& e) {
    if (control) control->finish(true); result["captureConclusion"] = "failed"; result["error"] = e.what();
    result["nativeTraceBufferAllocation"] = {{"bufferKb", e.bufferKb}, {"waitMs", e.waitMs}, {"maxBufferKb", max_native_trace_buffer_kb}, {"observedBytes", 0}};
    Json details = {{"error", e.what()}, {"bufferKb", e.bufferKb}, {"waitMs", e.waitMs}, {"occurredAt", now()}, {"maxBufferKb", max_native_trace_buffer_kb}, {"observedBytes", 0}, {"classification", "result-file-zero-bytes"}, {"browserStdioEvidence", "native-output/browser-stderr.log"}, {"previousGapId", "native-trace-buffer-never-allocated"}, {"transport", o.at("transport")}};
    if (o.contains("nativeTraceBufferAdaptive")) details["bufferAdaptive"] = o.at("nativeTraceBufferAdaptive");
    store.gap("native-trace-result-zero-bytes", details);
  } catch (const RawTraceBudgetExceeded& e) {
    if (control) control->finish(true); result["captureConclusion"] = "failed"; result["error"] = e.what();
    result["traceByteBudget"] = {{"rawBytes", e.rawBytes}, {"maxBytes", e.maxBytes}, {"bufferKb", e.bufferKb}};
    store.gap("native-trace-raw-byte-budget-exceeded", {{"error", e.what()}, {"rawBytes", e.rawBytes}, {"maxBytes", e.maxBytes}, {"bufferKb", e.bufferKb}, {"transport", o.at("transport")}});
  } catch (const SortDiskSpaceShortage& e) {
    if (control) control->finish(true); result["captureConclusion"] = "failed"; result["error"] = e.what();
    result["sortDiskRequirement"] = {{"group", e.group}, {"inputBytes", e.inputBytes}, {"requiredBytes", e.requiredBytes}, {"availableBytes", e.availableBytes}};
    store.gap("native-trace-sort-insufficient-disk", {{"error", e.what()}, {"group", e.group}, {"inputBytes", e.inputBytes}, {"requiredBytes", e.requiredBytes}, {"availableBytes", e.availableBytes}, {"classification", "insufficient-disk-space-for-sort"}, {"transport", o.at("transport")}});
  }
  catch (const std::exception& e) { if (control) control->finish(true); result["captureConclusion"] = "failed"; result["error"] = e.what(); store.gap("capture-error", {{"error", e.what()}, {"transport", o.at("transport")}}); }
  report("draining");
  if (process.id()) {
    try { process.close(); auto end = Clock::now() + std::chrono::seconds(3); while (!process.poll() && Clock::now() < end) pause(50); if (!process.poll()) { process.kill(); auto stats = field(result, "traceDiagnostics"); const bool trace_attempted = stats.is_object() && !stats.empty(); const bool flush_unverified = trace_attempted && field(stats, "finalFlushSucceeded") != true; Json close_details = {{"processId", process.id()}}; close_details["classification"] = !trace_attempted ? "consequence-of-pre-trace-failure" : (flush_unverified ? "flush-unverified" : "post-flush-cleanup"); if (!trace_attempted) close_details["note"] = "native trace never produced diagnostics; the buffer-allocation gap is the primary record"; store.gap("owned-browser-forced-close-after-flush", close_details, native && flush_unverified); end = Clock::now() + std::chrono::seconds(3); while (!process.poll() && Clock::now() < end) pause(50); } if (auto exit = process.poll()) result["browserExit"] = *exit; }
    catch (const std::exception& e) { store.gap("owned-browser-close-error", {{"error", e.what()}}); }
  }
  uint64_t native_trace_bytes = 0; bool native_flush_verified = false;
  if (native) { auto trace_file = store.filename("native-output/trace.json"); if (fs::exists(trace_file)) native_trace_bytes = fs::file_size(trace_file); native_flush_verified = field(field(result, "traceDiagnostics"), "finalFlushSucceeded") == true; }
  auto ack = import_browser_stdio(store, native_trace_bytes, native_flush_verified);
  if (field(ack, "timedOut") == true) result["browserBeginTracingAck"] = ack;
  if (o.at("correlations") == true) try { report("correlating"); correlate(store); result["evidenceCorrelations"] = load_json(store.filename("correlation-summary.json")); } catch (const std::exception& e) { store.gap("correlation-build-failed", {{"error", e.what()}}); }
  result["finishedAt"] = now(); auto summary = store.finalize(result); report(str(result, "captureConclusion") == "failed" ? "failed" : "completed"); return summary;
}
}
