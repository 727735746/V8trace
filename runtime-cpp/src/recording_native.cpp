#include "v8trace/recording.h"
#include "v8trace/trace_conversion.h"
#include "v8trace/http_drain.h"
#include <thread>
#include <algorithm>
#include <cmath>
#ifdef _WIN32
#include <windows.h>
#endif

namespace v8trace {
namespace {
std::optional<Json> read_recording_status(const fs::path& file, uint64_t& sharing_retries) {
#ifdef _WIN32
  auto handle = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    auto error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return std::nullopt;
    if (error == ERROR_SHARING_VIOLATION || error == ERROR_LOCK_VIOLATION) { ++sharing_retries; return std::nullopt; }
    throw std::system_error(int(error), std::system_category(), "Recording status open failed");
  }
  struct File { HANDLE handle; ~File() { CloseHandle(handle); } } owned{handle};
  LARGE_INTEGER length;
  if (!GetFileSizeEx(handle, &length)) throw std::system_error(int(GetLastError()), std::system_category(), "Recording status size failed");
  if (length.QuadPart < 0 || length.QuadPart > 1048576) throw std::runtime_error("Recording status exceeds byte budget");
  std::string bytes(size_t(length.QuadPart), '\0'); DWORD read = 0;
  if (!ReadFile(handle, bytes.data(), DWORD(bytes.size()), &read, nullptr) || read != bytes.size()) throw std::runtime_error("Recording status short read");
  return parse(bytes);
#else
  if (!fs::exists(file)) return std::nullopt;
  return load_json(file, 1048576);
#endif
}
}

Json capture_native_recording(const Json& o, Store& store, Process& process,
                              std::atomic_bool& stop, RecordingControl& control, const Sink& progress) {
  using Clock = std::chrono::steady_clock;
  const auto config = load_json(store.filename("native-control/config.json"), 1048576);
  const bool startup_handoff = field(config, "startupTraceHandoff", false) == true;
  const bool protobuf_export = str(config, "traceFormat", "json") == "perfetto-protobuf";
  const auto export_protocol = str(config, "traceExportProtocol");
  const bool file_streaming = protobuf_export && export_protocol == "v8trace/perfetto-file-export/2";
  if (str(config, "traceFormat", "json") != "json" && !protobuf_export) throw std::runtime_error("Native recording trace format is unsupported");
  if (protobuf_export && ((export_protocol != "v8trace/perfetto-file-export/1" && export_protocol != "v8trace/perfetto-file-export/2") || str(field(o, "browserIdentity"), "nativeTraceExportProtocol") != export_protocol)) throw std::runtime_error("Native protobuf export is not source-bound to this browser");
  if (file_streaming && str(config, "maxTraceFileBytes") != std::to_string(o.at("maxBytes").get<uint64_t>())) throw std::runtime_error("Native streaming raw byte bound differs from the capture budget");
  const auto token = str(config, "token");
  const uint64_t auto_window_seconds = field(o, "nativeWindowSeconds", 0).get<uint64_t>();
  uint64_t auto_segments = 0;
  Json auto_segment_windows = Json::array();
  const auto status_file = store.filename("native-control/status.json");
  std::vector<fs::path> traces, netlogs; Json windows = Json::array(), last_status;
  uint64_t wire_sequence = 0, closed_windows = 0, closed_raw_bytes = 0, status_read_retries = 0;
  RecordingClock clock(true);
  Json live_file_witness = Json::array();
  auto last_file_sample = Clock::now() - std::chrono::seconds(1);
  auto report = [&](const std::string& phase) {
    if (!progress) return;
    auto value = store.progress(phase);
    value.update({{"recordingState", phase}, {"recordingActiveMilliseconds", clock.active_ms()}, {"recordingPausedMilliseconds", clock.paused_ms()}});
    progress(value);
  };
  auto state_changed = [&] {
    auto state = control.status(); state["type"] = "recording-state";
    state["recordingActiveMilliseconds"] = clock.active_ms(); state["recordingPausedMilliseconds"] = clock.paused_ms();
    store.append("recording-control.jsonl", {{"observedAt", now()}, {"state", state}});
    if (progress) progress(state);
  };
  auto read_status = [&]() -> std::optional<Json> {
    auto observed = read_recording_status(status_file, status_read_retries);
    if (!observed) return std::nullopt;
    auto status = std::move(*observed);
    if (str(status, "protocol") != "v8trace/recording/1" || str(status, "captureId") != store.capture_id || str(status, "token") != token || field(status, "browserPid") != process.id()) throw std::runtime_error("Recording browser acknowledgment identity mismatch");
    decimal(str(status, "sequence"));
    if (str(status, "state") == "error") throw std::runtime_error("Browser recording control failed: " + str(status, "error"));
    auto closed = field(status, "lastWindow");
    if (closed.is_object()) {
      auto index = decimal(str(closed, "index"));
      if (index > closed_windows) {
        if (index != closed_windows + 1) throw std::runtime_error("Recording window index skipped");
        if (protobuf_export && (str(closed, "traceFormat") != "perfetto-protobuf" || str(closed, "traceExportProtocol") != export_protocol)) throw std::runtime_error("Native protobuf export acknowledgment format is unproven");
        if (file_streaming && (str(closed, "fileStreamingProtocol") != "v8trace/native-live-file/1" || field(closed, "fileWritePeriodMilliseconds") != 1000 || str(closed, "maxTraceFileBytes") != str(config, "maxTraceFileBytes"))) throw std::runtime_error("Native streaming file drain/byte-bound acknowledgment is unproven");
        if (!protobuf_export && str(closed, "traceFormat", "json") != "json") throw std::runtime_error("Native recording window format differs from its configuration");
        auto accept_file = [&](const std::string& key, const std::string& prefix, std::vector<fs::path>& files) {
          auto name = str(closed, key); if (name.empty()) return;
          auto suffix = key == "trace" && protobuf_export ? ".pftrace" : ".json";
          if (name != prefix + '-' + std::to_string(index) + suffix) throw std::runtime_error("Recording output path invalid");
          auto file = fs::canonical(store.filename("native-output/" + name));
          if (!inside(fs::canonical(store.root), file) || !fs::is_regular_file(file)) throw std::runtime_error("Recording window file missing or outside capture");
          auto length = fs::file_size(file); if (length > o.at("maxBytes").get<uint64_t>() - closed_raw_bytes) throw std::runtime_error("Native recording windows exceed total raw byte budget"); closed_raw_bytes += length; closed[key + "Bytes"] = length;
          if (!length) throw std::runtime_error("Native " + key + " recording window export is empty");
          files.push_back(file);
        };
        accept_file("netlog", "netlog", netlogs); accept_file("trace", "trace", traces);
        windows.push_back(closed); closed_windows = index;
        store.json("recording-windows.json", {{"protocol", "v8trace/recording/1"}, {"windows", windows}, {"outsideWindowsCaptured", startup_handoff}, {"startupTraceHandoffConfigured", startup_handoff}, {"browserKeptRunningAcrossWindows", true}});
      }
    }
    last_status = status; return status;
  };
  auto send = [&](const std::string& command) {
    if (wire_sequence == UINT64_MAX) throw std::runtime_error("Recording command sequence exhausted");
    auto sequence = ++wire_sequence;
    Json request{{"protocol", "v8trace/recording/1"}, {"captureId", store.capture_id}, {"token", token}, {"sequence", std::to_string(sequence)}, {"command", command}};
    auto temporary = store.filename("native-control/request-" + uuid() + ".tmp");
    write_file(temporary, dump(request), true);
    auto destination = store.filename("native-control/request-" + std::to_string(sequence) + ".json");
    try { fs::rename(temporary, destination); }
    catch (...) { std::error_code ignored; fs::remove(temporary, ignored); throw; }
    return sequence;
  };
  auto await = [&](uint64_t sequence, const std::string& phase, bool abort_on_stop) -> std::optional<Json> {
    auto budget = o.at("traceFlushTimeout").get<uint64_t>();
    if (phase == "draining" && field(config, "nativeFlushTimeoutConfigured", false) == true)
      budget = budget * 2 + field(o, "commandTimeout", 30000).get<uint64_t>();
    auto deadline = Clock::now() + std::chrono::milliseconds(budget);
    while (Clock::now() < deadline) {
      if (auto status = read_status()) {
        auto state = str(*status, "state");
        if ((decimal(str(*status, "sequence")) == sequence && (state == "recording" || state == "paused" || state == "finished" || state == "draining-http")) || state == "finished") return status;
      }
      if (auto exit = process.poll()) throw std::runtime_error("Chrome exited before recording acknowledgment: " + dump(*exit));
      if (abort_on_stop && stop) return std::nullopt;
      report(phase); std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    throw std::runtime_error("Browser recording control timeout: " + phase);
  };
  const bool pointer_enabled = field(o, "pointerInjection", false) == true;
  const auto pointer_begin = Clock::now();
  auto pointer_last_shot = pointer_begin;
  bool pointer_clicked = false, pointer_resolved = false, pointer_initial_shot = false, pointer_window_gap = false;
  // b87: mirrors capture.cpp; a pixel success mark needs a challenge witness.
  uint64_t pointer_success_probe_unwitnessed = 0, pointer_success_probe_rejected = 0;
  bool pointer_success_probe_gap = false;
  std::string pointer_resolved_witness;
  // Mirrors capture.cpp: a title diff alone is not release evidence.
  bool pointer_challenge_seen = false;
  std::string pointer_last_method, pointer_last_file, pointer_last_effective, pointer_last_frame_hash; double pointer_last_nonwhite = 0.0, pointer_last_nonblank = 0.0; bool pointer_foreground = false, pointer_last_blank = false; uint64_t pointer_blank_shots = 0; int pointer_last_rounds = 0;
  uint64_t pointer_stale_shots = 0; int pointer_last_stale_streak = 0; Json pointer_last_capture_attempts = Json::array();
  std::string pointer_last_title; auto pointer_ready_retry_at = pointer_begin; int pointer_ready_waits = 0;
  const uint64_t pointer_attempt_limit = field(o, "pointerClickAttempts", 1).get<uint64_t>();
  // Six consecutive 1.5 s misses is 9 s of a document that never drew a
  // checkbox. Past this point the gap names the render layer instead of the detector.
  const uint64_t pointer_widget_absent_threshold = 6;
  const uint64_t pointer_attempt_interval = field(o, "pointerClickIntervalMs", 6000).get<uint64_t>();
  const uint64_t pointer_interstitial_limit = std::max<uint64_t>(1, pointer_attempt_limit);
  const uint64_t pointer_interstitial_interval = std::max<uint64_t>(4000, pointer_attempt_interval / 2);
  // Reloading a managed-challenge interstitial is the only path that can converge
  // when the page renders no widget at all, so it is on by default for the
  // auto-checkbox driver. An explicit pointerInterstitialReload=false still opts
  // out; the reload budget is separate from the click budget either way.
  const bool auto_click = o.contains("pointerClickAuto") && field(o, "pointerClickAuto", std::string()) == "turnstile-checkbox";
  const bool pointer_interstitial_reload_enabled = field(o, "pointerInterstitialReload", auto_click) == true;
  uint64_t pointer_actions = 0, pointer_screenshots = 0, pointer_clicks = 0, pointer_attempts = 0, pointer_last_click_ms = 0;
  uint64_t pointer_probe_failures = 0, pointer_auto_waits = 0;
  uint64_t pointer_interstitial_reloads = 0; bool pointer_interstitial_gap = false;
  std::string pointer_interstitial_kind;

  bool pointer_probe_gap = false, pointer_auto_gap = false, pointer_widget_absent_gap = false;
  std::string pointer_resolved_source;
  Json pointer_last_success;
  uint64_t pointer_probes = 0, pointer_grace_probes = 0, pointer_grace_wait_ms = 0, pointer_last_probe_ms = 0;
  std::string pointer_last_probe_title;
  auto pointer_last_probe_at = pointer_begin, pointer_last_release_probe = pointer_begin;
  const uint64_t pointer_release_grace_seconds = pointer_enabled ? field(o, "pointerReleaseGraceSeconds", uint64_t(60)).get<uint64_t>() : 0;
  const auto pointer_title_probe_interval = std::chrono::milliseconds(1000);
  const auto pointer_release_probe_interval = std::chrono::milliseconds(std::max<uint64_t>(1000, field(o, "pointerScreenshotIntervalMs", 3000).get<uint64_t>()));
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
    if (response.contains("captureRounds")) pointer_last_rounds = field(response, "captureRounds", 0).get<int>();
    if (response.contains("file") && response.at("file").is_string()) pointer_last_file = text(response.at("file"));
    if (response.contains("captureMethodEffective") && response.at("captureMethodEffective").is_string()) pointer_last_effective = text(response.at("captureMethodEffective"));
    if (response.contains("frameHash") && response.at("frameHash").is_string()) pointer_last_frame_hash = text(response.at("frameHash"));
    if (response.contains("staleStreak")) pointer_last_stale_streak = field(response, "staleStreak", 0).get<int>();
    if (field(response, "frameStale", false) == true) ++pointer_stale_shots;
    if (response.contains("captureAttempts") && response.at("captureAttempts").is_array()) pointer_last_capture_attempts = response.at("captureAttempts");
    if (field(response, "ok") != true) {
      // A checkbox that has not rendered yet is a transient state, not a gap:
      // the retry schedule owns it, so one wait must not write one gap row.
      const std::string reason = "pointer-" + std::string(action) + "-failed";
      const bool transient_auto = action == std::string_view("click-auto")
          && text(field(response, "error", "")) == "pointer-auto-checkbox-not-found";
      if (!transient_auto) store.gap(reason, response, action == std::string_view("click"));
    }
    return response;
  };
  std::string pointer_click_title;
  std::string pointer_baseline_title;
  const auto pointer_challenge_title = [](const std::string& title) { return pointer_title_is_challenge(title); };
  // Mirrors capture.cpp: a launcher tab title must never become a release
  // baseline, and a title diff only counts when a challenge was observed or a
  // click landed.
  const auto pointer_placeholder_title = [](const std::string& title) { return pointer_title_is_placeholder(title); };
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
  // Release detection is decoupled from the click schedule and from the
  // screenshot cadence. A title probe costs one window query and no frame copy;
  // the frame success probe needs a fresh bitmap and runs on the screenshot cadence.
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
  auto pointer_tick = [&]() {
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
    const uint64_t pointer_due_ms = field(o, "pointerClickDelayMs", 4000).get<uint64_t>() + pointer_attempts * pointer_attempt_interval;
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
          auto pre = pointer_action("frame", 0, 0);
          store.event("pointer", "frame", pre, Json{{"phase", "pre-click"}, {"attempt", attempt}, {"title", pointer_last_title}});
          // A late success can land between attempts: the page already navigated
          // while the click interval was still elapsing. The pre-click title is
          // authoritative, so record the release and stop clicking.
          if (pointer_clicks > 0 && !pointer_challenge_title(pointer_last_title)
              && !pointer_placeholder_title(pointer_last_title)
              && !pointer_click_title.empty() && pointer_last_title != pointer_click_title) {
            pointer_resolved = true; pointer_resolved_source = "pre-click-title-probe";
            store.event("pointer", "resolved", pre, Json{{"phase", "before-click"}, {"attempt", attempt}, {"title", pointer_last_title}, {"elapsedMs", pointer_elapsed()}, {"source", "pre-click-title-probe"}});
          }
          if (!pointer_resolved) {
            const int width = field(probe.at("window"), "clientWidth", 0).get<int>();
            const int height = field(probe.at("window"), "clientHeight", 0).get<int>();
            const bool absolute = o.contains("pointerClickClientX") && o.contains("pointerClickClientY");
            const int target_x = absolute
                ? std::max(0, std::min(width - 1, int(field(o, "pointerClickClientX", 0ULL).get<uint64_t>())))
                : std::max(0, std::min(width - 1, int(std::lround(field(o, "pointerClickX", 0.5).get<double>() * double(width)))));
            const int target_y = absolute
                ? std::max(0, std::min(height - 1, int(field(o, "pointerClickClientY", 0ULL).get<uint64_t>())))
                : std::max(0, std::min(height - 1, int(std::lround(field(o, "pointerClickY", 0.5).get<double>() * double(height)))));
            auto click = auto_click ? pointer_action("click-auto", 0, 0) : pointer_action("click", target_x, target_y);
            click["target"] = {{"clientWidth", width}, {"clientHeight", height}, {"clientX", target_x}, {"clientY", target_y}, {"mode", auto_click ? "auto-turnstile-checkbox" : (absolute ? "absolute-client" : "ratio")}};
            if (!absolute) { click["target"]["ratioX"] = field(o, "pointerClickX", 0.5); click["target"]["ratioY"] = field(o, "pointerClickY", 0.5); }
            if (click.contains("detected")) click["target"]["detected"] = click.at("detected");
            click["attempt"] = attempt;
            store.event("pointer", "click", click, Json{{"phase", "challenge"}, {"attempt", attempt}});
            const bool clicked = field(click, "ok") == true;
            if (clicked) {
              attempt_consumed = true;
              pointer_clicked = true; ++pointer_clicks;
              pointer_challenge_seen = true;
              // Record the challenge title exactly once, on the click that really
              // landed. Overwriting it on every attempt hides the release later.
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
                // A managed-challenge interstitial renders no Turnstile widget at
                // all, so waiting on the same document never converges. Reload to
                // restart the challenge on a fresh document. The reload budget is
                // separate from the click budget so a recovered page is still clicked.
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
    if (pointer_initial_shot && Clock::now() - pointer_last_shot >= std::chrono::milliseconds(field(o, "pointerScreenshotIntervalMs", 3000).get<uint64_t>())) {
      auto shot = pointer_action("screenshot", 0, 0);
      store.event("pointer", "screenshot", shot, Json{{"phase", "after-click"}, {"title", pointer_last_title}, {"resolved", pointer_resolved}});
      ++pointer_screenshots; pointer_last_shot = Clock::now();
    }
    // Release detection runs on its own one-second cadence: it is not tied to the
    // screenshot interval, the click schedule, or whether a click landed, because a
    // managed challenge can release without one and a not-found click must not
    // disable release detection.
    if (pointer_initial_shot && !pointer_resolved && Clock::now() - pointer_last_probe_at >= pointer_title_probe_interval) {
      const bool deep = Clock::now() - pointer_last_release_probe >= pointer_release_probe_interval;
      pointer_verify(pointer_clicked ? "after-click" : "before-click", deep);
      pointer_last_probe_at = Clock::now();
      if (deep) pointer_last_release_probe = Clock::now();
    }
  };
  std::string reason = "duration", error; Json http_drain;
  try {
    auto initial = await(0, "launching", true);
    if (initial && str(*initial, "state") != "finished") {
      if (field(*initial, "paused") != field(o, "startPaused", false)) throw std::runtime_error("Browser initial recording state mismatch");
      clock.update(control.paused()); control.ready(); state_changed();
      while (!stop && store.accepting && clock.active_ms() < o.at("durationSeconds").get<uint64_t>() * 1000) {
        if (!control.paused()) {
          auto available = o.at("maxBytes").get<uint64_t>() - closed_raw_bytes;
          auto live = store.filename("native-output/netlog-" + std::to_string(closed_windows + 1) + ".json");
          auto netlog_bytes = fs::exists(live) ? fs::file_size(live) : 0;
          if (netlog_bytes > available) throw std::runtime_error("Native active NetLog exceeds raw byte budget; evidence retained");
          if (file_streaming) {
            auto trace = store.filename("native-output/trace-" + std::to_string(closed_windows + 1) + ".pftrace");
            if (fs::exists(trace) && fs::file_size(trace) > available - netlog_bytes) throw std::runtime_error("Native live trace/NetLog exceed remaining raw byte budget; evidence retained");
          }
        }
        if (auto status = read_status(); status && str(*status, "state") == "finished") { reason = "browser-closed"; break; }
        if (file_streaming && str(last_status, "state") == "recording" && Clock::now() - last_file_sample >= std::chrono::seconds(1)) {
          last_file_sample = Clock::now();
          auto name = "trace-" + std::to_string(closed_windows + 1) + ".pftrace";
          auto file = store.filename("native-output/" + name);
          if (fs::is_regular_file(file) && !fs::is_symlink(file) && fs::file_size(file) > 0) {
            auto length = fs::file_size(file);
            if (live_file_witness.empty() || live_file_witness.back().at("window") != closed_windows + 1)
              live_file_witness.push_back({{"window", closed_windows + 1}, {"file", name}, {"firstBytes", length}, {"firstObservedAt", now()}, {"samples", 0}});
            auto& observed = live_file_witness.back();
            observed["samples"] = observed.at("samples").get<uint64_t>() + 1;
            observed["lastBytes"] = length; observed["lastObservedAt"] = now();
            observed["nativeState"] = "recording"; observed["observedBeforeFinishRequest"] = true;
          }
        }
        if (auto request = control.pending()) {
          clock.update(true);
          auto sequence = send(request->paused ? "pause" : "resume");
          auto status = await(sequence, request->paused ? "pausing" : "resuming", true);
          if (!status) break;
          if (str(*status, "state") == "finished") { reason = "browser-closed"; break; }
          if (field(*status, "paused") != request->paused) throw std::runtime_error("Recording acknowledgment state differs from request");
          control.confirm(*request); clock.update(request->paused); state_changed();
        }
        if (auto_window_seconds > 0 && !control.paused()) {
          const uint64_t limit_ms = o.at("durationSeconds").get<uint64_t>() * 1000;
          const uint64_t boundary = (auto_segments + 1) * auto_window_seconds * 1000;
          if (clock.active_ms() >= boundary && boundary < limit_ms) {
            const uint64_t segment = auto_segments + 1;
            auto pause_sequence = send("pause");
            auto paused_status = await(pause_sequence, "auto-segment-pause", true);
            if (!paused_status) break;
            if (str(*paused_status, "state") == "finished") { reason = "browser-closed"; break; }
            if (field(*paused_status, "paused") != true) throw std::runtime_error("Auto segment pause was not acknowledged");
            clock.update(true);
            Json entry{{"segment", segment}, {"windowIndex", closed_windows}, {"closedAtActiveMilliseconds", clock.active_ms()}};
            if (!traces.empty()) entry["traceBytes"] = fs::file_size(traces.back());
            if (!netlogs.empty()) entry["netLogBytes"] = fs::file_size(netlogs.back());
            auto_segment_windows.push_back(entry);
            auto resume_sequence = send("resume");
            auto resumed_status = await(resume_sequence, "auto-segment-resume", true);
            if (!resumed_status) break;
            if (str(*resumed_status, "state") == "finished") { reason = "browser-closed"; break; }
            if (field(*resumed_status, "paused") != false) throw std::runtime_error("Auto segment resume was not acknowledged");
            clock.update(false);
            ++auto_segments;
            state_changed();
            continue;
          }
        }
        if (pointer_enabled && !control.paused()) pointer_tick();
        report(control.paused() ? "paused" : "capturing");
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
      }
    }
    // Duration expiry is not the same thing as challenge release. Keep probing
    // (never clicking, never reloading) for a bounded grace so a slow managed
    // challenge is recorded as released instead of ending as a gap.
    if (pointer_enabled && pointer_initial_shot && !pointer_resolved && !stop && pointer_release_grace_seconds > 0
        && (pointer_clicked || pointer_challenge_title(pointer_last_title))) {
      const auto grace_begin = Clock::now();
      const auto grace_end = grace_begin + std::chrono::seconds(pointer_release_grace_seconds);
      store.event("pointer", "grace", Json::object(), Json{{"phase", "start"}, {"graceSeconds", pointer_release_grace_seconds}, {"title", pointer_last_title}, {"clicked", pointer_clicked}, {"probeIntervalMs", pointer_title_probe_interval.count()}, {"elapsedMs", pointer_elapsed()}});
      while (Clock::now() < grace_end) {
        if (stop) { reason = "interrupted"; break; }
        if (!store.accepting) { reason = "budget"; break; }
        if (control.paused()) { std::this_thread::sleep_for(std::chrono::milliseconds(200)); continue; }
        if (auto exit = process.poll()) { reason = "browser-closed"; break; }
        const bool deep = Clock::now() - pointer_last_release_probe >= pointer_release_probe_interval;
        pointer_verify("release-grace", deep);
        ++pointer_grace_probes;
        if (deep) pointer_last_release_probe = Clock::now();
        if (pointer_resolved) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));
      }
      pointer_grace_wait_ms = uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - grace_begin).count());
      store.event("pointer", "grace", Json::object(), Json{{"phase", "end"}, {"graceSeconds", pointer_release_grace_seconds}, {"graceProbes", pointer_grace_probes}, {"waitMs", pointer_grace_wait_ms}, {"resolved", pointer_resolved}, {"resolvedSource", pointer_resolved_source}, {"title", pointer_last_title}, {"elapsedMs", pointer_elapsed()}});
    }
    if (pointer_enabled && pointer_initial_shot) {
      auto shot = pointer_action("screenshot", 0, 0);
      store.event("pointer", "screenshot", shot, Json{{"phase", "final"}, {"afterClick", pointer_clicked}, {"resolved", pointer_resolved}, {"title", pointer_last_title}});
      ++pointer_screenshots;
    }
    if (pointer_enabled && !pointer_resolved && !pointer_last_title.empty() && pointer_challenge_title(pointer_last_title)) {
      store.gap("pointer-challenge-not-released", Json{{"title", pointer_last_title}, {"baselineTitle", pointer_baseline_title}, {"baselinePlaceholder", pointer_placeholder_title(pointer_baseline_title)}, {"challengeSeen", pointer_challenge_seen}, {"clicked", pointer_clicked}, {"clicks", pointer_clicks}, {"attempts", pointer_attempts}, {"autoWaits", pointer_auto_waits}, {"interstitialReloads", pointer_interstitial_reloads}, {"interstitialReloadEnabled", pointer_interstitial_reload_enabled}, {"durationMs", o.at("durationSeconds").get<uint64_t>() * 1000}, {"elapsedMs", pointer_elapsed()}, {"lastScreenshotFile", pointer_last_file}, {"probeCount", pointer_probes}, {"lastProbeAtMs", pointer_last_probe_ms}, {"lastProbeTitle", pointer_last_probe_title}, {"graceSeconds", pointer_release_grace_seconds}, {"graceProbes", pointer_grace_probes}, {"graceWaitMs", pointer_grace_wait_ms}, {"classification", "challenge-not-released-within-duration-plus-grace"}}, false);
    }
    if (stop) reason = "interrupted"; else if (!store.accepting) reason = "budget";
    clock.update(true);
    if (str(last_status, "state") != "finished") {
      if (field(config, "httpDrain", false) == true && field(last_status, "paused", true) == false) {
        auto sequence = send("drain");
        auto observed = await(sequence, "draining-http", false);
        if (!observed || str(*observed, "state") != "draining-http" || field(field(*observed, "httpDrain"), "navigationCommitted") != true)
          throw std::runtime_error("Native HTTP navigation drain was not confirmed");
        NativeHttpDrain witness(store.filename("native-output/netlog-" + std::to_string(closed_windows + 1) + ".json"), o.at("maxBytes").get<uint64_t>());
        auto deadline = Clock::now() + std::chrono::milliseconds(std::min<uint64_t>(o.at("traceFlushTimeout").get<uint64_t>(), 60000));
        bool settled = false;
        try {
          while (Clock::now() < deadline) {
            witness.poll();
            if (witness.quiet()) { settled = true; break; }
            if (auto exit = process.poll()) throw std::runtime_error("Chrome exited during HTTP drain: " + dump(*exit));
            report("draining-http"); std::this_thread::sleep_for(std::chrono::milliseconds(100));
          }
          if (!settled) store.gap("http-drain-timeout", witness.status());
        } catch (const std::exception& failure) { store.gap("http-drain-witness-failed", {{"error", failure.what()}, {"witness", witness.status()}}); }
        http_drain = witness.status(); http_drain["navigationCommitted"] = true; http_drain["quiescenceVerified"] = settled;
        store.json("http-drain.json", http_drain);
      }
      auto sequence = send("finish");
      auto final = await(sequence, "draining", false);
      if (!final || str(*final, "state") != "finished") throw std::runtime_error("Browser recording finish was not confirmed");
    }
  } catch (const std::exception& failure) { error = failure.what(); clock.update(true); }
  store.json("recording-windows.json", {{"protocol", "v8trace/recording/1"}, {"windows", windows}, {"outsideWindowsCaptured", startup_handoff}, {"startupTraceHandoffConfigured", startup_handoff}, {"browserKeptRunningAcrossWindows", true}, {"autoSegmentSeconds", auto_window_seconds}, {"autoSegmentedWindows", auto_segments}, {"autoSegmentWindows", auto_segment_windows}});
  Json result{{"protocol", "v8trace/recording/1"}, {"windowCount", closed_windows}, {"activeMilliseconds", clock.active_ms()}, {"pausedMilliseconds", clock.paused_ms()}, {"statusReadSharingRetries", status_read_retries}, {"outsideWindowsCaptured", startup_handoff}, {"stopReason", reason}, {"error", error}};
  result["traceFormat"] = protobuf_export ? "perfetto-protobuf" : "json";
  result["autoSegmentSeconds"] = auto_window_seconds;
  result["autoSegmentedWindows"] = auto_segments;
  result["autoSegmentWindows"] = auto_segment_windows;
  if (protobuf_export) result["traceExportProtocol"] = export_protocol;
  if (file_streaming) result["nativeLiveFileWitness"] = {{"protocol", "v8trace/native-live-file/1"}, {"windows", live_file_witness}, {"configurationAloneIsNotStreamingProof", true}};
  if (startup_handoff) result["startupTraceHandoff"] = {{"protocol", "v8trace/http-startup-handoff/1"}, {"configured", true}, {"owner", "system"}, {"independentConsumer", false}, {"scope", "Initial native startup buffer is adopted into the single controlled trace; its observed records may precede the regular window start. Explicit user pause/resume never enables this path."}, {"adoptionInferredFromConfiguration", false}};
  if (!http_drain.is_null()) result["httpDrain"] = http_drain;
  if (pointer_enabled) result["pointerInjection"] = {{"requested", true}, {"actions", pointer_actions}, {"clicks", pointer_clicks}, {"clicked", pointer_clicked}, {"resolved", pointer_resolved}, {"attempts", pointer_attempts}, {"attemptLimit", pointer_attempt_limit}, {"probeFailures", pointer_probe_failures}, {"autoWaits", pointer_auto_waits}, {"interstitialReloads", pointer_interstitial_reloads}, {"interstitialReloadEnabled", pointer_interstitial_reload_enabled}, {"interstitialKind", pointer_interstitial_kind}, {"widgetAbsentReported", pointer_widget_absent_gap}, {"baselineTitle", pointer_baseline_title}, {"baselinePlaceholder", pointer_placeholder_title(pointer_baseline_title)}, {"challengeSeen", pointer_challenge_seen}, {"clickIntervalMs", pointer_attempt_interval}, {"lastClickAtMs", pointer_last_click_ms}, {"screenshots", pointer_screenshots}, {"clickDelayMs", field(o, "pointerClickDelayMs", 4000)}, {"clickRatio", {{"x", field(o, "pointerClickX", 0.5)}, {"y", field(o, "pointerClickY", 0.5)}}}, {"clickMode", auto_click ? "auto-turnstile-checkbox" : (o.contains("pointerClickClientX") ? "absolute-client" : "ratio")}, {"screenshotMethod", pointer_last_method}, {"screenshotMethodEffective", pointer_last_effective}, {"screenshotsStale", pointer_stale_shots}, {"lastFrameHash", pointer_last_frame_hash}, {"lastStaleStreak", pointer_last_stale_streak}, {"lastCaptureAttempts", pointer_last_capture_attempts}, {"lastNonWhiteRatio", pointer_last_nonwhite}, {"frameBlank", pointer_last_blank}, {"frameBlankShots", pointer_blank_shots}, {"lastNonBlankRatio", pointer_last_nonblank}, {"captureRounds", pointer_last_rounds}, {"foregroundObserved", pointer_foreground}, {"lastScreenshotFile", pointer_last_file}, {"lastTitle", pointer_last_title}, {"resolvedSource", pointer_resolved_source}, {"resolvedWitness", pointer_resolved_witness}, {"successProbeUnwitnessed", pointer_success_probe_unwitnessed}, {"successProbeRejected", pointer_success_probe_rejected}, {"lastSuccessProbe", pointer_last_success}, {"probes", pointer_probes}, {"lastProbeAtMs", pointer_last_probe_ms}, {"lastProbeTitle", pointer_last_probe_title}, {"graceSeconds", pointer_release_grace_seconds}, {"graceProbes", pointer_grace_probes}, {"graceWaitMs", pointer_grace_wait_ms}, {"pointerSchedule", {{"delayMs", field(o, "pointerClickDelayMs", 4000)}, {"attempts", pointer_attempt_limit}, {"intervalMs", pointer_attempt_interval}, {"durationMs", o.at("durationSeconds").get<uint64_t>() * 1000}, {"lastDueMs", field(o, "pointerClickDelayMs", 4000).get<uint64_t>() + (pointer_attempt_limit - 1) * pointer_attempt_interval}, {"graceSeconds", pointer_release_grace_seconds}}}};
  if (field(config, "nativeFlushTimeoutConfigured", false) == true)
    result["finishAcknowledgmentBudgetMilliseconds"] = o.at("traceFlushTimeout").get<uint64_t>() * 2 + field(o, "commandTimeout", 30000).get<uint64_t>();
  if (!traces.empty()) {
    try {
      std::vector<fs::path> decoded;
      if (protobuf_export) {
        result["traceConversions"] = Json::array();
        for (const auto& raw : traces) {
          auto output = raw.parent_path() / (utf8(raw.stem()) + ".decoded.json");
          auto timeout = o.at("traceFlushTimeout").get<uint64_t>() * 2 + field(o, "commandTimeout", 30000).get<uint64_t>();
          auto converting = [&](const Json& value) { if (progress) { auto update = store.progress("converting-native-trace"); update.update(value); progress(update); } };
          result["traceConversions"].push_back(convert_perfetto_trace(executable_path().parent_path(), raw, output, o.at("maxBytes").get<uint64_t>(), timeout, converting));
          decoded.push_back(output);
        }
      } else decoded = traces;
      result["traceMerge"] = merge_recording_traces(decoded, store.filename("native-output/trace.json"), o.at("maxBytes").get<uint64_t>());
      if (protobuf_export) for (auto& conversion : result["traceConversions"]) conversion["fullJsonValidation"] = "completed-by-stream-merge";
    }
    catch (const std::exception& failure) { result["traceMergeError"] = {{"error", failure.what()}, {"sourceFileCount", traces.size()}}; if (error.empty()) error = "Native trace merge failed: " + std::string(failure.what()); }
  }
  if (!netlogs.empty()) {
    try { result["netLogMerge"] = merge_recording_traces(netlogs, store.filename("native-output/netlog.json"), o.at("maxBytes").get<uint64_t>(), "events"); }
    catch (const std::exception& failure) { result["netLogMergeError"] = {{"error", failure.what()}, {"sourceFileCount", netlogs.size()}}; if (error.empty()) error = "Native NetLog merge failed: " + std::string(failure.what()); }
  }
  result["error"] = error;
  control.finish(!error.empty()); state_changed();
  store.json("recording-summary.json", result); return result;
}
}
