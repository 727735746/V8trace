#include "v8trace/recording.h"
#include "v8trace/trace_conversion.h"
#include "v8trace/pftrace_reader.h"
#include "v8trace/http_drain.h"
#include <fstream>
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
  uint64_t pause_count = 0, pause_total_ms = 0, pause_max_ms = 0;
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
    const uint64_t stall_ms = (phase == "draining")
        ? (o.contains("traceFlushStallMs") && safe_uint(o["traceFlushStallMs"])
               ? o["traceFlushStallMs"].get<uint64_t>()
               : (file_streaming ? 120000ULL : 0ULL))
        : 0ULL;
    auto deadline = Clock::now() + std::chrono::milliseconds(budget);
    auto last_progress = Clock::now();
    std::string last_seen_seq, last_seen_state;
    uint64_t last_seen_trace_bytes = UINT64_MAX;
    while (Clock::now() < deadline) {
      if (auto status = read_status()) {
        auto state = str(*status, "state");
        auto ack_seq = str(*status, "sequence");
        if ((decimal(ack_seq) == sequence && (state == "recording" || state == "paused" || state == "finished" || state == "draining-http")) || state == "finished") return status;
        if (stall_ms > 0 && (ack_seq != last_seen_seq || state != last_seen_state)) {
          last_seen_seq = ack_seq;
          last_seen_state = state;
          last_progress = Clock::now();
        }
      }
      if (stall_ms > 0) {
        const auto active_win = closed_windows + 1;
        const auto live_pf = store.filename("native-output/trace-" + std::to_string(active_win) + (protobuf_export ? ".pftrace" : ".json"));
        std::error_code ec;
        const uint64_t cur_bytes = (fs::is_regular_file(live_pf, ec) && !ec) ? fs::file_size(live_pf, ec) : 0;
        if (!ec && cur_bytes != last_seen_trace_bytes) {
          last_seen_trace_bytes = cur_bytes;
          last_progress = Clock::now();
        }
        const auto idle = uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - last_progress).count());
        if (idle >= stall_ms) {
          store.gap("native-draining-stalled", {{"stallMs", stall_ms}, {"idleMs", idle}, {"liveTraceBytes", cur_bytes}, {"closedWindows", closed_windows}});
          throw std::runtime_error("Browser recording finish stalled without draining progress (" + std::to_string(idle) + " ms)");
        }
      }
      if (auto exit = process.poll()) throw std::runtime_error("Chrome exited before recording acknowledgment: " + dump(*exit));
      if (abort_on_stop && stop) return std::nullopt;
      report(phase); std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    throw std::runtime_error("Browser recording control timeout: " + phase);
  };
  PointerInjectionSession pointer(o, store, process);
  ActionScriptRunner action_runner(o, store, process, &control, &closed_windows);
  const bool browser_native_triggers = str(config, "nativeTriggerProtocol") == "v8trace/trigger/2";
  const Json start_trigger_cfg = field(o, "startTrigger").is_object() ? o.at("startTrigger") : Json();
  const bool has_start_trigger = start_trigger_cfg.is_object();
  const std::string start_trigger_needle = has_start_trigger ? (!str(start_trigger_cfg, "urlPattern").empty() ? str(start_trigger_cfg, "urlPattern") : (!str(start_trigger_cfg, "headerName").empty() ? str(start_trigger_cfg, "headerName") : str(start_trigger_cfg, "cookieName"))) : "";
  const uint64_t start_preroll_ms = has_start_trigger ? field(start_trigger_cfg, "preRollTimeoutMs", 60000).get<uint64_t>() : 0;
  bool start_trigger_matched = !has_start_trigger;
  bool start_trigger_adopted = !has_start_trigger;
  uint64_t start_scan_offset = 0;
  Json start_trigger_receipt = nullptr;
  const Json trigger_cfg = field(o, "stopTrigger").is_object() ? o.at("stopTrigger") : (field(o, "trigger").is_object() ? o.at("trigger") : Json());
  const std::string trigger_url = trigger_cfg.is_object() ? (!str(trigger_cfg, "urlPattern").empty() ? str(trigger_cfg, "urlPattern") : (!str(trigger_cfg, "headerName").empty() ? str(trigger_cfg, "headerName") : str(trigger_cfg, "cookieName"))) : "";
  const uint64_t trigger_post_ms = trigger_cfg.is_object() ? field(trigger_cfg, "postTriggerMs", 2000).get<uint64_t>() : 0;
  bool trigger_matched = false;
  Clock::time_point trigger_stop_at{};
  uint64_t trigger_scan_offset = 0;
  uint64_t trigger_scan_window = 0;
  Json trigger_receipt = nullptr;
  const auto standby_started_at = Clock::now();
  std::string reason = "duration", error; Json http_drain;
  auto sync_browser_triggers = [&](const Json& status) -> bool {
    if (!browser_native_triggers) return false;
    const auto trig = field(status, "triggerState");
    if (!trig.is_object()) return false;
    if (has_start_trigger && !start_trigger_matched) {
      if (field(trig, "startTriggerMatched", false) == true) {
        start_trigger_matched = true;
        start_trigger_receipt = field(trig, "startTrigger").is_object() ? trig.at("startTrigger") : Json{{"protocol", "v8trace/trigger/2"}, {"gate", "start"}, {"observer", "browser-native"}};
        store.notice("capture-start-trigger-matched", start_trigger_receipt);
      } else if (field(trig, "startTriggerTimedOut", false) == true) {
        store.gap("start-trigger-timeout", {{"preRollTimeoutMs", start_preroll_ms}, {"startTrigger", start_trigger_cfg}, {"observer", "browser-native"}});
        reason = "start-trigger-timeout";
        return true;
      }
    }
    if (has_start_trigger && start_trigger_matched && !start_trigger_adopted && field(status, "paused", true) == false) {
      start_trigger_adopted = true;
      if (control.paused()) {
        control.adopt_paused(false, "native-start-trigger");
        clock.update(false);
        state_changed();
      }
    }
    if (trigger_cfg.is_object() && !trigger_matched && field(trig, "stopTriggerMatched", false) == true) {
      trigger_matched = true;
      trigger_stop_at = Clock::now() + std::chrono::milliseconds(trigger_post_ms);
      trigger_receipt = field(trig, "stopTrigger").is_object() ? trig.at("stopTrigger") : Json{{"protocol", "v8trace/trigger/2"}, {"gate", "stop"}, {"observer", "browser-native"}, {"postTriggerMs", trigger_post_ms}};
      store.notice("capture-trigger-matched", trigger_receipt);
    }
    if (trigger_cfg.is_object() && field(trig, "stopTriggerReady", false) == true) {
      reason = "trigger";
      return true;
    }
    return false;
  };
  try {
    auto initial = await(0, "launching", true);
    if (initial && str(*initial, "state") != "finished") {
      if (browser_native_triggers && has_start_trigger && field(field(*initial, "triggerState"), "startTriggerMatched", false) == true) {
        sync_browser_triggers(*initial);
      } else {
        if (field(*initial, "paused") != field(o, "startPaused", false)) throw std::runtime_error("Browser initial recording state mismatch");
      }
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
        if (auto status = read_status()) {
          if (str(*status, "state") == "finished") { reason = "browser-closed"; break; }
          if (sync_browser_triggers(*status)) break;
        }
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
            const auto pause_begin = Clock::now();
            auto pause_sequence = send("pause");
            auto paused_status = await(pause_sequence, "auto-segment-pause", true);
            if (!paused_status) break;
            if (str(*paused_status, "state") == "finished") { reason = "browser-closed"; break; }
            if (field(*paused_status, "paused") != true) throw std::runtime_error("Auto segment pause was not acknowledged");
            clock.update(true);
            Json entry{{"segment", segment}, {"windowIndex", closed_windows}, {"closedAtActiveMilliseconds", clock.active_ms()}};
            if (!traces.empty()) entry["traceBytes"] = fs::file_size(traces.back());
            if (!netlogs.empty()) entry["netLogBytes"] = fs::file_size(netlogs.back());
            auto resume_sequence = send("resume");
            auto resumed_status = await(resume_sequence, "auto-segment-resume", true);
            if (!resumed_status) break;
            if (str(*resumed_status, "state") == "finished") { reason = "browser-closed"; break; }
            if (field(*resumed_status, "paused") != false) throw std::runtime_error("Auto segment resume was not acknowledged");
            clock.update(false);
            ++auto_segments;
            // The page keeps running while the trace recording is stopped, so every
            // pause is a window in which page activity is not recorded at all. A
            // capture that silently drops those seconds would claim completeness it
            // does not have, so the pause is reported as a boundary observation.
            const uint64_t pause_ms = uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - pause_begin).count());
            pause_total_ms += pause_ms;
            if (pause_ms > pause_max_ms) pause_max_ms = pause_ms;
            ++pause_count;
            entry["pauseMilliseconds"] = pause_ms;
            entry["cumulativePauseMilliseconds"] = pause_total_ms;
            auto_segment_windows.push_back(entry);
            store.gap("native-recording-pause-window", {{"segment", segment}, {"windowIndex", closed_windows}, {"pauseMilliseconds", pause_ms}, {"cumulativePauseMilliseconds", pause_total_ms}, {"maxPauseMilliseconds", pause_max_ms}, {"pauseCount", pause_count}, {"classification", "recording-paused-while-page-live"}, {"explanation", "The native trace recording was stopped for the auto-segment boundary while the browser page kept running. Page activity inside that window is not present in the trace, so the capture is not free of omissions for the whole run. Use nativeWindowSeconds=0 for a continuous recording when a gap-free capture is required."}}, false);
            state_changed();
            continue;
          }
        }
        if (!browser_native_triggers && has_start_trigger && !start_trigger_matched && control.paused()) {
          if (uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - standby_started_at).count()) >= start_preroll_ms) {
            store.gap("start-trigger-timeout", {{"preRollTimeoutMs", start_preroll_ms}, {"startTrigger", start_trigger_cfg}});
            reason = "start-trigger-timeout";
            break;
          }
          if (!start_trigger_needle.empty()) {
            const auto live_nl = store.filename("native-output/netlog-" + std::to_string(closed_windows + 1) + ".json");
            const auto alt_nl = store.filename("native-output/netlog.json");
            const auto& scan_file = fs::is_regular_file(live_nl) ? live_nl : alt_nl;
            std::error_code nl_ec;
            if (fs::is_regular_file(scan_file, nl_ec) && !nl_ec) {
              const uint64_t sz = fs::file_size(scan_file, nl_ec);
              if (!nl_ec && sz > start_scan_offset) {
                std::ifstream nl_in(scan_file, std::ios::binary);
                if (nl_in) {
                  const uint64_t start_off = start_scan_offset > start_trigger_needle.size() ? start_scan_offset - start_trigger_needle.size() : 0;
                  nl_in.seekg(static_cast<std::streamoff>(start_off));
                  const size_t to_read = static_cast<size_t>(std::min<uint64_t>(sz - start_off, 262144ULL));
                  std::string chunk(to_read, '\0');
                  nl_in.read(chunk.data(), static_cast<std::streamsize>(to_read));
                  chunk.resize(static_cast<size_t>(nl_in.gcount()));
                  start_scan_offset = start_off + chunk.size();
                  if (auto pos = chunk.find(start_trigger_needle); pos != std::string::npos) {
                    start_trigger_matched = true;
                    start_trigger_receipt = {{"protocol", "v8trace/trigger/2"}, {"gate", "start"}, {"matchedAt", now()}, {"needle", start_trigger_needle}, {"netLogFile", utf8(scan_file.filename())}, {"byteOffset", start_off + pos}};
                    store.notice("capture-start-trigger-matched", start_trigger_receipt);
                    control.request(false, "start-trigger");
                  }
                }
              }
            }
          }
        }
        if (pointer.enabled() && !control.paused()) pointer.tick();
        if (action_runner.enabled() && !action_runner.done()) action_runner.tick();
        if (!browser_native_triggers && !trigger_url.empty() && !control.paused()) {
          if (!trigger_matched) {
            const uint64_t cur_win = closed_windows + 1;
            if (cur_win != trigger_scan_window) { trigger_scan_window = cur_win; trigger_scan_offset = 0; }
            auto live_nl = store.filename("native-output/netlog-" + std::to_string(cur_win) + ".json");
            std::error_code nl_ec;
            if (fs::is_regular_file(live_nl, nl_ec) && !nl_ec) {
              const uint64_t sz = fs::file_size(live_nl, nl_ec);
              if (!nl_ec && sz > trigger_scan_offset) {
                std::ifstream nl_in(live_nl, std::ios::binary);
                if (nl_in) {
                  const uint64_t start_off = trigger_scan_offset > trigger_url.size() ? trigger_scan_offset - trigger_url.size() : 0;
                  nl_in.seekg(static_cast<std::streamoff>(start_off));
                  const size_t to_read = static_cast<size_t>(std::min<uint64_t>(sz - start_off, 262144ULL));
                  std::string chunk(to_read, '\0');
                  nl_in.read(chunk.data(), static_cast<std::streamsize>(to_read));
                  chunk.resize(static_cast<size_t>(nl_in.gcount()));
                  trigger_scan_offset = start_off + chunk.size();
                  if (auto pos = chunk.find(trigger_url); pos != std::string::npos) {
                    trigger_matched = true;
                    trigger_stop_at = Clock::now() + std::chrono::milliseconds(trigger_post_ms);
                    trigger_receipt = {{"protocol", "v8trace/trigger/1"}, {"matchedAt", now()}, {"urlPattern", trigger_url}, {"netLogFile", utf8(live_nl.filename())}, {"byteOffset", start_off + pos}, {"postTriggerMs", trigger_post_ms}};
                    store.notice("capture-trigger-matched", trigger_receipt);
                  }
                }
              }
            }
          } else if (Clock::now() >= trigger_stop_at) {
            reason = "trigger";
            break;
          }
        }
        report(control.paused() ? "paused" : "capturing");
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
      }
    }
    if (pointer.enabled()) {
      const auto grace_reason = pointer.finish(stop, [&] { return control.paused(); });
      if (!grace_reason.empty()) reason = grace_reason;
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
        } catch (const std::exception& failure) { store.gap("http-drain-witness-failed", {{"error", sanitize_utf8(failure.what())}, {"witness", witness.status()}}); }
        http_drain = witness.status(); http_drain["navigationCommitted"] = true; http_drain["quiescenceVerified"] = settled;
        store.json("http-drain.json", http_drain);
      }
      auto sequence = send("finish");
      auto final = await(sequence, "draining", false);
      if (!final || str(*final, "state") != "finished") throw std::runtime_error("Browser recording finish was not confirmed");
    }
  } catch (const std::exception& failure) { error = sanitize_utf8(failure.what()); clock.update(true); }
  store.json("recording-windows.json", {{"protocol", "v8trace/recording/1"}, {"windows", windows}, {"outsideWindowsCaptured", startup_handoff}, {"startupTraceHandoffConfigured", startup_handoff}, {"browserKeptRunningAcrossWindows", true}, {"autoSegmentSeconds", auto_window_seconds}, {"autoSegmentedWindows", auto_segments}, {"autoSegmentWindows", auto_segment_windows}, {"autoSegmentPauseCount", pause_count}, {"autoSegmentPauseMilliseconds", pause_total_ms}, {"autoSegmentMaxPauseMilliseconds", pause_max_ms}});
  Json result{{"protocol", "v8trace/recording/1"}, {"windowCount", closed_windows}, {"activeMilliseconds", clock.active_ms()}, {"pausedMilliseconds", clock.paused_ms()}, {"statusReadSharingRetries", status_read_retries}, {"outsideWindowsCaptured", startup_handoff}, {"stopReason", reason}, {"error", error}};
  result["traceFormat"] = protobuf_export ? "perfetto-protobuf" : "json";
  result["autoSegmentSeconds"] = auto_window_seconds;
  result["autoSegmentedWindows"] = auto_segments;
  result["autoSegmentPauseCount"] = pause_count;
  result["autoSegmentPauseMilliseconds"] = pause_total_ms;
  result["autoSegmentMaxPauseMilliseconds"] = pause_max_ms;
  result["autoSegmentWindows"] = auto_segment_windows;
  if (protobuf_export) result["traceExportProtocol"] = export_protocol;
  if (file_streaming) result["nativeLiveFileWitness"] = {{"protocol", "v8trace/native-live-file/1"}, {"windows", live_file_witness}, {"configurationAloneIsNotStreamingProof", true}};
  if (startup_handoff) result["startupTraceHandoff"] = {{"protocol", "v8trace/http-startup-handoff/1"}, {"configured", true}, {"owner", "system"}, {"independentConsumer", false}, {"scope", "Initial native startup buffer is adopted into the single controlled trace; its observed records may precede the regular window start. Explicit user pause/resume never enables this path."}, {"adoptionInferredFromConfiguration", false}};
  if (!http_drain.is_null()) result["httpDrain"] = http_drain;
  if (!start_trigger_receipt.is_null()) result["startTrigger"] = start_trigger_receipt;
  if (!trigger_receipt.is_null()) result["trigger"] = trigger_receipt;
  if (pointer.enabled()) result["pointerInjection"] = pointer.summary();
  if (action_runner.enabled()) result["actionScript"] = action_runner.summary();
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
          if (field(o, "nativeFastDecode", true) == true) {
            try {
              result["traceConversions"].push_back(convert_pftrace_native(raw, output, o.at("maxBytes").get<uint64_t>(), &stop, converting));
            } catch (const std::exception& fast_err) {
              store.notice("native-fast-decode-fallback", {{"rawFile", utf8(raw.filename())}, {"reason", sanitize_utf8(fast_err.what())}});
              result["traceConversions"].push_back(convert_perfetto_trace(executable_path().parent_path(), raw, output, o.at("maxBytes").get<uint64_t>(), timeout, converting));
            }
          } else {
            result["traceConversions"].push_back(convert_perfetto_trace(executable_path().parent_path(), raw, output, o.at("maxBytes").get<uint64_t>(), timeout, converting));
          }
          decoded.push_back(output);
        }
      } else decoded = traces;
      result["traceMerge"] = merge_recording_traces(decoded, store.filename("native-output/trace.json"), o.at("maxBytes").get<uint64_t>());
      if (protobuf_export) for (auto& conversion : result["traceConversions"]) conversion["fullJsonValidation"] = "completed-by-stream-merge";
    }
    catch (const std::exception& failure) { const auto msg = sanitize_utf8(failure.what()); result["traceMergeError"] = {{"error", msg}, {"sourceFileCount", traces.size()}}; if (error.empty()) error = "Native trace merge failed: " + msg; }
  }
  if (!netlogs.empty()) {
    try { result["netLogMerge"] = merge_recording_traces(netlogs, store.filename("native-output/netlog.json"), o.at("maxBytes").get<uint64_t>(), "events"); }
    catch (const std::exception& failure) { const auto msg = sanitize_utf8(failure.what()); result["netLogMergeError"] = {{"error", msg}, {"sourceFileCount", netlogs.size()}}; if (error.empty()) error = "Native NetLog merge failed: " + msg; }
  }
  result["error"] = error;
  control.finish(!error.empty()); state_changed();
  store.json("recording-summary.json", result); return result;
}

ActionScriptRunner::ActionScriptRunner(const Json& options, Store& store, Process& process, RecordingControl* control, const uint64_t* closed_windows)
    : options_(options), store_(store), process_(process), control_(control), closed_windows_(closed_windows), started_at_(Clock::now()) {
  if (options.contains("actions") && options["actions"].is_array() && !options["actions"].empty()) {
    enabled_ = true;
    steps_ = options["actions"];
  }
}

std::vector<fs::path> ActionScriptRunner::netlog_scan_candidates() const {
  std::vector<fs::path> out;
  std::error_code ec;
  const uint64_t active_win = closed_windows_ ? (*closed_windows_ + 1) : 1;
  auto live_nl = store_.filename("native-output/netlog-" + std::to_string(active_win) + ".json");
  if (fs::is_regular_file(live_nl, ec) && !ec) out.push_back(live_nl);
  for (uint64_t w = active_win; w > 1; --w) {
    auto prev = store_.filename("native-output/netlog-" + std::to_string(w - 1) + ".json");
    if (fs::is_regular_file(prev, ec) && !ec) out.push_back(prev);
  }
  auto flat_nl = store_.filename("native-output/netlog.json");
  if (fs::is_regular_file(flat_nl, ec) && !ec) out.push_back(flat_nl);
  return out;
}

uint64_t ActionScriptRunner::live_netlog_bytes() const {
  std::error_code ec;
  const auto files = netlog_scan_candidates();
  if (files.empty()) return 0;
  return fs::is_regular_file(files.front(), ec) && !ec ? fs::file_size(files.front(), ec) : 0;
}

uint64_t ActionScriptRunner::live_output_total_bytes() const {
  uint64_t total = 0;
  std::error_code ec;
  const auto dir = store_.filename("native-output");
  if (!fs::is_directory(dir, ec) || ec) return 0;
  for (const auto& entry : fs::directory_iterator(dir, ec)) {
    if (ec) break;
    if (!entry.is_regular_file(ec) || ec) continue;
    const auto name = utf8(entry.path().filename());
    if (name.starts_with("netlog") || name.starts_with("trace")) {
      total += entry.file_size(ec);
    }
  }
  return total;
}

namespace {
std::optional<uint64_t> scan_file_for_substring(const fs::path& file, uint64_t from_offset, std::string_view needle, bool case_insensitive = false) {
  if (needle.empty()) return from_offset;
  std::error_code ec;
  if (!fs::is_regular_file(file, ec) || ec) return std::nullopt;
  const uint64_t total = fs::file_size(file, ec);
  if (ec || total < needle.size()) return std::nullopt;
  const uint64_t start = (from_offset < total) ? (from_offset > needle.size() ? from_offset - needle.size() : from_offset) : 0;
  std::ifstream in(file, std::ios::binary);
  if (!in) return std::nullopt;
  in.seekg(static_cast<std::streamoff>(start));
  const std::string needle_l = case_insensitive ? lower(std::string(needle)) : std::string(needle);
  constexpr size_t kChunk = 1048576;
  std::string buffer;
  uint64_t cursor = start;
  while (cursor < total) {
    const size_t overlap = buffer.size();
    const size_t to_read = static_cast<size_t>(std::min<uint64_t>(total - cursor, kChunk));
    buffer.resize(overlap + to_read);
    in.read(buffer.data() + overlap, static_cast<std::streamsize>(to_read));
    const size_t got = static_cast<size_t>(in.gcount());
    buffer.resize(overlap + got);
    if (got == 0) break;
    const auto& hay = case_insensitive ? lower(buffer) : buffer;
    if (auto pos = hay.find(needle_l); pos != std::string::npos) {
      return cursor - overlap + pos;
    }
    cursor += got;
    if (buffer.size() > needle.size()) {
      buffer = buffer.substr(buffer.size() - needle.size());
    }
  }
  return std::nullopt;
}
}

bool ActionScriptRunner::match_netlog_condition(const std::string& kind, const Json& step, uint64_t from_offset, std::string& evidence_file) const {
  const std::string url_pattern = str(step, "urlPattern");
  const auto files = netlog_scan_candidates();
  for (size_t i = 0; i < files.size(); ++i) {
    const uint64_t off = (i == 0) ? from_offset : 0;
    auto url_pos = scan_file_for_substring(files[i], off, url_pattern);
    if (!url_pos) continue;
    if (kind == "waitForNetwork") {
      evidence_file = utf8(files[i].filename());
      return true;
    }
    const auto status_codes = field(step, "statusCodes", Json::array());
    if (status_codes.is_array() && !status_codes.empty()) {
      for (const auto& sc : status_codes) {
        const std::string code = text(sc);
        for (const std::string& pat : {
                 "\"HTTP/1.1 " + code,
                 "\"HTTP/2 " + code,
                 "\"HTTP/3 " + code,
                 ":status: " + code,
                 "\"status\":" + code,
                 "\"response_code\":" + code,
             }) {
          if (scan_file_for_substring(files[i], *url_pos, pat)) {
            evidence_file = utf8(files[i].filename());
            return true;
          }
        }
      }
    } else {
      for (const char* pat : {"HTTP/", ":status:", "content-type:", "content-length:", "set-cookie:"}) {
        if (scan_file_for_substring(files[i], *url_pos, pat, true)) {
          evidence_file = utf8(files[i].filename());
          return true;
        }
      }
    }
  }
  return false;
}

bool ActionScriptRunner::match_cookie_condition(const std::string& cookie_name, uint64_t from_offset, std::string& evidence_source) const {
  const auto files = netlog_scan_candidates();
  for (size_t i = 0; i < files.size(); ++i) {
    const uint64_t off = (i == 0) ? from_offset : 0;
    if (scan_file_for_substring(files[i], off, "set-cookie: " + cookie_name + "=", true) ||
        scan_file_for_substring(files[i], off, "set-cookie:" + cookie_name + "=", true) ||
        scan_file_for_substring(files[i], off, cookie_name + "=", false)) {
      evidence_source = utf8(files[i].filename());
      return true;
    }
  }
  const auto user_data = store_.filename("native-output/user-data/Default");
  for (const auto& rel : {fs::path("Network/Cookies"), fs::path("Cookies")}) {
    const auto candidate = user_data / rel;
    if (scan_file_for_substring(candidate, 0, cookie_name)) {
      evidence_source = utf8(rel);
      return true;
    }
  }
  return false;
}

void ActionScriptRunner::tick() {
  if (!enabled_ || cursor_ >= steps_.size()) return;
  if (waiting_) {
    if (Clock::now() < wait_until_) return;
    waiting_ = false;
  }
  const auto& step = steps_[cursor_];
  const std::string kind = str(step, "type");
  const uint64_t step_idx = cursor_;
  Json entry{{"index", step_idx}, {"type", kind}, {"at", now()}, {"elapsedMs", uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started_at_).count())}};
  if (kind == "sleep" || kind == "waitMs") {
    const uint64_t ms = step.at("ms").get<uint64_t>();
    waiting_ = true;
    wait_until_ = Clock::now() + std::chrono::milliseconds(ms);
    entry["ok"] = true;
    entry["ms"] = ms;
    ++executed_;
    ++cursor_;
    log_.push_back(entry);
    store_.notice("action-step-executed", entry);
    return;
  }
  if (kind == "pauseRecording" || kind == "resumeRecording") {
    const bool pause_req = (kind == "pauseRecording");
    if (control_) {
      control_->request(pause_req, "action-step-" + std::to_string(step_idx));
      entry["ok"] = true;
      entry["pausedRequested"] = pause_req;
    } else {
      entry["ok"] = false;
      entry["error"] = "recordingControl-not-enabled";
      ++failed_;
    }
    ++executed_;
    ++cursor_;
    log_.push_back(entry);
    store_.notice("action-step-executed", entry);
    return;
  }
  if (kind == "waitForNetwork" || kind == "waitForResponse" || kind == "waitForQuiet" || kind == "waitForCookie") {
    if (!step_active_) {
      step_active_ = true;
      step_started_at_ = Clock::now();
      quiet_since_ = Clock::now();
      quiet_last_bytes_ = UINT64_MAX;
    }
    const uint64_t timeout_ms = step.contains("timeoutMs") && safe_uint(step["timeoutMs"], true) ? step["timeoutMs"].get<uint64_t>() : 30000ULL;
    const bool from_start = field(step, "fromStart", false) == true;
    const uint64_t scan_off = from_start ? 0 : pre_action_netlog_bytes_;
    bool matched = false;
    std::string evidence_file;
    if (kind == "waitForNetwork" || kind == "waitForResponse") {
      matched = match_netlog_condition(kind, step, scan_off, evidence_file);
    } else if (kind == "waitForCookie") {
      matched = match_cookie_condition(str(step, "cookieName"), from_start ? 0 : scan_off, evidence_file);
    } else if (kind == "waitForQuiet") {
      const uint64_t idle_ms = step.contains("idleMs") && safe_uint(step["idleMs"], true) ? step["idleMs"].get<uint64_t>() : 1500ULL;
      const uint64_t cur_bytes = live_output_total_bytes();
      if (cur_bytes != quiet_last_bytes_) {
        quiet_last_bytes_ = cur_bytes;
        quiet_since_ = Clock::now();
      } else if (uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - quiet_since_).count()) >= idle_ms) {
        matched = true;
        entry["idleMs"] = idle_ms;
        entry["settledBytes"] = cur_bytes;
      }
    }
    const uint64_t waited_ms = uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - step_started_at_).count());
    if (!matched && waited_ms < timeout_ms) return;
    step_active_ = false;
    entry["waitedMs"] = waited_ms;
    entry["timeoutMs"] = timeout_ms;
    if (!evidence_file.empty()) entry["evidenceFile"] = evidence_file;
    if (kind == "waitForNetwork" || kind == "waitForResponse") entry["urlPattern"] = str(step, "urlPattern");
    if (kind == "waitForCookie") entry["cookieName"] = str(step, "cookieName");
    entry["ok"] = matched;
    if (!matched) {
      entry["timedOut"] = true;
      ++failed_;
      if (field(step, "failOnTimeout", false) == true) store_.gap("action-wait-timeout", entry);
    } else if (kind == "waitForQuiet") {
      pre_action_netlog_bytes_ = live_netlog_bytes();
    }
    ++executed_;
    ++cursor_;
    log_.push_back(entry);
    store_.notice("action-step-executed", entry);
    return;
  }
  // Snapshot netlog offset right before dispatching a mutating UI/navigation step
  // so an immediately following waitForNetwork/waitForResponse catches zero-ms races.
  pre_action_netlog_bytes_ = live_netlog_bytes();
  fs::path shot_out;
  std::string shot_rel;
  if (kind == "screenshot") {
    shot_rel = "native-output/action-shot-" + std::to_string(step_idx) + ".png";
    shot_out = store_.filename(shot_rel);
  }
  Json res = input_action(process_.id(), step, shot_out);
  const auto elapsed_ms = entry["elapsedMs"].get<uint64_t>();
  const std::string err = str(res, "error");
  if (field(res, "ok", false) != true &&
      (err == "pointer-window-not-found" || err == "no-chrome-window-found") &&
      elapsed_ms < 5000) {
    waiting_ = true;
    wait_until_ = Clock::now() + std::chrono::milliseconds(250);
    return;
  }
  if (!shot_rel.empty()) entry["file"] = shot_rel;
  entry["result"] = res;
  entry["ok"] = field(res, "ok", false) == true;
  if (entry["ok"] != true) ++failed_;
  ++executed_;
  ++cursor_;
  log_.push_back(entry);
  store_.notice("action-step-executed", entry);
}

Json ActionScriptRunner::summary() const {
  return {
      {"protocol", "v8trace/actions/1"},
      {"enabled", enabled_},
      {"totalSteps", steps_.size()},
      {"executedSteps", executed_},
      {"failedSteps", failed_},
      {"completed", cursor_ >= steps_.size() && !waiting_},
      {"steps", log_},
  };
}
}
