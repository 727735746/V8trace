#include "v8trace/recording.h"
#include <algorithm>
#include <cmath>
#include <thread>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace v8trace {
RecordingControl::RecordingControl(bool initially_paused) : paused_(initially_paused) {}
RecordingControl::Request RecordingControl::request(bool paused, std::string id) {
  std::lock_guard lock(mutex_);
  if (!ready_ || finished_) throw std::runtime_error("Recording control is not ready");
  if (pending_) throw std::runtime_error("Another recording transition is pending");
  if (id.empty() || id.size() > 64) throw std::runtime_error("Recording request ID invalid");
  if (generation_ == UINT64_MAX) throw std::runtime_error("Recording generation exhausted");
  pending_ = Request{++generation_, paused, std::move(id)}; return *pending_;
}
std::optional<RecordingControl::Request> RecordingControl::pending() const { std::lock_guard lock(mutex_); return pending_; }
void RecordingControl::ready() { std::lock_guard lock(mutex_); if (finished_) throw std::runtime_error("Recording already finished"); ready_ = true; }
void RecordingControl::confirm(const Request& request) {
  std::lock_guard lock(mutex_);
  if (!pending_ || pending_->generation != request.generation || pending_->id != request.id || pending_->paused != request.paused || finished_) throw std::runtime_error("Stale recording acknowledgment");
  paused_ = request.paused; last_id_ = request.id; pending_.reset();
}
void RecordingControl::adopt_paused(bool paused, std::string id) {
  std::lock_guard lock(mutex_);
  if (finished_) return;
  paused_ = paused;
  if (!id.empty()) last_id_ = std::move(id);
  ++generation_;
  pending_.reset();
}
void RecordingControl::finish(bool failed) { std::lock_guard lock(mutex_); finished_ = true; failed_ = failed; pending_.reset(); }
bool RecordingControl::paused() const { std::lock_guard lock(mutex_); return paused_; }
Json RecordingControl::status() const {
  std::lock_guard lock(mutex_);
  auto state = finished_ ? (failed_ ? "failed" : "finished") : !ready_ ? "starting" : pending_ ? (pending_->paused ? "pausing" : "resuming") : paused_ ? "paused" : "recording";
  return {{"protocol", "v8trace/recording/1"}, {"state", state}, {"paused", paused_}, {"ready", ready_ && !finished_}, {"pending", pending_.has_value()}, {"generation", generation_}, {"requestId", pending_ ? pending_->id : last_id_}};
}
RecordingClock::RecordingClock(bool paused, Clock::time_point at) : previous_(at), paused_(paused) {}
void RecordingClock::update(bool paused, Clock::time_point at) {
  if (at < previous_) throw std::runtime_error("Recording clock moved backwards");
  (paused_ ? paused_time_ : active_) += at - previous_; previous_ = at; paused_ = paused;
}
uint64_t RecordingClock::active_ms(Clock::time_point at) const { return uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(active_ + (!paused_ ? std::max(at - previous_, Clock::duration::zero()) : Clock::duration::zero())).count()); }
uint64_t RecordingClock::paused_ms(Clock::time_point at) const { return uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(paused_time_ + (paused_ ? std::max(at - previous_, Clock::duration::zero()) : Clock::duration::zero())).count()); }

Json merge_recording_traces(const std::vector<fs::path>& files, const fs::path& output,
                            uint64_t maximum_bytes, const std::string& array_key) {
  if (array_key != "traceEvents" && array_key != "events") throw std::runtime_error("Invalid recording trace array");
  if (fs::exists(output) || fs::is_symlink(output)) throw std::runtime_error("Merged recording output must be a new file");
  uint64_t input_bytes = 0, output_bytes = 0, records = 0;
  std::set<fs::path> unique;
  for (const auto& file : files) {
    auto canonical = fs::canonical(file);
    if (canonical == fs::absolute(output).lexically_normal() || !unique.insert(canonical).second) throw std::runtime_error("Duplicate or self-referencing recording trace");
    auto bytes = fs::file_size(file);
    if (bytes > maximum_bytes - input_bytes) throw std::runtime_error("Recording windows exceed total raw byte budget");
    input_bytes += bytes;
  }
  std::ofstream merged(output, std::ios::binary | std::ios::trunc);
  if (!merged) throw std::runtime_error("Merged recording trace open failed");
  std::string out_buf;
  out_buf.reserve(262144);
  auto flush_buf = [&] {
    if (out_buf.empty()) return;
    merged.write(out_buf.data(), std::streamsize(out_buf.size()));
    if (!merged) throw std::runtime_error("Merged recording trace write failed");
    out_buf.clear();
  };
  auto emit = [&](std::string_view data) {
    if (data.size() > maximum_bytes - output_bytes) throw std::runtime_error("Merged recording trace exceeds byte budget");
    output_bytes += data.size();
    if (out_buf.size() + data.size() >= 262144) {
      flush_buf();
      if (data.size() >= 262144) {
        merged.write(data.data(), std::streamsize(data.size()));
        if (!merged) throw std::runtime_error("Merged recording trace write failed");
        return;
      }
    }
    out_buf.append(data.data(), data.size());
  };
  // Zero-DOM streaming object copier that validates balanced JSON object syntax and rejects top-level v8traceWindow
  auto read_raw_event_object = [](JsonReader& reader, std::string& raw, bool& is_empty_obj) {
    raw.clear();
    reader.white();
    if (reader.peek() != '{') throw std::runtime_error("Recording trace event must be an object");
    raw.push_back(char(reader.get()));
    int depth = 1;
    bool in_string = false;
    bool escape = false;
    bool expect_top_key = true;
    std::string cur_key;
    bool capturing_top_key = false;
    is_empty_obj = true;
    while (depth > 0) {
      int ch = reader.get();
      if (ch == EOF) throw std::runtime_error("Truncated recording trace event object");
      char c = char(ch);
      raw.push_back(c);
      if (in_string) {
        if (escape) {
          escape = false;
          if (capturing_top_key && cur_key.size() < 32) cur_key.push_back(c);
        } else if (c == '\\') {
          escape = true;
        } else if (c == '"') {
          in_string = false;
          if (capturing_top_key) {
            capturing_top_key = false;
            if (cur_key == "v8traceWindow") throw std::runtime_error("Input trace contains reserved recording window field");
          }
        } else if (capturing_top_key && cur_key.size() < 32) {
          cur_key.push_back(c);
        }
        continue;
      }
      if (c == '"') {
        in_string = true;
        is_empty_obj = false;
        if (depth == 1 && expect_top_key) {
          capturing_top_key = true;
          cur_key.clear();
          expect_top_key = false;
        }
      } else if (c == '{' || c == '[') {
        is_empty_obj = false;
        ++depth;
      } else if (c == '}' || c == ']') {
        --depth;
        if (depth == 0 && c != '}') throw std::runtime_error("Mismatched brace in recording trace event");
      } else if (depth == 1 && c == ',') {
        expect_top_key = true;
      } else if (depth == 1 && c != ' ' && c != '\t' && c != '\r' && c != '\n') {
        is_empty_obj = false;
      }
    }
  };
  emit("{\"" + array_key + "\":[");
  Json windows = Json::array(), all_stats = Json::object(), constants;
  bool complete = true;
  std::string raw_event;
  raw_event.reserve(4096);
  for (size_t window = 0; window < files.size(); ++window) {
    std::ifstream input(files[window], std::ios::binary); JsonReader reader(input); reader.expect('{'); reader.white();
    Json properties = Json::object(); std::set<std::string> keys; bool found = false;
    const std::string window_suffix = ",\"v8traceWindow\":" + std::to_string(window + 1) + "}";
    const std::string empty_window_obj = "{\"v8traceWindow\":" + std::to_string(window + 1) + "}";
    while (reader.peek() != '}') {
      if (!keys.empty()) reader.expect(','); auto key = reader.value();
      if (!key.is_string() || !keys.insert(text(key)).second) throw std::runtime_error("Duplicate or invalid recording trace key");
      reader.expect(':');
      if (text(key) == array_key) {
        found = true; reader.expect('['); reader.white(); bool first = true;
        while (reader.peek() != ']') {
          if (!first) reader.expect(','); first = false;
          bool empty_obj = false;
          read_raw_event_object(reader, raw_event, empty_obj);
          if (records++) emit(",");
          if (empty_obj) {
            emit(empty_window_obj);
          } else {
            emit(std::string_view(raw_event).substr(0, raw_event.size() - 1));
            emit(window_suffix);
          }
          reader.white();
        }
        reader.expect(']');
      } else properties[text(key)] = reader.value();
      reader.white();
    }
    reader.expect('}'); if (!reader.ended() || !found) throw std::runtime_error("Recording trace is incomplete");
    auto stats = diagnostics(properties); complete = complete && field(stats, "statsAvailable") == true && field(stats, "finalFlushSucceeded") == true;
    windows.push_back({{"window", window + 1}, {"file", utf8(files[window].filename())}, {"diagnostics", stats}, {"metadata", field(properties, "metadata", Json::object())}});
    all_stats[std::to_string(window + 1)] = field(field(properties, "metadata"), "trace_processor_stats", Json::object());
    if (array_key == "events") {
      auto current = field(properties, "constants");
      if (!current.is_object()) throw std::runtime_error("Recording NetLog constants missing");
      if (constants.is_null()) constants = current;
      else if (field(current, "logEventTypes") != field(constants, "logEventTypes")) throw std::runtime_error("Recording NetLog event constants changed");
    }
  }
  emit("]");
  if (array_key == "traceEvents") emit(",\"metadata\":" + dump(Json{{"v8traceRecordingWindows", windows}, {"trace_processor_stats", {{"traced_final_flush_succeeded", complete ? 1 : 0}, {"recording_windows", all_stats}}}}));
  else emit(",\"constants\":" + dump(constants.is_null() ? Json::object() : constants));
  emit("}"); flush_buf(); merged.flush(); if (!merged) throw std::runtime_error("Merged recording trace flush failed");
  return {{"windows", windows}, {"eventCount", records}, {"inputBytes", input_bytes}, {"outputBytes", output_bytes}, {"streaming", true}, {"rawPassthrough", true}, {"originalWindowFilesRetained", true}};
}

namespace {
bool trace_tail_finalized(const fs::path& file) {
  std::error_code ec;
  const auto size = fs::file_size(file, ec);
  if (ec || size == 0) return false;
  std::ifstream input(file, std::ios::binary);
  if (!input) return false;
  constexpr uint64_t tail_window = 2ULL * 1024ULL * 1024ULL;
  const uint64_t read_len = std::min<uint64_t>(size, tail_window);
  input.seekg(std::streamoff(size - read_len));
  std::string tail(static_cast<size_t>(read_len), '\0');
  input.read(tail.data(), static_cast<std::streamsize>(read_len));
  tail.resize(static_cast<size_t>(input.gcount()));
  const auto at = tail.find_last_not_of(" \r\n\t");
  if (at == std::string::npos || tail[at] != '}' || at == 0) return false;
  const auto prev = tail.find_last_not_of(" \r\n\t", at - 1);
  if (prev != std::string::npos && tail[prev] == ']') return true;
  return tail.find("\"metadata\"") != std::string::npos
      || tail.find("\"trace_processor_stats\"") != std::string::npos
      || tail.find("],\"constants\"") != std::string::npos
      || tail.find("],\n\"constants\"") != std::string::npos;
}
bool temporary_candidate(const fs::path& candidate, const fs::path& file) {
  if (candidate.parent_path() != file.parent_path()) return false;
  const auto name = utf8(candidate.filename());
  return name == utf8(file.filename()) + ".tmp" || is_uuid_tmp_name(name);
}
std::string interstitial_shape(const Json& response) {
  if (!response.contains("detected") || !response.at("detected").is_object()) return "unknown";
  const Json& detected = response.at("detected");
  const bool found = field(detected, "found", false) == true;
  const Json candidates = field(detected, "candidates", 0);
  const bool saw_square = found || (candidates.is_number_integer() && candidates.get<int64_t>() > 0);
  return saw_square ? "checkbox-widget" : "managed-spinner";
}
}

bool pointer_title_is_challenge(std::string_view title) {
  return title.empty()
      || title.find("Just a moment") != std::string_view::npos
      || title.find("Attention Required") != std::string_view::npos
      || title.find("Performing security verification") != std::string_view::npos
      || title.find("Verify you are human") != std::string_view::npos
      || title.find("Checking your browser") != std::string_view::npos;
}
bool pointer_title_is_placeholder(std::string_view title) {
  return title.empty()
      || title.find("about:blank") != std::string_view::npos
      || title.find("New Tab") != std::string_view::npos
      || title.find("Untitled") != std::string_view::npos
      || title.find("chrome://newtab") != std::string_view::npos
      || title.find("\xE6\x96\xB0\xE6\xA0\x87\xE7\xAD\xBE\xE9\xA1\xB5") != std::string_view::npos;
}
bool pointer_title_is_release(std::string_view title, std::string_view baseline,
                              std::string_view click_title, bool challenge_seen, bool clicked) {
  if (title.empty() || pointer_title_is_challenge(title) || pointer_title_is_placeholder(title)) return false;
  if (baseline.empty() || title == baseline) return false;
  if (!click_title.empty() && title == click_title) return false;
  return challenge_seen || clicked;
}

PointerInjectionSession::PointerInjectionSession(const Json& options, Store& store, Process& process)
    : options_(options),
      store_(store),
      process_(process),
      enabled_(field(options, "pointerInjection", false) == true),
      auto_click_(str(options, "pointerClickAuto") == "turnstile-checkbox"),
      absolute_(options.contains("pointerClickClientX") && options.contains("pointerClickClientY")),
      interstitial_reload_enabled_(field(options, "pointerInterstitialReload", false) == true),
      human_trajectory_(field(options, "pointerHumanTrajectory", true) == true),
      hold_ms_(field(options, "pointerHoldMs", 0ULL).get<uint64_t>()),
      attempt_limit_(field(options, "pointerClickAttempts", 1ULL).get<uint64_t>()),
      attempt_interval_(field(options, "pointerClickIntervalMs", 6000ULL).get<uint64_t>()),
      click_delay_ms_(field(options, "pointerClickDelayMs", 4000ULL).get<uint64_t>()),
      screenshot_interval_ms_(field(options, "pointerScreenshotIntervalMs", 3000ULL).get<uint64_t>()),
      interstitial_limit_(std::max<uint64_t>(1, attempt_limit_)),
      interstitial_interval_(std::max<uint64_t>(4000, attempt_interval_ / 2)),
      release_grace_seconds_(enabled_ ? field(options, "pointerReleaseGraceSeconds", 60ULL).get<uint64_t>() : 0),
      ratio_x_(field(options, "pointerClickX", 0.5).get<double>()),
      ratio_y_(field(options, "pointerClickY", 0.5).get<double>()),
      client_x_(absolute_ ? field(options, "pointerClickClientX", 0ULL).get<uint64_t>() : 0ULL),
      client_y_(absolute_ ? field(options, "pointerClickClientY", 0ULL).get<uint64_t>() : 0ULL),
      begin_(Clock::now()),
      last_shot_(begin_),
      ready_retry_at_(begin_),
      last_probe_at_(begin_),
      last_release_probe_(begin_) {}

uint64_t PointerInjectionSession::elapsed_ms() const {
  return uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - begin_).count());
}
void PointerInjectionSession::note_title(const std::string& title) {
  if (pointer_title_is_placeholder(title)) return;
  if (baseline_title_.empty()) baseline_title_ = title;
  if (pointer_title_is_challenge(title)) challenge_seen_ = true;
}
Json PointerInjectionSession::action(std::string_view kind, int x, int y) {
  const auto at_ms = elapsed_ms();
  auto response = pointer_control(process_.id(), kind, x, y,
      store_.filename("native-output/pointer/" + std::to_string(actions_) + "-" + std::string(kind) + ".bmp"),
      human_trajectory_, hold_ms_);
  response["elapsedMs"] = at_ms;
  ++actions_;
  if (field(response, "foreground") == true) foreground_ = true;
  if (response.contains("method") && response.at("method").is_string()) last_method_ = text(response.at("method"));
  if (response.contains("nonWhiteRatio")) last_nonwhite_ = field(response, "nonWhiteRatio", 0.0).get<double>();
  if (response.contains("lastNonBlankRatio")) last_nonblank_ = field(response, "lastNonBlankRatio", 0.0).get<double>();
  if (response.contains("frameBlank")) last_blank_ = field(response, "frameBlank", false) == true;
  if (response.contains("frameBlankShots")) blank_shots_ += field(response, "frameBlankShots", 0).get<uint64_t>();
  if (response.contains("frameFlat")) last_flat_ = field(response, "frameFlat", false) == true;
  if (response.contains("frameFlatShots")) flat_shots_ += field(response, "frameFlatShots", 0).get<uint64_t>();
  if (response.contains("dominantBucketRatio")) last_dominant_ = field(response, "dominantBucketRatio", 0.0).get<double>();
  if (response.contains("captureRounds")) last_rounds_ = field(response, "captureRounds", 0).get<int>();
  if (response.contains("file") && response.at("file").is_string()) last_file_ = text(response.at("file"));
  if (response.contains("captureMethodEffective") && response.at("captureMethodEffective").is_string()) last_effective_ = text(response.at("captureMethodEffective"));
  if (response.contains("frameHash") && response.at("frameHash").is_string()) last_frame_hash_ = text(response.at("frameHash"));
  if (response.contains("staleStreak")) last_stale_streak_ = field(response, "staleStreak", 0).get<int>();
  if (field(response, "frameStale", false) == true) ++stale_shots_;
  if (response.contains("captureAttempts") && response.at("captureAttempts").is_array()) last_capture_attempts_ = response.at("captureAttempts");
  if (field(response, "ok") != true) {
    const std::string reason = "pointer-" + std::string(kind) + "-failed";
    const bool transient_auto = kind == std::string_view("click-auto")
        && text(field(response, "error", "")) == "pointer-auto-checkbox-not-found";
    if (!transient_auto) store_.gap(reason, response, kind == std::string_view("click"));
  }
  return response;
}
void PointerInjectionSession::verify(const char* phase, bool deep) {
  auto probe = pointer_control(process_.id(), "probe", 0, 0, {});
  probe["elapsedMs"] = elapsed_ms();
  ++probes_;
  last_probe_ms_ = elapsed_ms();
  const std::string verify_title = probe.contains("window") && probe.at("window").is_object()
      ? text(field(probe.at("window"), "title", "")) : std::string();
  if (!verify_title.empty()) last_probe_title_ = verify_title;
  note_title(verify_title);
  const auto title_released = [&] {
    return pointer_title_is_release(verify_title, baseline_title_, click_title_, challenge_seen_, clicked_);
  };
  if (deep) {
    auto verify_mark = pointer_control(process_.id(), "success-probe", 0, 0, {});
    verify_mark["elapsedMs"] = elapsed_ms();
    const bool probe_ok = field(verify_mark, "ok") == true;
    const Json probe_detected = verify_mark.contains("detected") ? verify_mark.at("detected") : Json::object();
    const bool witnessed = clicked_ || challenge_seen_;
    const bool anchored = field(probe_detected, "usedCheckboxHint") == true;
    if (probe_ok && witnessed && anchored) {
      last_success_ = probe_detected;
      resolved_ = true; last_title_ = verify_title; resolved_source_ = "frame-success-probe";
      resolved_witness_ = clicked_ ? "click" : "challenge";
      store_.event("pointer", "resolved", verify_mark, Json{{"phase", phase}, {"title", verify_title}, {"source", "frame-success-probe"}, {"witness", resolved_witness_}, {"deep", true}, {"elapsedMs", elapsed_ms()}});
    } else if (probe_ok) {
      ++success_probe_unwitnessed_;
      last_success_ = probe_detected;
      if (!success_probe_gap_) {
        store_.gap("pointer-success-probe-unwitnessed", Json{{"phase", phase}, {"detected", probe_detected}, {"clicks", clicks_}, {"challengeSeen", challenge_seen_}, {"witness", witnessed ? "present" : "absent"}, {"usedCheckboxHint", anchored}, {"elapsedMs", elapsed_ms()}}, false);
        success_probe_gap_ = true;
      }
      store_.event("pointer", "success-probe-rejected", verify_mark, Json{{"phase", phase}, {"reason", witnessed ? "detector-not-anchored-to-checkbox" : "no-click-no-challenge-witness"}, {"detected", probe_detected}, {"elapsedMs", elapsed_ms()}});
      if (title_released()) {
        resolved_ = true; last_title_ = verify_title; resolved_source_ = "periodic-title-change";
        store_.event("pointer", "resolved", probe, Json{{"phase", phase}, {"title", verify_title}, {"baselineTitle", baseline_title_}, {"source", "periodic-title-change"}, {"deep", true}, {"elapsedMs", elapsed_ms()}});
      }
    } else if (title_released()) {
      resolved_ = true; last_title_ = verify_title; resolved_source_ = "periodic-title-change";
      store_.event("pointer", "resolved", probe, Json{{"phase", phase}, {"title", verify_title}, {"baselineTitle", baseline_title_}, {"source", "periodic-title-change"}, {"deep", true}, {"elapsedMs", elapsed_ms()}});
    }
  } else if (title_released()) {
    resolved_ = true; last_title_ = verify_title; resolved_source_ = "periodic-title-change";
    store_.event("pointer", "resolved", probe, Json{{"phase", phase}, {"title", verify_title}, {"baselineTitle", baseline_title_}, {"source", "periodic-title-change"}, {"deep", false}, {"elapsedMs", elapsed_ms()}});
  }
  if (!resolved_ && !verify_title.empty()) last_title_ = verify_title;
  store_.event("pointer", "probe", probe, Json{{"phase", phase}, {"deep", deep}, {"title", verify_title}, {"baselineTitle", baseline_title_}, {"resolved", resolved_}, {"resolvedSource", resolved_source_}, {"probeCount", probes_}, {"elapsedMs", elapsed_ms()}});
}
void PointerInjectionSession::tick() {
  if (!enabled_) return;
  constexpr uint64_t widget_absent_threshold = 6;
  const auto title_probe_interval = std::chrono::milliseconds(1000);
  const auto release_probe_interval = std::chrono::milliseconds(std::max<uint64_t>(1000, screenshot_interval_ms_));
  const auto now_ms = elapsed_ms();
  if (!initial_shot_ && now_ms >= 1000) {
    auto ready = pointer_control(process_.id(), "probe", 0, 0, {});
    ready["elapsedMs"] = now_ms;
    if (field(ready, "ok") == true && ready.contains("window") && ready.at("window").is_object()) {
      note_title(text(field(ready.at("window"), "title", "")));
      auto shot = action("screenshot", 0, 0);
      store_.event("pointer", "screenshot", shot, Json{{"phase", "initial"}, {"windowReady", true}});
      initial_shot_ = true; ++screenshots_; last_shot_ = Clock::now();
    } else if (!window_gap_ && now_ms >= 8000) {
      store_.gap("pointer-window-not-ready", ready, false);
      window_gap_ = true;
    }
  }
  const uint64_t due_ms = click_delay_ms_ + attempts_ * attempt_interval_;
  if (!resolved_ && attempts_ < attempt_limit_ && now_ms >= due_ms && Clock::now() >= ready_retry_at_) {
    const uint64_t attempt = attempts_ + 1;
    auto probe = pointer_control(process_.id(), "probe", 0, 0, {});
    probe["elapsedMs"] = elapsed_ms();
    store_.event("pointer", "probe", probe, Json{{"phase", "before-click"}, {"attempt", attempt}});
    bool attempt_consumed = false;
    if (field(probe, "ok") == true && probe.contains("window") && probe.at("window").is_object()) {
      last_title_ = text(field(probe.at("window"), "title", ""));
      note_title(last_title_);
      if (pointer_title_is_placeholder(last_title_)) {
        ++ready_waits_;
        store_.event("pointer", "wait", probe, Json{{"reason", "target-not-ready"}, {"attempt", attempt}, {"title", last_title_}, {"waits", ready_waits_}});
        ready_retry_at_ = Clock::now() + std::chrono::milliseconds(1000);
        last_shot_ = Clock::now();
      } else {
        const int width = field(probe.at("window"), "clientWidth", 0).get<int>();
        const int height = field(probe.at("window"), "clientHeight", 0).get<int>();
        auto pre = action("frame", 0, 0);
        store_.event("pointer", "frame", pre, Json{{"phase", "pre-click"}, {"attempt", attempt}, {"title", last_title_}});
        if (clicks_ > 0 && !pointer_title_is_challenge(last_title_)
            && !pointer_title_is_placeholder(last_title_)
            && !click_title_.empty() && last_title_ != click_title_) {
          resolved_ = true; resolved_source_ = "pre-click-title-probe";
          store_.event("pointer", "resolved", pre, Json{{"phase", "before-click"}, {"attempt", attempt}, {"title", last_title_}, {"elapsedMs", elapsed_ms()}, {"source", "pre-click-title-probe"}});
        }
        if (!resolved_) {
          const int target_x = absolute_
              ? std::max(0, std::min(width - 1, int(client_x_)))
              : std::max(0, std::min(width - 1, int(std::lround(ratio_x_ * double(width)))));
          const int target_y = absolute_
              ? std::max(0, std::min(height - 1, int(client_y_)))
              : std::max(0, std::min(height - 1, int(std::lround(ratio_y_ * double(height)))));
          auto click = auto_click_ ? action("click-auto", 0, 0) : action("click", target_x, target_y);
          click["target"] = {{"clientWidth", width}, {"clientHeight", height}, {"clientX", target_x}, {"clientY", target_y}, {"mode", auto_click_ ? "auto-turnstile-checkbox" : (absolute_ ? "absolute-client" : "ratio")}};
          if (!absolute_) { click["target"]["ratioX"] = ratio_x_; click["target"]["ratioY"] = ratio_y_; }
          if (click.contains("detected")) click["target"]["detected"] = click.at("detected");
          click["attempt"] = attempt;
          store_.event("pointer", "click", click, Json{{"phase", "challenge"}, {"attempt", attempt}});
          const bool clicked = field(click, "ok") == true;
          if (clicked) {
            attempt_consumed = true;
            clicked_ = true; ++clicks_;
            challenge_seen_ = true;
            if (click_title_.empty()) click_title_ = last_title_;
          } else if (auto_click_) {
            ++auto_waits_;
            const std::string auto_error = text(field(click, "error", ""));
            const bool not_found = auto_error == "pointer-auto-checkbox-not-found";
            const bool interstitial = not_found
                && (last_title_.find("Just a moment") != std::string::npos
                    || last_title_.find("Attention Required") != std::string::npos
                    || last_title_.find("Verify you are human") != std::string::npos
                    || last_title_.find("Checking your browser") != std::string::npos);
            if (interstitial) {
              challenge_seen_ = true;
              if (!interstitial_gap_) {
                Json recorded = click;
                recorded["title"] = last_title_;
                recorded["classification"] = "cloudflare-managed-challenge-interstitial";
                recorded["interstitialKind"] = interstitial_shape(click);
                interstitial_kind_ = recorded["interstitialKind"].get<std::string>();
                recorded["reloadBudget"] = interstitial_limit_;
                store_.gap("pointer-interstitial-detected", recorded, false);
                interstitial_gap_ = true;
              }
              if (interstitial_reload_enabled_ && interstitial_reloads_ < interstitial_limit_) {
                ++interstitial_reloads_;
                auto reload = action("reload", 0, 0);
                store_.event("pointer", "reload", reload, Json{{"reason", "interstitial"}, {"attempt", attempt}, {"reloads", interstitial_reloads_}, {"reloadBudget", interstitial_limit_}, {"reloadEnabled", true}, {"title", last_title_}, {"elapsedMs", elapsed_ms()}});
                ready_retry_at_ = Clock::now() + std::chrono::milliseconds(interstitial_interval_);
              } else if (interstitial_reload_enabled_) {
                ready_retry_at_ = Clock::now() + std::chrono::milliseconds(attempt_interval_);
              } else {
                ready_retry_at_ = Clock::now() + std::chrono::milliseconds(interstitial_interval_);
                store_.event("pointer", "wait", click, Json{{"reason", "interstitial-hold"}, {"attempt", attempt}, {"reloadEnabled", false}, {"reloads", interstitial_reloads_}, {"title", last_title_}, {"elapsedMs", elapsed_ms()}});
              }
            } else {
              if (!auto_gap_) {
                store_.gap("pointer-auto-checkbox-wait", click, false);
                auto_gap_ = true;
              }
              if (!widget_absent_gap_ && auto_waits_ >= widget_absent_threshold) {
                int widget_candidates = 0;
                if (click.contains("detected") && click.at("detected").is_object()) {
                  const Json c = field(click.at("detected"), "candidates", 0);
                  if (c.is_number_integer()) widget_candidates = int(c.get<int64_t>());
                }
                const std::string widget_shape = interstitial_shape(click);
                if (widget_candidates == 0 && widget_shape == "managed-spinner") {
                  Json recorded = click;
                  recorded["title"] = last_title_;
                  recorded["baselineTitle"] = baseline_title_;
                  recorded["classification"] = "turnstile-widget-not-rendered";
                  recorded["interstitialKind"] = widget_shape;
                  recorded["consecutiveMisses"] = auto_waits_;
                  recorded["candidates"] = widget_candidates;
                  recorded["frameHash"] = last_frame_hash_;
                  recorded["contentNonWhiteRatio"] = last_nonwhite_;
                  recorded["threshold"] = widget_absent_threshold;
                  store_.gap("pointer-widget-absent", recorded, false);
                  widget_absent_gap_ = true;
                  store_.event("pointer", "wait", click, Json{{"reason", "widget-absent-recorded"}, {"attempt", attempt}, {"waits", auto_waits_}, {"interstitialKind", widget_shape}, {"elapsedMs", elapsed_ms()}});
                }
              }
              ready_retry_at_ = Clock::now() + std::chrono::milliseconds(1500);
              store_.event("pointer", "wait", click, Json{{"reason", "checkbox-not-rendered"}, {"attempt", attempt}, {"waits", auto_waits_}, {"elapsedMs", elapsed_ms()}});
            }
          }
          if (clicked) {
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
            auto post = action("frame", 0, 0);
            const std::string post_title = post.contains("window") && post.at("window").is_object()
                ? text(field(post.at("window"), "title", "")) : std::string();
            const bool challenge_title = pointer_title_is_challenge(post_title);
            auto post_mark = pointer_control(process_.id(), "success-probe", 0, 0, {});
            post_mark["elapsedMs"] = elapsed_ms();
            const bool post_frame_success = field(post_mark, "ok") == true;
            const Json post_detected = post_mark.contains("detected") ? post_mark.at("detected") : Json::object();
            const bool post_anchored = field(post_detected, "usedCheckboxHint") == true;
            if (post_frame_success && post_anchored) {
              last_success_ = post_detected;
              resolved_ = true; resolved_source_ = "frame-success-probe";
              resolved_witness_ = "click";
              store_.event("pointer", "resolved", post_mark, Json{{"phase", "post-click"}, {"attempt", attempt}, {"title", post_title}, {"source", "frame-success-probe"}, {"witness", "click"}, {"elapsedMs", elapsed_ms()}});
            } else {
              if (post_frame_success) {
                ++success_probe_rejected_;
                last_success_ = post_detected;
                store_.event("pointer", "success-probe-rejected", post_mark, Json{{"phase", "post-click"}, {"attempt", attempt}, {"reason", "detector-not-anchored-to-checkbox"}, {"detected", post_detected}, {"elapsedMs", elapsed_ms()}});
              }
              if (!challenge_title && !pointer_title_is_placeholder(post_title) && post_title != click_title_) {
                resolved_ = true; resolved_source_ = "post-click-title-change";
                resolved_witness_ = "click";
                store_.event("pointer", "resolved", post, Json{{"phase", "post-click"}, {"attempt", attempt}, {"title", post_title}, {"source", "post-click-title-change"}, {"witness", "click"}, {"elapsedMs", elapsed_ms()}});
              }
            }
            store_.event("pointer", "frame", post, Json{{"phase", "post-click"}, {"attempt", attempt}, {"title", post_title}, {"resolved", resolved_}, {"resolvedSource", resolved_source_}, {"successProbe", post_mark.contains("detected") ? post_mark.at("detected") : Json::object()}});
            if (resolved_) last_title_ = post_title;
          }
        }
      }
    } else {
      ++probe_failures_;
      if (!probe_gap_) {
        store_.gap("pointer-probe-retry", probe, false);
        probe_gap_ = true;
      }
      ready_retry_at_ = Clock::now() + std::chrono::milliseconds(1500);
      store_.event("pointer", "wait", probe, Json{{"reason", "window-not-found"}, {"attempt", attempt}, {"failures", probe_failures_}, {"elapsedMs", elapsed_ms()}});
    }
    if (attempt_consumed) {
      ++attempts_;
      last_click_ms_ = elapsed_ms();
    }
  }
  if (initial_shot_ && Clock::now() - last_shot_ >= std::chrono::milliseconds(screenshot_interval_ms_)) {
    auto shot = action("screenshot", 0, 0);
    store_.event("pointer", "screenshot", shot, Json{{"phase", "after-click"}, {"title", last_title_}, {"resolved", resolved_}});
    ++screenshots_; last_shot_ = Clock::now();
  }
  if (initial_shot_ && !resolved_ && Clock::now() - last_probe_at_ >= title_probe_interval) {
    const bool deep = Clock::now() - last_release_probe_ >= release_probe_interval;
    verify(clicked_ ? "after-click" : "before-click", deep);
    last_probe_at_ = Clock::now();
    if (deep) last_release_probe_ = Clock::now();
  }
}
std::string PointerInjectionSession::finish(std::atomic_bool& stop, const std::function<bool()>& paused, Json* browser_exit) {
  if (!enabled_) return {};
  std::string stop_reason;
  const auto title_probe_interval = std::chrono::milliseconds(1000);
  const auto release_probe_interval = std::chrono::milliseconds(std::max<uint64_t>(1000, screenshot_interval_ms_));
  if (initial_shot_ && !resolved_ && !stop && store_.accepting && release_grace_seconds_ > 0
      && (clicked_ || pointer_title_is_challenge(last_title_))) {
    const auto grace_begin = Clock::now();
    const auto grace_end = grace_begin + std::chrono::seconds(release_grace_seconds_);
    store_.event("pointer", "grace", Json::object(), Json{{"phase", "start"}, {"graceSeconds", release_grace_seconds_}, {"title", last_title_}, {"clicked", clicked_}, {"probeIntervalMs", title_probe_interval.count()}, {"elapsedMs", elapsed_ms()}});
    while (Clock::now() < grace_end) {
      if (stop) { stop_reason = "interrupted"; break; }
      if (!store_.accepting) { stop_reason = "budget"; break; }
      if (paused && paused()) { std::this_thread::sleep_for(std::chrono::milliseconds(200)); continue; }
      if (auto exit = process_.poll()) { if (browser_exit) *browser_exit = *exit; stop_reason = "browser-closed"; break; }
      const bool deep = Clock::now() - last_release_probe_ >= release_probe_interval;
      verify("release-grace", deep);
      ++grace_probes_;
      if (deep) last_release_probe_ = Clock::now();
      if (resolved_) break;
      for (int slice = 0; slice < 10 && !stop && store_.accepting && Clock::now() < grace_end; ++slice) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
      }
    }
    grace_wait_ms_ = uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - grace_begin).count());
    store_.event("pointer", "grace", Json::object(), Json{{"phase", "end"}, {"graceSeconds", release_grace_seconds_}, {"graceProbes", grace_probes_}, {"waitMs", grace_wait_ms_}, {"resolved", resolved_}, {"resolvedSource", resolved_source_}, {"title", last_title_}, {"elapsedMs", elapsed_ms()}});
  }
  if (initial_shot_) {
    auto shot = action("screenshot", 0, 0);
    store_.event("pointer", "screenshot", shot, Json{{"phase", "final"}, {"afterClick", clicked_}, {"resolved", resolved_}, {"title", last_title_}});
    ++screenshots_;
  }
  if (!resolved_ && !last_title_.empty() && pointer_title_is_challenge(last_title_)) {
    store_.gap("pointer-challenge-not-released", Json{{"title", last_title_}, {"baselineTitle", baseline_title_}, {"baselinePlaceholder", pointer_title_is_placeholder(baseline_title_)}, {"challengeSeen", challenge_seen_}, {"clicked", clicked_}, {"clicks", clicks_}, {"attempts", attempts_}, {"autoWaits", auto_waits_}, {"interstitialReloads", interstitial_reloads_}, {"interstitialReloadEnabled", interstitial_reload_enabled_}, {"durationMs", options_.at("durationSeconds").get<uint64_t>() * 1000}, {"elapsedMs", elapsed_ms()}, {"lastScreenshotFile", last_file_}, {"probeCount", probes_}, {"lastProbeAtMs", last_probe_ms_}, {"lastProbeTitle", last_probe_title_}, {"graceSeconds", release_grace_seconds_}, {"graceProbes", grace_probes_}, {"graceWaitMs", grace_wait_ms_}, {"classification", "challenge-not-released-within-duration-plus-grace"}}, false);
  }
  return stop_reason;
}
Json PointerInjectionSession::summary() const {
  return {{"requested", true}, {"actions", actions_}, {"clicks", clicks_}, {"clicked", clicked_}, {"resolved", resolved_}, {"attempts", attempts_}, {"attemptLimit", attempt_limit_}, {"humanTrajectory", human_trajectory_}, {"holdMs", hold_ms_}, {"probeFailures", probe_failures_}, {"autoWaits", auto_waits_}, {"interstitialReloads", interstitial_reloads_}, {"interstitialReloadEnabled", interstitial_reload_enabled_}, {"interstitialKind", interstitial_kind_}, {"widgetAbsentReported", widget_absent_gap_}, {"baselineTitle", baseline_title_}, {"baselinePlaceholder", pointer_title_is_placeholder(baseline_title_)}, {"challengeSeen", challenge_seen_}, {"clickIntervalMs", attempt_interval_}, {"lastClickAtMs", last_click_ms_}, {"screenshots", screenshots_}, {"clickDelayMs", click_delay_ms_}, {"clickRatio", {{"x", ratio_x_}, {"y", ratio_y_}}}, {"clickMode", auto_click_ ? "auto-turnstile-checkbox" : (absolute_ ? "absolute-client" : "ratio")}, {"screenshotMethod", last_method_}, {"screenshotMethodEffective", last_effective_}, {"screenshotsStale", stale_shots_}, {"lastFrameHash", last_frame_hash_}, {"lastStaleStreak", last_stale_streak_}, {"lastCaptureAttempts", last_capture_attempts_}, {"lastNonWhiteRatio", last_nonwhite_}, {"frameBlank", last_blank_}, {"frameBlankShots", blank_shots_}, {"frameFlat", last_flat_}, {"frameFlatShots", flat_shots_}, {"dominantBucketRatio", last_dominant_}, {"lastNonBlankRatio", last_nonblank_}, {"captureRounds", last_rounds_}, {"foregroundObserved", foreground_}, {"lastScreenshotFile", last_file_}, {"lastTitle", last_title_}, {"resolvedSource", resolved_source_}, {"resolvedWitness", resolved_witness_}, {"successProbeUnwitnessed", success_probe_unwitnessed_}, {"successProbeRejected", success_probe_rejected_}, {"lastSuccessProbe", last_success_}, {"probes", probes_}, {"lastProbeAtMs", last_probe_ms_}, {"lastProbeTitle", last_probe_title_}, {"graceSeconds", release_grace_seconds_}, {"graceProbes", grace_probes_}, {"graceWaitMs", grace_wait_ms_}, {"pointerSchedule", {{"delayMs", click_delay_ms_}, {"attempts", attempt_limit_}, {"intervalMs", attempt_interval_}, {"durationMs", options_.at("durationSeconds").get<uint64_t>() * 1000}, {"lastDueMs", click_delay_ms_ + (attempt_limit_ - 1) * attempt_interval_}, {"graceSeconds", release_grace_seconds_}}}};
}

namespace {
uint64_t live_file_size(const fs::path& path, std::error_code& ec) {
  ec.clear();
  uint64_t size = fs::file_size(path, ec);
#ifdef _WIN32
  if (!ec && size == 0) {
    HANDLE handle = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
      LARGE_INTEGER li{};
      if (GetFileSizeEx(handle, &li) && li.QuadPart > 0) size = static_cast<uint64_t>(li.QuadPart);
      CloseHandle(handle);
    }
  }
#endif
  return size;
}
}

NativeTraceAwaitResult await_native_trace_file(const fs::path& file, uint64_t timeout_ms,
                                               const std::function<void(uint64_t)>& on_poll,
                                               const std::atomic_bool* stop) {
  if (timeout_ms == 0) throw std::runtime_error("Native trace wait timeout must be positive: " + utf8(file));
  NativeTraceAwaitResult result;
  result.file = file;
  const auto started = std::chrono::steady_clock::now();
  auto deadline = started + std::chrono::milliseconds(timeout_ms);
  const auto ceiling = started + std::chrono::seconds(1800);
  auto extend = [&] {
    deadline = std::min(std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms), ceiling);
  };
  uint64_t final_previous = UINT64_MAX;
  unsigned final_stable_polls = 0;
  struct CandidateStability { uint64_t size = 0; unsigned stable_polls = 0; };
  std::map<std::string, CandidateStability> candidate_state;
  while (std::chrono::steady_clock::now() < deadline) {
    if (stop && stop->load(std::memory_order_relaxed)) throw std::runtime_error("Native trace wait cancelled: " + utf8(file));
    std::error_code ec;
    const bool final_exists = fs::exists(file, ec) && !ec;
    const uint64_t final_size = final_exists ? live_file_size(file, ec) : 0;
    if (final_exists && !ec && final_size > 0) {
      if (final_size == final_previous) ++final_stable_polls;
      else { final_previous = final_size; final_stable_polls = 0; extend(); }
      if (final_stable_polls >= 2 && trace_tail_finalized(file)) {
        result.bytes = final_size;
        return result;
      }
    } else if (!ec) {
      final_previous = 0;
      final_stable_polls = 0;
    }
    if (!final_exists || final_size == 0) {
      std::vector<std::pair<fs::path, uint64_t>> candidates;
      std::error_code iter_ec;
      for (fs::directory_iterator it(file.parent_path(), fs::directory_options::skip_permission_denied, iter_ec), end;
           !iter_ec && it != end; it.increment(iter_ec)) {
        std::error_code entry_ec;
        if (!it->is_regular_file(entry_ec) || entry_ec) continue;
        const auto candidate = it->path();
        if (!temporary_candidate(candidate, file)) continue;
        const auto size = live_file_size(candidate, entry_ec);
        if (entry_ec || size == 0) continue;
        candidates.emplace_back(candidate, size);
      }
      std::sort(candidates.begin(), candidates.end(),
                [](const auto& left, const auto& right) { return left.second > right.second; });
      for (const auto& [candidate, size] : candidates) {
        const auto key = utf8(candidate);
        auto it = candidate_state.find(key);
        if (it == candidate_state.end() || it->second.size != size) {
          candidate_state[key] = {size, 0};
          extend();
          continue;
        }
        ++it->second.stable_polls;
        if (it->second.stable_polls < 2) continue;
        if (!trace_tail_finalized(candidate)) continue;
        if (fs::exists(file, ec)) {
          fs::remove(file, ec);
          if (ec) { result.ignored_candidates.push_back(key + ":stale-final-remove-failed:" + sanitize_utf8(ec.message())); continue; }
        }
        std::error_code rename_ec;
        fs::rename(candidate, file, rename_ec);
        if (rename_ec) { result.ignored_candidates.push_back(key + ":rename-failed:" + sanitize_utf8(rename_ec.message())); continue; }
        for (const auto& [other, other_size] : candidates)
          if (other != candidate) result.ignored_candidates.push_back(utf8(other) + ":not-selected:" + std::to_string(other_size) + "B");
        result.adopted_temporary = true;
        result.adopted_from = utf8(candidate.filename());
        result.bytes = size;
        return result;
      }
    }
    if (on_poll) on_poll(final_size);
    for (int slice = 0; slice < 4; ++slice) {
      if (stop && stop->load(std::memory_order_relaxed)) throw std::runtime_error("Native trace wait cancelled: " + utf8(file));
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
  }
  std::error_code iter_ec;
  for (fs::directory_iterator it(file.parent_path(), fs::directory_options::skip_permission_denied, iter_ec), end;
       !iter_ec && it != end; it.increment(iter_ec)) {
    std::error_code entry_ec;
    if (!it->is_regular_file(entry_ec) || entry_ec) continue;
    if (!temporary_candidate(it->path(), file)) continue;
    result.ignored_candidates.push_back(utf8(it->path().filename()) + ":left-in-place");
  }
  std::string detail;
  for (const auto& ignored : result.ignored_candidates) detail += (detail.empty() ? "" : ", ") + ignored;
  throw std::runtime_error("Native trace not finalized within " + std::to_string(timeout_ms) + " ms: " + utf8(file)
                           + (detail.empty() ? "" : "; candidates left in place: " + detail));
}
}
