#pragma once
#include "v8trace/core.h"
#include <mutex>

namespace v8trace {
class RecordingControl {
 public:
  struct Request { uint64_t generation; bool paused; std::string id; };
  explicit RecordingControl(bool initially_paused = false);
  Request request(bool paused, std::string id);
  std::optional<Request> pending() const;
  void ready();
  void confirm(const Request& request);
  void adopt_paused(bool paused, std::string id);
  void finish(bool failed = false);
  bool paused() const;
  Json status() const;
 private:
  mutable std::mutex mutex_;
  bool paused_, ready_ = false, finished_ = false, failed_ = false;
  uint64_t generation_ = 0;
  std::optional<Request> pending_;
  std::string last_id_;
};

class RecordingClock {
 public:
  using Clock = std::chrono::steady_clock;
  explicit RecordingClock(bool paused, Clock::time_point at = Clock::now());
  void update(bool paused, Clock::time_point at = Clock::now());
  uint64_t active_ms(Clock::time_point at = Clock::now()) const;
  uint64_t paused_ms(Clock::time_point at = Clock::now()) const;
 private:
  Clock::time_point previous_;
  Clock::duration active_{}, paused_time_{};
  bool paused_;
};

Json merge_recording_traces(const std::vector<fs::path>& files, const fs::path& output,
                            uint64_t maximum_bytes, const std::string& array_key = "traceEvents");
// Shared title predicates. capture.cpp and recording_native.cpp delegate to
// these so the unit-tested behavior and the production gates cannot drift.
bool pointer_title_is_challenge(std::string_view title);
bool pointer_title_is_placeholder(std::string_view title);
// A title proves release only when it is a real page title (not a launcher
// placeholder), differs from baseline and click title, and a challenge was
// observed or a click landed.
bool pointer_title_is_release(std::string_view title, std::string_view baseline,
                              std::string_view click_title, bool challenge_seen, bool clicked);
struct NativeTraceAwaitResult {
  fs::path file;
  bool adopted_temporary = false;
  std::string adopted_from;
  uint64_t bytes = 0;
  // Candidates observed but not adopted are left on disk untouched; their
  // names are reported so a 654 MB Chrome UUID .tmp can be found afterwards.
  std::vector<std::string> ignored_candidates;
};
// Wait for a finalized native trace. Chrome sometimes keeps the only data in a
// sibling <uuid>.tmp (measured 654,809,764 B after 112 s) that never becomes
// trace.json; once the tail is `}` and the size holds across two samples the
// temporary is renamed to the expected final name. Throws when nothing
// finalizes before the deadline; a temporary that keeps growing extends the
// deadline, capped at 30 minutes from entry.
class PointerInjectionSession {
 public:
  PointerInjectionSession(const Json& options, Store& store, Process& process);
  bool enabled() const noexcept { return enabled_; }
  void tick();
  std::string finish(std::atomic_bool& stop, const std::function<bool()>& paused = {}, Json* browser_exit = nullptr);
  Json summary() const;
 private:
  using Clock = std::chrono::steady_clock;
  const Json& options_;
  Store& store_;
  Process& process_;
  bool enabled_ = false;
  bool auto_click_ = false;
  bool absolute_ = false;
  bool interstitial_reload_enabled_ = false;
  bool human_trajectory_ = true;
  uint64_t hold_ms_ = 0;
  uint64_t attempt_limit_ = 1;
  uint64_t attempt_interval_ = 6000;
  uint64_t click_delay_ms_ = 4000;
  uint64_t screenshot_interval_ms_ = 3000;
  uint64_t interstitial_limit_ = 1;
  uint64_t interstitial_interval_ = 4000;
  uint64_t release_grace_seconds_ = 0;
  double ratio_x_ = 0.5;
  double ratio_y_ = 0.5;
  uint64_t client_x_ = 0;
  uint64_t client_y_ = 0;
  Clock::time_point begin_;
  Clock::time_point last_shot_;
  Clock::time_point ready_retry_at_;
  Clock::time_point last_probe_at_;
  Clock::time_point last_release_probe_;
  bool clicked_ = false, resolved_ = false, initial_shot_ = false, window_gap_ = false;
  bool challenge_seen_ = false, foreground_ = false, last_blank_ = false, last_flat_ = false;
  bool interstitial_gap_ = false, probe_gap_ = false, auto_gap_ = false, widget_absent_gap_ = false;
  bool success_probe_gap_ = false;
  uint64_t success_probe_unwitnessed_ = 0, success_probe_rejected_ = 0;
  uint64_t blank_shots_ = 0, flat_shots_ = 0, stale_shots_ = 0;
  uint64_t actions_ = 0, screenshots_ = 0, clicks_ = 0, attempts_ = 0, last_click_ms_ = 0;
  uint64_t probe_failures_ = 0, auto_waits_ = 0, interstitial_reloads_ = 0;
  uint64_t probes_ = 0, grace_probes_ = 0, grace_wait_ms_ = 0, last_probe_ms_ = 0;
  int last_rounds_ = 0, last_stale_streak_ = 0, ready_waits_ = 0;
  double last_nonwhite_ = 0.0, last_nonblank_ = 0.0, last_dominant_ = 0.0;
  std::string last_method_, last_file_, last_effective_, last_frame_hash_;
  std::string last_title_, click_title_, baseline_title_, last_probe_title_;
  std::string resolved_source_, resolved_witness_, interstitial_kind_;
  Json last_capture_attempts_ = Json::array();
  Json last_success_ = Json::object();
  uint64_t elapsed_ms() const;
  void note_title(const std::string& title);
  Json action(std::string_view kind, int x, int y);
  void verify(const char* phase, bool deep);
};

class ActionScriptRunner {
 public:
  ActionScriptRunner(const Json& options, Store& store, Process& process, RecordingControl* control = nullptr, const uint64_t* closed_windows = nullptr);
  bool enabled() const noexcept { return enabled_; }
  bool done() const noexcept { return !enabled_ || cursor_ >= steps_.size(); }
  void tick();
  Json summary() const;
 private:
  using Clock = std::chrono::steady_clock;
  std::vector<fs::path> netlog_scan_candidates() const;
  uint64_t live_netlog_bytes() const;
  uint64_t live_output_total_bytes() const;
  bool match_netlog_condition(const std::string& kind, const Json& step, uint64_t from_offset, std::string& evidence_file) const;
  bool match_cookie_condition(const std::string& cookie_name, uint64_t from_offset, std::string& evidence_source) const;
  const Json& options_;
  Store& store_;
  Process& process_;
  RecordingControl* control_ = nullptr;
  const uint64_t* closed_windows_ = nullptr;
  bool enabled_ = false;
  Json steps_ = Json::array();
  size_t cursor_ = 0;
  bool waiting_ = false;
  bool step_active_ = false;
  Clock::time_point wait_until_{};
  Clock::time_point step_started_at_{};
  Clock::time_point quiet_since_{};
  Clock::time_point started_at_{};
  uint64_t quiet_last_bytes_ = UINT64_MAX;
  uint64_t pre_action_netlog_bytes_ = 0;
  uint64_t executed_ = 0;
  uint64_t failed_ = 0;
  Json log_ = Json::array();
};

NativeTraceAwaitResult await_native_trace_file(const fs::path& file, uint64_t timeout_ms,
                                               const std::function<void(uint64_t)>& on_poll = {},
                                               const std::atomic_bool* stop = nullptr);
Json capture_native_recording(const Json& options, Store& store, Process& process,
                              std::atomic_bool& stop, RecordingControl& control, const Sink& progress);
}
