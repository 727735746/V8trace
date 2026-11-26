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
NativeTraceAwaitResult await_native_trace_file(const fs::path& file, uint64_t timeout_ms,
                                               const std::function<void(uint64_t)>& on_poll = {});Json capture_native_recording(const Json& options, Store& store, Process& process,
                              std::atomic_bool& stop, RecordingControl& control, const Sink& progress);
}
