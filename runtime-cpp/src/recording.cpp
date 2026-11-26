#include "v8trace/recording.h"
#include <algorithm>
#include <regex>
#include <thread>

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
  auto emit = [&](std::string_view data) {
    if (data.size() > maximum_bytes - output_bytes) throw std::runtime_error("Merged recording trace exceeds byte budget");
    merged.write(data.data(), std::streamsize(data.size())); if (!merged) throw std::runtime_error("Merged recording trace write failed"); output_bytes += data.size();
  };
  emit("{\"" + array_key + "\":[");
  Json windows = Json::array(), all_stats = Json::object(), constants;
  bool complete = true;
  for (size_t window = 0; window < files.size(); ++window) {
    std::ifstream input(files[window], std::ios::binary); JsonReader reader(input); reader.expect('{'); reader.white();
    Json properties = Json::object(); std::set<std::string> keys; bool found = false;
    while (reader.peek() != '}') {
      if (!keys.empty()) reader.expect(','); auto key = reader.value();
      if (!key.is_string() || !keys.insert(text(key)).second) throw std::runtime_error("Duplicate or invalid recording trace key");
      reader.expect(':');
      if (text(key) == array_key) {
        found = true; reader.expect('['); reader.white(); bool first = true;
        while (reader.peek() != ']') {
          if (!first) reader.expect(','); first = false; auto event = reader.value();
          if (!event.is_object()) throw std::runtime_error("Recording trace event must be an object");
          if (event.contains("v8traceWindow")) throw std::runtime_error("Input trace contains reserved recording window field");
          event["v8traceWindow"] = window + 1;
          if (records++) emit(","); emit(dump(event));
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
  emit("}"); merged.flush(); if (!merged) throw std::runtime_error("Merged recording trace flush failed");
  return {{"windows", windows}, {"eventCount", records}, {"inputBytes", input_bytes}, {"outputBytes", output_bytes}, {"streaming", true}, {"originalWindowFilesRetained", true}};
}

namespace {
bool trace_tail_finalized(const fs::path& file) {
  std::error_code ec;
  const auto size = fs::file_size(file, ec);
  if (ec || size == 0) return false;
  std::ifstream input(file, std::ios::binary);
  if (!input) return false;
  input.seekg(std::streamoff(size > 4096 ? size - 4096 : 0));
  std::string tail((std::istreambuf_iterator<char>(input)), {});
  const auto at = tail.find_last_not_of(" \r\n\t");
  return at != std::string::npos && tail[at] == '}';
}
bool uuid_temporary_name(const std::string& name) {
  static const std::regex pattern("^[0-9a-fA-F-]{36}\\.tmp$");
  return std::regex_match(name, pattern);
}
bool temporary_candidate(const fs::path& candidate, const fs::path& file) {
  if (candidate.parent_path() != file.parent_path()) return false;
  const auto name = utf8(candidate.filename());
  return name == utf8(file.filename()) + ".tmp" || uuid_temporary_name(name);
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

NativeTraceAwaitResult await_native_trace_file(const fs::path& file, uint64_t timeout_ms,
                                               const std::function<void(uint64_t)>& on_poll) {
  if (timeout_ms == 0) throw std::runtime_error("Native trace wait timeout must be positive: " + utf8(file));
  NativeTraceAwaitResult result;
  result.file = file;
  const auto started = std::chrono::steady_clock::now();
  auto deadline = started + std::chrono::milliseconds(timeout_ms);
  const auto ceiling = started + std::chrono::seconds(1800);
  auto extend = [&] {
    deadline = std::min(std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms), ceiling);
  };
  const auto poll = std::chrono::milliseconds(200);
  uint64_t final_previous = UINT64_MAX;
  std::map<std::string, uint64_t> previous_sizes;
  while (std::chrono::steady_clock::now() < deadline) {
    std::error_code ec;
    const bool final_exists = fs::exists(file, ec) && !ec;
    const uint64_t final_size = final_exists ? fs::file_size(file, ec) : 0;
    if (final_exists && !ec && final_size > 0 && final_size == final_previous && trace_tail_finalized(file)) {
      result.bytes = final_size;
      return result;
    }
    if (!ec) final_previous = final_size;
    if (!final_exists || final_size == 0) {
      std::vector<std::pair<fs::path, uint64_t>> candidates;
      std::error_code iter_ec;
      for (fs::directory_iterator it(file.parent_path(), fs::directory_options::skip_permission_denied, iter_ec), end;
           !iter_ec && it != end; it.increment(iter_ec)) {
        std::error_code entry_ec;
        if (!it->is_regular_file(entry_ec) || entry_ec) continue;
        const auto candidate = it->path();
        if (!temporary_candidate(candidate, file)) continue;
        const auto size = fs::file_size(candidate, entry_ec);
        if (entry_ec || size == 0) continue;
        candidates.emplace_back(candidate, size);
      }
      std::sort(candidates.begin(), candidates.end(),
                [](const auto& left, const auto& right) { return left.second > right.second; });
      for (const auto& [candidate, size] : candidates) {
        const auto key = utf8(candidate);
        const auto previous = previous_sizes.find(key);
        const bool grew = previous == previous_sizes.end() || previous->second != size;
        previous_sizes[key] = size;
        if (grew) { extend(); continue; }
        if (!trace_tail_finalized(candidate)) continue;
        if (fs::exists(file, ec)) {
          fs::remove(file, ec);
          if (ec) { result.ignored_candidates.push_back(key + ":stale-final-remove-failed:" + ec.message()); continue; }
        }
        std::error_code rename_ec;
        fs::rename(candidate, file, rename_ec);
        if (rename_ec) { result.ignored_candidates.push_back(key + ":rename-failed:" + rename_ec.message()); continue; }
        for (const auto& [other, other_size] : candidates)
          if (other != candidate) result.ignored_candidates.push_back(utf8(other) + ":not-selected:" + std::to_string(other_size) + "B");
        result.adopted_temporary = true;
        result.adopted_from = utf8(candidate.filename());
        result.bytes = size;
        return result;
      }
    }
    if (on_poll) on_poll(final_size);
    std::this_thread::sleep_for(poll);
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
