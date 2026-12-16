#pragma once
#include <nlohmann/json.hpp>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace v8trace {
using Json = nlohmann::ordered_json;
namespace fs = std::filesystem;
using Sink = std::function<void(const Json&)>;
// Chromium's perfetto shared-memory allocator refuses any trace buffer above
// 1 GiB on the audited build. Measured 2026-11-21 with the production launch
// flags: 1 GiB wrote trace tmp data, 1.5 GiB and 2 GiB never allocated a byte.
inline constexpr uint64_t max_native_trace_buffer_kb = 1048576;
// Automatic sizing stops at 256 MiB. The JSON exporter runs single-threaded at
// about 6 MB/s: on the nopecha challenge page a 128 MiB ring exported 336 MB in
// 56 s, 256 MiB needed 90 s, and 512 MiB never finished inside the 120 s window.
// An explicit nativeTraceBufferKb may still request up to 1 GiB.
inline constexpr uint64_t max_auto_native_trace_buffer_kb = 262144;
// The largest ring the perfetto allocator actually allocated on this host: 256 MiB.
// 512 MiB and 1 GiB requests never allocated, so every advisory suggestion pins
// this value instead of doubling past it.
inline constexpr uint64_t allocatable_native_trace_buffer_kb = 262144;
// Ring fitting margin: a ring of N KiB charges N * native_trace_ring_margin
// bytes against the smaller of commit and physical headroom. The buffer lives
// in shared memory, the JSON exporter keeps a second copy beside it, and
// Chrome's own startup allocations land on top. This single definition feeds
// the fitting loop, the capture summary and the reported policy text so the
// planner and the pre-launch re-fit can never disagree again.
inline constexpr uint64_t native_trace_ring_margin = 4ULL;
// External JSON sort materializes one 64 MiB run per input block and a second
// full copy during the merge pass. It throws this before writing any run when
// the destination volume cannot hold roughly two copies of the spool.
struct SortDiskSpaceShortage : std::runtime_error {
  SortDiskSpaceShortage(std::string group_name, uint64_t input_bytes, uint64_t required_bytes, uint64_t available_bytes)
      : std::runtime_error("insufficient-disk-space-for-sort: group=" + group_name + " inputBytes=" + std::to_string(input_bytes) + " requiredBytes=" + std::to_string(required_bytes) + " availableBytes=" + std::to_string(available_bytes)),
        group(group_name), inputBytes(input_bytes), requiredBytes(required_bytes), availableBytes(available_bytes) {}
  std::string group;
  uint64_t inputBytes;
  uint64_t requiredBytes;
  uint64_t availableBytes;
};class RecordingControl;
const Json* find_field(const Json& value, std::string_view key);
std::string text(const Json& value);
std::string str(const Json& value, std::string_view key, std::string fallback = "");
Json field(const Json& value, std::string_view key, Json fallback = nullptr);
std::string now();
std::string uuid();
fs::path path(std::string_view utf8);
std::string utf8(const fs::path& value);
fs::path io_path(const fs::path& value);
fs::path logical_path(const fs::path& value);
bool inside(const fs::path& root, const fs::path& file);
std::string read_file(const fs::path& file, uint64_t maximum = UINT64_MAX);
void write_file(const fs::path& file, std::string_view data, bool exclusive = false);
void write_json(const fs::path& file, const Json& value);
std::string sha256(std::string_view bytes);
std::string file_sha256(const fs::path& file);
std::string reader_sha256(const std::function<size_t(char*, size_t)>& reader);
std::string base64(std::string_view bytes);
std::string unbase64(std::string_view encoded);
std::string utf16le(std::string_view wtf8);
std::string replacement_utf8(std::string_view wtf8);
std::string sanitize_utf8(std::string_view raw, size_t max_bytes = std::string_view::npos);
std::vector<std::string> split(std::string_view value, char separator);
std::string trim(std::string value);
std::string lower(std::string value);
bool match_pattern_or_substr(std::string_view text, std::string_view pattern);
bool safe_uint(const Json& value, bool positive = false);
uint64_t decimal(std::string_view value);

inline bool is_lower_hex_char(char c) noexcept {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}
inline bool is_positive_decimal(std::string_view s) noexcept {
  if (s.empty() || s[0] < '1' || s[0] > '9') return false;
  for (size_t i = 1; i < s.size(); ++i) {
    if (s[i] < '0' || s[i] > '9') return false;
  }
  return true;
}
inline bool is_even_lower_hex(std::string_view s) noexcept {
  if (s.empty() || (s.size() & 1u) != 0) return false;
  for (char c : s) {
    if (!is_lower_hex_char(c)) return false;
  }
  return true;
}
inline bool is_lower_hex_range(std::string_view s, size_t min_len, size_t max_len) noexcept {
  if (s.size() < min_len || s.size() > max_len) return false;
  for (char c : s) {
    if (!is_lower_hex_char(c)) return false;
  }
  return true;
}
inline bool is_lower_hex64(std::string_view s) noexcept {
  return is_lower_hex_range(s, 64, 64);
}
inline bool is_uuid_tmp_name(std::string_view name) noexcept {
  if (name.size() != 40 || name.substr(36) != ".tmp") return false;
  for (size_t i = 0; i < 36; ++i) {
    const char c = name[i];
    if (c != '-' && !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
  }
  return true;
}
inline bool is_windows_device_stem(std::string_view component) noexcept {
  const auto dot = component.find('.');
  auto stem = component.substr(0, dot);
  while (!stem.empty() && (stem.back() == ' ' || stem.back() == '.')) stem.remove_suffix(1);
  if (stem.size() != 3 && stem.size() != 4) return false;
  char buf[4]{};
  for (size_t i = 0; i < stem.size(); ++i) {
    const char c = stem[i];
    buf[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
  }
  const std::string_view folded(buf, stem.size());
  if (folded.size() == 3) return folded == "con" || folded == "prn" || folded == "aux" || folded == "nul";
  return (folded.starts_with("com") || folded.starts_with("lpt")) && folded[3] >= '1' && folded[3] <= '9';
}

class JsonReader {
 public:
  explicit JsonReader(std::istream& input);
  Json value();
  void white();
  void expect(char value);
  int peek();
  int get();
  std::string_view take_plain_run();
  bool ended();
  // Bytes consumed from the underlying stream. The capture decoder reports
  // this while it drains multi-hundred-megabyte native trace files.
  uint64_t consumed() const { return consumed_; }
 private:
  static constexpr size_t buffer_size_ = 65536;
  bool fill();
  std::istream& input_;
  std::unique_ptr<char[]> buffer_;
  size_t position_ = 0;
  size_t available_ = 0;
  uint64_t consumed_ = 0;
  bool eof_ = false;
  size_t depth_ = 0;
  std::string string();
};

class MemoryJsonReader {
 public:
  explicit MemoryJsonReader(std::string_view input) noexcept : input_(input) {}
  Json value();
  void white() noexcept;
  void expect(char value);
  int peek() const noexcept;
  int get() noexcept;
  std::string_view take_plain_run() noexcept;
  bool ended() noexcept;
  uint64_t consumed() const noexcept { return position_; }
 private:
  std::string_view input_;
  size_t position_ = 0;
  size_t depth_ = 0;
};
Json parse(std::string_view data);
std::string dump(const Json& value, int indent = -1);
Json load_json(const fs::path& file, uint64_t maximum = UINT64_MAX);
void lines(const fs::path& file, const Sink& visit);

class Process {
 public:
  Process();
  ~Process();
  Process(const Process&) = delete;
  Process& operator=(const Process&) = delete;
  void start(const fs::path& executable, const std::vector<std::string>& arguments,
             const fs::path& directory, const fs::path& stdout_file, const fs::path& stderr_file);
  std::optional<Json> poll();
  void close();
  void kill();
  uint64_t id() const;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Local loopback forwarding bridge for authenticated HTTP/SOCKS5 proxies
// (user:pass@host:port) so Chromium receives an unauthenticated loopback URL
// and plaintext credentials are never persisted to launch.json or options logs.
std::string redact_proxy_credentials(std::string_view spec);
class LocalAuthProxy {
 public:
  LocalAuthProxy();
  ~LocalAuthProxy();
  LocalAuthProxy(const LocalAuthProxy&) = delete;
  LocalAuthProxy& operator=(const LocalAuthProxy&) = delete;
  bool start_if_needed(std::string_view proxy_spec);
  std::string local_proxy_url() const;
  void stop();
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};
struct PointerTrajectoryPoint { int x = 0; int y = 0; uint64_t delay_ms = 0; };
// Generates a cubic Bezier + Fitts's law S-curve pointer trajectory with
// micro-overshoot and physiological jitter for anti-bot behavioral realism.
std::vector<PointerTrajectoryPoint> generate_human_pointer_trajectory(int start_x, int start_y, int end_x, int end_y, uint64_t seed = 0);
// Windows-only OS-level window/pointer control used by pointerInjection.
// It never touches CDP or page script: it activates the real browser window,
// captures the pixels the user sees, and delivers mouse input through SendInput.
Json pointer_control(uint64_t process_id, std::string_view action, int x, int y, const fs::path& output,
                     bool human_trajectory = true, uint64_t hold_ms = 0);
// Zero-CDP declarative Win32 input step (typeText / keyPress / scroll / navigate / moveClick / pressHold / screenshot / reload).
Json input_action(uint64_t process_id, const Json& step, const fs::path& screenshot_output = {});
fs::path executable_path();
std::vector<std::string> platform_arguments(int argc, char** argv);
std::string platform_name();
// Windows commit/disk introspection used by native trace buffer preflight and
// the external sort disk guard. Non-Windows builds report supported=false.
Json platform_memory_status();
// Pure ring-fitting policy. Given the ring size in KiB and the measured
// headroom in bytes, return the largest ring that still fits native_trace_ring_margin times
// its own size. Kept free of platform calls so the downgrade policy can be
// tested with injected readings instead of the live machine.
Json fit_native_trace_buffer_kb(uint64_t requested_kb, uint64_t avail_phys, uint64_t avail_page_file, bool measured);
Json platform_disk_free(const fs::path& directory);void prepare_permissions(const fs::path& executable);void grant_lpac_readonly(const fs::path& file);

class ChunkSpool;
class Store {
 public:
  Store(const fs::path& output, const Json& options, Sink observer = {});
  ~Store();
  fs::path filename(std::string_view relative) const;
  bool append(std::string_view relative, const Json& value);
  bool event(std::string_view category, std::string_view kind, const Json& payload, Json context = Json::object());
  Json blob(std::string_view bytes, std::string_view representation);
  Json blob_file(const fs::path& file, std::string_view representation);
  void json(std::string_view relative, const Json& value);
  void gap(std::string_view reason, Json details = Json::object(), bool critical = true);
  // Non-loss observation channel. Notices never raise totalGapCount or
  // criticalGapCount and never downgrade integrityConclusion. They record
  // facts that look like a gap but carry no missing-evidence claim, such as
  // tracing-service lifetime counters and producer backpressure retries.
  void notice(std::string_view reason, Json details = Json::object());
  Json progress(std::string_view phase) const;
  Json finalize(Json record);
  bool budget_limited() const;
  bool gap_reported(std::string_view reason) const { return gap_reasons_.contains(std::string(reason)); }
  // Re-point the options snapshot used by gap_diagnostic after a later
  // decision (for example a pre-launch memory re-measurement) changed them.
  void refresh_diagnostic_options(const Json& options) { diagnostic_options_ = options; }
  void flush();
  fs::path root;
  std::string capture_id;
  uint64_t bytes = 0, sequence = 0, critical_gaps = 0, omitted_gaps = 0, notice_records_ = 0;
  Json counts = Json::object(), gaps = Json::array(), notices = Json::array();
  bool accepting = true;
 private:
  uint64_t maximum_bytes_, maximum_events_, maximum_detail_events_;
  uint64_t gap_records_ = 0, diagnostic_bytes_ = 0, primary_events_ = 0, detail_events_ = 0, notice_bytes_ = 0;
  uint64_t gap_fold_threshold_ = 2000, folded_gap_total_ = 0;
  bool detail_budget_reported_ = false;
  Json diagnostic_options_;
  std::set<std::string> categories_, blobs_, gap_reasons_;
  std::vector<std::string> gap_reason_order_;
  std::map<std::string, uint64_t> reason_gap_counts_, folded_gap_counts_;
  struct Journal;
  std::unique_ptr<ChunkSpool> stream_;
  std::unique_ptr<Journal> journal_;
  Sink observer_;
  bool reserve(uint64_t length);
};

Json validate_options(Json input, const fs::path& assets, bool verify_browser = true);
Json verify_backend(const fs::path& executable);
Json normalize_filter(const Json& options);
Json native_kinds();
Json capabilities(const Json& options);
Json presets(const fs::path& assets);
Json render_prompt(const fs::path& assets, const Json& command);
Json launch_config(const Json& options, Store& store);
uint64_t native_trace_buffer_kb(uint64_t max_bytes);
Json capture_budget_plan(const Json& options);
uint64_t detail_decode_budget_bytes(const Json& options);

class Trace {
 public:
  explicit Trace(const fs::path& file, std::string array_key = "traceEvents", uint64_t detail_budget_bytes = 0,
                 uint64_t decode_timeout_ms = 0,
                 std::function<void(uint64_t events, uint64_t consumed_bytes, uint64_t elapsed_ms)> progress = {},
                 uint64_t max_detail_events = 0,
                 const std::atomic_bool* stop = nullptr);
  ~Trace();
  Trace(const Trace&) = delete;
  Trace& operator=(const Trace&) = delete;
  void each(std::string_view group, const Sink& visit) const;
  Json properties = Json::object();
  Json sort_statistics = Json::object();
  Json detail_expansion = Json::object();
  bool has_array = false;
  uint64_t event_count = 0;
 private:
  fs::path directory_;
};
Json diagnostics(const Json& properties);
void record_global_counters(Store& store, const Json& stats, const Json& options = Json::object());
Json import_browser_stdio(Store& store, uint64_t native_trace_bytes = 0, bool native_flush_verified = false);
Json discover_vmp(const fs::path& trace, const fs::path& output, const Json& options = Json::object());
void import_causality(Trace& trace, Store& store, const Json& options);
void derive_runtime_causality(Store& store, const Json& options);
void import_trace(Trace& trace, Store& store, const Json& options, const Json* native_diagnostics = nullptr);
void import_browser(Trace& trace, Store& store, const Json& options, const Json* native_diagnostics = nullptr);
void import_detail(Trace& trace, Store& store, const Json& options);
bool env_selected(const Json& options);
Json normalize_env_filter(const Json& options);
void import_environment(Trace& trace, Store& store, const Json& options);
Json validate_closure_record(const Json& record, const Json& options);
void correlate(Store& store);
Json inspect_capture(const fs::path& directory);
Json export_case(const fs::path& directory, const fs::path& output);
Json capture(Json options, const fs::path& assets, std::atomic_bool& stop, Sink progress = {}, Sink events = {}, RecordingControl* control = nullptr);
void capture_cdp(const Json& options, Store& store, Process& process, std::atomic_bool& stop, const Sink& progress, Json& result, RecordingControl* control = nullptr);
Json cdp_worker_request_handoff(const Json& worker, const Json& response, const Json& request, uint64_t window, bool controlled);
bool cdp_owned_source_pause(const Json& event, const Json& session);
Json tcp_send(const fs::path& directory, const Json& options, const Sink& progress = {}, const std::atomic_bool* stop = nullptr);
int tcp_receive(const Json& options, std::atomic_bool& stop, const Sink& progress = {});
int worker(const fs::path& assets);
}
