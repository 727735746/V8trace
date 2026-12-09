#include "v8trace/core.h"
#include "v8trace/trace_conversion.h"
#include "v8trace/edition.h"
#include "v8trace/state.h"
#include "v8trace/vmp_probe.h"
#include "v8trace/scenario_contract.h"
#include <algorithm>
#include <cstdlib>
#include <mutex>
#include <regex>

namespace v8trace {
namespace {
const std::vector<std::string> booleans{"httpRootTrace", "domTrace", "cryptoTrace", "headless", "disableExtensions", "hooks", "cpuProfile", "nativeTimeline", "opcode", "jsCallDetail", "jsCallValues", "nativeDetail", "wasm", "objectSnapshots", "correlations", "http", "redirectBodies", "scripts", "contextEvents", "consoleEvents", "exceptionEvents", "rawCdp", "netLog", "recordingControl", "startPaused", "envAbsentProbe", "envInterfaceProbe", "envHostMutation", "envInventory", "pointerInjection", "pointerInterstitialReload", "gpuInProcess", "gpuSoftwareComposite", "opcodeTraceCategory"};
const std::vector<std::pair<std::string, std::string>> browser_options{{"hooks", "env"}, {"http", "http"}, {"scripts", "script"}, {"consoleEvents", "console"}, {"exceptionEvents", "exception"}};
bool enabled(const Json& value, std::string_view key) { return field(value, key, false) == true; }
bool hash_string(const Json& value) { return value.is_string() && is_lower_hex64(value.get_ref<const std::string&>()); }
void require(bool value, std::string_view error) { if (!value) throw std::runtime_error(std::string(error)); }
void supported(const Json& descriptor, std::string_view name, const std::string& channel) { auto features = field(descriptor, name, Json::array()); require(features.is_array() && std::find(features.begin(), features.end(), Json(channel)) != features.end(), "Browser descriptor does not advertise selected channel: " + channel); }
std::vector<std::string> details(const Json& o) { std::vector<std::string> out; for (auto [key, channel] : std::vector<std::pair<std::string, std::string>>{{"jsCallDetail", "jscall"}, {"nativeDetail", "native"}, {"wasm", "wasm"}}) if (enabled(o, key)) out.push_back(channel); return out; }
}
uint64_t native_trace_buffer_kb(uint64_t max_bytes) {
  // Chrome serializes the in-memory trace to JSON on export and that wrapper
  // expands the payload (about 1.27x on the 151 build). Keep the in-memory
  // buffer at two thirds of the byte budget so record-until-full output stays
  // inside maxBytes instead of aborting after the browser already wrote an
  // over-budget raw file. Automatic sizing stops at 256 MiB because the ring
  // also charges process commit and the JSON exporter runs at about 6 MB/s on
  // one thread: 128 MiB exported 336 MB in 56 s on the nopecha challenge page,
  // 256 MiB needed 90 s, and the flush window is 240 s.
  const uint64_t usable = max_bytes - max_bytes / 3;
  return std::clamp<uint64_t>(usable / 1024, 4096, max_auto_native_trace_buffer_kb);
}
Json fit_native_trace_buffer_kb(uint64_t requested_kb, uint64_t avail_phys, uint64_t avail_page_file, bool measured) {
  // 4x: the ring lives in shared memory, perfetto keeps export
  // copies beside it, and Chrome's own startup allocations land on top of that.
  constexpr uint64_t kBytesPerKb = 1024ULL;
  // Single source of truth: see native_trace_ring_margin in core.h.
  constexpr uint64_t kRingMargin = native_trace_ring_margin;
  constexpr uint64_t kMinimumKb = 65536ULL;
  const uint64_t headroom = avail_page_file < avail_phys ? avail_page_file : avail_phys;
  uint64_t effective_kb = requested_kb;
  uint64_t steps = 0;
  if (measured && requested_kb > 0) {
    while (effective_kb > kMinimumKb && effective_kb * kBytesPerKb * kRingMargin > headroom) { effective_kb /= 2; ++steps; }
  }
  const char* reason = !measured ? "memory-status-unavailable"
      : (effective_kb < requested_kb ? "insufficient-commit-headroom" : "commit-headroom-sufficient");
  return {{"effectiveKb", effective_kb}, {"downgradeSteps", steps},
          {"requiredCommitBytes", effective_kb * kBytesPerKb * kRingMargin},
          {"availPageFile", avail_page_file}, {"availPhys", avail_phys},
          {"headroomBytes", headroom}, {"reason", reason},
          {"ringMargin", kRingMargin}, {"minimumKb", kMinimumKb}, {"measured", measured}};
}
uint64_t detail_decode_budget_bytes(const Json& o) {
  if (o.contains("detailDecodeBudgetBytes")) return o.at("detailDecodeBudgetBytes").get<uint64_t>();
  const uint64_t max_bytes = o.value("maxBytes", 268435456ULL);
  // Compact calls expand to roughly twice their stored size. The budget is a
  // runaway guard, not a normal cap: four times maxBytes with a 1 GiB floor
  // keeps every decoded call row for ordinary captures while bounding a
  // pathological stream that would otherwise fill the disk.
  // 2 GiB ceiling instead of 4 GiB: the expanded detail stream is the phase the
  // decoder sorts a second time, and 4 GiB no longer fit one capture cell here.
  const uint64_t scaled = max_bytes > 1073741824ULL ? 2147483648ULL : max_bytes * 4;
  return std::max<uint64_t>(scaled, 1073741824ULL);
}Json capture_budget_plan(const Json& o) {
  const uint64_t max_bytes = o.value("maxBytes", 268435456ULL);
  const uint64_t buffer_kb = o.value("nativeTraceBufferKb", native_trace_buffer_kb(max_bytes));
  const uint64_t buffer_bytes = buffer_kb * 1024;
  const uint64_t raw = buffer_bytes + buffer_bytes * 27 / 100;  // Chrome JSON export expansion observed at about 1.27x
  uint64_t decoded = raw * 5 / 100;                             // catalog, events, script index, receipts
  if (o.value("opcode", false)) decoded += raw * 57 / 100;      // 778 MB opcode.jsonl against 1.37 GB trace.json
  if (o.value("jsCallDetail", false)) decoded += raw * 40 / 100;
  if (o.value("nativeDetail", false)) decoded += raw * 30 / 100;
  if (o.value("correlations", false)) decoded += raw * 10 / 100;
  const uint64_t estimate = raw + decoded;
  auto round_up = [](uint64_t value, uint64_t unit) { return (value + unit - 1) / unit * unit; };
  uint64_t recommended = round_up(estimate + estimate / 4, 268435456ULL);      // 25% headroom, 256 MiB steps
  if (recommended < max_bytes) recommended = max_bytes;
  const bool advanced = o.value("opcode", false) || o.value("jsCallDetail", false) || o.value("nativeDetail", false);
  const uint64_t recommended_buffer = advanced ? std::min<uint64_t>(buffer_kb * 2, allocatable_native_trace_buffer_kb) : buffer_kb;
  Json reasons = Json::array();
  if (estimate > max_bytes) reasons.push_back("estimated decode output exceeds maxBytes at the current native trace buffer");
  if (advanced && o.value("durationSeconds", 30ULL) > 30) reasons.push_back("advanced channels with a window longer than 30 s raise the discarded-chunk risk inside the browser ring buffer");
  if (advanced && buffer_kb >= max_native_trace_buffer_kb) reasons.push_back("native trace buffer already reached the measured 1 GiB ceiling; the perfetto shared-memory allocator refuses larger buffers, so shrink the window or the category set instead");
  return {{"protocol", "v8trace/budget-plan/1"}, {"maxBytes", max_bytes}, {"nativeTraceBufferKb", buffer_kb},
    {"rawTraceEstimateBytes", raw}, {"decodedStreamEstimateBytes", decoded}, {"estimatedTotalBytes", estimate},
    {"projectedExceedsBudget", estimate > max_bytes}, {"shortfallBytes", estimate > max_bytes ? estimate - max_bytes : 0},
    {"recommendedMaxBytes", recommended}, {"recommendedNativeTraceBufferKb", recommended_buffer},
    {"estimateBasis", "native trace buffer x JSON export expansion 1.27; opcode 0.57 of raw; jsCallDetail 0.40; nativeDetail 0.30; correlations 0.10; catalog 0.05"},
    {"reasons", reasons}, {"automaticallyApplied", false}};
}
Json presets(const fs::path& assets) {
  auto catalog = scenario_catalog(assets).at("presets");
  for (auto& preset : catalog) {
    auto blocked = edition_blocked_options(preset.at("options"));
    preset["available"] = blocked.empty(); preset["restrictedOptions"] = blocked;
    bool advanced = false;
    for (const auto& key : professional_capture_options()) if (field(preset.at("options"), text(key), false) == true) advanced = true;
    preset["requiredEdition"] = advanced ? "professional" : "community";
  }
  return catalog;
}
Json native_kinds() { Json out = Json::array(); const char* ids[]{"builtin-js", "builtin-cpp", "runtime", "api-operation", "api-getter", "api-setter", "api-interceptor"}; const char* labels[]{"JS 可见 builtin", "C++ builtin", "V8 Runtime", "API 方法 / 构造", "API 属性读取", "API 属性写入", "API 拦截器 / 枚举"}; for (size_t i = 0; i < 7; ++i) out.push_back({{"id", ids[i]}, {"label", labels[i]}}); return out; }
Json normalize_filter(const Json& options) {
  const std::vector<std::pair<std::string, std::string>> fields{{"detailScriptInclude", "S+"}, {"detailScriptExclude", "S-"}, {"jsFunctionInclude", "J+"}, {"jsFunctionExclude", "J-"}, {"nativeNameInclude", "N+"}, {"nativeNameExclude", "N-"}, {"jsValueScriptInclude", "D+"}, {"jsValueScriptExclude", "D-"}, {"jsValueFunctionInclude", "F+"}, {"jsValueFunctionExclude", "F-"}};
  Json rules = Json::object(); size_t count = 0; std::string rule_token; bool value_rules = false;
  constexpr char hex[] = "0123456789abcdef";
  for (auto& [name, key] : fields) {
    auto input = field(options, name, ""); require(input.is_string() && text(input).find('\0') == std::string::npos, name + " must be text without NUL"); rules[name] = Json::array();
    for (auto pattern : split(text(input), '\n')) { pattern = trim(pattern); if (pattern.empty()) continue; auto data = utf16le(pattern); require(data.size() <= 4096 && ++count <= 128, "Detail filter exceeds 128 rules or 2048 UTF-16 units"); rules[name].push_back(pattern); value_rules = value_rules || name.starts_with("jsValue"); rule_token += key + '='; for (auto b : data) { rule_token += hex[uint8_t(b) >> 4]; rule_token += hex[uint8_t(b) & 15]; } rule_token += ';'; }
  }
  auto kind_value = field(options, "nativeKinds", "all"); require(kind_value.is_string(), "nativeKinds must be text"); auto kind_text = text(kind_value); auto kinds = split(kind_text, ','); unsigned mask = 0; std::set<std::string> unique;
  auto catalog = native_kinds();
  for (auto& kind : kinds) { kind = trim(kind); require(!kind.empty() && unique.insert(kind).second, "Invalid nativeKinds"); if (kind == "all") { require(kinds.size() == 1, "all must be the only nativeKind"); mask = 127; } else { bool found = false; for (size_t i = 0; i < catalog.size(); ++i) if (str(catalog[i], "id") == kind) { mask |= 1u << i; found = true; } require(found, "Unknown Native kind"); } }
  auto exclude = field(options, "detailExcludeInternal", false); require(exclude.is_boolean(), "detailExcludeInternal must be boolean"); auto unknown = str(options, "detailUnknownSource", rules["detailScriptInclude"].empty() ? "include" : "exclude"); require(unknown == "include" || unknown == "exclude", "Invalid detailUnknownSource");
  const bool active = count || kind_text != "all" || exclude == true || unknown != "include";
  require(!active || enabled(options, "jsCallDetail") || enabled(options, "nativeDetail"), "Detail filtering requires JSCall or Native detail");
  require(!value_rules || (enabled(options, "jsCallDetail") && field(options, "jsCallValues", true) == true), "JSCall value filters require JSCall values");
  std::string token = std::string(value_rules ? "2;K=" : "1;K=") + std::to_string(mask) + ";U=" + (unknown == "include" ? "1" : "0") + ";X=" + (exclude == true ? "1" : "0") + ";" + rule_token;
  require(token.size() <= 16384, "Encoded filter exceeds 16 KiB");
  return {{"protocol", value_rules ? "v8trace/detail-filter/2" : "v8trace/detail-filter/1"}, {"active", active}, {"valueRules", value_rules}, {"token", active ? token : ""}, {"rules", rules}, {"nativeKinds", kinds}, {"excludeInternal", exclude}, {"unknownSource", unknown}, {"matching", "exact-or-star-question-glob; basename when script pattern has no slash"}, {"filteringStage", "native-before-parameter-serialization"}, {"selectedCallsRetainFullValues", field(options, "jsCallValues", true) == true && !value_rules}, {"selectedValueCallsRetainFullValues", true}};
}
Json verify_backend(const fs::path& executable) {
  auto binary = fs::canonical(executable);
  fs::path root = binary.parent_path(), descriptor_file = root / "v8trace-opcode.json";
  if (!fs::exists(descriptor_file) && binary.parent_path().filename() == "MacOS") {
    root = binary.parent_path().parent_path();
    descriptor_file = root / "Resources" / "v8trace-opcode.json";
  }
  const auto descriptor_bytes = read_file(descriptor_file, 65536);
  const uint64_t desc_size = descriptor_bytes.size();
  const int64_t desc_mtime = int64_t(fs::last_write_time(descriptor_file).time_since_epoch().count());
  auto descriptor = parse(descriptor_bytes);
  require(field(descriptor, "schemaVersion") == 1 && str(descriptor, "protocol") == "v8trace/opcode/1" && str(descriptor, "category") == "disabled-by-default-v8.opcode" && str(descriptor, "backend") == "chromium-opcode", "Unsupported Chromium descriptor");
  auto hashes = field(descriptor, "binaryHashes");
  require(hashes.is_object() && !hashes.empty(), "Missing Chromium binary hashes");
  struct BinaryStamp { fs::path file; std::string key, file_key, expected_hash; uint64_t size; int64_t mtime; };
  std::vector<BinaryStamp> stamps;
  stamps.reserve(hashes.size());
  bool executable_verified = false, engine_verified = false;
  for (auto it = hashes.begin(); it != hashes.end(); ++it) {
    auto relative = path(it.key());
    require(!relative.is_absolute() && it.key().find('\\') == std::string::npos && hash_string(it.value()), "Invalid browser binary identity");
    auto file = fs::canonical(root / relative);
    require(inside(root, file), "Browser binary hash path leaves package");
    stamps.push_back({file, it.key(), utf8(file), text(it.value()), fs::file_size(file), int64_t(fs::last_write_time(file).time_since_epoch().count())});
    if (file == binary) executable_verified = true;
    if (relative.filename() == "chrome.dll" || relative.filename() == "Chromium Framework" || relative.filename() == "Google Chrome Framework") engine_verified = true;
  }
  require(executable_verified && engine_verified, "Descriptor must identify executable and Chrome engine library");
  validate_browser_edition(descriptor);
  struct CachedFileHash { uint64_t size; int64_t mtime; std::string sha256; };
  struct CachedDescriptor { uint64_t desc_size; int64_t desc_mtime; std::string desc_bytes; std::vector<std::tuple<std::string, uint64_t, int64_t>> files; Json descriptor; };
  static std::mutex cache_mutex;
  static std::map<std::string, CachedFileHash> file_cache;
  static std::map<std::string, CachedDescriptor> descriptor_cache;
  const auto binary_key = utf8(binary);
  std::vector<std::tuple<std::string, uint64_t, int64_t>> signature;
  signature.reserve(stamps.size());
  for (const auto& s : stamps) signature.emplace_back(s.file_key, s.size, s.mtime);
  {
    std::lock_guard<std::mutex> lock(cache_mutex);
    auto found = descriptor_cache.find(binary_key);
    if (found != descriptor_cache.end() && found->second.desc_size == desc_size && found->second.desc_mtime == desc_mtime && found->second.desc_bytes == descriptor_bytes && found->second.files == signature) {
      return found->second.descriptor;
    }
  }
  for (const auto& s : stamps) {
    std::string actual_hash;
    {
      std::lock_guard<std::mutex> lock(cache_mutex);
      auto cached = file_cache.find(s.file_key);
      if (cached != file_cache.end() && cached->second.size == s.size && cached->second.mtime == s.mtime) actual_hash = cached->second.sha256;
    }
    if (actual_hash.empty()) {
      actual_hash = file_sha256(s.file);
      std::lock_guard<std::mutex> lock(cache_mutex);
      if (file_cache.size() >= 64) file_cache.clear();
      file_cache[s.file_key] = {s.size, s.mtime, actual_hash};
    }
    require(actual_hash == s.expected_hash, "Browser binary SHA256 mismatch: " + s.key);
  }
  {
    std::lock_guard<std::mutex> lock(cache_mutex);
    if (descriptor_cache.size() >= 16) descriptor_cache.clear();
    descriptor_cache[binary_key] = {desc_size, desc_mtime, descriptor_bytes, std::move(signature), descriptor};
  }
  return descriptor;
}
Json validate_options(Json input, const fs::path& assets, bool verify_browser) {
  require(input.is_object(), "Options must be an object");
  bool requires_scope = false;
  if (input.contains("preset")) { auto id = str(input, "preset"); bool found = false; for (auto& preset : presets(assets)) if (str(preset, "id") == id) { Json merged = preset.at("options"); merged.update(input); input = merged; requires_scope = field(preset, "requiresScriptScope", false) == true; input["scenario"] = {{"id", id}, {"label", preset.at("label")}, {"stage", field(preset, "stage", "")}, {"requiresScriptScope", requires_scope}}; found = true; break; } require(found, "Unknown capture preset"); }
  validate_edition_options(input);
  auto interpret_only=field(input,"interpretOnly",false);require(interpret_only.is_boolean(),"interpretOnly must be boolean");
  const bool explicit_gpu_in_process = input.contains("gpuInProcess");
  const bool explicit_gpu_software = input.contains("gpuSoftwareComposite");
  Json o{{"transport", "native"}, {"durationSeconds", 30}, {"headless", false}, {"hooks", false}, {"cpuProfile", false}, {"nativeTimeline", false}, {"opcode", false}, {"jsCallDetail", false}, {"nativeDetail", false}, {"wasm", false}, {"objectSnapshots", false}, {"correlations", false}, {"objectDepth", 2}, {"objectNodes", 64}, {"objectProperties", 256}, {"http", false}, {"redirectBodies", false}, {"scripts", false}, {"contextEvents", false}, {"consoleEvents", false}, {"exceptionEvents", false}, {"rawCdp", false}, {"netLog", false}, {"maxBytes", 268435456ULL}, {"maxEvents", 100000}, {"maxBodyBytes", 16777216}, {"commandTimeout", 15000}, {"traceFlushTimeout", 240000}, {"drainGraceMs", 1500}, {"pointerInjection", false}, {"gpuInProcess", false}, {"gpuSoftwareComposite", false}, {"opcodeTraceCategory", true}};
  o["httpRootTrace"] = false;
  o["domTrace"] = false;o["cryptoTrace"] = false;
  o.update(input); o["interpretOnly"]=interpret_only; if (!o.contains("maxDetailEvents")) o["maxDetailEvents"] = o.at("maxEvents"); const bool native = str(o, "transport") == "native";
  if (enabled(o, "pointerInjection") || (enabled(o, "headless") && enabled(o, "httpRootTrace"))) {
    if (!explicit_gpu_in_process) o["gpuInProcess"] = true;
    if (!explicit_gpu_software) o["gpuSoftwareComposite"] = true;
  }
  require(field(o,"httpRootTrace").is_boolean(), "httpRootTrace must be boolean");
  require(!enabled(o,"httpRootTrace") || (native && enabled(o,"http")), "HTTP root instrumentation requires native transport and HTTP capture");
  for(auto key : {"domTrace","cryptoTrace"}) {
    require(field(o,key).is_boolean(),"DOM/crypto trace switches must be boolean");
    require(!enabled(o,key) || enabled(o,"httpRootTrace"),"Native DOM/crypto checkpoints require HTTP-root causality capture");
  }
  if (!o.contains("disableExtensions")) o["disableExtensions"] = false;
  for (auto key : {"chunkSpool", "streamTCP"}) { if (!o.contains(key)) o[key] = false; require(o[key].is_boolean(), "Stream switch must be boolean"); }
  if (o.at("streamTCP") == true) o["chunkSpool"] = true;
  for (auto [key, value] : std::vector<std::pair<std::string, uint64_t>>{{"streamPort", 17880}, {"streamSpoolMaxBytes", 1099511627776ULL}, {"streamDrainTimeout", 5000}}) if (!o.contains(key)) o[key] = value;
  require(safe_uint(o["streamPort"], true) && o["streamPort"] <= 65535, "Stream port must be 1 through 65535");
  require(safe_uint(o["streamSpoolMaxBytes"], true) && o["streamSpoolMaxBytes"] >= 1048576, "Stream spool budget must be at least 1 MiB");
  require(safe_uint(o["streamDrainTimeout"]) && o["streamDrainTimeout"] <= 120000, "Stream drain timeout must be at most 120 seconds");
  for (auto key : {"streamHost", "streamTokenFile", "streamSpoolPath"}) if (o.contains(key)) require(o[key].is_string() && text(o[key]).find('\0') == std::string::npos, "Invalid stream text option");
  if (!o.contains("recordingControl")) o["recordingControl"] = false;
  if (!o.contains("startPaused")) o["startPaused"] = false;
  if (!o.contains("jsCallValues")) o["jsCallValues"] = true;
  if (!o.contains("pointerClickX")) o["pointerClickX"] = 0.5;
  if (!o.contains("pointerClickY")) o["pointerClickY"] = 0.5;
  if (!o.contains("pointerClickDelayMs")) o["pointerClickDelayMs"] = 4000;
  if (!o.contains("pointerScreenshotIntervalMs")) o["pointerScreenshotIntervalMs"] = 3000;
if (!o.contains("pointerClickAttempts")) o["pointerClickAttempts"] = 1;
if (!o.contains("pointerClickIntervalMs")) o["pointerClickIntervalMs"] = 6000;
  require(o["pointerClickX"].is_number() && o["pointerClickX"].get<double>() >= 0.0 && o["pointerClickX"].get<double>() <= 1.0, "pointerClickX must be 0 through 1");
  require(o["pointerClickY"].is_number() && o["pointerClickY"].get<double>() >= 0.0 && o["pointerClickY"].get<double>() <= 1.0, "pointerClickY must be 0 through 1");
  require(safe_uint(o["pointerClickDelayMs"]) && o["pointerClickDelayMs"].get<uint64_t>() <= 600000, "pointerClickDelayMs must be 0 through 600000");
  require(safe_uint(o["pointerScreenshotIntervalMs"]) && o["pointerScreenshotIntervalMs"].get<uint64_t>() <= 60000, "pointerScreenshotIntervalMs must be 0 through 60000");
require(safe_uint(o["pointerClickAttempts"]) && o["pointerClickAttempts"].get<uint64_t>() >= 1 && o["pointerClickAttempts"].get<uint64_t>() <= 10, "pointerClickAttempts must be 1 through 10");
require(safe_uint(o["pointerClickIntervalMs"]) && o["pointerClickIntervalMs"].get<uint64_t>() >= 1000 && o["pointerClickIntervalMs"].get<uint64_t>() <= 600000, "pointerClickIntervalMs must be 1000 through 600000");
  if (!o.contains("pointerInterstitialReload")) o["pointerInterstitialReload"] = false;
  if (!o.contains("pointerReleaseGraceSeconds")) o["pointerReleaseGraceSeconds"] = 60;
  require(safe_uint(o["pointerReleaseGraceSeconds"]) && o["pointerReleaseGraceSeconds"].get<uint64_t>() <= 120, "pointerReleaseGraceSeconds must be 0 through 120");
  if (!o.contains("pointerClickAuto")) o["pointerClickAuto"] = "";
  require(o["pointerClickAuto"].is_string(), "pointerClickAuto must be a string");
  if (enabled(o, "pointerInjection") && !o["pointerClickAuto"].get<std::string>().empty())
    require(o["pointerClickAuto"].get<std::string>() == "turnstile-checkbox", "pointerClickAuto supports only turnstile-checkbox");
  if (o.contains("pointerClickClientX") || o.contains("pointerClickClientY")) {
    require(o.contains("pointerClickClientX") && o.contains("pointerClickClientY"), "pointerClickClientX and pointerClickClientY must be provided together");
    require(safe_uint(o["pointerClickClientX"]) && o["pointerClickClientX"].get<uint64_t>() <= 16384, "pointerClickClientX must be 0 through 16384");
    require(safe_uint(o["pointerClickClientY"]) && o["pointerClickClientY"].get<uint64_t>() <= 16384, "pointerClickClientY must be 0 through 16384");
  }
  if (enabled(o, "pointerInjection")) {
    require(native, "pointerInjection requires native transport");
    if (o.value("headless", false)) { o["pointerHeadlessOverride"] = true; o["headless"] = false; }
    const uint64_t pointer_delay = o["pointerClickDelayMs"].get<uint64_t>();
    const uint64_t pointer_attempts = o["pointerClickAttempts"].get<uint64_t>();
    const uint64_t pointer_interval = o["pointerClickIntervalMs"].get<uint64_t>();
    const uint64_t pointer_last_due = pointer_delay + (pointer_attempts - 1) * pointer_interval;
    require(pointer_last_due < o.at("durationSeconds").get<uint64_t>() * 1000, "pointer-click-schedule-exceeds-duration");
  }
  for (auto key : {"envAbsentProbe", "envInterfaceProbe", "envHostMutation", "envInventory", "closureBindings"}) if (!o.contains(key)) o[key] = false;
  require(o["closureBindings"].is_boolean(), "closureBindings must be boolean");
  for (auto [key, channel] : state_channels()) { if (!o.contains(key)) o[key] = false; require(o[key].is_boolean(), "State channel must be boolean: " + key); }
  for (auto [key, value] : std::vector<std::pair<std::string, unsigned>>{{"vmpDepth",2},{"vmpNodes",256},{"vmpProperties",4096},{"vmpTypedArrayBytes",16777216},{"vmpMaxActive",4096}}) if (!o.contains(key)) o[key] = value;
  for (auto [key, maximum] : std::vector<std::pair<std::string, unsigned>>{{"vmpDepth",8},{"vmpNodes",4096},{"vmpProperties",65536},{"vmpTypedArrayBytes",67108864},{"vmpMaxActive",65536}}) require(safe_uint(o.at(key), true) && o[key] <= maximum, "Invalid explicit VM observation budget: " + key);
  if (enabled(o, "vmpProbe")) { require(enabled(o, "scripts"), "Confirmed VM probes require full script source capture"); o["vmpProbeConfig"] = normalize_vmp_probe(o); }
  for (auto [key, value] : std::vector<std::pair<std::string, unsigned>>{{"closureScopes", 32}, {"closureBindingsLimit", 4096}, {"closureDepth", 2}, {"closureNodes", 256}, {"closureProperties", 4096}}) if (!o.contains(key)) o[key] = value;
  for (auto [key, maximum] : std::vector<std::pair<std::string, unsigned>>{{"closureScopes", 128}, {"closureBindingsLimit", 1048576}, {"closureDepth", 8}, {"closureNodes", 4096}, {"closureProperties", 65536}}) require(safe_uint(o.at(key), true) && o[key] <= maximum, "Invalid closure observation budget: " + key);
  require(!enabled(o, "closureBindings") || enabled(o, "jsCallDetail"), "Closure bindings require selected JSCall detail");
  if (!o.contains("envInventoryProperties")) o["envInventoryProperties"] = 65536;
  require(safe_uint(o["envInventoryProperties"], true) && o["envInventoryProperties"] <= 1048576, "envInventoryProperties must be 1 through 1048576");
  if (!o.contains("writeBufferBytes")) o["writeBufferBytes"] = 8388608;
  if (!o.contains("writeBatchBytes")) o["writeBatchBytes"] = 1048576;
  require(safe_uint(o["writeBufferBytes"], true) && o["writeBufferBytes"] >= 4096 && o["writeBufferBytes"] <= 268435456, "writeBufferBytes must be 4 KiB through 256 MiB");
  require(safe_uint(o["writeBatchBytes"], true) && o["writeBatchBytes"] >= 4096 && o["writeBatchBytes"] <= 4194304 && o["writeBatchBytes"] <= o["writeBufferBytes"], "writeBatchBytes must be 4 KiB through 4 MiB and not exceed writeBufferBytes");
  require(native || str(o, "transport") == "cdp", "transport must be native or cdp");
  for (auto& name : booleans) require(o.at(name).is_boolean(), name + " must be boolean");
  require(!enabled(o, "opcode") || enabled(o, "opcodeTraceCategory"), "opcode requires opcodeTraceCategory=true; disabling the Perfetto category suppresses all Opcode records");
  if (o.contains("nativeFlushPeriodMs")) {
    require(safe_uint(o["nativeFlushPeriodMs"]) && (o["nativeFlushPeriodMs"].get<uint64_t>() == 0 || (o["nativeFlushPeriodMs"].get<uint64_t>() >= 50 && o["nativeFlushPeriodMs"].get<uint64_t>() <= 60000)), "nativeFlushPeriodMs must be 0 or 50..60000 milliseconds");
  }
  if (o.contains("nativeSharedMemoryBytes")) {
    require(safe_uint(o["nativeSharedMemoryBytes"]) && (o["nativeSharedMemoryBytes"].get<uint64_t>() == 0 || (o["nativeSharedMemoryBytes"].get<uint64_t>() >= 1048576 && o["nativeSharedMemoryBytes"].get<uint64_t>() <= 67108864)), "nativeSharedMemoryBytes must be 0 or 1048576..67108864 bytes");
  }
  if (o.contains("profileSeed")) {
    require(o["profileSeed"].is_string() && text(o["profileSeed"]).find('\0') == std::string::npos, "profileSeed must be a string without NUL");
  }
  require(!enabled(o, "startPaused") || enabled(o, "recordingControl"), "startPaused requires recordingControl");
  if (!o.contains("nativeWindowSeconds")) o["nativeWindowSeconds"] = 0;
  require(safe_uint(o["nativeWindowSeconds"]), "nativeWindowSeconds must be a non-negative safe integer");
  if (o["nativeWindowSeconds"].get<uint64_t>() > 0) {
    require(enabled(o, "recordingControl"), "nativeWindowSeconds requires recordingControl");
    require(o["nativeWindowSeconds"].get<uint64_t>() >= 1 && o["nativeWindowSeconds"].get<uint64_t>() <= 30, "nativeWindowSeconds must be 1 through 30 seconds");
    require(o["nativeWindowSeconds"].get<uint64_t>() < o.at("durationSeconds").get<uint64_t>(), "nativeWindowSeconds must be shorter than durationSeconds");
  }
  for (auto& name : {"durationSeconds", "maxBytes", "maxEvents", "maxDetailEvents", "maxBodyBytes", "commandTimeout", "traceFlushTimeout"}) require(safe_uint(o.at(name), true), std::string(name) + " must be a positive safe integer");
  // b91: Chrome needed 112 s to write a 654 MB trace; 120 s left 8 s and lost the
  // whole native window. Long captures get a 240 s floor, recorded so the summary
  // shows the bump instead of silently changing the user's value.
  if (o.at("durationSeconds").get<uint64_t>() >= 300 && o.at("traceFlushTimeout").get<uint64_t>() < 240000) {
    o["traceFlushTimeoutClampedFrom"] = o.at("traceFlushTimeout");
    o["traceFlushTimeout"] = 240000;
  }
  // 30 min ceiling: the decode budget has to be able to fire before the harness
  // kills a capture cell, otherwise a runaway stream ends with no summary and no gap.
  if (!o.contains("decodeTimeout")) { const uint64_t flush = o.at("traceFlushTimeout").get<uint64_t>(); o["decodeTimeout"] = std::clamp<uint64_t>(flush * 4, 600000ULL, 1800000ULL); }
  require(safe_uint(o["decodeTimeout"], true) && o["decodeTimeout"].get<uint64_t>() <= 1800000, "decodeTimeout must be a positive safe integer up to 1800000 milliseconds");
  { const auto automatic = native_trace_buffer_kb(o.at("maxBytes").get<uint64_t>());
    if (!o.contains("nativeTraceBufferKb")) { o["nativeTraceBufferKb"] = automatic; o["nativeTraceBufferKbSource"] = "automatic"; }
    else { require(safe_uint(o["nativeTraceBufferKb"], true) && o["nativeTraceBufferKb"].get<uint64_t>() >= 4096 && o["nativeTraceBufferKb"].get<uint64_t>() <= max_native_trace_buffer_kb, "nativeTraceBufferKb must be 4096 through 1048576 KiB; the audited perfetto shared-memory allocator never allocated a buffer above 1 GiB"); o["nativeTraceBufferKbSource"] = "explicit"; } }
  { const std::string record_mode = str(o, "nativeRecordMode", "record-until-full");
    require(record_mode == "record-until-full" || record_mode == "record-continuously" || record_mode == "record-as-much-as-possible", "nativeRecordMode must be record-until-full, record-continuously or record-as-much-as-possible"); o["nativeRecordMode"] = record_mode; }  if (o.contains("detailDecodeBudgetBytes")) require(safe_uint(o["detailDecodeBudgetBytes"], true) && o["detailDecodeBudgetBytes"].get<uint64_t>() >= 1048576 && o["detailDecodeBudgetBytes"].get<uint64_t>() <= 17179869184ULL, "detailDecodeBudgetBytes must be 1 MiB through 16 GiB");
  require(safe_uint(o["drainGraceMs"]) && o["drainGraceMs"].get<uint64_t>() <= 600000, "drainGraceMs must be 0 through 600000 milliseconds");
  require(o["durationSeconds"] <= 86400, "durationSeconds exceeds 86400");
  for (auto [name, maximum] : std::vector<std::pair<std::string, int>>{{"objectDepth", 8}, {"objectNodes", 4096}, {"objectProperties", 65536}}) require(safe_uint(o.at(name), true) && o[name] <= maximum, "Object snapshot budget invalid: " + name);
  static const std::regex url_pattern("https?://[^/\\s?#]+[^\\r\\n]*", std::regex::icase);
  auto url = str(o, "url"); require(std::regex_match(url, url_pattern) && url.find('\0') == std::string::npos, "URL must be HTTP/HTTPS without control characters");
  require(!str(o, "output").empty(), "Capture output required"); o["output"] = utf8(fs::absolute(path(str(o, "output"))).lexically_normal()); require(!fs::exists(path(str(o, "output"))), "Capture output already exists");
  if (enabled(o, "chunkSpool")) {
    auto output = path(str(o, "output")), spool = fs::absolute(path(str(o, "streamSpoolPath", utf8(output) + ".stream"))).lexically_normal();
    require(!inside(output, spool) && !inside(spool, output) && !fs::exists(spool), "Chunk spool must be a new separate directory"); o["streamSpoolPath"] = utf8(spool);
  }
  if (enabled(o, "streamTCP")) { auto host = str(o, "streamHost", "127.0.0.1"); require(!host.empty() && host.find_first_of(" \r\n\t") == host.npos, "Invalid streaming TCP host"); if (host != "127.0.0.1" && host != "::1" && host != "localhost") require(!str(o, "streamTokenFile").empty() && fs::is_regular_file(path(str(o, "streamTokenFile"))), "Remote streaming TCP requires a token file"); }
  if (native) { for (auto name : {"cpuProfile", "contextEvents", "rawCdp"}) require(!enabled(o, name), std::string(name) + " requires CDP; no automatic fallback"); require(str(o, "untilExpression").empty() && str(o, "resultExpression").empty(), "Page expressions require CDP"); }
  else require(!enabled(o, "netLog"), "NetLog requires native capture");
  require(!enabled(o, "redirectBodies") || enabled(o, "http"), "Redirect bodies require HTTP");
  require(!enabled(o, "correlations") || (enabled(o, "jsCallDetail") && enabled(o, "scripts") && enabled(o, "http")), "Correlations require JSCall, script and HTTP");
  auto selected = details(o); require(!enabled(o, "objectSnapshots") || !selected.empty() || state_selected(o) || (native && (enabled(o, "consoleEvents") || enabled(o, "exceptionEvents"))), "Object snapshots require a detailed channel");
  require(!enabled(o, "objectSnapshots") || state_selected(o) || (enabled(o, "jsCallDetail") && enabled(o, "jsCallValues")) || enabled(o, "nativeDetail") || enabled(o, "wasm") || (native && (enabled(o, "consoleEvents") || enabled(o, "exceptionEvents"))), "Object snapshots require at least one value-capture channel");
  o["detailFilter"] = normalize_filter(o);
  if (enabled(o, "closureBindings")) {
    bool concrete = false;
    for (auto field : {"detailScriptInclude", "jsFunctionInclude"}) for (auto& rule : o["detailFilter"]["rules"][field]) { require(text(rule).find_first_not_of("*? \t\r\n") != std::string::npos, "Closure observation scope requires concrete target rules, not global-only wildcards"); concrete = true; }
    require(concrete, "Closure observation requires an explicit script or function include scope");
  }
  o["envFilter"] = normalize_env_filter(o);
  if (env_selected(o)) o["environmentExecutionPolicy"] = "complete-selected-Ignition-host-observations; JS optimization disabled; no JS wrapper";
  if (requires_scope && (enabled(o, "jsCallDetail") || enabled(o, "nativeDetail"))) {
    const auto& rules = o["detailFilter"]["rules"]["detailScriptInclude"];
    require(!rules.empty(), "Selected preset requires a concrete target script include scope");
    for (const auto& rule : rules) require(text(rule).find_first_not_of("*? \t\r\n") != std::string::npos, "Target script scope must not contain global-only wildcard rules");
  }
  Json categories = Json::array(); for (auto [category, active] : std::vector<std::pair<std::string, bool>>{{"http", enabled(o, "http") || enabled(o, "netLog")}, {"script", enabled(o, "scripts")}, {"env", enabled(o, "hooks")}, {"lifecycle", enabled(o, "contextEvents")}, {"console", enabled(o, "consoleEvents")}, {"exception", enabled(o, "exceptionEvents")}, {"jscall", enabled(o, "cpuProfile") || enabled(o, "jsCallDetail")}, {"native", enabled(o, "nativeTimeline") || enabled(o, "nativeDetail")}, {"opcode", enabled(o, "opcode")}, {"wasm", enabled(o, "wasm")}, {"pointer", enabled(o, "pointerInjection")}}) if (active) categories.push_back(category);
  if (enabled(o,"httpRootTrace")) categories.push_back("causality");
  if (env_selected(o) && std::find(categories.begin(), categories.end(), Json("env")) == categories.end()) categories.push_back("env");
  for (const auto& channel : selected_state_channels(o)) categories.push_back(channel);
  require(!categories.empty() || enabled(o, "rawCdp"), "Select at least one channel"); o["categories"] = categories;
  if (verify_browser) {
    auto chrome = path(str(o, "chromePath")); require(!chrome.empty() && fs::is_regular_file(chrome), "Specify an existing Chrome executable"); o["chromePath"] = utf8(fs::canonical(chrome));
    std::vector<std::string> browser_channels; if (native) for (auto& [key, channel] : browser_options) if (enabled(o, key)) browser_channels.push_back(channel); if (!native && enabled(o, "redirectBodies")) browser_channels.push_back("http");
    const bool instrumented = enabled(o, "httpRootTrace") || enabled(o, "opcode") || !selected.empty() || !browser_channels.empty() || env_selected(o) || state_selected(o) || (native && enabled(o, "recordingControl"));
    if (instrumented) {
      auto descriptor = verify_backend(chrome); o["browserIdentity"] = descriptor;
      if(enabled(o,"httpRootTrace")) {
        const auto causality_protocol=str(descriptor,"causalityProtocol");
        if(causality_protocol.empty()) {
          // No native causality collector is present in this Chromium binary. The
          // root chain is derived at import time from catalog/resources.jsonl
          // (observed request ordering plus document lifetime), never from an
          // invented call stack.
          o["causalityBackend"]={{"mode","runtime-derived"},{"nativeCollector",false},{"source","catalog/resources.jsonl"},{"limitation","no-initiator-field"},{"provenance","observed-request-ordering-and-document-lifetime"}};
        } else {
          require(causality_protocol=="v8trace/causality/1" && hash_string(field(descriptor,"causalityPatchSha256")), "HTTP root instrumentation requires a matching causality backend declaration");
          require(str(descriptor,"causalityModelProtocol")=="v8trace/causality-model/2"||str(descriptor,"causalityModelProtocol")=="v8trace/causality-model/3", "HTTP root instrumentation requires native causality provenance model 2 or 3");
          for(auto feature : {"http-root-stack","native-tasks","v8-microtasks","blink-resources","worker-lifetime","ipcz-wire","gc-registration-lifetime","request-call-positions"}) supported(descriptor,"causalityFeatures",feature);
          for(auto feature : {"promise-settlement-provenance","collector-internal-isolation"}) supported(descriptor,"causalityFeatures",feature);
          require(str(descriptor,"callPositionProtocol")=="v8trace/call-position/1","HTTP request function positions require matching native call identity backend");
          if(enabled(o,"domTrace")) supported(descriptor,"causalityFeatures","native-dom-journal");
          if(enabled(o,"cryptoTrace")) {
            supported(descriptor,"causalityFeatures","native-webcrypto-copied-inputs");
            supported(descriptor,"causalityFeatures","native-webcrypto-result-buffers");
          }
          o["causalityBackend"]=descriptor;
          o["causalityBackend"]["nativeCollector"]=true;
        }
      }
      if (state_selected(o)) {
        require(str(descriptor, "stateProtocol") == "v8trace/state/1" && str(descriptor, "stateStatsProtocol") == "v8trace/state-stats/1" && str(descriptor, "identityProtocol") == "v8trace/identity/1" && hash_string(field(descriptor, "statePatchSha256")) && hash_string(field(descriptor, "identityPatchSha256")), "Specialized state channels require matching custom Chromium; no page wrapper fallback");
        for (const auto& channel : selected_state_channels(o)) supported(descriptor, "stateFeatures", text(channel));
        o["stateBackend"] = descriptor;
        if (enabled(o, "wasmModules") || enabled(o, "vmpProbe")) require(str(descriptor, "auxProtocol") == "v8trace/aux/1" && hash_string(field(descriptor, "auxPatchSha256")), "Selected browser lacks native module/VM evidence channels");
        if(enabled(o,"vmpProbe"))require(str(descriptor,"v8Revision")==str(o.at("vmpProbeConfig").at("spec"),"v8Revision"),"VM descriptor engine revision differs from selected browser");
        if(enabled(o,"vmpProbe"))require(str(descriptor,"vmpConfigTransport")=="chromium-switch-v1","Selected browser lacks lossless VM configuration switch transport");
        if(enabled(o,"vmpProbe")&&str(o.at("vmpProbeConfig").at("spec"),"bytecodeHashPolicy","raw")=="embedded-feedback-zeroed-v1")require(str(descriptor,"bytecodeIdentityProtocol")=="v8trace/bytecode-identity/1","Selected browser lacks stable embedded-feedback bytecode identities");
      }
      if (enabled(o, "closureBindings")) require(str(descriptor, "closureProtocol") == "v8trace/closure/1" && hash_string(field(descriptor, "closurePatchSha256")) && str(descriptor, "callProtocol") == "v8trace/call/2", "Selected browser lacks native lexical binding snapshots");
      if (env_selected(o)) {
        require(str(descriptor, "envProbeProtocol") == "v8trace/env/1" && str(descriptor, "envStatsProtocol") == "v8trace/env-stats/1" && hash_string(field(descriptor, "envProbePatchSha256")), "Native environment probes require newly built custom Chromium");
        require(str(descriptor,"envBuiltinProtocol")=="v8trace/env-builtin/1","Native environment probes require the updated producer and reflection builtin continuation backend");
        for (auto [key, feature] : std::vector<std::pair<std::string, std::string>>{{"envAbsentProbe", "absent"}, {"envInterfaceProbe", "interfaces"}, {"envHostMutation", "mutations"}, {"envInventory", "inventory"}}) if (enabled(o, key)) supported(descriptor, "envProbeFeatures", feature);
        o["envBackend"] = descriptor;
      }
      if (native && enabled(o, "recordingControl")) require(str(descriptor, "recordingControlProtocol") == "v8trace/recording/1" && hash_string(field(descriptor, "recordingControlPatchSha256")), "Selected browser has no native pause/resume protocol; choose the new custom Chromium or disable recordingControl");
      if (enabled(o, "opcode")) o["opcodeBackend"] = descriptor;
      if (!selected.empty()) { require(str(descriptor, "detailProtocol") == "v8trace/detail/1", "Chromium detail protocol missing"); for (auto& channel : selected) supported(descriptor, "detailFeatures", channel); o["detailBackend"] = descriptor; }
      if (!browser_channels.empty()) { require(str(descriptor, "browserProtocol") == "v8trace/browser/1" && hash_string(field(descriptor, "browserPatchSha256")), "Chromium browser channel protocol missing"); for (auto& channel : browser_channels) supported(descriptor, "browserFeatures", channel); o["browserBackend"] = descriptor; }
      if (enabled(o["detailFilter"], "active")) require(str(descriptor, "detailFilterProtocol") == "v8trace/detail-filter/1" && hash_string(field(descriptor, "detailFilterPatchSha256")), "Producer-side filter requires compatible Chromium");
      if ((enabled(o, "jsCallDetail") && !enabled(o, "jsCallValues")) || enabled(o["detailFilter"], "valueRules")) require(str(descriptor, "callProtocol") == "v8trace/call/2", "JSCall structure/value separation requires newly built compact-call Chromium");
      if (enabled(o["detailFilter"], "valueRules")) require(str(descriptor, "callValueFilterProtocol") == "v8trace/detail-filter/2", "JSCall value-range filter protocol missing");
      if (enabled(o, "jsCallDetail") && str(descriptor, "callProtocol") == "v8trace/call/2") require(str(descriptor, "functionDictionaryProtocol") == "v8trace/function/1" && str(descriptor, "callStatsProtocol") == "v8trace/call-stats/1", "Incomplete compact-call backend declaration");
      if (enabled(o, "objectSnapshots")) require(str(descriptor, "objectSnapshotProtocol") == "v8trace/objects/1" && hash_string(field(descriptor, "objectSwitchPatchSha256")), "Object snapshot protocol missing");
      if (enabled(o, "redirectBodies")) require(str(descriptor, "redirectBodyProtocol") == "v8trace/redirect-body/1", "Redirect body protocol missing");
    }
    o["backend"] = native ? (instrumented ? "chromium-native" : "chrome-native") : (instrumented ? "chromium-opcode" : "chrome-cdp");
    auto export_protocol = str(field(o, "browserIdentity"), "nativeTraceExportProtocol");
    if (native && (export_protocol == "v8trace/perfetto-file-export/1" || export_protocol == "v8trace/perfetto-file-export/2")
        && (enabled(o, "recordingControl") || (enabled(o, "http") && enabled(o, "netLog") && str(field(o, "browserIdentity"), "httpDrainProtocol") == "v8trace/http-drain/1")))
      o["nativeTraceConverter"] = verify_perfetto_converter(executable_path().parent_path());
  }
  auto required = field(o, "require", Json::array()); if (required.is_string()) required = split(text(required), ','); require(required.is_array(), "require must be array or comma-separated text"); auto coverage = capabilities(o); for (auto& name : required) { auto value = str(coverage, text(name), "unavailable"); require(value != "disabled" && value != "unavailable", "Required capability unavailable: " + text(name)); }
  o["edition"] = edition_id();
  o["scenarioContract"] = scenario_contract(o, assets);
  o["scenarioContract"]["browserVerified"] = verify_browser;
  if (field(o.at("scenarioContract"), "available") == true) for (const auto& dependency : o.at("scenarioContract").at("dependencies"))
    require(dependency.at("satisfied") == true, "Scenario dependency missing: " + str(dependency, "code"));
  if (field(o.at("scenarioContract"), "available") == true) for (const auto& producer : o.at("scenarioContract").at("requiredProducers"))
    require(producer.at("satisfied") == true, "Scenario producer unavailable: " + str(producer, "capability"));
  return o;
}
Json capabilities(const Json& o) { const bool native = str(o, "transport") == "native"; Json out; auto set = [&](std::string key, bool active, std::string value) { out[key] = active ? value : "disabled"; };
  set("causality",enabled(o,"httpRootTrace"),field(field(o,"causalityBackend"),"nativeCollector",false)==true?"native-http-root-task-resource-wire-graph; collector-proof-required":"runtime-derived-document-and-resource-root-chain; native-initiator-unavailable");
  set("dom",enabled(o,"domTrace"),"native-dom-baseline-and-incremental-journal; raw-attributes-no-layout");
  set("crypto.checkpoints",enabled(o,"cryptoTrace"),"native-webcrypto-copied-inputs-and-result-checkpoints; not-custom-VM-semantics");
  set("execution.interpreter",enabled(o,"interpretOnly"),"explicit-JS-Ignition-comparison-not-WASM-jitless");
  for (auto [key, name] : std::vector<std::pair<std::string, std::string>>{{"envAbsentProbe", "env.absent"}, {"envInterfaceProbe", "env.interfaces"}, {"envHostMutation", "env.mutations"}, {"envInventory", "env.inventory"}}) set(name, enabled(o, key), "native-Ignition-host-observation");
  set("jscall.closure", enabled(o, "closureBindings"), "native-context-allocated-lexical-bindings");
  set("websocket", enabled(o, "webSocket"), "native-renderer-decoded-payload-and-fragments"); set("indexeddb", enabled(o, "indexedDB"), "native-serialized-values-with-explicit-external-boundaries"); set("cookie", enabled(o, "cookies"), "native-js-cookie-api-and-cookie-store-changes"); set("storage", enabled(o, "storage"), "native-storage-api-and-notifications");
  set("state.call-identity", state_selected(o), "observed-shared-identities-or-explicit-unresolved");
  set("logs.chunk-spool",enabled(o,"chunkSpool"),"durable-zstd-chunks-with-independent-commit");set("logs.stream-tcp",enabled(o,"streamTCP"),"host-produced-sealed-chunks-not-V8-producer-TCP");
  set("wasm.modules", enabled(o, "wasmModules"), "native-complete-compile-inputs-without-forcing-DrumBrake"); set("vmp.probe", enabled(o, "vmpProbe"), "native-explicitly-confirmed-state-sites");
  set("recording.control", enabled(o, "recordingControl"), native ? "native-local-pause-resume" : "cdp-domain-pause-resume"); set("pointer.injection", enabled(o, "pointerInjection"), "win32-window-activate-screen-bitblt-and-SendInput-clicks; no-CDP-no-page-script");
  set("http", enabled(o, "http"), native ? "native-network-renderer-body-streams" : "cdp-decoded-body"); set("script", enabled(o, "scripts"), native ? "native-v8-source" : "cdp-source"); set("console", enabled(o, "consoleEvents"), native ? "native-console-api" : "cdp-console-api"); set("exception", enabled(o, "exceptionEvents"), native ? "native-unhandled-exceptions" : "cdp-exceptions"); set("env.detail", enabled(o, "hooks"), native ? "native-injected-diagnostic-js-hooks" : "diagnostic-js-hooks"); set("native.detail", enabled(o, "nativeDetail"), "native-api-runtime-builtin-values"); set("jscall.detail", enabled(o, "jsCallDetail"), "native-function-entry-return"); set("jscall.values", enabled(o, "jsCallDetail") && field(o, "jsCallValues", true) == true, enabled(field(o, "detailFilter"), "valueRules") ? "native-selected-call-values" : "native-selected-full-values"); set("wasm.execution", enabled(o, "wasm"), "native-drumbrake-execution"); set("opcode", enabled(o, "opcode") && enabled(o, "opcodeTraceCategory"), "native-ignition-execution"); set("opcode.browser-flag", enabled(o, "opcode"), "native-ignition-execution-flag-without-perfetto-category"); set("objects.snapshot", enabled(o, "objectSnapshots"), "native-own-storage-observation"); set("native.timeline", enabled(o, "nativeTimeline"), "performance-events"); set("jscall.sample", enabled(o, "cpuProfile"), "cpu-sampling"); set("context", enabled(o, "contextEvents"), "cdp-lifecycle"); set("http.redirect-body", enabled(o, "redirectBodies"), "native-bounded-transaction-drain"); set("network.diagnostic", enabled(o, "netLog"), "native-netlog-raw-events-not-decoded-http-bodies"); set("evidence.correlations", enabled(o, "correlations"), "observed-identities-and-labeled-candidates"); return out; }
Json launch_config(const Json& o, Store& store) {
  const bool http_drain = str(o, "transport") == "native" && enabled(o, "http") && enabled(o, "netLog")
      && str(field(o, "browserIdentity"), "httpDrainProtocol") == "v8trace/http-drain/1";
  const bool controlled = str(o, "transport") == "native" && (enabled(o, "recordingControl") || http_drain);
  const bool startup_handoff = http_drain && !enabled(o, "recordingControl") && !enabled(o, "startPaused")
      && str(field(o, "browserIdentity"), "startupTraceHandoffProtocol") == "v8trace/startup-trace-handoff/1";
  Json categories = Json::array(); if (enabled(o, "nativeTimeline")) { categories.push_back("v8"); categories.push_back("blink.bindings"); categories.push_back("loading"); categories.push_back("devtools.timeline"); }
  if (env_selected(o)) categories.push_back("disabled-by-default-v8.envprobe");
  if (enabled(o,"httpRootTrace")) categories.push_back("disabled-by-default-v8.causality");
  if (enabled(o,"domTrace")) categories.push_back("disabled-by-default-v8.dom");
  if (enabled(o,"cryptoTrace")) categories.push_back("disabled-by-default-v8.crypto");
  if (state_selected(o)) { categories.push_back("disabled-by-default-v8.state"); for (const auto& channel : selected_state_channels(o)) categories.push_back("disabled-by-default-v8." + text(channel)); }
  if (enabled(o, "wasmModules") || enabled(o, "vmpProbe")) categories.push_back("disabled-by-default-v8.aux");
  // The ignition recorder serializes every interpreted instruction with no scope filter, so an enabled
  // category overwrites the ring (measured 8.26 GB in 120 s) and starves the page before it can answer.
  if (enabled(o, "opcode") && enabled(o, "opcodeTraceCategory")) categories.push_back("disabled-by-default-v8.opcode"); for (auto& channel : details(o)) categories.push_back("disabled-by-default-v8." + channel); for (auto& [key, channel] : browser_options) if (enabled(o, key)) categories.push_back("disabled-by-default-v8." + channel);
  const auto export_protocol = str(field(o, "browserIdentity"), "nativeTraceExportProtocol");
  const bool protobuf_export = controlled && !categories.empty() && (export_protocol == "v8trace/perfetto-file-export/1" || export_protocol == "v8trace/perfetto-file-export/2");
  if (protobuf_export) verify_perfetto_converter(executable_path().parent_path());
  Json config{{"startup_duration", o.at("durationSeconds").get<uint64_t>() + (o.at("drainGraceMs").get<uint64_t>() + 999) / 1000}, {"result_file", utf8(store.filename("native-output/trace.json"))}, {"trace_config", {{"record_mode", str(o, "nativeRecordMode", "record-until-full")}, {"write_into_file", true}, {"trace_buffer_size_in_kb", o.value("nativeTraceBufferKb", native_trace_buffer_kb(o.at("maxBytes").get<uint64_t>()))}, {"included_categories", categories}, {"excluded_categories", Json::array({"*"})}}}};
  // Periodic flush is the only working tail-commit lever on this Chromium build.
  // Measured 2026-11-26 (env-protocol hooks=true, 120 s): the producer's pending
  // chunk batch stayed in the renderer at stop, leaving 8 chunks written but
  // never read and costing sequence_packet_loss=1, trace_writer_packet_loss=1
  // and 75 packets skipped for invalid incremental state. The zero-delay commit
  // feature below is inert here (no "batch_commits" string in chrome.dll), and
  // file_write_period_ms is not a Chrome field (also absent from chrome.dll),
  // but flush_period_ms is present and schedules a periodic Flush(), which
  // forces every data source, including the v8trace producer, to commit its
  // pending chunks into the shared-memory ring while the capture is running.
  const uint64_t flush_period_ms = o.value("nativeFlushPeriodMs", 0ULL);
  if (flush_period_ms > 0) {
    require(flush_period_ms >= 50 && flush_period_ms <= 60000, "nativeFlushPeriodMs must be 50..60000 milliseconds");
    config.at("trace_config")["flush_period_ms"] = flush_period_ms;
  }
  if (startup_handoff) config["startup_duration"] = 0;
  // Deliberately no --disable-blink-features=AutomationControlled. Nothing in this
  // launcher enables --enable-automation or a DevTools port, so Blink never turns
  // AutomationControlled on and navigator.webdriver is already false. Passing the
  // switch only bought a chrome://flags class "unsupported command-line flag"
  // infobar, which shifts the viewport, is visible in every pointer frame, and is
  // itself a stronger fingerprint than the flag it was meant to hide.
  // Chrome's profile path is derived from the capture root and the store refuses
  // to reuse an existing root, so a caller can never pre-populate browser-profile
  // on disk. The seed directory is named either by the profileSeed option or by
  // V8TRACE_PROFILE_SEED; its entries are copied into the freshly created profile
  // before launch, restoring warm cookie and challenge state without reusing a
  // capture directory. Session singletons are process scoped and are skipped.
  Json profile_seed{{"configured", false}};
  std::string seed_source;
  if (o.contains("profileSeed") && o.at("profileSeed").is_string()) seed_source = o.at("profileSeed").get<std::string>();
  if (seed_source.empty()) {
    if (const wchar_t* seed_value = _wgetenv(L"V8TRACE_PROFILE_SEED"); seed_value != nullptr && *seed_value != L'\0')
      seed_source = utf8(fs::path(seed_value));
  }
  if (!seed_source.empty()) {
    std::u8string seed_utf8;
    seed_utf8.reserve(seed_source.size());
    for (const char ch : seed_source) seed_utf8.push_back(static_cast<char8_t>(static_cast<unsigned char>(ch)));
    const fs::path seed_path(seed_utf8);
    require(!fs::is_symlink(fs::symlink_status(seed_path)) && fs::is_directory(seed_path), "Profile seed missing or symlink: " + utf8(seed_path));
    const fs::path profile_path = store.filename("browser-profile");
    fs::create_directories(profile_path);
    for (const auto& entry : fs::directory_iterator(seed_path)) {
      if (entry.path().filename().wstring().rfind(L"Singleton", 0) == 0) continue;
      require(!fs::is_symlink(entry.symlink_status()), "Profile seed symlink rejected: " + utf8(entry.path()));
      if (entry.is_directory()) {
        for (const auto& child : fs::recursive_directory_iterator(entry.path())) {
          require(!fs::is_symlink(child.symlink_status()), "Profile seed symlink rejected: " + utf8(child.path()));
        }
      }
      std::error_code copy_error;
      const auto target = profile_path / entry.path().filename();
      if (entry.is_directory()) fs::copy(entry.path(), target, fs::copy_options::recursive | fs::copy_options::overwrite_existing | fs::copy_options::skip_symlinks, copy_error);
      else fs::copy_file(entry.path(), target, fs::copy_options::overwrite_existing, copy_error);
      require(!copy_error, "Profile seed copy failed: " + utf8(entry.path()) + ": " + sanitize_utf8(copy_error.message()));
    }
    uint64_t seed_files = 0, seed_bytes = 0;
    for (const auto& entry : fs::recursive_directory_iterator(profile_path)) {
      if (!entry.is_regular_file()) continue;
      std::error_code size_error;
      const auto size = entry.file_size(size_error);
      if (!size_error) { ++seed_files; seed_bytes += size; }
    }
    profile_seed = Json{{"configured", true}, {"source", utf8(seed_path)}, {"files", seed_files}, {"bytes", seed_bytes}};
  }
  std::vector<std::string> args{"--user-data-dir=" + utf8(store.filename("browser-profile")), "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-component-update", "--window-size=1280,900", "--window-position=60,40", "--lang=en-US"};
  std::vector<std::string> features;
  std::vector<std::string> disabled_features{"NetworkTimeServiceQuerying", "CalculateNativeWinOcclusion", "IntensiveWakeUpThrottling", "Vulkan", "OptimizationGuideOnDeviceModel", "SpareRendererForSitePerProcess"};
  // The native producer routinely writes gigabytes through this renderer while
  // the challenge page runs its own timers. Four things otherwise conspire to
  // look like "the page died and then the network stopped working":
  //   - the hang monitor replaces the renderer with a modal that steals input
  //     and starves the challenge callbacks;
  //   - an occluded or backgrounded window gets its timers throttled, so the
  //     challenge retry loop stops firing;
  //   - CalculateNativeWinOcclusion marks the capture window occluded while a
  //     screenshot or another window is in front;
  //   - the IPC flooding penalty delays renderer->browser messages, which is
  //     exactly the postMessage/network channel the challenge depends on.
  args.push_back("--disable-hang-monitor");
  args.push_back("--disable-renderer-backgrounding");
  args.push_back("--disable-backgrounding-occluded-windows");
  args.push_back("--disable-background-timer-throttling");
  args.push_back("--disable-ipc-flooding-protection");
  // Measured 2026-11-24 on this host: the out-of-process GPU never acks
  // BeginTracing ("Timed out waiting for processes to ack BeginTracing: <dead pid>
  // <gpu pid>"), and the tracing service starts ~17 s after launch. An 8 s probe
  // therefore covered only 5.8 s of wall clock. The same GPU process logs
  // "Couldn't load Vulkan: DynamicLib.Open: vk_swiftshader.dll Windows Error: 87"
  // and "Unable to get gpu adapter" because Oray / ToDesk / GameViewer virtual
  // display adapters sit beside the Intel UHD 730. Moving the GPU service into
  // the browser process removes that fourth producer from the startup handshake,
  // and software compositing keeps the virtual display drivers out of the path.
  // Measured 2026-11-25 (b87 GPU matrix, cell C: gpuInProcess=true,
  // gpuSoftwareComposite=false): --in-process-gpu alone leaves the window
  // composited on a GPU surface that GDI cannot read back. PrintWindow returns a
  // stale frame and both BitBlt paths return one dithered fill of a single
  // colour, so the Turnstile widget is invisible to the detector and the frame
  // still passes the luminance test. The browser also logs
  // "Global dump request timed out waiting for 1 requests" and stops flushing
  // new requests on schedule. Software compositing is the only supported pairing.
  const bool gpu_software_forced = enabled(o, "gpuInProcess") && !enabled(o, "gpuSoftwareComposite");
  const bool gpu_software_composite = enabled(o, "gpuSoftwareComposite") || gpu_software_forced;
  if (enabled(o, "gpuInProcess")) args.push_back("--in-process-gpu");
  if (gpu_software_composite) args.push_back("--disable-gpu-compositing");
  if (enabled(o, "disableExtensions")) args.push_back("--disable-extensions");
  // Measured 2026-11-30 on the wizzair flight-search page: the network service
  // process died with
  //   net\third_party\quiche\src\quiche\quic\core\quic_connection.cc:3117
  //   DCHECK failed: perspective_ != Perspective::IS_CLIENT (IS_CLIENT vs. IS_CLIENT).
  //   Fails to find on path connection IDs
  // The browser then logged "Network service crashed or was terminated, restarting
  // service", the search POST response body stopped mid-JSON (97561 of an
  // unterminated document), and six seconds later the renderer aborted with
  // "script_promise_resolver.cc:68 DCHECK failed: false. ScriptPromiseResolverBase
  // was not properly detached" because the page's fetch never settled. The whole
  // capture was lost even though the trace itself stayed intact. Chromium ships
  // the disable-quic switch for exactly this class of transport, so the capture
  // negotiates HTTP/2 instead and the transport can no longer take the process
  // down mid-response.
  args.push_back("--disable-quic");
  const bool high_volume = enabled(o,"httpRootTrace") || enabled(o,"opcode") || !details(o).empty() || enabled(o,"vmpProbe") || enabled(o,"hooks") || enabled(o,"wasmModules") || enabled(o,"domTrace") || enabled(o,"cryptoTrace") || state_selected(o);
  const auto identity = field(o,"browserIdentity");
  const bool native_flush_timeout = str(o, "transport") == "native" && !categories.empty()
      && str(identity, "nativeFlushTimeoutProtocol") == "v8trace/native-flush-timeout/1";
  if (native_flush_timeout) {
    auto timeout = o.at("traceFlushTimeout").get<uint64_t>();
    require(timeout >= 100 && timeout <= 3600000, "Native flush timeout transport requires 100..3600000 milliseconds");
    args.push_back("--v8-trace-flush-timeout-ms=" + std::to_string(timeout));
  }
  // This Chromium build enforces two hard limits on the perfetto producer:
  //  - third_party/perfetto shared_memory_abi.cc aborts
  //    (PERFETTO_CHECK(size <= uint16_max)) as soon as the producer feature
  //    carries page_size_bytes for a v8.* detail category, even when
  //    shared_memory_size_bytes is absent;
  //  - base/memory/shared_memory_switch.cc aborts
  //    (shmem_size <= kMaxSharedMemorySize) for shared_memory_size_bytes above 8 MiB.
  // Measured 2026-11-22 on the nopecha challenge page: page_size_bytes/32768 alone
  // aborted at t=1 with shared_memory_abi.cc:58, at both 32 KiB and 4 KiB page sizes.
  // The stock page size plus a zero-delay commit exports normally, so no capture
  // emits page_size_bytes. shared_memory_size_bytes stays off unless the caller
  // raises the producer ring explicitly through nativeSharedMemoryBytes.
  // Commit producer chunks immediately for every high-volume native trace preset. Default
  // 1000 ms batching leaves the tail chunks uncommitted at stop (measured 4
  // chunks written/not read on env-protocol peet-turnstile, causing
  // sequence_packet_loss=1, trace_writer_packet_loss=1, 18 skipped packets,
  // browser-producer-gap and env-realm-incomplete). Zero-delay commit closes
  // that window; lightweight HTTP-only captures keep stock batching.
  // Perfetto resolves feature params through a synthetic field trial whose name
  // is derived from the feature name (base/feature_list.cc
  // ParseEnableFeatureString). A second "kPerfettoBackendParams:..." entry lands
  // on the same FieldTrial and its params are dropped, so every backend param
  // must ship in ONE slash-separated string.
  std::string perfetto_params;
  const auto commit_protocol = str(identity, "traceProducerCommitProtocol");
  if (!categories.empty() && high_volume
      && (commit_protocol == "v8trace/perfetto-producer-commit/1"
          || (commit_protocol.empty() && str(identity, "traceTransportProtocol") == "v8trace/trace-transport/1")))
    perfetto_params = "v8trace_batch_commits_ms/0";
  uint64_t shared_memory_bytes = o.value("nativeSharedMemoryBytes", 0ULL);
  if (shared_memory_bytes == 0 && !o.contains("nativeSharedMemoryBytes") && enabled(o, "httpRootTrace")
      && identity.is_object() && str(identity, "causalityProtocol") == "v8trace/causality/1"
      && str(identity, "traceTransportProtocol") == "v8trace/trace-transport/1"
      && safe_uint(field(identity, "traceSharedMemoryMaxBytes"), true)) {
    shared_memory_bytes = std::clamp<uint64_t>(identity.at("traceSharedMemoryMaxBytes").get<uint64_t>(), 8388608ULL, 67108864ULL);
  }
  if (!categories.empty() && shared_memory_bytes > 0) {
    uint64_t max_shmem = 8388608ULL;
    if (identity.is_object() && str(identity, "traceTransportProtocol") == "v8trace/trace-transport/1" && safe_uint(field(identity, "traceSharedMemoryMaxBytes"), true)) {
      max_shmem = std::clamp<uint64_t>(identity.at("traceSharedMemoryMaxBytes").get<uint64_t>(), 8388608ULL, 67108864ULL);
    } else if (identity.is_object() && !identity.contains("traceTransportProtocol") && safe_uint(field(identity, "traceSharedMemoryMaxBytes"), true)) {
      max_shmem = std::clamp<uint64_t>(identity.at("traceSharedMemoryMaxBytes").get<uint64_t>(), 8388608ULL, 67108864ULL);
    }
    require(shared_memory_bytes >= 1048576 && shared_memory_bytes <= max_shmem,
            "nativeSharedMemoryBytes must be 1048576.." + std::to_string(max_shmem) + " bytes");
    if (!perfetto_params.empty()) perfetto_params += "/";
    perfetto_params += "shared_memory_size_bytes/" + std::to_string(shared_memory_bytes);
  }
  if (!perfetto_params.empty()) features.push_back("kPerfettoBackendParams:" + perfetto_params);
  if (enabled(o, "redirectBodies")) features.push_back("V8TraceRedirectBodyCapture:max_bytes/" + std::to_string(std::min<uint64_t>(o.at("maxBodyBytes").get<uint64_t>(), 1073741824)) + "/timeout_ms/5000");
  if (!features.empty()) { std::string feature; for (auto& part : features) { if (!feature.empty()) feature += ','; feature += part; } args.push_back("--enable-features=" + feature); }
  if (!disabled_features.empty()) { std::string disabled; for (auto& part : disabled_features) { if (!disabled.empty()) disabled += ','; disabled += part; } args.push_back("--disable-features=" + disabled); }
  if (enabled(o, "headless")) args.push_back("--headless=new");
  if (!categories.empty()) {
    store.json("native-output/trace-config.json", config);
    if (!controlled || startup_handoff) { args.push_back("--trace-config-file=" + utf8(store.filename("native-output/trace-config.json"))); args.push_back(protobuf_export ? "--trace-startup-format=proto" : "--trace-startup-format=json"); }
    if (startup_handoff) args.push_back("--trace-startup-owner=system");
    if (protobuf_export) args.push_back("--v8-trace-protobuf-export");
  }
  if (controlled) {
    auto control_file = store.filename("native-control/config.json");
    Json control_config{{"protocol", "v8trace/recording/1"}, {"captureId", store.capture_id}, {"token", sha256(uuid() + uuid())}, {"outputDirectory", utf8(store.filename("native-output"))}, {"url", o.at("url")}, {"startPaused", o.at("startPaused")}, {"netLog", o.at("netLog")}, {"trace", !categories.empty()}, {"traceConfig", config.at("trace_config")}, {"httpDrain", http_drain}, {"nativeFlushTimeoutConfigured", native_flush_timeout}, {"startupTraceHandoff", startup_handoff}};
    if (protobuf_export) {
      control_config["traceFormat"] = "perfetto-protobuf";
      control_config["traceExportProtocol"] = export_protocol;
      control_config["maxTraceFileBytes"] = std::to_string(o.at("maxBytes").get<uint64_t>());
    }
    store.json("native-control/config.json", control_config);
    args.push_back("--v8-trace-recording-control=" + utf8(control_file));
    if (enabled(o, "hooks")) args.push_back("--v8-trace-env-hooks");
  }
  std::string flags; for (auto [name, flag] : std::vector<std::pair<std::string, std::string>>{{"opcode", "--trace-opcode"}, {"jsCallDetail", "--trace-jscall-detail"}, {"nativeDetail", "--trace-native-detail"}, {"wasm", "--trace-wasm-detail"}}) if (enabled(o, name)) { if (!flags.empty()) flags += ' '; flags += flag; }
  if (enabled(o, "interpretOnly")) flags += " --no-sparkplug --no-maglev --no-turbofan --no-enable-lazy-source-positions";
  if (enabled(o, "httpRootTrace") && field(field(o, "causalityBackend"), "nativeCollector", false) == true) { if (!flags.empty()) flags += ' '; flags += "--trace-causality"; }
  if (enabled(o, "wasmModules")) flags += " --trace-wasm-modules";
  if (enabled(o, "vmpProbe")) {
    flags += " --trace-vmp";
    args.push_back("--v8-trace-vmp-config=" + str(o.at("vmpProbeConfig"), "token"));
    for (auto [key, flag] : std::vector<std::pair<std::string, std::string>>{{"vmpDepth","depth"},{"vmpNodes","nodes"},{"vmpProperties","properties"},{"vmpTypedArrayBytes","typed-bytes"},{"vmpMaxActive","max-active"}}) flags += " --trace-vmp-" + flag + '=' + text(o.at(key));
  }
  if (enabled(field(o, "detailFilter"), "active")) { if (!flags.empty()) flags += ' '; flags += "--trace-detail-filter=" + str(o["detailFilter"], "token"); }
  if (enabled(o, "jsCallDetail") && !enabled(o, "jsCallValues")) flags += " --no-trace-jscall-values";
  if (enabled(o, "closureBindings")) {
    flags += " --trace-jscall-closure";
    for (auto [key, flag] : std::vector<std::pair<std::string, std::string>>{{"closureScopes", "scopes"}, {"closureBindingsLimit", "bindings"}, {"closureDepth", "depth"}, {"closureNodes", "nodes"}, {"closureProperties", "properties"}}) flags += " --trace-closure-" + flag + '=' + text(o.at(key));
  }
  // b106: the shipped V8 binary does not enforce DEFINE_IMPLICATION(trace_env_*,
  // trace_env); measured on chromium 2026-11-26, sub-switches alone emit zero
  // envprobe events while an explicit --trace-env emits 1137. Emit the master
  // flag ourselves so the dependency is not left to flag implication tables.
  if (env_selected(o)) { if (!flags.empty()) flags += ' '; flags += "--trace-env"; }
  for (auto [key, flag] : std::vector<std::pair<std::string, std::string>>{{"envAbsentProbe", "absent"}, {"envInterfaceProbe", "interfaces"}, {"envHostMutation", "mutations"}, {"envInventory", "inventory"}}) if (enabled(o, key)) { if (!flags.empty()) flags += ' '; flags += "--trace-env-" + flag; }
  if (env_selected(o)) {
    flags += " --trace-env-inventory-properties=" + text(o.at("envInventoryProperties"));
    if (enabled(field(o, "envFilter"), "active")) flags += " --trace-env-filter=" + str(o.at("envFilter"), "token");
  }
  if (!flags.empty()) args.push_back("--js-flags=" + flags);
  if (enabled(o, "objectSnapshots")) for (auto [key, flag] : std::vector<std::pair<std::string, std::string>>{{"objectDepth", "depth"}, {"objectNodes", "nodes"}, {"objectProperties", "properties"}}) args.push_back("--v8-trace-object-" + flag + '=' + text(o.at(key)));
  if (enabled(o, "netLog") && !controlled) { args.push_back("--log-net-log=" + utf8(store.filename("native-output/netlog.json"))); args.push_back("--net-log-capture-mode=Everything"); args.push_back("--net-log-duration=" + text(o.at("durationSeconds"))); }
  args.push_back(controlled ? "about:blank" : str(o, "url"));
  Json launch{{"args", args}, {"config", config}, {"tracing", !categories.empty()}, {"controlled", controlled}, {"httpDrain", http_drain}, {"startupTraceHandoff", startup_handoff}, {"pointerInjection", enabled(o, "pointerInjection")}, {"gpuInProcess", enabled(o, "gpuInProcess")}, {"gpuSoftwareComposite", gpu_software_composite}, {"gpuSoftwareCompositeForced", gpu_software_forced}, {"pointerClickX", o.value("pointerClickX", 0.5)}, {"pointerClickY", o.value("pointerClickY", 0.5)}, {"pointerClickDelayMs", o.value("pointerClickDelayMs", 4000ULL)}, {"pointerScreenshotIntervalMs", o.value("pointerScreenshotIntervalMs", 3000ULL)}, {"pointerClickAttempts", o.value("pointerClickAttempts", uint64_t(1))}, {"pointerClickIntervalMs", o.value("pointerClickIntervalMs", uint64_t(6000))}, {"pointerClickAuto", str(o, "pointerClickAuto")}, {"pointerInterstitialReload", enabled(o, "pointerInterstitialReload")}, {"pointerReleaseGraceSeconds", o.value("pointerReleaseGraceSeconds", uint64_t(60))}, {"profileSeed", profile_seed}};
  if (o.contains("pointerClickClientX")) { launch["pointerClickClientX"] = o.at("pointerClickClientX"); launch["pointerClickClientY"] = o.at("pointerClickClientY"); }
  return launch;
}
Json render_prompt(const fs::path& assets, const Json& command) {
  if (!edition_prompt_available(str(command, "templateId"))) require_professional("JSVMP/WASM internal instrumentation case template");
  auto catalog = load_json(assets / "case_prompt_templates.json", 1048576); Json selected; for (auto& item : catalog.at("templates")) if (item.at("id") == field(command, "templateId")) selected = item; require(!selected.is_null(), "Unknown prompt template"); auto fields = field(command, "fields", Json::object()); require(fields.is_object(), "Prompt fields must be object");
  Json values{{"templateLabel", selected.at("label")}}; for (auto [key, limit] : std::vector<std::pair<std::string, size_t>>{{"url", 2048}, {"goal", 4096}, {"caseDirectory", 1024}}) { auto value = field(fields, key, ""); require(value.is_string() && utf16le(text(value)).size() <= limit * 2 && text(value).find('\0') == std::string::npos, "Invalid prompt field: " + key); values[key] = trim(text(value)); }
  static const std::regex prompt_url_pattern("https?://[^\\s]+", std::regex::icase);
  require(str(values, "caseDirectory").find_first_of("\r\n") == std::string::npos, "Case directory must be one line"); auto url = str(values, "url"); require(url.empty() || std::regex_match(url, prompt_url_pattern), "Prompt URL must be HTTP/HTTPS"); if (url.empty()) values["url"] = "TARGET_URL（填写目标网站）"; if (str(values, "goal").empty()) values["goal"] = selected.at("defaultGoal"); if (str(values, "caseDirectory").empty()) values["caseDirectory"] = "case/SITE_CASE";
  std::string source; for (auto group : {catalog.at("header"), catalog.at("collection"), selected.at("approach"), catalog.at("handoff")}) for (auto& line : group) { if (!source.empty()) source += '\n'; source += text(line); }
  std::string output = "当前执行版本：" + str(edition_info(), "label") + "。先以实际编译内核与浏览器预检报告为能力依据。\n";
  if (!professional_edition()) output += "Community 保留完整补环境取证、目标 JSCall/Native 原始值、HTTP 正文及基础搜索/MCP。后文涉及 Opcode、WASM 内部、JSVMP 探针或 HTTP 根图的专业采集步骤不属于本次可用开关；如已有相应原始日志，可基础检索。保持实际范围与缺口，不静默删减配置或引入浏览器自动化兜底。\n\n";
  size_t cursor = 0; while (true) { auto start = source.find("{{", cursor); if (start == source.npos) { output += source.substr(cursor); break; } output += source.substr(cursor, start - cursor); auto end = source.find("}}", start + 2); require(end != source.npos, "Unfinished prompt substitution"); auto key = source.substr(start + 2, end - start - 2); require(values.contains(key), "Unknown prompt substitution"); output += text(values[key]); cursor = end + 2; }
  return {{"templateId", selected.at("id")}, {"label", selected.at("label")}, {"text", output}, {"kind", "task-template"}, {"executesCapture", false}, {"executesReproduction", false}};
}
}
