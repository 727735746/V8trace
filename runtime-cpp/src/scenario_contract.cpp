#include "v8trace/scenario_contract.h"
#include "v8trace/edition.h"
#include <algorithm>
#include <cctype>

namespace v8trace {
namespace {
void need_contract(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
bool active(const Json& options, std::string_view name) { return field(options, name, false) == true; }
Json load_catalog(const fs::path& assets) {
  auto file = assets / "scenario_presets.json";
  auto bytes = read_file(file, 1048576); auto catalog = parse(bytes);
  need_contract(field(catalog, "schemaVersion") == 1 && field(catalog, "presets").is_array(), "Invalid scenario catalog");
  auto definition = field(catalog, "contract");
  need_contract(str(definition, "protocol") == "v8trace/scenario-contract/1", "Scenario contract missing or incompatible; update runtime and app assets together");
  for (auto key : {"producers", "dependencies", "budgets", "scopes"}) need_contract(field(definition, key).is_array(), "Scenario contract fields must be arrays");
  std::set<std::string> ids;
  for (const auto& preset : catalog.at("presets")) need_contract(!str(preset, "id").empty() && ids.insert(str(preset, "id")).second && field(preset, "options").is_object(), "Scenario presets require unique identities and option objects");
  catalog["catalogSha256"] = sha256(bytes); return catalog;
}
Json build_contract(const Json& original, const Json& catalog) {
  auto options = original; Json selected; auto id = str(original, "preset");
  if (!id.empty()) {
    for (const auto& preset : catalog.at("presets")) if (str(preset, "id") == id) { selected = preset; options = preset.at("options"); options.update(original); break; }
    need_contract(!selected.is_null(), "Unknown scenario contract preset");
  }
  const auto& definition = catalog.at("contract"); auto coverage = capabilities(options);
  Json producers = Json::array(), dependencies = Json::array(), budgets = Json::object(), scopes = Json::object(), overrides = Json::array();
  for (const auto& producer : definition.at("producers")) {
    auto option = str(producer, "option"), capability = str(producer, "capability");
    need_contract(!option.empty() && !capability.empty(), "Invalid scenario producer definition");
    if (active(options, option)) {
      auto implementation = str(coverage, capability, "unavailable");
      producers.push_back({{"option", option}, {"capability", capability}, {"producer", implementation}, {"label", str(producer, "label")},
        {"satisfied", implementation != "disabled" && implementation != "unavailable"}});
    }
  }
  for (const auto& dependency : definition.at("dependencies")) {
    auto option = str(dependency, "option"); if (!active(options, option)) continue;
    auto required = field(dependency, "requires", Json::array()); need_contract(required.is_array(), "Invalid scenario dependency definition");
    bool satisfied = true; for (const auto& name : required) satisfied = satisfied && active(options, text(name));
    dependencies.push_back({{"option", option}, {"requires", required}, {"satisfied", satisfied}, {"code", str(dependency, "code")}});
  }
  for (const auto& name : definition.at("budgets")) if (options.contains(text(name))) budgets[text(name)] = options.at(text(name));
  for (const auto& name : definition.at("scopes")) if (options.contains(text(name))) scopes[text(name)] = options.at(text(name));
  if (!selected.is_null()) for (auto it = selected.at("options").begin(); it != selected.at("options").end(); ++it)
    if (original.contains(it.key()) && original.at(it.key()) != it.value()) overrides.push_back(it.key());
  auto restricted = edition_blocked_options(options);
  return {{"protocol", "v8trace/scenario-contract/1"}, {"available", true}, {"edition", edition_id()}, {"editionAllowed", restricted.empty()}, {"restrictedOptions", restricted}, {"catalogVersion", str(catalog, "catalogVersion")},
    {"catalogSha256", catalog.at("catalogSha256")}, {"presetId", id}, {"scopeRequired", field(selected, "requiresScriptScope", false)},
    {"requiredProducers", producers}, {"dependencies", dependencies}, {"budgets", budgets}, {"scopes", scopes},
    {"overriddenPresetFields", overrides}, {"browserVerified", false}, {"verificationScope", "effective selected options; not page execution or evidence completeness"}};
}
Json option_subset(const Json& options, const std::vector<std::string>& names) {
  Json result = Json::object(); for (const auto& name : names) if (options.contains(name)) result[name] = options.at(name); return result;
}
}

Json scenario_catalog(const fs::path& assets) {
  auto catalog = load_catalog(assets);
  for (auto& preset : catalog.at("presets")) { auto options = preset.at("options"); options["preset"] = preset.at("id"); preset["contract"] = build_contract(options, catalog); }
  return catalog;
}
Json scenario_contract(const Json& options, const fs::path& assets) {
  if (!fs::is_regular_file(assets / "scenario_presets.json"))
    return {{"protocol", "v8trace/scenario-contract/1"}, {"available", false}, {"browserVerified", false}, {"reason", "Scenario catalog absent; explicit options still undergo engine validation"}};
  return build_contract(options, load_catalog(assets));
}
Json gap_diagnostic(const Json& gap, const Json& options) {
    auto reason = str(gap, "reason", "unknown"); auto details = field(gap, "details", Json::object());
    auto critical = field(gap, "critical"); const bool budget_exhausted = field(details, "budgetExhausted", false) == true;
    std::vector<std::string> related; Json suggested = Json::object();
    std::string stage = "unknown", source = "unknown";
    std::string action = "打开原始缺口记录，核对实际来源与阶段。";
    auto doubled = [&](const char* name) -> Json {
      auto current = field(options, name); if (!safe_uint(current, true)) return Json();
      auto value = current.get<uint64_t>(); constexpr uint64_t limit = 9007199254740991ULL;
      return Json(value > limit / 2 ? limit : value * 2);
    };
    auto suggest_doubled = [&](const char* name) { auto value = doubled(name); if (!value.is_null()) suggested[name] = value; };
    if (reason == "capture-byte-budget") {
      related = {"maxBytes"}; stage = "store-budget"; source = "v8trace-capture-store";
      action = "落盘总字节达到 maxBytes。该预算同时覆盖原始 trace blob、解码事件流与目录；先按 budgetPlan 分离原始 trace 与解码流体积，再抬预算或缩短窗口。";
    } else if (reason == "capture-event-budget") {
      related = {"maxEvents"}; stage = "store-budget"; source = "v8trace-capture-store";
      action = "事件条数达到 maxEvents。按 counts 逐类别核对，先关闭高产出类别或缩短采集窗口。";
    } else if (reason == "capture-detail-event-budget") {
      related = {"maxDetailEvents", "maxEvents", "durationSeconds"}; stage = "store-budget"; source = "v8trace-capture-store";
      action = "明细通道（jscall/native/wasm/opcode）条数达到 maxDetailEvents。主事件预算不再被明细流吃光，但该通道仍有截断；按 category 核对实际产出，抬 maxDetailEvents 或缩短窗口后重采。";
    } else if (reason == "detail-decode-budget") {
      related = {"maxDetailEvents", "decodeTimeout", "detailDecodeBudgetBytes", "durationSeconds"}; stage = "detail-expansion"; source = "v8trace-trace-expand";
      action = "详情展开在 Trace::expand_calls 触顶，truncationReason 取 maxDetailEvents / detail-expansion-timeout / detailDecodeBudgetBytes 之一。compact 流按 producer 键（pid/tid/instance/isolate/functionId）再 producerSeq 排序，行预算保留的是各函数桶的前缀并集，不是连续序列；因此同窗口的 detail-producer-sequence-gap 与 detail-call-entry-missing 是该截断的派生结果（classification=derived-from-truncated-detail-window），不要当独立缺陷。本缺口本身仍是 critical：抬 maxDetailEvents、抬 detailDecodeBudgetBytes 或缩短窗口后重采，并用 details 里的 truncationProducerKey/truncationSequence 定位截断点。";
      suggest_doubled("maxDetailEvents");
    } else if (reason == "correlation-output-budget") {
      related = {"maxBytes", "maxEvents"}; stage = "correlation"; source = "v8trace-correlate";
      action = "关联输出在写入 catalog/*.jsonl 时被 store 写入预算拒绝。storeBudgetLimited 为真时这是 capture-byte-budget 或 capture-event-budget 的派生结果，先按上游预算处理，不要把它当独立缺陷。";
    } else if (reason == "native-trace-data-loss") {
      stage = "native-trace-flush"; source = "chromium-perfetto-traced-buffer";
      related = {"nativeTraceBufferKb", "categories", "durationSeconds", "maxBytes"};
      const auto stat = str(details, "stat");
      const bool kernel_loss = stat.rfind("data_loss_", 0) == 0;
      const bool patch_failure = stat.find("patches_failed") != std::string::npos;
      const auto buffer = field(options, "nativeTraceBufferKb");
      const bool buffer_at_ceiling = safe_uint(buffer) && buffer.get<uint64_t>() >= max_native_trace_buffer_kb;
      if (kernel_loss) {
        action = "data_loss_* 是 perfetto 内核侧真实丢弃，按 stat 区分 overwrite、reassembly、smb_full 等来源。先缩短 durationSeconds 或降 categories；抬 maxBytes 只放大落盘上限，不修复环内丢失。";
      } else if (patch_failure) {
        if (!(safe_uint(buffer) && buffer.get<uint64_t>() == allocatable_native_trace_buffer_kb)) suggested["nativeTraceBufferKb"] = allocatable_native_trace_buffer_kb;
        action = "patches_failed 表示 perfetto 在导出前无法把补丁写回已丢弃的 chunk。这不是本窗口事件丢失，已归入 globalCounters；缩短窗口或分段采集即可。";
      } else if (buffer_at_ceiling) {
        action = "stat " + stat + " 落在 traced_buf 环内；nativeTraceBufferKb 已到 1048576 KiB 上限；该值在本机 commit 余量下已知分配失败，采集端会按可用 commit 自动下调并保留 requested/effective 两值。按类别分段采集（HTTP 一段、jscall/opcode 一段）或把 durationSeconds 缩短到环不被写满。";
        auto duration = field(options, "durationSeconds");
        if (safe_uint(duration) && duration.get<uint64_t>() > 5) suggested["durationSeconds"] = std::max<uint64_t>(5, duration.get<uint64_t>() / 2);
        if (!(safe_uint(buffer) && buffer.get<uint64_t>() == allocatable_native_trace_buffer_kb)) suggested["nativeTraceBufferKb"] = allocatable_native_trace_buffer_kb;
      } else {
        action = "stat " + stat + " 落在 traced_buf 环内。chunks_discarded 只是生产者提交被 SMB slice 拒绝后的重试计数，单独不构成丢弃证明；只有 bytes_overwritten/chunks_overwritten 非零，或写入的 chunk 一个都没被读回，才是真实丢弃。本机实测（2026-11-24）256 MiB 环 chunks_written=65536、chunks_read=65533、chunks_discarded=610294、overwrite 全 0，解压 jscall 流 1423508 行、seq 零空洞。处置是缩短 durationSeconds 或降 categories；抬 nativeTraceBufferKb 只延后写满，不消除丢弃。524288/1048576 KiB 在本机 commit 余量下已知分配失败，采集端会按可用 commit 自动下调。";
        if (!(safe_uint(buffer) && buffer.get<uint64_t>() == allocatable_native_trace_buffer_kb)) suggested["nativeTraceBufferKb"] = allocatable_native_trace_buffer_kb;
      }
      if (budget_exhausted) suggest_doubled("maxBytes");
    } else if (reason == "native-trace-raw-byte-budget-exceeded") {
      stage = "native-trace-export"; source = "v8trace-budget-check"; related = {"maxBytes", "nativeTraceBufferKb", "durationSeconds"};
      action = "原始 trace 导出体积超过 maxBytes，采集在解码前中止。按 traceByteBudget 的 rawBytes 与 bufferKb 对照预算后再重跑。";
      suggest_doubled("maxBytes");
    } else if (reason == "native-trace-buffer-never-allocated" || reason == "native-trace-result-zero-bytes") {
      stage = "native-trace-export"; source = "chromium-perfetto-shm-allocator"; related = {"nativeTraceBufferKb", "maxBytes", "traceFlushTimeout"};
      const auto buffer = field(options, "nativeTraceBufferKb");
      const auto previous_gap = str(details, "previousGapId");
      if (!previous_gap.empty()) related.push_back("previousGapId");
      if (safe_uint(buffer) && buffer.get<uint64_t>() > 262144) suggested["nativeTraceBufferKb"] = allocatable_native_trace_buffer_kb;
      action = "结果文件在整个 traceFlushTimeout 内始终为 0 字节，并且同目录没有任何非零字节临时文件：perfetto 共享内存分配器没有分配缓冲，导出侧从未写出一个字节。判定前先查 native-output/*.tmp：Chrome 落盘形态是 <uuid>.tmp（匹配 ^[0-9a-fA-F-]{36}[.]tmp$，b91 现场 84f0238e-5384-479e-8606-4f8999a5334b.tmp 为 654,809,764 B，耗时 112 s），只要有非零字节临时文件就必须按 finalized 采纳——改名成 trace.json 再解码，不能报 buffer 分配失败。默认 traceFlushTimeout 已提到 240 s，长采集还会按 240 s 下限钳制并记录 traceFlushTimeoutClampedFrom。若确认零字节：本机实测 1048576 KiB（1 GiB）在 commit 余量约 7.6 GB 时分配失败，262144 KiB（256 MiB）可正常导出。把 nativeTraceBufferKb 降到 262144 或省略走自动值，再缩短窗口或降类别后重跑，不要用抬 buffer 处理。";
    } else if (reason == "native-trace-sort-insufficient-disk") {
      stage = "native-trace-sort"; source = "v8trace-external-sort"; related = {"maxBytes", "durationSeconds", "categories"};
      action = "外部排序在合并前发现所在卷剩余空间不足（需求约为 spool 的 2 倍加 64 MiB）。释放 release 目录下可删的中间 run 后重跑，或缩短窗口/降类别减少 spool；该缺口独立于 capture-error。";
    } else if (reason == "native-trace-flush-not-verified") {
      stage = "native-trace-flush"; source = "chromium-perfetto-traced-buffer"; related = {"traceFlushTimeout", "maxBytes"};
      action = "最终 flush 未被确认。查看 traceDiagnostics 的 finalFlushSucceeded 与浏览器 stderr；已录数据不能当成完整窗口。";
    } else if (reason == "native-trace-service-global-counter" || reason == "native-trace-service-global-counter-aggregated") {
      stage = "native-trace-flush"; source = "chromium-tracing-service"; related = {"nativeTraceBufferKb", "categories"};
      action = "tracing service 生命周期计数（如 traced_chunks_discarded）。已按 stat 聚合成单条，含 firstWindow / lastWindow / totalDelta / perWindowDelta；scope=tracing-service-lifetime，不对应本录制窗口内的 v8trace 事件丢失。只有 losses 里的条目才是本窗口数据丢失。";
    } else if (reason == "native-trace-chunks-discarded" || reason == "native-trace-chunks-discarded-backpressure" || reason == "native-trace-chunks-discarded-unattributed") {
      stage = "native-trace-flush";
      source = reason == "native-trace-chunks-discarded-unattributed" ? "chromium-tracing-service" : "chromium-perfetto-traced-buffer";
      related = {"nativeTraceBufferKb", "categories", "durationSeconds"};
      Json ring = field(details, "ringAccounting", Json::object());
      if (str(ring, "scope") == "per-buffer") {
        const auto per = field(ring, "perBuffer", Json::object());
        auto wanted = str(details, "bufferIndex");
        if (wanted.empty()) wanted = str(ring, "bufferIndex");
        if (per.is_object() && !per.empty()) {
          auto pick = per.end();
          if (!wanted.empty()) pick = per.find(wanted);
          if (pick == per.end()) pick = per.begin();
          if (pick != per.end() && pick.value().is_object()) ring = pick.value();
        } else {
          ring = Json::object();
        }
      }
      auto counter_text = [](const std::string& value) {
        return !value.empty() && std::all_of(value.begin(), value.end(), [](unsigned char c) { return std::isdigit(c) != 0; });
      };
      const auto written = str(ring, "chunksWritten"), read = str(ring, "chunksRead");
      const auto wrap = str(ring, "writeWrapCount"), discarded_chunks = str(ring, "chunksDiscarded");
      const auto overwritten_bytes = str(ring, "bytesOverwritten"), overwritten_chunks = str(ring, "chunksOverwritten");
      std::string proof;
      if (counter_text(written) || counter_text(read) || counter_text(wrap) || counter_text(discarded_chunks) || counter_text(overwritten_bytes) || counter_text(overwritten_chunks)) {
        proof = "本次观测 ringAccounting：chunksWritten=" + (counter_text(written) ? written : std::string("?"))
            + "、chunksRead=" + (counter_text(read) ? read : std::string("?"))
            + "、writeWrapCount=" + (counter_text(wrap) ? wrap : std::string("?"))
            + "、chunksDiscarded=" + (counter_text(discarded_chunks) ? discarded_chunks : std::string("?"))
            + "、bytesOverwritten=" + (counter_text(overwritten_bytes) ? overwritten_bytes : std::string("?"))
            + "、chunksOverwritten=" + (counter_text(overwritten_chunks) ? overwritten_chunks : std::string("?")) + "。";
        if (counter_text(written) && counter_text(read)) {
          const uint64_t w = decimal(written), r = decimal(read);
          proof += "written-read 差值 " + std::to_string(w > r ? w - r : 0) + " 个 chunk 未读回。";
        }
      } else {
        proof = "缺口未携带分环 ringAccounting 明细，当前采集没有可核对的环计数。";
      }
      if (reason == "native-trace-chunks-discarded") {
        action = proof + "该记录按真实丢弃处理：同一环存在 bytes_overwritten/chunks_overwritten，或写入的 chunk 一个都没被读回。缩短 durationSeconds 或降 categories；抬 nativeTraceBufferKb 只延后写满，不消除丢弃。";
      } else if (reason == "native-trace-chunks-discarded-backpressure") {
        action = proof + "该环没有 overwrite 计数且有 chunk 被读回，chunks_discarded 是生产者提交被拒后重试的背压，不是本窗口事件丢失。实测同形态 256 MiB 环 chunks_discarded=610294 时解压 jscall 流 1423508 行、seq 零空洞；不要用抬 nativeTraceBufferKb 处理。";
      } else {
        action = proof + "缺口只有 service 级 chunks_discarded，没有 traced_buf 分环统计，当前采集既不能证明也不能排除事件丢失。先让 traced_buf 分环统计进入 trace_processor_stats 后复核，不要按 critical 处理。";
      }
    } else if (reason == "native-tracing-start-ack-timeout") {
      stage = "browser-stdio"; source = "chromium-perfetto-consumer-host"; related = {"traceFlushTimeout", "durationSeconds"};
      action = "Perfetto consumer 启动时未收到全部子进程 ack，只说明 BeginTracing 开始边界未验证。trace.json 已导出且非零字节时该记录落在 notices.jsonl（classification=startup-boundary-unverified），不参与 criticalGapCount/totalGapCount；零字节时留在 gaps.jsonl（classification=export-unverified），并配合 native-trace-result-zero-bytes 处理。先查 native-output/*.tmp：出现非零字节临时文件（含 <uuid>.tmp）时按临时文件采纳处理，改名成 trace.json 后继续解码，不要按零字节失败下结论。按 evidence 与 byteOffset 读浏览器 stderr 原文，不要把它当成 flush 成功。";
    } else if (reason == "native-browser-child-disconnect") {
      stage = "browser-stdio"; source = "chromium-child-process"; related = {"durationSeconds", "recordingControl"};
      action = "浏览器子进程在采集窗口内断开。按 childProcessId 与 byteOffset 核对断开时刻；断开之后的事件可能缺失。";
    } else if (reason == "native-browser-process-fatal") {
      stage = "browser-stdio"; source = "chromium-browser-process"; related = {"headless", "durationSeconds"};
      action = "浏览器进程输出 FATAL。先读 evidence 指向的原始 stdio，再决定是否缩短窗口或更换浏览器构建。";
    } else if (reason == "detail-probed-channel-stream-missing") {
      stage = "detail-import"; source = "v8trace-detail-import";
      const auto upstream = str(details, "upstreamGap");
      const bool derived = !upstream.empty() || str(details, "classification") == "derived-from-upstream-budget";
      if (derived) {
        related = {"maxDetailEvents", "maxEvents", "maxBytes", "durationSeconds"};
        action = "该通道计数为 0 是上游预算的派生结果，不是独立通道缺陷：upstreamGap=" + upstream + " 指向的预算先耗尽，Store::event 对明细类目直接拒写，之后该通道一行都进不来。先按上游缺口处理（capture-detail-event-budget 抬 maxDetailEvents 或缩短窗口；capture-byte-budget 抬 maxBytes；capture-event-budget 抬 maxEvents），重采后本缺口应自行消失，不要当通道缺陷单独修。";
        if (upstream == "capture-detail-event-budget" || upstream.empty()) suggest_doubled("maxDetailEvents");
        if (upstream == "capture-byte-budget") suggest_doubled("maxBytes");
        if (upstream == "capture-event-budget") suggest_doubled("maxEvents");
      } else {
        related = {"jsCallDetail", "nativeDetail", "maxBytes", "durationSeconds"};
        action = "明细通道已声明但解码流缺失。核对 channel 与 jscall-writer-summary.json 的 producers 和通道计数，先确认原生侧是否真的写出了该通道事件；没有上游预算缺口时这属于真实通道缺失，不要用抬预算代替通道修复。";
      }
    } else if (reason == "detail-filter-zero-matches") {
      stage = "detail-import"; source = "v8trace-detail-filter"; related = {"jsCallDetail", "detailFilter", "detailScriptInclude"};
      action = "明细过滤器把该通道全部过滤掉。核对 detailFilter 与 catalog/scripts.jsonl 中的实际 URL；这是过滤决定，不是采集丢失，放宽表达式后重采即可。";
    } else if (reason == "detail-active-calls-at-capture-boundary") {
      stage = "detail-import"; source = "v8trace-call-lifecycle"; related = {"durationSeconds", "drainGraceMs", "jsCallDetail"};
      action = "采集边界上仍有活跃调用。这是窗口切割事实，不是统计丢失；按 count/calls 核对未收尾的调用，需要完整调用链就延长窗口或加 drainGraceMs。";
    } else if (reason == "detail-invalid-native-record" || reason == "detail-producer-sequence-gap" || reason == "detail-call-entry-missing" || reason == "jscall-writer-count-mismatch") {
      stage = "detail-import"; source = "v8trace-detail-import"; related = {"detailScriptInclude", "jsCallValues", "nativeDetail", "nativeTraceBufferKb", "durationSeconds"};
      action = "V8 明细记录不完整或函数字典丢失（常见于同一窗口存在 native-trace-data-loss / 256 MiB 环高负载丢包，导致 V8TraceFunction 元数据被覆盖或序列中断）。先收窄 detailScriptInclude、关闭 jsCallValues/nativeDetail 或缩短窗口后重采。";
    } else if (reason == "env-producer-sequence-gap" || reason == "env-writer-counter-mismatch" || reason == "env-selected-operation-missing" || reason == "env-operation-open-at-window-boundary") {
      stage = "env-import"; source = "v8-ignition-env"; related = {"envScriptInclude", "envUnknownSource", "envInventory", "nativeTraceBufferKb", "durationSeconds"};
      action = reason == "env-operation-open-at-window-boundary"
        ? "采集边界上仍有未配对的原生属性探针（operation-open-at-window-boundary），属于窗口边界切片而非补环境逻辑错误。"
        : "原生环境探针序列或计数器出现缺口（常见于同一窗口并发 trace_writer_packet_loss / envInventory 全站导出高压）。建议收窄 envScriptInclude 到具体脚本、降低 durationSeconds 或关闭 envInventory 后重采。";
    } else if (reason == "state-session-boundary-missing" || reason == "state-final-statistics-missing" || reason == "state-producer-session-unverified" || reason == "state-invalid-final-statistics" || reason == "state-writer-counter-mismatch") {
      stage = "state-import"; source = "v8trace-state-import"; related = {"wasmModules", "vmpProbe", "webSocket", "cookies", "storage", "durationSeconds"};
      action = "状态/辅助通道（wasm-module / vmp / blink-state）未观测到完整会话或统计闭环，可能源于人为截断窗口时渲染进程仍存活，或同窗 Perfetto 环丢包冲掉了数据事件但保留了统计回执；核对 critical 与 native-trace-data-loss 是否伴随出现。";    } else if (reason == "jscall-closure-boundary") {
      stage = "detail-import"; source = "v8trace-closure";
      related = {"closureBindings", "closureDepth", "closureNodes", "closureProperties", "closureScopes", "closureBindingsLimit"};
      const auto sub = str(details, "reason", "unknown");
      if (sub == "dynamic-or-module-state-not-resolved") {
        action = "闭包快照只采集已分配的词法 Context 链，不凭空物化 ES Module live binding 或 with/eval 动态绑定；该边界为结构性策略记录（critical=false, dataLost=false），非调用或包丢失。";
      } else if (sub == "depth-budget" || sub == "node-budget" || sub == "property-budget" || sub == "string-budget" || sub == "typed-array-budget" || sub == "value-graph-budget") {
        action = "闭包值图达到显式配置的观察预算（" + sub + "），已保留原始节点边界（critical=false, dataLost=false）。若需要更深的值图，按需提高 closureDepth / closureNodes / closureProperties 后重采。";
      } else {
        action = "闭包绑定出现未解析/不可用边界（" + sub + "）。核对 samples 中的 callId/pointer 与 closure-summary.json，必要时提高 closureScopes / closureBindingsLimit。";
      }
    } else if (reason == "jscall-writer-stats-missing" || reason == "jscall-final-statistics-unavailable") {
      stage = "detail-import"; source = "v8trace-call-stats"; related = {"jsCallDetail", "jsCallValues"};
      const auto timing = str(details, "emissionTiming"); const bool merged = timing == "onstop-window" || timing == "onstop-category-already-disabled" || timing == "onstop-after-buffer-handoff" || field(details, "producers").is_array();
      action = merged
        ? "生产者统计回执 V8TraceCallStats 未出现在本次 trace，但调用数据本身完整：decodedEvents/decodedEntries 已逐条解码，缺的只是生产者终值回执而不是调用事件，见 jscall-writer-summary.json。停止期发射路径本身可用：同一构建 12 秒本地夹具（jsCallDetail=true、nativeTraceBufferKb=16384）收到了该回执。本窗口缺失的成因尚未定性，candidateCauses 是待排除项：256 MiB 环在高负载下丢包、停止时 disabled-by-default-v8.jscall 类别已关（DetailSessionStart 有 TRACE_EVENT_CATEGORY_GROUP_ENABLED 守卫、停止期发射路径没有）、该窗口 producer 未注册、导出或压缩环节截断。按 candidateCauses 逐项排除：先在本窗口 trace 原始字节里数 V8TraceCallStats 命中，再核对 producer 注册与环丢包计数；抬 maxBytes 或 nativeTraceBufferKb 不能替代定性。"
        : "生产者统计回执 V8TraceCallStats 未出现在本次 trace，且 records 里没有可归属的 producer 明细。已知事实：该事件只在 tracing 停止回调（OnStop/TearDown）里发射，DetailSessionStart 有 TRACE_EVENT_CATEGORY_GROUP_ENABLED 守卫、停止期发射路径没有；但停止时类别状态是否真会丢掉事件尚未定性，同一构建 12 秒本地夹具实测能收到回执。其余候选：环丢包、producer 未注册、导出截断。调用计数由解码事件流给出，见 jscall-writer-summary.json 的 decodedEvents/decodedEntries 与 statisticsSource。按 candidateCauses 逐项排除，不要用抬高预算冒充修复。";
    } else if (reason == "native-recording-pause-window") {
      stage = "recording"; source = "v8trace-native-recording"; related = {"nativeWindowSeconds", "durationSeconds", "recordingControl", "drainGraceMs"};
      action = "自动分段在录制暂停期间让页面继续运行，暂停窗口内的页面活动完全不在 trace 里；本次暂停时长与累计值见 details.pauseMilliseconds/cumulativePauseMilliseconds。需要零缺漏的采集就把 nativeWindowSeconds 设为 0 走连续录制，不要靠缩小分段间隔掩盖这段空白。";
    } else if (reason == "http-request-open-at-flush" || reason == "request-open-at-stop") {
      stage = "http-import"; source = "chromium-network-service"; related = {"http", "durationSeconds", "recordingControl", "drainGraceMs"};
      const bool background = field(details, "openAtStopScope") == "background";
      action = background
        ? "跨域后台或长轮询请求在停止时仍未完成，已按 openAtStopScope=background 降为非 critical。核对 secFetchDest 与 requestOrigin：这类请求不在目标文档主链，不应为它延长整段窗口；需要正文就单独针对该 origin 重采。"
        : "请求在停止/flush 时仍未完成。drainGraceMs 会把 tracing 窗口向后延长同样毫秒数，让在途请求拿到结束事件；若仍出现，说明该请求在宽限期内也没完成，按窗口边界记录，不要重复相同配置。";
    } else if (reason == "http-upload-not-finalized") {
      stage = "http-import"; source = "chromium-network-service"; related = {"http", "durationSeconds", "maxBodyBytes", "drainGraceMs"};
      const bool background = field(details, "openAtStopScope") == "background";
      action = background
        ? "跨域后台上传在停止前没有完成记录，已按 openAtStopScope=background 降为非 critical。该上传不属于目标文档主链；需要正文就延长窗口并单独重采，不要为后台探测拉长整段采集。"
        : "上传请求在停止前没有完成记录，POST 正文未定稿。核对 uploadStreamId 与 request_end；需要正文就延长窗口。";
    } else if (reason == "http-no-native-requests") {
      stage = "http-import"; source = "chromium-network-service"; related = {"http", "netLog"};
      action = "http 类别已选但原生请求为零。核对 trace 是否包含 disabled-by-default-v8.http 与浏览器启动参数，不要用 NetLog 原始事件冒充已解码 HTTP。";
    } else if (reason == "script-no-native-source") {
      stage = "script-import"; source = "chromium-v8-script-events"; related = {"scripts", "maxBytes", "durationSeconds"};
      action = "scripts 已选但解码后零条脚本。先核对 native-output/trace.json 是否包含 disabled-by-default-v8.script，再核对 catalog/scripts.jsonl 与字节预算耗尽的先后顺序。";
    } else if (reason == "opcode-execution-stream-missing") {
      stage = "opcode-import"; source = "v8-ignition-opcode"; related = {"opcode", "maxBytes", "durationSeconds"};
      action = "opcode 已选但没有任何 Ignition 记录。核对 disabled-by-default-v8.opcode 类别与浏览器 --trace-opcode；若同窗有 trace loss，先按缓冲压力处理。";
    } else if (reason.find("body-budget") != std::string::npos || reason.find("body-byte-budget") != std::string::npos) {
      related = {"maxBodyBytes"}; stage = "http-body"; source = "v8trace-body-budget";
    } else if (reason.find("redirect") != std::string::npos && reason.find("body") != std::string::npos) {
      related = {"http", "redirectBodies", "maxBodyBytes"}; suggested = {{"http", true}, {"redirectBodies", true}};
      stage = "http-body"; source = "v8trace-redirect-body";
      action = "核对重定向正文生产者、响应状态和正文结束回执；参数预览不代表网络失败已解决。";
    } else if (reason == "response-body-unavailable" || reason.find("response-body-missing") != std::string::npos) {
      related = {"http", "redirectBodies", "maxBodyBytes"}; stage = "http-body"; source = "chromium-network-service";
      action = "核对实际请求状态、正文生产回执与错误；不将所有正文缺口归因于同一个开关。";
    } else if (reason == "http-native-tee-pause-gap") {
      related = {"http", "durationSeconds", "recordingControl"}; stage = "http-body"; source = "chromium-renderer-mojo-tee";
      action = "tee 在 tracing 暂停期间仍向渲染器转发字节，但无法写入 trace 记录。gapRanges 给出丢失区间与字节数，attributedToThisRecordingWindow=false：这些字节不属于当前录制窗口，正文结论保持 partial 而不是按解析失败处理。需要完整正文时把录制窗口连成一段，或缩短窗口间隔后重采。";
    } else if (reason == "pointer-interstitial-detected") {
      stage = "pointer-injection"; source = "win32-window-title-probe"; related = {"pointerClickAuto", "pointerClickAttempts", "pointerClickDelayMs", "pointerInterstitialReload", "durationSeconds"};
      action = "目标窗口标题是 Cloudflare 托管挑战页（Just a moment / Verify you are human / Checking your browser），页面上没有 Turnstile 空心方块可点。pointerInterstitialReload=false（默认）时保留同一文档持续观察，不 reload、不消耗点击预算；b82 实测空心方块约 35 s 渲染完成，同一文档另一次运行 30.4 s 已放行、再一次 74.2 s 仍未放行，放行时刻抖动而非插桩阻断。nopecha.com 2026-11-25 实测更极端：0-119 s 的 34 张截图全部只有 spinner，180.6 s 才出现 24 px 方块（confidence=1.0，坐标 198,480），所以 pointerClickDelayMs 与 durationSeconds 要按分钟级留量，等待期间不消耗点击预算。b90 起自动点击只接受 confidence>=0.85 的 18-32 px 方块和通过自身严格门槛的 8-12 px 紧凑方块：13-17 px 字形空档整段跳过，低于门槛的轮廓按 pointer-auto-checkbox-not-found 处理，保留同一文档继续轮询。true 时按 pointerClickAttempts 上限重载文档重启挑战，重载预算与点击预算分开记账。窗口到期后 pointerReleaseGraceSeconds（默认 60 s）继续只探测不点击、不 reload；若仍未放行，看 pointer-challenge-not-released 的 title/baselineTitle/graceProbes 决定是否预热 profile 或降低访问频率；这条缺口本身不是采集丢失。 details.interstitialKind 区分两种形态：managed-spinner（detected.candidates=0，页面只有 spinner 文案，不存在可点控件，reload 与延长窗口都无效）与 checkbox-widget（检测到候选方块；未点中时按 pointer-auto-checkbox-wait 与 pointer-success-probe-unwitnessed 继续定位）。检测器自 b89 起同时覆盖 24 px 标准方块与 8-12 px 紧凑方块（1 px 描边、纯白内部、左侧 24 px 全空；nopecha.com 托管页 2026-11-25 实测 8x8 外框），因此 candidates=0 才代表这一帧真的没有方块；遇到 managed-spinner 只能换 profile 或降低访问频率后重采。";
    } else if (reason == "pointer-challenge-not-released") {
      stage = "pointer-injection"; source = "win32-window-title-probe"; related = {"pointerClickAuto", "pointerInterstitialReload", "pointerClickAttempts", "pointerClickDelayMs", "durationSeconds"};
      const bool challenge_seen = field(details, "challengeSeen", true) == true;
      const bool placeholder_baseline = field(details, "baselinePlaceholder", false) == true;
      action = "采集窗口加放行宽限结束后标题仍是挑战页，pointerInjection.resolved=false。details 给出 title、baselineTitle、baselinePlaceholder、challengeSeen、clicks、attempts、autoWaits、interstitialReloads、probeCount、lastProbeAtMs、lastProbeTitle、graceSeconds、graceProbes、graceWaitMs 与 classification（challenge-not-released-within-duration-plus-grace）：clicks=0 说明整窗没有点中任何控件，interstitialReloads>0 说明挑战页被重载过，graceProbes>0 说明到期后仍在探测。challengeSeen=false 表示整个窗口既没观测到挑战页标题，也没有落地点击，此时标题差异不构成放行证据；若同一次采集仍出现 resolved=true 且 resolvedSource=periodic-title-change，属于非法组合：baseline 被加载占位标题（如 Untitled - Chromium）污染，必须回退修复而不是采信放行结论。baselinePlaceholder=true 说明 baselineTitle 本身就是占位标题，同样按污染处理。这条缺口只表示放行未被观测到，不代表注入失败或采集丢失；需要放行页证据时延长 durationSeconds 或调整 profile 后重采。";
      if (!challenge_seen) action += " 本次 challengeSeen=false：放行判定只能来自 frame-success-probe 或落地点击，periodic-title-change 一律不采信。";
      if (!challenge_seen && field(details, "resolved", false) == true) action += " 本次还带着 resolved=true，属于非法组合，先回退 baseline 修复。";
      if (placeholder_baseline) action += " 本次 baselinePlaceholder=true：baselineTitle 是占位标题，先修 baseline 再谈放行。";
    } else if (reason == "pointer-widget-absent") {
      stage = "pointer-injection"; source = "win32-frame-square-detector"; related = {"pointerClickAuto", "pointerClickDelayMs", "durationSeconds"};
      const bool spinner = str(details, "interstitialKind", "unknown") == "managed-spinner";
      action = spinner
        ? "自动复选框连续探测未命中且 candidates=0：这一帧既没有 24 px 标准方块，也没有 8-12 px 紧凑方块，属于渲染层缺口而不是检测器缺陷。先核对同一帧的 frameHash/contentNonWhiteRatio 与截图像素；整页空白时查启动参数（--in-process-gpu / --disable-gpu-compositing）与窗口合成，再谈指针注入。"
        : "自动复选框连续探测未命中但仍有方块候选：属于候选误判或遮挡。核对 candidates 与截图坐标，必要时改用 pointerClickClientX/Y 定点点击。";
    } else if (reason == "pointer-success-probe-unwitnessed") {
      stage = "pointer-injection"; source = "win32-frame-green-disc-detector"; related = {"pointerClickAuto", "pointerClickDelayMs"};
      const bool witnessed = str(details, "witness", "absent") == "present";
      const bool anchored = field(details, "usedCheckboxHint") == true;
      action = witnessed && anchored
        ? "像素成功标记出现且已锚定 checkbox（usedCheckboxHint=true），但本 run 既未点击也未见证挑战：属于非法组合。resolved 保持 false，detected 仅作取证；核对 detected.x/y 是否落在页面边缘或装饰元素上。"
        : witnessed
        ? "像素成功标记出现但检测器没有锚定到 checkbox（usedCheckboxHint=false）：绿块来自页面其它位置，属于全页扫描假阳性。核对 detected.x/y 是否远离 widget 区域，禁止把该帧当作放行证据；修正路径是让 click-auto 先定位空心方块，再由它给出 hint。"
        : "本 run 从未点击、也从未见证挑战，却探测到绿色成功标记：这是页面任意绿块被当成 Turnstile 放行标记，属于非法组合。resolved 保持 false，detected 仅作取证；核对 detected.x/y 是否落在页面边缘或装饰元素上，并记录 usedCheckboxHint=false。";
    } else if (reason == "pointer-auto-checkbox-wait") {
      stage = "pointer-injection"; source = "win32-frame-square-detector"; related = {"pointerClickAuto", "pointerClickDelayMs"};
      action = "自动复选框检测本轮未命中，采集端按 1.5 s 节拍重试且不消耗点击次数。持续命中该缺口说明画面里没有 Turnstile 空心方块（空白页、spinner 或拦截页）；b89 起 8-12 px 紧凑方块也进入候选池，b90 起 13-17 px 字形空档整段跳过（nopecha 2026-11-25 三次点击全部命中 13-14 px 段落字形），candidates=0 表示这一帧确实只有 spinner 文案；candidates>0 而未点中时看 pointer-interstitial-detected 的 interstitialKind 与 detected 坐标。拦截页另有 pointer-interstitial-detected 记录，按那条定位。";
    } else if (reason == "http-body-offset-gap") {
      related = {"http", "recordingControl"}; stage = "http-body"; source = "v8trace-http-import";
      action = "同一 requestId/方向上的 chunk offset 不连续。via=body-chunk-gap 表示缺失区间已由天然 tee 暂停声明覆盖；没有 via 字段时才是真正的导入顺序缺陷，按 requestId 查 gaps.jsonl 与 catalog/http.jsonl 对齐。";
    } else if (reason.ends_with("-folded-summary")) {
      related = {"diagnosticGapFoldThreshold"}; stage = "gap-journal-fold"; source = "v8trace-capture-store";
      action = "同类高频诊断缺口超过 diagnosticGapFoldThreshold 后已折叠汇总，避免 gaps.jsonl 膨胀；详细次数见 details.totalOccurrences。需要全量明细时显式设 diagnosticGapFoldThreshold=0。";
    }
    if (suggested.empty() && related.size() == 1) {
      auto name = related.front(); auto current = field(options, name);
      if (safe_uint(current, true)) { auto value = current.get<uint64_t>(); constexpr uint64_t limit = 9007199254740991ULL; if (value < limit) suggested[name] = value > limit / 2 ? limit : value * 2; }
      action = "核对资源余量后再调整预算；增加预算只对下一次明确启动的采集生效。";
    }
    Json identity = Json::object(); if (details.is_object()) for (auto key : {"requestId", "sessionId", "processId", "isolateId", "source", "sourceService", "file", "url", "producer", "producerStatsChannel", "phase", "channel", "stat", "childProcessId"})
      if (details.contains(key) && !details.at(key).is_structured()) identity[key] = details.at(key);
    Json diagnostic = {{"protocol", "v8trace/gap-diagnostic/1"}, {"gapSeq", field(gap, "gapSeq")}, {"reason", reason}, {"critical", critical},
      {"stage", str(details, "phase", str(details, "stage", stage))}, {"source", str(details, "source", source)},
      {"observedIdentity", identity}, {"evidenceFile", "gaps.jsonl"}, {"sourceOptionsFile", "capture-options.json"},
      {"relatedOptions", option_subset(options, related)}, {"suggestedOptions", suggested}, {"action", action}, {"requiresExplicitReview", true},
      {"suggestionScope", "option patch only; review against source capture options and choose a new output before recapture"}, {"automaticallyApplied", false}};
    if (details.is_object() && details.contains("producer") && !details.at("producer").is_structured()) diagnostic["producer"] = details.at("producer");
    return diagnostic;
}
Json capture_diagnostics(const Json& summary, const Json& options) {
  Json findings = Json::array(); uint64_t observed_critical = 0; size_t observed = 0;
  auto rows = field(summary, "gaps", Json::array());
  if (rows.is_array()) for (const auto& gap : rows) {
    if (!gap.is_object()) continue; ++observed;
    if (field(gap, "critical") == true) ++observed_critical;
    findings.push_back(gap_diagnostic(gap, options));
  }
  auto reported = field(summary, "criticalGapCount", 0);
  auto reported_critical = safe_uint(reported) ? reported.get<uint64_t>() : 0;
  return {{"protocol", "v8trace/capture-diagnostics/1"}, {"captureConclusion", field(summary, "captureConclusion")},
    {"integrityConclusion", field(summary, "integrityConclusion")}, {"reportedCriticalGaps", reported_critical},
    {"observedCriticalGaps", observed_critical}, {"unlistedCriticalGaps", reported_critical > observed_critical ? reported_critical - observed_critical : 0},
    {"observedGapRecords", observed}, {"findings", findings}, {"allGapRecords", "gaps.jsonl"},
    {"fullEvidenceNavigation", "index gaps.jsonl and read original byte pages"}, {"sourceModified", false}, {"automaticallyAppliesOptions", false}};
}
}
