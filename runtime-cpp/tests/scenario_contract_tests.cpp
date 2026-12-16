#include "v8trace/scenario_contract.h"
#include "v8trace/studio.h"
#include "v8trace/edition.h"
#include <iostream>

using namespace v8trace;
namespace {
unsigned checks = 0;
void check(bool value, const char* message) { ++checks; if (!value) throw std::runtime_error(message); }
template<class F> void reject(F action, const char* message) { bool failed = false; try { action(); } catch (const std::exception&) { failed = true; } check(failed, message); }
}
int main() {
  auto root = fs::temp_directory_path() / ("v8trace-scenario-" + uuid()); fs::create_directory(root);
  try {
    auto assets = path(V8TRACE_SCENARIO_ASSETS); auto catalog = scenario_catalog(assets);
    check(catalog.at("presets").size() == 21, "all presets have a contract");
    Json base{{"url", "https://fixture.test/"}, {"output", utf8(root / "not-created")}};
    for (const auto& preset : presets(assets)) {
      auto input = base; input["preset"] = preset.at("id");
      if (field(preset, "requiresScriptScope") == true) input["detailScriptInclude"] = "fixture.js";
      auto before = input; auto report = preflight_capture(input, assets, false);
      if (preset.at("available") == false) {
        check(report.at("ok") == false && report.at("scenarioContract").at("editionAllowed") == false, "edition rejection retains requested contract");
        continue;
      }
      check(report.at("ok") == true && report.at("rawOptions") == input && input == before, "structural preflight preserves input");
      auto plan = report.at("plan"); auto contract = plan.at("scenarioContract");
      check(contract == report.at("scenarioContract") && contract.at("browserVerified") == false, "plan/preflight share effective contract");
      check(contract.at("catalogSha256") == catalog.at("catalogSha256"), "raw catalog hash binds contract");
      for (const auto& producer : contract.at("requiredProducers"))
        check(producer.at("satisfied") == true && producer.at("producer") == capabilities(plan).at(str(producer, "capability")), "required producer matches actual engine coverage");
      for (const auto& dependency : contract.at("dependencies")) check(dependency.at("satisfied") == true, "all effective dependencies satisfied");
      for (auto it = contract.at("budgets").begin(); it != contract.at("budgets").end(); ++it) check(plan.at(it.key()) == it.value(), "exact effective budgets");
      auto explicit_input = preset.at("options"); explicit_input.update(input);
      check(validate_options(explicit_input, assets, false) == plan, "explicit UI-style options and preset CLI options normalize identically");
      if (field(preset, "requiresScriptScope") == true) {
        auto missing = input; missing.erase("detailScriptInclude"); reject([&] { validate_options(missing, assets, false); }, "required scope not silently expanded");
        missing["detailScriptInclude"] = "*\n??"; reject([&] { validate_options(missing, assets, false); }, "global scope rejected");
      }
      if (str(preset.at("options"), "transport") == "native" && field(preset.at("options"), "http") == true)
        check(plan.at("redirectBodies") == true, "native HTTP presets retain redirect body producer");
    }
    auto input = base; input["preset"] = "env-protocol"; input["maxBytes"] = 123456789; input["customField"] = Json{{"value", "完整😀"}};
    auto report = preflight_capture(input, assets, false);
    check(report.at("ok") == true && report.at("plan").at("scenarioContract").at("budgets").at("maxBytes") == 123456789, "non-MiB budget stays exact");
    check(report.at("unknownFields") == Json::array({"customField"}) && report.at("plan").at("customField") == input.at("customField"), "unknown fields retained and disclosed");
    auto pointer_input = base; pointer_input["pointerInjection"] = true; pointer_input["pointerClickAuto"] = "turnstile-checkbox";
    pointer_input["pointerInterstitialReload"] = false; pointer_input["pointerReleaseGraceSeconds"] = 120;
    auto pointer_report = preflight_capture(pointer_input, assets, false);
    check(pointer_report.at("unknownFields") == Json::array() && pointer_report.at("plan").at("pointerReleaseGraceSeconds") == 120 && pointer_report.at("plan").at("pointerInterstitialReload") == false, "pointer reliability switches are registered options");
    check(!fs::exists(root / "not-created"), "preflight creates no capture");
    input["chromePath"] = utf8(root / "missing-browser.exe");
    report = preflight_capture(input, assets);
    check(report.at("ok") == false && report.at("browserVerified") == false && report.at("scenarioContract").at("browserVerified") == false, "missing browser never claims verified");
    auto manual = base; manual["http"] = true;
    check(validate_options(manual, root, false).at("scenarioContract").at("available") == false, "manual legacy assets retain engine validation");
    auto bad_catalog = catalog;
    for (auto& producer : bad_catalog["contract"]["producers"]) if (str(producer, "option") == "http") producer["capability"] = "fixture.missing";
    write_json(root / "scenario_presets.json", bad_catalog);
    reject([&] { validate_options(manual, root, false); }, "unknown required producer explicitly rejected");
    bad_catalog["contract"].erase("budgets"); write_json(root / "scenario_presets.json", bad_catalog);
    reject([&] { scenario_catalog(root); }, "incompatible assets fail clearly");
    auto options = Json{{"http", true}, {"redirectBodies", false}, {"maxBytes", 123456789}, {"maxEvents", 100000}, {"maxBodyBytes", 65536}};
    Json gap{{"gapSeq", 9}, {"reason", "response-body-unavailable"}, {"critical", true}, {"details", {{"requestId", "req-7"}, {"source", "network-service"}, {"phase", "body-read"}}}};
    auto diagnostic = gap_diagnostic(gap, options);
    check(diagnostic.at("source") == "network-service" && diagnostic.at("stage") == "body-read" && diagnostic.at("observedIdentity").at("requestId") == "req-7", "source/stage/identity are observed");
    check(diagnostic.at("suggestedOptions").empty(), "generic body failure not misdiagnosed as redirect switch");
    gap["reason"] = "redirect-body-missing"; diagnostic = gap_diagnostic(gap, options);
    check(diagnostic.at("suggestedOptions").at("redirectBodies") == true && diagnostic.at("automaticallyApplied") == false, "redirect suggestion explicit, never applied");
    gap["reason"] = "capture-byte-budget"; diagnostic = gap_diagnostic(gap, options);
    check(diagnostic.at("suggestedOptions").at("maxBytes") == 246913578 && options.at("maxBytes") == 123456789, "budget patch exact and source unchanged");
    gap["reason"] = "fixture-unknown"; gap["details"] = Json::object(); diagnostic = gap_diagnostic(gap, options);
    check(diagnostic.at("source") == "unknown" && diagnostic.at("stage") == "unknown" && diagnostic.at("suggestedOptions").empty(), "missing evidence stays unknown");
    gap["reason"] = "jscall-writer-stats-missing"; gap["details"] = Json{{"producer", "22388/6752/instance:1"}};
    diagnostic = gap_diagnostic(gap, options);
    check(diagnostic.at("source") == "v8trace-call-stats" && diagnostic.at("producer") == "22388/6752/instance:1", "producer identity never overwrites the mapped source");
    check(diagnostic.at("suggestedOptions").empty(), "missing producer statistics is not patched by raising budgets");
    {
      auto segmented = options; segmented["nativeWindowSeconds"] = 20; segmented["durationSeconds"] = 200;
      Json pause_gap{{"gapSeq", 12}, {"reason", "native-recording-pause-window"}, {"critical", false},
        {"details", {{"segment", 2}, {"pauseMilliseconds", 54300}, {"cumulativePauseMilliseconds", 54900}}}};
      auto pause_diagnostic = gap_diagnostic(pause_gap, segmented);
      check(pause_diagnostic.at("stage") == "recording" && pause_diagnostic.at("source") == "v8trace-native-recording", "a recording pause keeps its own stage and source");
      check(str(pause_diagnostic, "action").find("nativeWindowSeconds") != std::string::npos, "the pause action points at the continuous recording switch");
      check(pause_diagnostic.at("relatedOptions").at("nativeWindowSeconds") == 20 && pause_diagnostic.at("automaticallyApplied") == false, "the pause evidence names the observed segmentation without applying anything");
    }
    {
      auto loss = options; loss["nativeTraceBufferKb"] = 1048576; loss["durationSeconds"] = 30;
      Json lost{{"gapSeq", 1}, {"reason", "native-trace-data-loss"}, {"critical", true}, {"details", {{"stat", "traced_buf.0.chunks_discarded"}}}};
      auto discarded = gap_diagnostic(lost, loss);
      check(discarded.at("stage") == "native-trace-flush" && discarded.at("source") == "chromium-perfetto-traced-buffer", "traced buffer loss keeps its producing stage and source");
      check(discarded.at("suggestedOptions").at("durationSeconds") == 15 && !discarded.at("suggestedOptions").contains("maxBytes"), "buffer at the measured ceiling halves the window instead of raising maxBytes");
      check(str(discarded, "action").find("chunks_discarded") != std::string::npos && str(discarded, "action").find("1048576") != std::string::npos, "discarded chunk action names the stat and the measured buffer ceiling");
      lost["details"]["stat"] = "traced_buf.0.patches_failed";
      auto patched = gap_diagnostic(lost, loss);
      check(str(patched, "action").find("patches_failed") != std::string::npos && str(patched, "action") != str(discarded, "action"), "patch failure is distinguished from chunk discard");
      check(!patched.at("suggestedOptions").contains("maxBytes"), "patch failure never suggests a larger write budget");
      auto below = loss; below["nativeTraceBufferKb"] = 524288;
      auto raised = gap_diagnostic(lost, below);
      check(raised.at("suggestedOptions").at("nativeTraceBufferKb") == 262144 && !raised.at("suggestedOptions").contains("maxBytes"), "below the ceiling the advice pins the measured 256 MiB ceiling instead of doubling");
      Json ring_gap{{"gapSeq", 11}, {"reason", "native-trace-chunks-discarded"}, {"critical", true},
        {"details", {{"ringAccounting", {{"chunksWritten", "16384"}, {"chunksRead", "16382"}, {"writeWrapCount", "1"}, {"chunksDiscarded", "45513"}}}}}};
      auto ring_diagnostic = gap_diagnostic(ring_gap, options);
      const auto ring_action = str(ring_diagnostic, "action");
      check(ring_diagnostic.at("stage") == "native-trace-flush" && ring_diagnostic.at("source") == "chromium-perfetto-traced-buffer", "single-session discarded chunks keep the traced buffer stage and source");
      check(ring_action.find("16384") != std::string::npos && ring_action.find("16382") != std::string::npos && ring_action.find("45513") != std::string::npos && ring_action.find("writeWrapCount=1") != std::string::npos, "ring accounting exposes written/read/wrap/discarded evidence");
      check(ring_action.find("差值 2") != std::string::npos, "written-read delta is computed from ring accounting");
      check(ring_action.find("零丢失") == std::string::npos, "discarded chunks are never described as zero loss");
      Json per = Json::object();
      per["0"] = Json{{"chunksWritten", "65536"}, {"chunksRead", "65533"}, {"writeWrapCount", "1"}, {"chunksDiscarded", "610294"}, {"bytesOverwritten", "0"}, {"chunksOverwritten", "0"}};
      Json nested_gap{{"gapSeq", 12}, {"reason", "native-trace-chunks-discarded-backpressure"}, {"critical", false},
        {"details", {{"bufferIndex", "0"}, {"ringAccounting", {{"scope", "per-buffer"}, {"perBuffer", per}}}}}};
      auto nested_action = str(gap_diagnostic(nested_gap, options), "action");
      check(nested_action.find("65536") != std::string::npos && nested_action.find("610294") != std::string::npos && nested_action.find("背压") != std::string::npos, "nested per-buffer ring accounting resolves the reported buffer index");
      Json unattributed_gap{{"gapSeq", 13}, {"reason", "native-trace-chunks-discarded-unattributed"}, {"critical", false}, {"details", Json::object()}};
      auto unattributed = gap_diagnostic(unattributed_gap, options);
      check(unattributed.at("source") == "chromium-tracing-service" && str(unattributed, "action").find("没有 traced_buf 分环统计") != std::string::npos, "unattributed discarded chunks ask for per-buffer statistics instead of claiming loss");
      for (const auto& timing : {"onstop-window", "onstop-category-already-disabled", "onstop-after-buffer-handoff"}) {
        Json merged{{"gapSeq", 2}, {"reason", "jscall-writer-stats-missing"}, {"critical", false}, {"details", {{"emissionTiming", timing}, {"producers", Json::array({"40612/1552/instance:1"})}}}};
        auto merged_diagnostic = gap_diagnostic(merged, options);
        const auto merged_action = str(merged_diagnostic, "action");
        check(merged_action.find("candidateCauses") != std::string::npos, "call-statistics gap lists candidate causes instead of asserting one");
        check(merged_action.find("尚未定性") != std::string::npos, "call-statistics gap marks the cause as unestablished");
        check(merged_action.find("12 秒本地夹具") != std::string::npos, "call-statistics gap records the local counter-evidence for the stop-time path");
        check(merged_action.find("decodedEvents/decodedEntries") != std::string::npos, "call-statistics gap keeps decoded counters as the evidence source");
        check(merged_action.find("真因") == std::string::npos && merged_action.find("静默丢弃") == std::string::npos, "call-statistics gap does not assert an unproven drop mechanism");
      }
      Json single{{"gapSeq", 3}, {"reason", "jscall-writer-stats-missing"}, {"critical", false}, {"details", {{"emissionTiming", "onstop-window"}, {"producer", "40612/1552/instance:1"}}}};
      const auto single_action = str(gap_diagnostic(single, options), "action");
      check(single_action.find("尚未定性") != std::string::npos && single_action.find("生产者统计回执") != std::string::npos, "single-producer call-statistics gap states the fact and leaves the cause open");
      Json unclassified{{"gapSeq", 4}, {"reason", "jscall-final-statistics-unavailable"}, {"critical", false}, {"details", Json::object()}};
      check(str(gap_diagnostic(unclassified, options), "action").find("candidateCauses") != std::string::npos, "unclassified call-statistics gap uses the no-evidence branch and lists candidate causes");
    }
    for (const auto& conclusion : {"collected", "failed"}) {
      auto summary = Json{{"captureConclusion", conclusion}, {"integrityConclusion", "complete"}, {"criticalGapCount", 0}, {"gaps", Json::array()}};
      auto before = summary; diagnostic = capture_diagnostics(summary, options);
      check(summary == before && diagnostic.at("captureConclusion") == conclusion && diagnostic.at("integrityConclusion") == "complete", "diagnostics never rewrite failed/complete conclusions");
    }
    const std::vector<std::pair<std::string, std::string>> mapped{
      {"capture-byte-budget", "store-budget|v8trace-capture-store"},
      {"capture-event-budget", "store-budget|v8trace-capture-store"},
      {"native-trace-data-loss", "native-trace-flush|chromium-perfetto-traced-buffer"},
      {"native-trace-raw-byte-budget-exceeded", "native-trace-export|v8trace-budget-check"},
      {"native-trace-flush-not-verified", "native-trace-flush|chromium-perfetto-traced-buffer"},
      {"native-trace-service-global-counter", "native-trace-flush|chromium-tracing-service"},
      {"native-trace-chunks-discarded", "native-trace-flush|chromium-perfetto-traced-buffer"},
      {"native-trace-chunks-discarded-backpressure", "native-trace-flush|chromium-perfetto-traced-buffer"},
      {"native-trace-chunks-discarded-unattributed", "native-trace-flush|chromium-tracing-service"},
      {"native-tracing-start-ack-timeout", "browser-stdio|chromium-perfetto-consumer-host"},
      {"native-browser-child-disconnect", "browser-stdio|chromium-child-process"},
      {"native-browser-process-fatal", "browser-stdio|chromium-browser-process"},
      {"jscall-closure-boundary", "detail-import|v8trace-closure"},
      {"jscall-writer-stats-missing", "detail-import|v8trace-call-stats"},
      {"jscall-final-statistics-unavailable", "detail-import|v8trace-call-stats"},
      {"detail-probed-channel-stream-missing", "detail-import|v8trace-detail-import"},
      {"detail-active-calls-at-capture-boundary", "detail-import|v8trace-call-lifecycle"},
      {"detail-invalid-native-record", "detail-import|v8trace-detail-import"},
      {"env-producer-sequence-gap", "env-import|v8-ignition-env"},
      {"env-operation-open-at-window-boundary", "env-import|v8-ignition-env"},
      {"state-session-boundary-missing", "state-import|v8trace-state-import"},
      {"state-final-statistics-missing", "state-import|v8trace-state-import"},
      {"state-invalid-final-statistics", "state-import|v8trace-state-import"},
      {"detail-decode-budget", "detail-expansion|v8trace-trace-expand"},
      {"detail-filter-zero-matches", "detail-import|v8trace-detail-filter"},
      {"http-request-open-at-flush", "http-import|chromium-network-service"},
      {"http-upload-not-finalized", "http-import|chromium-network-service"},
      {"http-no-native-requests", "http-import|chromium-network-service"},
      {"script-no-native-source", "script-import|chromium-v8-script-events"},
      {"opcode-execution-stream-missing", "opcode-import|v8-ignition-opcode"},
      {"pointer-interstitial-detected", "pointer-injection|win32-window-title-probe"},
      {"pointer-challenge-not-released", "pointer-injection|win32-window-title-probe"},
      {"pointer-widget-absent", "pointer-injection|win32-frame-square-detector"},
      {"pointer-success-probe-unwitnessed", "pointer-injection|win32-frame-green-disc-detector"}};
    for (const auto& [reason, expected] : mapped) {
      Json gap{{"gapSeq", 1}, {"reason", reason}, {"critical", true}, {"details", Json::object()}};
      auto diagnostic = gap_diagnostic(gap, options); auto at = expected.find('|');
      check(diagnostic.at("stage") == expected.substr(0, at) && diagnostic.at("source") == expected.substr(at + 1), "observed native gap reason keeps its producing stage and source");
    }
    {
      Json gap{{"gapSeq", 3}, {"reason", "pointer-challenge-not-released"}, {"critical", false}, {"details", {{"title", "Just a moment..."}, {"baselineTitle", "Just a moment..."}, {"clicks", 0}, {"interstitialReloads", 1}}}};
      auto diagnostic = gap_diagnostic(gap, options);
      check(str(diagnostic, "action").find("baselineTitle") != std::string::npos && str(diagnostic, "action").find("resolved=false") != std::string::npos && str(diagnostic, "action").find("graceProbes") != std::string::npos && str(diagnostic, "action").find("graceSeconds") != std::string::npos && str(diagnostic, "action").find("challenge-not-released-within-duration-plus-grace") != std::string::npos && str(diagnostic, "action").find("challengeSeen") != std::string::npos, "pointer release gap describes the unresolved state, the grace fields, the classification and the challenge witness");
    }
    {
      Json gap{{"gapSeq", 4}, {"reason", "pointer-interstitial-detected"}, {"critical", false}, {"details", {{"title", "Just a moment..."}, {"interstitialKind", "managed-spinner"}}}};
      auto diagnostic = gap_diagnostic(gap, options);
      check(str(diagnostic, "action").find("interstitialKind") != std::string::npos && str(diagnostic, "action").find("managed-spinner") != std::string::npos && str(diagnostic, "action").find("checkbox-widget") != std::string::npos, "interstitial gap explains both widget shapes");
    }
    {
      Json derived{{"gapSeq", 5}, {"reason", "detail-probed-channel-stream-missing"}, {"critical", false},
                   {"details", {{"channel", "native"}, {"budgetExhausted", true}, {"storeBudgetRefused", true},
                                {"classification", "derived-from-upstream-budget"},
                                {"cause", "detail-event-budget-consumed-by-other-channel"},
                                {"upstreamGap", "capture-detail-event-budget"}}}};
      auto diagnostic = gap_diagnostic(derived, Json{{"maxDetailEvents", 1000}});
      check(str(diagnostic, "action").find("派生") != std::string::npos &&
            str(diagnostic, "action").find("capture-detail-event-budget") != std::string::npos &&
            str(diagnostic, "action").find("不要当通道缺陷") != std::string::npos,
            "derived probed-channel gap points at the upstream budget instead of the channel");
      check(diagnostic.at("suggestedOptions").at("maxDetailEvents") == 2000, "derived detail-budget gap suggests doubling maxDetailEvents");
      Json direct{{"gapSeq", 5}, {"reason", "detail-probed-channel-stream-missing"}, {"critical", true}, {"details", {{"channel", "native"}}}};
      auto direct_diagnostic = gap_diagnostic(direct, Json::object());
      check(str(direct_diagnostic, "action").find("不要用抬预算代替通道修复") != std::string::npos &&
            !direct_diagnostic.at("suggestedOptions").contains("maxDetailEvents"),
            "channel-missing without an upstream budget keeps the channel repair wording");
    }
    {
      Json gap{{"gapSeq", 6}, {"reason", "pointer-widget-absent"}, {"critical", false},
               {"details", {{"title", "cloudflare turnstile - Chromium"}, {"interstitialKind", "managed-spinner"},
                            {"consecutiveMisses", 16}, {"candidates", 0}, {"frameHash", "e35affa0d3c55579"},
                            {"contentNonWhiteRatio", 0.0799}}}};
      auto diagnostic = gap_diagnostic(gap, options);
      check(str(diagnostic, "action").find("frameHash") != std::string::npos
          && str(diagnostic, "action").find("--in-process-gpu") != std::string::npos
          && str(diagnostic, "stage") == "pointer-injection",
          "widget-absent gap points at the render layer and the GPU launch switches");
    }
    {
      // b86 peet.ws: a 30x30 green block at x=56 on the page edge was reported
      // as a released Turnstile with clicks=0 and challengeSeen=false.
      Json gap{{"gapSeq", 7}, {"reason", "pointer-success-probe-unwitnessed"}, {"critical", false},
               {"details", {{"detected", {{"found", true}, {"x", 56}, {"y", 410}, {"width", 30}, {"height", 30}, {"usedCheckboxHint", false}}},
                            {"clicks", 0}, {"challengeSeen", false}, {"witness", "absent"}, {"usedCheckboxHint", false}}}};
      auto diagnostic = gap_diagnostic(gap, options);
      check(str(diagnostic, "action").find("非法组合") != std::string::npos
          && str(diagnostic, "action").find("usedCheckboxHint") != std::string::npos
          && str(diagnostic, "stage") == "pointer-injection",
          "unwitnessed pixel success mark is flagged as an illegal release combination");
    }
    {
      // b84 peet.ws: the baseline was the launcher tab "Untitled - Chromium", so the
      // real page title looked like a release at 4.4 s with clicks=0 and attempts=0.
      Json gap{{"gapSeq", 5}, {"reason", "pointer-challenge-not-released"}, {"critical", false},
               {"details", {{"title", "cloudflare turnstile - Chromium"}, {"baselineTitle", "Untitled - Chromium"},
                            {"baselinePlaceholder", true}, {"challengeSeen", false}, {"clicks", 0},
                            {"attempts", 0}, {"resolved", true}}}};
      auto diagnostic = gap_diagnostic(gap, options);
      check(str(diagnostic, "action").find("challengeSeen") != std::string::npos
          && str(diagnostic, "action").find("属于非法组合") != std::string::npos
          && str(diagnostic, "action").find("本次 challengeSeen=false") != std::string::npos
          && str(diagnostic, "action").find("baselinePlaceholder=true") != std::string::npos,
          "periodic-title-change without challengeSeen is flagged as an illegal combination");
    }
    {
      Json gap{{"gapSeq", 6}, {"reason", "pointer-challenge-not-released"}, {"critical", false},
               {"details", {{"title", "Just a moment..."}, {"baselineTitle", "nopecha.com"},
                            {"baselinePlaceholder", false}, {"challengeSeen", true}, {"clicks", 1}}}};
      auto diagnostic = gap_diagnostic(gap, options);
      check(str(diagnostic, "action").find("本次 challengeSeen=false") == std::string::npos
          && str(diagnostic, "action").find("本次 baselinePlaceholder=true") == std::string::npos,
          "a challenge-seen release gap keeps the plain guidance");
    }
    {
      Json gap{{"gapSeq", 8}, {"reason", "detail-decode-budget"}, {"critical", true},
               {"details", {{"truncationReason", "maxDetailEvents"}, {"truncationProducerKey", "17/29/instance:1/ab/2"},
                            {"truncationSequence", 2}, {"retainedRows", 4}}}};
      auto diagnostic = gap_diagnostic(gap, options);
      check(str(diagnostic, "stage") == "detail-expansion" && str(diagnostic, "source") == "v8trace-trace-expand"
          && str(diagnostic, "action").find("truncationProducerKey") != std::string::npos
          && str(diagnostic, "action").find("truncationSequence") != std::string::npos
          && str(diagnostic, "action").find("derived-from-truncated-detail-window") != std::string::npos,
          "decode-budget gap separates the cut from its derived holes and names the truncation point");
      auto suggested = gap_diagnostic(gap, Json{{"maxDetailEvents", 4000}}).at("suggestedOptions");
      check(suggested.contains("maxDetailEvents") && suggested.at("maxDetailEvents") == 8000,
          "decode-budget gap recommends a doubled explicit row budget");
    }
    auto plan_options = Json{{"maxBytes", 268435456ULL}, {"durationSeconds", 60}, {"opcode", true}, {"jsCallDetail", true}, {"nativeDetail", true}, {"correlations", true}};
    auto plan = capture_budget_plan(plan_options);
    check(plan.at("protocol") == "v8trace/budget-plan/1" && plan.at("projectedExceedsBudget") == true && plan.at("shortfallBytes").get<uint64_t>() > 0, "budget plan exposes the raw+decoded shortfall");
    check(plan.at("recommendedMaxBytes").get<uint64_t>() > plan_options.at("maxBytes").get<uint64_t>() && plan.at("recommendedNativeTraceBufferKb").get<uint64_t>() == 262144, "budget plan recommends explicit headroom without applying it");
    check(plan.at("automaticallyApplied") == false && plan.at("reasons").size() == 2, "budget plan reasons stay advisory");
    auto explicit_buffer = base; explicit_buffer["http"] = true; explicit_buffer["nativeTraceBufferKb"] = 1048576;
    check(validate_options(explicit_buffer, assets, false).at("nativeTraceBufferKb") == 1048576, "explicit native trace buffer survives normalization up to the measured ceiling");
    for (auto bad : {Json(4095), Json(1048577)}) { auto value = explicit_buffer; value["nativeTraceBufferKb"] = bad; reject([&] { validate_options(value, assets, false); }, "native trace buffer clamp is enforced at the measured 1 GiB ceiling"); }
    {
      Store store(root / "conclusion", Json{{"maxBytes", 1000000}, {"maxEvents", 100000}});
      store.gap("capture-byte-budget", {{"maxBytes", 1000000}, {"nextBytes", 2000000}});
      check(store.budget_limited(), "byte budget gap marks later import gaps as budget exhausted");
      auto summary = store.finalize({{"captureConclusion", "collected"}});
      check(summary.at("captureConclusion") == "partial" && summary.at("integrityConclusion") == "partial", "critical gaps downgrade a collected conclusion");
      check(summary.at("conclusionReason") == "criticalGaps=1" && summary.at("conclusionReasons").size() == 2, "downgrade reasons are explicit");
      check(summary.at("diagnostics").at("findings").at(0).at("suggestedOptions").at("maxBytes") == 2000000, "summary diagnostics see the effective maxBytes");
    }
    {
      Store store(root / "conclusion-multi", Json{{"maxBytes", 1000000}, {"maxEvents", 100000}});
      store.gap("jscall-writer-stats-missing", {{"producer", "1/2/instance:1"}});
      store.gap("http-request-open-at-flush", {{"requestId", "req-open"}});
      auto summary = store.finalize({{"captureConclusion", "collected"}});
      check(summary.at("conclusionReasons").size() == 3 && summary.at("conclusionReasons").at(1) == "jscall-writer-stats-missing"
            && summary.at("conclusionReasons").at(2) == "http-request-open-at-flush", "every hit gap reason is listed in encounter order");
    }
    {
      Store store(root / "stdio", Json{{"maxBytes", 1000000}, {"maxEvents", 100000}});
      fs::create_directories(store.root / "native-output");
      write_file(store.filename("native-output/browser-stderr.log"),
          "[20864:26100:1121/144404.456:ERROR:services\\resource_coordinator\\memory_instrumentation\\coordinator_impl.cc:244] Memory dump request failed due to disconnected child process 8592\n"
          "[7032:39932:1121/144405.721:ERROR:services\\tracing\\perfetto\\consumer_host.cc:309] Trace writer lost disconnected child process 8593\n", true);
      import_browser_stdio(store);
      auto summary = store.finalize({{"captureConclusion", "collected"}});
      auto gaps = summary.at("gaps");
      auto notices = summary.at("notices");
      check(gaps.size() == 1, "a memory instrumentation dump failure is not a capture gap");
      check(notices.size() == 1 && str(notices.at(0), "reason") == "native-browser-memory-dump-request-failed"
            && notices.at(0).at("details").at("childProcessId") == 8592
            && str(notices.at(0).at("details"), "sourceService") == "resource_coordinator"
            && str(notices.at(0).at("details"), "classification") == "memory-instrumentation-client-disconnect"
            && notices.at(0).at("details").at("affectsTraceStream") == false,
            "the memory instrumentation client disconnect is kept as a notice with its own evidence");
      check(gaps.at(0).at("critical") == true && gaps.at(0).at("details").at("sourceService") == "tracing"
            && gaps.at(0).at("details").at("affectsTraceStream") == true, "tracing-service disconnect stays critical");
      check(summary.at("captureConclusion") == "partial", "only the tracing-service disconnect downgrades the conclusion");
    }
    {
      Store store(root / "failure", Json{{"maxBytes", 1000000}, {"maxEvents", 100000}});
      store.gap("capture-error", {{"error", "fixture"}});
      auto summary = store.finalize({{"captureConclusion", "failed"}});
      check(summary.at("captureConclusion") == "failed" && summary.at("conclusionReasons").at(0) == "criticalGaps=1;conclusionRetained=failed", "a failed conclusion is never rewritten");
    }
    {
      Store store(root / "capture", options);
      for (unsigned i = 0; i < 251; ++i) store.gap("fixture-unknown", {{"phase", "observed-phase"}, {"raw", std::string("原始\0值", 10)}});
      auto summary = store.finalize({{"captureConclusion", "failed"}});
      check(summary.at("captureConclusion") == "failed" && summary.at("integrityConclusion") == "partial" && summary.at("criticalGapCount") == 251, "critical gaps still reject complete");
      check(summary.at("diagnostics").at("findings").size() == 200 && summary.at("diagnostics").at("unlistedCriticalGaps") == 51, "bounded summary explicitly accounts for omitted critical rows");
      unsigned rows = 0; lines(store.filename("gaps.jsonl"), [&](const Json& row) {
        ++rows; check(row.at("details").at("raw") == std::string("原始\0值", 10), "raw gap value retained");
        check(row.at("diagnostic").at("gapSeq") == rows && row.at("diagnostic").at("stage") == "observed-phase", "all journal gaps have actionable or explicit unknown diagnostics");
      });
      check(rows == 251 && file_sha256(store.filename("gaps.jsonl")) == str(summary.at("gapJournal"), "sha256"), "full journal and hash remain bound");
    }
    {
      auto fold_opts = options;
      fold_opts["diagnosticGapFoldThreshold"] = 5;
      Store store(root / "folded-capture", fold_opts);
      for (unsigned i = 0; i < 25; ++i) store.gap("high-noise-gap", {{"seq", i}}, false);
      auto summary = store.finalize({{"captureConclusion", "collected"}});
      check(summary.at("totalGapCount") == 25 && summary.at("criticalGapCount") == 0, "gap folding retains exact logical gap counts");
      check(summary.at("gapJournal").at("foldThreshold") == 5 && summary.at("gapJournal").at("foldedRecords") == 20, "gap folding records threshold and folded count in journal receipt");
      unsigned rows = 0; bool saw_folded_summary = false;
      lines(store.filename("gaps.jsonl"), [&](const Json& row) {
        ++rows;
        if (str(row, "reason") == "high-noise-gap-folded-summary") {
          saw_folded_summary = true;
          check(row.at("details").at("foldedOccurrences") == 20 && row.at("details").at("totalOccurrences") == 25, "folded summary details accurate");
        }
      });
      check(rows == 6 && saw_folded_summary, "folded gaps journal writes threshold detail rows plus one summary line");
    }
    fs::remove_all(root); std::cout << "PASS " << checks << " scenario-contract checks\n"; return 0;
  } catch (const std::exception& error) {
    std::cerr << "FAIL " << error.what() << "\nfixture " << utf8(root) << "\n"; return 1;
  }
}
