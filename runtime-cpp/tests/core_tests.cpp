#include "v8trace/core.h"
#include <iostream>
#include <stdexcept>

using namespace v8trace;
namespace {
unsigned checks = 0;
void check(bool value, const char* name) { ++checks; if (!value) throw std::runtime_error(name); }
template<class F> void rejected(F fn, const char* name) { bool failed = false; try { fn(); } catch (const std::exception&) { failed = true; } check(failed, name); }
}
int main() {
  auto root = fs::temp_directory_path() / ("v8trace-cpp-test-" + uuid()); fs::create_directory(root);
  try {
    auto json = parse(R"({"a":"\ud800\u0000中\udfff","emoji":"\ud83d\ude00","n":18446744073709551615})");
    check(parse(dump(json)) == json, "lossless lone surrogate roundtrip"); check(utf16le(str(json, "a")).size() == 8, "UTF16 exact units"); check(str(json, "emoji").size() == 4, "surrogate pair normalization"); check(json["n"].get<uint64_t>() == UINT64_MAX, "uint64 exact");
    rejected([] { parse("{\"a\":1,\"a\":2}"); }, "duplicate key"); rejected([] { parse("[1,]"); }, "trailing comma"); rejected([] { parse("1x"); }, "trailing input"); rejected([] { parse("\"\\u12xx\""); }, "invalid Unicode");
    check(sha256("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA256 known answer"); std::string all; for (int i = 0; i < 256; ++i) all += char(i); check(unbase64(base64(all)) == all, "base64 all bytes"); rejected([] { unbase64("AB=="); }, "base64 canonical");
    Json o{{"maxBytes", 1048576}, {"maxEvents", 20}, {"categories", Json::array({"jscall"})}}; Store store(root / path("中文日志"), o); check(store.event("jscall", "call-entry", json), "store Unicode record"); check(!store.event("http", "request", {}), "selected categories"); auto blob = store.blob(all, "binary"); check(blob == store.blob(all, "binary"), "blob dedup"); check(file_sha256(store.filename(str(blob, "path"))) == str(blob, "sha256"), "blob exact hash"); rejected([&] { store.filename("../outside"); }, "path traversal"); auto summary = store.finalize({{"backend", "chromium-native"}}); check(summary["eventCount"] == 1 && summary["blobCount"] == 1, "store counters");
    auto filter = normalize_filter({{"jsCallDetail", true}, {"detailScriptInclude", "a.js\n目录/😀.js"}, {"nativeKinds", "api-getter,runtime"}}); check(str(filter, "token").starts_with("1;K=20;U=0;X=0;S+="), "producer filter token"); rejected([] { normalize_filter({{"jsCallDetail", true}, {"nativeKinds", "all,runtime"}}); }, "invalid kinds");
    auto trace_file = root / "trace.json"; Json events = Json::array(); for (int i : {3, 1, 2}) events.push_back({{"name", "V8TraceDetail"}, {"pid", 1}, {"tid", 2}, {"ts", i}, {"args", {{"record", dump(Json{{"producerSeq", i}, {"channel", "jscall"}})}}}}); write_json(trace_file, {{"traceEvents", events}, {"metadata", {{"trace_processor_stats", {{"traced_final_flush_succeeded", 1}}}}}});
    { Trace trace(trace_file); check(trace.has_array && trace.event_count == 3, "streaming trace parser"); int expected = 1; trace.each("detail", [&](const Json& row) { check(row.at("record").at("producerSeq") == expected++, "producer-local sort"); }); check(diagnostics(trace.properties)["finalFlushSucceeded"] == true, "flush metadata"); }
    auto opcode = [](uint64_t sequence, int window) { return Json{{"name", "V8TraceOpcode"}, {"pid", 1}, {"tid", 2}, {"ts", 0}, {"v8traceWindow", window}, {"args", {{"record", dump(Json{{"producerSeq", std::to_string(sequence)}})}}}}; };
    auto ordered_file = root / "ordered.json"; write_json(ordered_file, {{"traceEvents", Json::array({opcode(UINT64_MAX - 1, 1), opcode(UINT64_MAX, 1)})}}); auto original = file_sha256(ordered_file);
    { Trace trace(ordered_file); check(trace.sort_statistics.at("opcode").at("sortSkipped") == true, "validated monotone producer sequence skips sorting without a lossy cutoff"); uint64_t expected = UINT64_MAX - 1; trace.each("opcode", [&](const Json& row) { check(row.at("sequence") == expected++, "uint64 sequence precision retained on fast path"); }); }
    check(file_sha256(ordered_file) == original, "fast path leaves original trace bytes unchanged");
    write_json(ordered_file, {{"traceEvents", Json::array({opcode(2, 1), opcode(1, 1)})}});
    { Trace trace(ordered_file); check(trace.sort_statistics.at("opcode").at("sortSkipped") == false, "out of order producer falls back to bounded external sort"); unsigned expected = 1; trace.each("opcode", [&](const Json& row) { check(row.at("sequence") == expected++, "fallback retains complete sorted events"); }); }
    write_json(ordered_file, {{"traceEvents", Json::array({opcode(2, 1), opcode(1, 2)})}});
    { Trace trace(ordered_file); check(trace.sort_statistics.at("opcode").at("sortSkipped") == true, "new recording window precedes sequence reset in monotone validation"); }
    auto compact_call = [](uint64_t sequence, const std::string& function_id) {
      return Json{{"name", "V8TraceCall"}, {"pid", 1}, {"tid", 2}, {"ts", 0}, {"v8traceWindow", 1},
                  {"args", {{"protocol", "v8trace/call/2"}, {"valuesCaptured", false}, {"producerId", "7"}, {"isolateId", "iso"}, {"functionId", function_id}, {"functionAddress", "0x1000"}, {"functionInstanceType", 0}, {"producerSeq", std::to_string(sequence)}}}};
    };
    auto compact_function = [](const std::string& function_id) {
      Json metadata{{"functionName", "fn" + function_id}, {"functionStart", 0}, {"scriptId", 1}, {"source", Json::object()}, {"functionValue", Json::object()}};
      return Json{{"name", "V8TraceFunction"}, {"pid", 1}, {"tid", 2}, {"ts", 0}, {"v8traceWindow", 1},
                  {"args", {{"protocol", "v8trace/function/1"}, {"producerId", "7"}, {"isolateId", "iso"}, {"functionId", function_id}, {"metadata", dump(metadata)}}}};
    };
    Json compact_events = Json::array({compact_function("10"), compact_function("2"), compact_call(3, "10"), compact_call(1, "10"), compact_call(2, "2"), compact_call(4, "2")});
    auto compact_file = root / "compact.json"; write_json(compact_file, {{"traceEvents", compact_events}});
    { Trace trace(compact_file); check(trace.sort_statistics.at("detail").at("sortSkipped") == false, "compact expansion always takes the second detail sort");
      check(trace.detail_expansion.at("expansionOrderPreservesSort") == false && trace.detail_expansion.at("secondSortRequired") == true && trace.detail_expansion.at("detailStreamRows") == 0, "detail sort requirement recorded");
      Json seen = Json::object(); std::string order; uint64_t rows = 0;
      trace.each("detail", [&](const Json& row) { const auto& record = row.at("record"); const auto function_id = str(record, "functionId"); const auto sequence = record.at("producerSeq").get<uint64_t>();
        if (seen.contains(function_id)) check(seen.at(function_id).get<uint64_t>() < sequence, "expanded detail keeps per-function producer sequence monotone");
        seen[function_id] = sequence; order += function_id + ':' + std::to_string(sequence) + ' '; ++rows; });
      check(rows == 4 && seen.size() == 2, "every compact call expanded under its function dictionary");
      check(order == "10:1 2:2 10:3 2:4 ", "expanded detail follows the detail producer sequence, not compact grouping");
      const auto& whole = trace.detail_expansion;
      check(whole.at("truncated") == false && whole.at("retainedRows") == 4 && whole.at("retainedProducers") == 2 &&
            whole.at("lastExpandedSequence") == 4 && whole.at("truncationProducerKey").is_null() && whole.at("truncationSequence").is_null(),
            "an untruncated expansion records full retention and no cut point");
      check(whole.at("retainedSequenceRanges").at("1/2/instance:7/iso/10").at("min") == 1 &&
            whole.at("retainedSequenceRanges").at("1/2/instance:7/iso/10").at("max") == 3 &&
            whole.at("retainedSequenceRanges").at("1/2/instance:7/iso/10").at("count") == 2 &&
            whole.at("retainedSequenceRanges").at("1/2/instance:7/iso/2").at("min") == 2 &&
            whole.at("retainedSequenceRanges").at("1/2/instance:7/iso/2").at("max") == 4,
            "retainedSequenceRanges reports per-function min/max/count independently of the importer key");
      check(!str(whole, "truncatedWindowSemantics").empty(), "truncatedWindowSemantics states why bucket holes are expected");
    }
    {
      Trace limited(compact_file, "traceEvents", 0, 0, nullptr, 3);
      const auto& cut = limited.detail_expansion;
      check(cut.at("truncated") == true && str(cut, "truncationReason") == "maxDetailEvents" &&
            cut.at("expandedRows") == 3 && cut.at("skippedRows") == 1 &&
            cut.at("retainedRows") == 3 && cut.at("retainedProducers") == 2 && cut.at("lastExpandedSequence") == 2 &&
            str(cut, "truncationProducerKey") == "1/2/instance:7/iso/2" && cut.at("truncationSequence") == 4,
            "a mid-bucket cut names its producer, sequence and the rows that survived");
    }
    Json mixed_events = compact_events; mixed_events.push_back(Json{{"name", "V8TraceDetail"}, {"pid", 1}, {"tid", 2}, {"ts", 0}, {"args", {{"record", dump(Json{{"producerSeq", 1}, {"channel", "jscall"}})}}}});
    auto mixed_file = root / "mixed.json"; write_json(mixed_file, {{"traceEvents", mixed_events}});
    { Trace trace(mixed_file); check(trace.sort_statistics.at("detail").at("sortSkipped") == false, "native detail rows mixed with expansion still take the sort"); check(trace.detail_expansion.at("detailStreamRows") == 1, "native detail stream rows counted"); }
    auto dropped=diagnostics({{"metadata",{{"trace_processor_stats",{{"traced_buf",Json::array({{{"trace_writer_packet_loss",1},{"sequence_packet_loss",1},{"buffer_size",4194304}}})},{"packet_skipped_seq_needs_incremental_state_invalid",53}}}}}});
    check(dropped["losses"].size()==3,"nested Perfetto buffer arrays and invalid incremental state losses remain critical evidence");
    check(dump(dropped).find("traced_buf.0.trace_writer_packet_loss")!=std::string::npos,"indexed buffer loss coordinates retained");
    auto scoped = diagnostics({{"metadata", {{"trace_processor_stats", {{"traced_tracing_sessions", 1}, {"traced_chunks_discarded", 5}, {"traced_patches_discarded", 2}, {"traced_buf_chunks_discarded", Json::array({0,3})}, {"traced_invalid_packets", 1}, {"traced_final_flush_succeeded", 1}}}}}});
    check(scoped.at("globalCounters").size() == 4 && scoped.at("losses").size() == 1, "flat ring accounting moves to global counters while packet loss stays in losses");
    Store counter_store(root / "counter-gaps", {{"maxBytes", 1048576}, {"maxEvents", 20}, {"categories", Json::array({"jscall"})}});
    record_global_counters(counter_store, scoped);
    auto counter_summary = counter_store.finalize({{"captureConclusion", "collected"}});
    check(dump(counter_summary.at("gaps")).find("\"finalValue\":\"5\"") != std::string::npos && dump(counter_summary.at("notices")).find("native-trace-service-global-counter-aggregated") != std::string::npos && counter_summary.at("criticalGapCount").get<unsigned>() == 0, "numeric Perfetto lifetime counters aggregate into notices without string coercion");
    check(dump(counter_summary.at("gaps")).find("native-trace-chunks-discarded-unattributed") != std::string::npos && dump(counter_summary.at("gaps")).find("no-per-buffer-evidence") != std::string::npos && counter_summary.at("criticalGapCount").get<unsigned>() == 0, "discarded chunks without per-buffer statistics stay non-critical and ask for ring evidence");
    auto ring_backpressure = diagnostics({{"metadata", {{"trace_processor_stats", {{"traced_tracing_sessions", 1}, {"traced_buf", Json::array({Json{{"buffer_size", 268435456}, {"bytes_written", 268423168}, {"bytes_read", 268423168}, {"chunks_written", 65536}, {"chunks_read", 65533}, {"chunks_discarded", 610294}, {"bytes_overwritten", 0}, {"chunks_overwritten", 0}, {"write_wrap_count", 0}}})}, {"traced_final_flush_succeeded", 1}}}}}});
    Store ring_store(root / "counter-ring-backpressure", {{"maxBytes", 1048576}, {"maxEvents", 20}, {"categories", Json::array({"jscall"})}});
    record_global_counters(ring_store, ring_backpressure);
    auto ring_summary = ring_store.finalize({{"captureConclusion", "collected"}});
    { bool backpressureNotice=false, overwriteNotice=false; for (const auto& notice : ring_summary.at("notices")) { const auto reason=str(notice,"reason"); if (reason=="native-trace-chunks-discarded-backpressure" && dump(notice.at("details")).find("producer-backpressure-retried")!=std::string::npos) backpressureNotice=true; if (reason=="native-trace-chunks-discarded" || dump(notice.at("details")).find("ring-overwrite-observed")!=std::string::npos) overwriteNotice=true; } check(backpressureNotice && !overwriteNotice && ring_summary.at("totalGapCount").get<unsigned>()==0 && ring_summary.at("criticalGapCount").get<unsigned>()==0 && ring_summary.at("noticeCount").get<unsigned>()>=1, "a ring that drained chunks without overwriting is a backpressure notice, not data loss"); }
    auto ring_readahead = diagnostics({{"metadata", {{"trace_processor_stats", {{"traced_tracing_sessions", 1}, {"traced_buf", Json::array({Json{{"buffer_size", 268435456}, {"bytes_written", 127721472}, {"bytes_read", 127373312}, {"chunks_written", 31182}, {"chunks_read", 31097}, {"chunks_discarded", 0}, {"bytes_overwritten", 0}, {"chunks_overwritten", 0}, {"write_wrap_count", 0}, {"patches_failed", 0}, {"readaheads_failed", 133}}})}, {"traced_final_flush_succeeded", 1}}}}}});
    check(ring_readahead.at("losses").empty(), "Perfetto reader lookahead retry counter stays out of packet loss diagnostics");
    Store readahead_store(root / "counter-ring-readahead", {{"maxBytes", 1048576}, {"maxEvents", 20}, {"categories", Json::array({"jscall"})}});
    record_global_counters(readahead_store, ring_readahead);
    auto readahead_summary = readahead_store.finalize({{"captureConclusion", "collected"}});
    check(readahead_summary.at("totalGapCount").get<unsigned>() == 0 && readahead_summary.at("criticalGapCount").get<unsigned>() == 0 && dump(readahead_summary.at("notices")).find("\"readaheadsFailed\":\"133\"") != std::string::npos && dump(readahead_summary.at("notices")).find("\"ringTruncated\":false") != std::string::npos, "incremental reader lookahead retries without wrap, overwrite, or patch failure never impersonate ring truncation");
    auto ring_wrapped = diagnostics({{"metadata", {{"trace_processor_stats", {{"traced_tracing_sessions", 1}, {"traced_buf", Json::array({Json{{"buffer_size", 268435456}, {"bytes_written", 268435456}, {"bytes_read", 268423168}, {"chunks_written", 65536}, {"chunks_read", 65533}, {"chunks_discarded", 610294}, {"bytes_overwritten", 0}, {"chunks_overwritten", 0}, {"write_wrap_count", 1}}})}, {"traced_final_flush_succeeded", 1}}}}}});
    Store wrapped_store(root / "counter-ring-wrapped", {{"maxBytes", 1048576}, {"maxEvents", 20}, {"categories", Json::array({"jscall"})}});
    record_global_counters(wrapped_store, ring_wrapped);
    auto wrapped_summary = wrapped_store.finalize({{"captureConclusion", "collected"}});
    { bool truncated=false; for (const auto& gap : wrapped_summary.at("gaps")) if (str(gap,"reason")=="native-trace-ring-truncated" && dump(gap.at("details")).find("write_wrap_count")!=std::string::npos) truncated=true; check(truncated && wrapped_summary.at("criticalGapCount").get<unsigned>()==1 && wrapped_summary.at("captureConclusion")=="partial", "a record-until-full ring that wrapped is reported as a truncated window even without overwrite counters"); }
    auto ring_overwrite = diagnostics({{"metadata", {{"trace_processor_stats", {{"traced_tracing_sessions", 1}, {"traced_buf", Json::array({Json{{"chunks_written", 65536}, {"chunks_read", 65530}, {"chunks_discarded", 700000}, {"chunks_overwritten", 6}, {"bytes_overwritten", 393216}}})}, {"traced_final_flush_succeeded", 1}}}}}});
    Store overwrite_store(root / "counter-ring-overwrite", {{"maxBytes", 1048576}, {"maxEvents", 20}, {"categories", Json::array({"jscall"})}});
    record_global_counters(overwrite_store, ring_overwrite);
    auto overwrite_summary = overwrite_store.finalize({{"captureConclusion", "collected"}});
    check(dump(overwrite_summary.at("gaps")).find("native-trace-ring-truncated") != std::string::npos && dump(overwrite_summary.at("gaps")).find("bytes_overwritten") != std::string::npos && overwrite_summary.at("criticalGapCount").get<unsigned>() == 1, "an overwrite counter promotes the ring to one critical truncation verdict");
    auto multi_session = diagnostics({{"metadata", {{"trace_processor_stats", {{"traced_chunks_discarded", 5}, {"traced_tracing_sessions", 2}}}}}});
    Store multi_store(root / "counter-multi-session", {{"maxBytes", 1048576}, {"maxEvents", 20}, {"categories", Json::array({"jscall"})}});
    record_global_counters(multi_store, multi_session);
    auto multi_summary = multi_store.finalize({{"captureConclusion", "collected"}});
    check(dump(multi_summary.at("gaps")).find("native-trace-chunks-discarded") == std::string::npos && dump(multi_summary.at("notices")).find("tracing-service-lifetime") != std::string::npos && multi_summary.at("totalGapCount").get<unsigned>() == 0 && multi_summary.at("criticalGapCount").get<unsigned>() == 0, "multi-session service counters stay lifetime-scoped notices and never claim this-window data loss");
    auto no_session = diagnostics({{"metadata", {{"trace_processor_stats", {{"traced_chunks_discarded", 5}, {"traced_buf_chunks_discarded", Json::array({0,3})}}}}}});
    Store no_session_store(root / "counter-no-session", {{"maxBytes", 1048576}, {"maxEvents", 20}, {"categories", Json::array({"jscall"})}});
    record_global_counters(no_session_store, no_session);
    auto no_session_summary = no_session_store.finalize({{"captureConclusion", "collected"}});
    check(dump(no_session_summary.at("gaps")).find("native-trace-chunks-discarded") == std::string::npos && no_session_summary.at("totalGapCount").get<unsigned>() == 0 && no_session_summary.at("criticalGapCount").get<unsigned>() == 0, "missing tracing-session count never promotes lifetime counters to this-window loss");
    check(dump(scoped.at("globalCounters")).find("traced_buf.1.chunks_discarded") != std::string::npos, "flat per-buffer statistic arrays keep their ring coordinates in global counters");
    check(diagnostics({{"metadata", {{"trace_processor_stats", {{"traced_final_flush_succeeded", "1"}}}}}}).at("finalFlushSucceeded") == false, "string flush outcome never impersonates numeric proof");
    Json worker{{"sessionId","child"},{"targetId","worker-id"},{"parentSessionId","parent"},{"info",{{"type","worker"},{"url","blob:https://fixture.test/one"},{"parentId","page-id"}}}};
    Json response{{"requestId","worker-id"},{"response",{{"url","blob:https://fixture.test/one"}}}};
    Json request{{"sessionId","parent"},{"targetId","page-id"},{"requestId","worker-id"},{"recordingWindow",2},{"conclusion","pending"},{"request",{{"url","blob:https://fixture.test/one"},{"method","GET"},{"headers",{{"Cookie","original-full-value"}}}}}};
    auto original_request=dump(request);auto handoff=cdp_worker_request_handoff(worker,response,request,2,true);
    check(str(handoff,"kind")=="observed-worker-main-resource-handoff"&&str(handoff,"requestSessionId")=="parent"&&str(handoff,"responseSessionId")=="child"&&dump(request)==original_request,"worker handoff preserves original request and records both observed sessions");
    auto wrong=worker;wrong["parentSessionId"]="sibling";check(cdp_worker_request_handoff(wrong,response,request,2,true).is_null(),"same URL never joins unrelated sessions");
    wrong=worker;wrong["targetId"]="other";check(cdp_worker_request_handoff(wrong,response,request,2,true).is_null(),"worker target must equal main resource request id");
    wrong=worker;wrong["info"]["type"]="iframe";check(cdp_worker_request_handoff(wrong,response,request,2,true).is_null(),"worker rule does not guess iframe requests");
    wrong=response;wrong["response"]["url"]="blob:https://fixture.test/other";check(cdp_worker_request_handoff(worker,wrong,request,2,true).is_null(),"response URL must exactly match original request");
    wrong=request;wrong["targetId"]="other-page";check(cdp_worker_request_handoff(worker,response,wrong,2,true).is_null(),"observed parent target must match");
    wrong=request;wrong["conclusion"]="complete";check(cdp_worker_request_handoff(worker,response,wrong,2,true).is_null(),"completed request is not replayed across sessions");
    check(cdp_worker_request_handoff(worker,response,request,3,true).is_null(),"request handoff never crosses recording windows");
    wrong=request;wrong["request"]["method"]="POST";check(cdp_worker_request_handoff(worker,response,wrong,2,true).is_null(),"main script handoff does not invent POST semantics");
    Json own_session{{"sessionId","one"},{"sourceBreakpoint","8:beforeScriptExecution"}};
    Json paused{{"method","Debugger.paused"},{"sessionId","one"},{"params",{{"reason","instrumentation"},{"data",{{"scriptId","9"}}}}}};
    check(cdp_owned_source_pause(paused,own_session),"own before-execution pause can be serviced during another command");
    auto unrelated=paused;unrelated["params"]["reason"]="other";check(!cdp_owned_source_pause(unrelated,own_session),"foreign instrumentation or user debugger pause is never automatically resumed");
    unrelated=paused;unrelated["sessionId"]="other";check(!cdp_owned_source_pause(unrelated,own_session),"pause servicing cannot cross session identity");
    unrelated=own_session;unrelated.erase("sourceBreakpoint");check(!cdp_owned_source_pause(paused,unrelated),"session without installed own breakpoint is never resumed");
    unrelated=paused;unrelated["method"]="Debugger.scriptParsed";check(!cdp_owned_source_pause(unrelated,own_session),"normal events are not reordered by command wait");
    Json launch_input{{"url","http://fixture.test/"},{"output",utf8(root/"uncreated-output")},{"http",true}};
    auto normal=validate_options(launch_input,root,false);check(normal.at("disableExtensions")==false,"normal browser capture retains extension behavior by default");
    { Store launcher(root/"launch-options",normal);auto ordinary=launch_config(normal,launcher).at("args");check(std::find(ordinary.begin(),ordinary.end(),Json("--disable-extensions"))==ordinary.end(),"default launch has no extension isolation switch");normal["disableExtensions"]=true;auto isolated=launch_config(normal,launcher).at("args");check(std::find(isolated.begin(),isolated.end(),Json("--disable-extensions"))!=isolated.end(),"explicit extension isolation propagates to the real Chrome command"); }
    launch_input["disableExtensions"]="true";rejected([&]{validate_options(launch_input,root,false);},"extension isolation requires an actual boolean");
    { Store gpu_launcher(root/"launch-gpu-switch",normal);auto bare=launch_config(normal,gpu_launcher);check(normal.at("gpuInProcess")==false&&normal.at("gpuSoftwareComposite")==false&&bare.at("gpuInProcess")==false&&bare.at("gpuSoftwareComposite")==false,"normal capture defaults both GPU switches to false");check(std::find(bare.at("args").begin(),bare.at("args").end(),Json("--in-process-gpu"))==bare.at("args").end()&&std::find(bare.at("args").begin(),bare.at("args").end(),Json("--disable-gpu-compositing"))==bare.at("args").end(),"normal launch keeps GPU sandbox and hardware compositing");Json explicit_gpu=normal;explicit_gpu["gpuInProcess"]=true;explicit_gpu["gpuSoftwareComposite"]=true;auto fast=launch_config(explicit_gpu,gpu_launcher);check(std::find(fast.at("args").begin(),fast.at("args").end(),Json("--in-process-gpu"))!=fast.at("args").end()&&std::find(fast.at("args").begin(),fast.at("args").end(),Json("--disable-gpu-compositing"))!=fast.at("args").end()&&fast.at("gpuInProcess")==true&&fast.at("gpuSoftwareComposite")==true,"explicit GPU switches enable both flags");Json pointer_input=launch_input;pointer_input.erase("disableExtensions");pointer_input["pointerInjection"]=true;auto pointer_opts=validate_options(pointer_input,root,false);Store ptr_launcher(root/"launch-gpu-pointer",pointer_opts);auto ptr_launch=launch_config(pointer_opts,ptr_launcher);check(pointer_opts.at("gpuInProcess")==false&&pointer_opts.at("gpuSoftwareComposite")==false&&ptr_launch.at("gpuInProcess")==false&&ptr_launch.at("gpuSoftwareComposite")==false,"direct pointerInjection preserves hardware GPU and WebGL identity without SwiftShader");Json auto_pointer=pointer_input;auto_pointer["pointerClickAuto"]="turnstile-checkbox";auto auto_opts=validate_options(auto_pointer,root,false);Store auto_launcher(root/"launch-gpu-pointer-auto",auto_opts);auto auto_launch=launch_config(auto_opts,auto_launcher);check(auto_opts.at("gpuInProcess")==true&&auto_opts.at("gpuSoftwareComposite")==true&&auto_launch.at("gpuInProcess")==true&&auto_launch.at("gpuSoftwareComposite")==true,"pointerClickAuto auto-enables software GPU compositing for PrintWindow GDI matching"); }
    {
      auto sufficient = fit_native_trace_buffer_kb(262144, 2660000000ULL, 2660000000ULL, true);
      check(sufficient.at("effectiveKb") == 262144 && sufficient.at("downgradeSteps") == 0 && str(sufficient, "reason") == "commit-headroom-sufficient", "measured headroom keeps the requested ring size");
      auto downgraded = fit_native_trace_buffer_kb(262144, 389000000ULL, 389000000ULL, true);
      check(downgraded.at("effectiveKb") == 65536 && downgraded.at("downgradeSteps") == 2 && downgraded.at("requiredCommitBytes") == 268435456ULL && str(downgraded, "reason") == "insufficient-commit-headroom", "tight commit headroom halves the ring down to the 64 MiB floor");
      auto one_step = fit_native_trace_buffer_kb(524288, 1500000000ULL, 1500000000ULL, true);
      check(one_step.at("effectiveKb") == 262144 && one_step.at("downgradeSteps") == 1 && one_step.at("requiredCommitBytes") == 1073741824ULL, "512 MiB ring loses exactly one step before fitting the 4x margin");
      auto unmeasured = fit_native_trace_buffer_kb(262144, 0, 0, false);
      check(unmeasured.at("effectiveKb") == 262144 && unmeasured.at("downgradeSteps") == 0 && str(unmeasured, "reason") == "memory-status-unavailable", "unmeasured headroom never fabricates a downgrade");
      check(sufficient.at("ringMargin") == native_trace_ring_margin && downgraded.at("ringMargin") == native_trace_ring_margin && one_step.at("ringMargin") == native_trace_ring_margin && unmeasured.at("ringMargin") == native_trace_ring_margin, "every fit result reports the single shared ring margin constant");
      check(one_step.at("requiredCommitBytes") == one_step.at("effectiveKb").get<uint64_t>() * 1024ULL * native_trace_ring_margin, "required commit bytes derive from the shared margin, not a copied literal");
    }    for (auto& entry : fs::directory_iterator(root)) check(!utf8(entry.path().filename()).starts_with("decode-cpp-"), "owned spool cleanup");
    write_file(root / "bad.json", "{\"traceEvents\":["); rejected([&] { Trace trace(root / "bad.json"); }, "unfinished trace"); for (auto& entry : fs::directory_iterator(root)) check(!utf8(entry.path().filename()).starts_with("decode-cpp-"), "failure spool cleanup");
    fs::remove_all(root); std::cout << "PASS " << checks << " checks\n"; return 0;
  } catch (const std::exception& e) { std::cerr << "FAIL " << checks << ": " << e.what() << '\n'; fs::remove_all(root); return 1; }
}
