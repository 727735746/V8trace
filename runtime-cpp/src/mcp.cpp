#include "v8trace/mcp.h"
#include "v8trace/edition.h"
#include "v8trace/arsenal.h"
#include "v8trace/causality.h"
#include "v8trace/causal_queries.h"
#include "v8trace/studio.h"
#include "v8trace/recording.h"
#include "v8trace/pftrace_reader.h"
#include "v8trace/vmp_probe.h"
#include "v8trace/taint.h"
#include "v8trace/jit_trace.h"
#include "trace_search_internal.h"
#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <future>
#include <iostream>
#include <limits>
#include <mutex>

namespace v8trace {
using trace_search::require;
namespace {
McpConfig index_io_config(McpConfig value) { value.search.index_dir = io_path(value.search.index_dir); return value; }
constexpr std::string_view modern = "2026-07-28", legacy = "2025-11-25";
bool is_supported_legacy_version(std::string_view v) {
  return v == "2025-11-25" || v == "2025-06-18" || v == "2025-03-26";
}
constexpr std::string_view version_key = "io.modelcontextprotocol/protocolVersion";
const std::string instructions = "C++ trace search. One explicit process-wide active line file and one capture; close before switching. Open immutable finalized logs. Poll get_file_status until ready. Line numbers are 1-based; next_line is the continuation cursor, never a silently truncated success. Start with small bounded queries. Search does not execute log content. V8 metadata links are evidence, not proof of complete synchronous/asynchronous causality or restored algorithms. Exact raw bytes are available through export_lines or v8trace_read_evidence base64.";
struct RpcFailure : std::runtime_error {
  int code,status; Json data;
  RpcFailure(int c,std::string message,int s=400,Json d=nullptr):std::runtime_error(std::move(message)),code(c),status(s),data(std::move(d)){}
};
void rpc_require(bool condition,int code,const std::string& message,int status=400,Json data=nullptr){if(!condition)throw RpcFailure(code,message,status,std::move(data));}
Json schema(std::string type,std::string description="") { Json value{{"type",std::move(type)}}; if(!description.empty())value["description"]=std::move(description);return value; }
Json integer(uint64_t minimum=0){return {{"type","integer"},{"minimum",minimum}};}
Json nullable(Json value){value["type"]=Json::array({value.at("type"),"null"});return value;}
Json tool(std::string name,std::string description,Json properties,Json required,bool readonly=true){
  return {{"name",std::move(name)},{"description",std::move(description)},{"inputSchema",{{"type","object"},{"properties",std::move(properties)},{"required",std::move(required)}}},{"annotations",{{"readOnlyHint",readonly},{"destructiveHint",!readonly},{"openWorldHint",false}}}};
}
Json tools(){
  auto empty=Json::array();Json list=Json::array();auto start=integer(1),count=integer();
  list.push_back(tool("open_file","Open one immutable log under source-root; background sparse index. Poll get_file_status. Close before another file.",{{"path",schema("string")},{"force_rebuild",schema("boolean")}},Json::array({"path"})));
  list.push_back(tool("get_file_status","Index state, bytes, line count, speed, ETA or failure. One active line file per server process.",Json::object(),empty));
  list.push_back(tool("close_file","Cancel current index admission and release active file; existing read snapshots finish, reusable cache retained.",Json::object(),empty));
  list.push_back(tool("read_lines","Read exact line span with original CRLF/LF retained; lossy_utf8 declares invalid-byte replacement. Use small spans or export raw bytes.",{{"start_line",start},{"line_count",count}},Json::array({"start_line","line_count"})));
  list.push_back(tool("search_lines","Ordered literal or bounded RE2 UTF-8 regex search. No cross-line matching. Regex is RE2, not the Rust regex dialect. Resume at next_line; all limit flags are explicit.",{{"pattern",schema("string")},{"start_line",start},{"max_scan_lines",count},{"max_matches",nullable(integer(1))},{"regex",nullable(schema("boolean"))},{"case_sensitive",nullable(schema("boolean"))}},Json::array({"pattern","start_line","max_scan_lines"})));
  list.push_back(tool("export_lines","Atomically export raw line bytes only under export-root. Parent must exist. Existing destination requires overwrite=true. Source is never overwritten.",{{"start_line",start},{"line_count",count},{"output_path",schema("string")},{"overwrite",schema("boolean")}},Json::array({"start_line","line_count","output_path"}),false));
  list.push_back(tool("v8trace_open_capture","Index finalized V8Trace capture under source-root. Supports optional async=true (poll with v8trace_capture_status) and auto-skips FTS5 on oversized >16 MiB causality journals with LIKE fallback. Does not launch a browser.",{{"capture",schema("string")},{"async",schema("boolean")},{"onlyCategories",schema("array")},{"skipFtsCategories",schema("array")}},Json::array({"capture"})));
  list.push_back(tool("v8trace_capture_status","Current capture index state/progress and real indexing boundaries; no invented causal completion.",Json::object(),empty));
  list.push_back(tool("v8trace_close_capture","Cancel pending capture indexing and release the capture; existing queries retain their snapshot.",Json::object(),empty));
  Json filters=Json::object();for(auto key:{"category","script","function","request","window","call","operation","activation","process","isolate","producer","session","context","url","identity","causalProducer","causalEpoch","causalTask","callExact","parentCall","httpResource","text","after"})filters[key]=schema("string");filters["limit"]={{"type","integer"},{"minimum",1},{"maximum",200}};filters["direction"]={{"type","string"},{"enum",Json::array({"forward","backward"})}};
  list.push_back(tool("v8trace_query","Exact metadata filters plus optional FTS5 full-text 'text' search for JSCall/opcode/native/HTTP/script evidence. Returns source file, line, hash, rowId, generation, preview boundaries and nextCursor. These are viewer-only filters, not producer instrumentation.",filters,empty));
  list.push_back(tool("v8trace_read_evidence","Read a rowId or validated content-addressed blob reference in exact base64 chunks (up to 65536 bytes). Pass generation from query to reject stale rows; use nextOffset until hasMore=false.",{{"rowId",schema("string")},{"generation",schema("string")},{"reference",schema("object")},{"offset",integer()},{"limit",{{"type","integer"},{"minimum",1},{"maximum",65536}}}},empty));
  list.push_back(tool("v8trace_deobfuscate","Trace-guided + JS AST deobfuscation on the active capture (or optional capture under source-root): lexical proxy/wrapper folding, control-flow unflattening (CFF), opaque predicate & dead-branch pruning, debugger stripping, escape decode, dynamic+static runtime JSCall string substitution, constant fold, and bracket simplification. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"script",schema("string")},{"scriptId",schema("string")},{"inlineComments",schema("boolean")},{"runtimeAssisted",schema("boolean")},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_diff_env","WebIDL-aware environment diff (v8trace/env-diff/2) comparing active capture (or optional capture) against an optional target_capture under source-root to pinpoint first divergence, confirmed absent properties, exact prototype descriptors, and synthesize env-patch-skeleton.js. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"target_capture",schema("string")},{"script",schema("string")},{"limit",{{"type","integer"},{"minimum",1},{"maximum",1000000}}},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_diff_captures","Compare active capture (or optional capture) against another capture under source-root across HTTP status/headers/postBody SHA-256, exceptions, and environment divergence. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"other_capture",schema("string")},{"url",schema("string")},{"output_path",schema("string")}},Json::array({"other_capture"}),false));
  list.push_back(tool("v8trace_diff_external","Compare active capture (or optional capture) against an external HAR 1.2 file (under source-root or export-root) or inline har object across HTTP statuses, request headers, cookies, and postBody SHA-256. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"har_path",schema("string")},{"har",schema("object")},{"url",schema("string")},{"layer",{{"type","string"},{"enum",Json::array({"auto","network","document","all"})}}},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_export_replay","Export filtered HTTP requests and binary postBody/response blobs from the active capture (or optional capture) as HAR 1.2 JSON and/or runnable Python (chrome_tls, curl_cffi, requests) replay script, deduplicating document/network layers and auto-prepending cookie/token prerequisites by default. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"requestId",schema("string")},{"url",schema("string")},{"format",{{"type","string"},{"enum",Json::array({"har","python","both"})}}},{"pythonClient",{{"type","string"},{"enum",Json::array({"chrome_tls","curl_cffi","requests"})}}},{"layer",{{"type","string"},{"enum",Json::array({"auto","network","document","all"})}}},{"deduplicateLayers",schema("boolean")},{"includePrerequisites",schema("boolean")},{"limit",{{"type","integer"},{"minimum",1},{"maximum",2000}}},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_slice_root","Extract minimal pure-calc slice for a target HTTP request: proven causal call DAG, referenced scripts, HTTP target & paired WebCrypto test vectors (Professional) or explicit request-window slice (Community). Optional capture overrides active capture; output_path is confined under export-root.",{{"capture",schema("string")},{"rootId",schema("string")},{"url",schema("string")},{"requestId",schema("string")},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_fingerprint_radar","Scan the active capture (or optional capture) across 12 anti-bot probe categories and detect 12 commercial anti-bot families with recommended preset. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"script",schema("string")},{"limit",{{"type","integer"},{"minimum",1},{"maximum",1000000}}},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_export_html_report","Generate a zero-CDN offline single-file interactive HTML arsenal report v2 bundling Fingerprint Radar, HTTP Waterfall Timeline, 200 vs 403 Diff, AST Original-vs-Deobfuscated Diff, SVG Taint DAG + JS/Python code (Professional), WebIDL EnvDiff + Truth Bundle, and Hex/Binary Protocol Inspector. Optional capture overrides active capture; output_path is confined under export-root.",{{"capture",schema("string")},{"other_capture",schema("string")},{"script",schema("string")},{"url",schema("string")},{"sinkValue",schema("string")},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_search_scripts","Full-text or RE2 regex search across all captured scripts in the active capture (or optional capture), deduplicated by SHA-256, returning script URL, scriptId, line/column and context snippet. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"pattern",schema("string")},{"regex",schema("boolean")},{"caseSensitive",schema("boolean")},{"script",schema("string")},{"maxMatches",{{"type","integer"},{"minimum",1},{"maximum",2000}}},{"maxMatchesPerScript",{{"type","integer"},{"minimum",1},{"maximum",200}}},{"output_path",schema("string")}},Json::array({"pattern"}),false));
  list.push_back(tool("v8trace_extract_crypto","Aggregate cryptographic evidence from WebCrypto checkpoints, JSCall/Native crypto calls, script magic constants, Whitebox AES/SM4 tables, modified S-Box diffs, and RSA/ECC DER/PEM/JWK keys in the active capture (or optional capture). Optional output_path is confined under export-root.",{{"capture",schema("string")},{"script",schema("string")},{"limit",{{"type","integer"},{"minimum",1},{"maximum",5000}}},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_triage","One-shot reverse-engineering triage report over the active capture (or optional capture): integrity health, 12-dimension/12-family anti-bot radar, suspicious API endpoints, top obfuscated scripts, high-order crypto summary, and recommended next MCP tools. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_preflight","Validate a V8Trace capture configuration JSON without launching a browser or writing files. Reports normalized plan, capabilities, budget plan, warnings, and validation errors.",{{"options",schema("object")}},Json::array({"options"}),true));
  list.push_back(tool("v8trace_decode_payload","Zero-schema binary protocol decoder (Protobuf, gRPC/gRPC-Web/grpc-web-text, MessagePack+Ext, CBOR+float16, JWT/JWE, standalone gzip/zstd/deflate/br). Pass inline base64/hex OR inspect a requestId/url body from the active capture (or optional capture). Optional output_path is confined under export-root.",{{"capture",schema("string")},{"format",{{"type","string"},{"enum",Json::array({"auto","protobuf","grpc","msgpack","cbor","jwt","compressed"})}}},{"base64",schema("string")},{"hex",schema("string")},{"requestId",schema("string")},{"url",schema("string")},{"bodyKind",{{"type","string"},{"enum",Json::array({"auto","post","response"})}}},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_export_env_bundle","Export observed browser truth from the active capture (or optional capture) as standardized env-bundle.json plus runnable verify-env-bundle.js assertions for d8/chrome-v8-env/Node. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"script",schema("string")},{"limit",{{"type","integer"},{"minimum",1},{"maximum",1000000}}},{"output_path",schema("string")}},empty,false));
  Json capture_props{{"url",schema("string")},{"output_name",schema("string")},{"chromePath",schema("string")},{"preset",schema("string")},{"durationSeconds",{{"type","integer"},{"minimum",1},{"maximum",300}}},{"headless",schema("boolean")},{"normalizeHeadlessUa",schema("boolean")},{"uaBrandProfile",schema("string")},{"userAgent",schema("string")},{"language",schema("string")},{"acceptLanguage",schema("string")},{"timezone",schema("string")},{"geoProfile",schema("string")},{"viewport",schema("object")},{"proxyServer",schema("string")},{"proxyBypassList",schema("string")},{"webrtcPolicy",schema("string")},{"ignoreCertErrors",schema("boolean")},{"profileDir",schema("string")},{"profileSeed",schema("string")},{"disableQuic",schema("boolean")},{"forceQuicOrigins",schema("array")},{"extensions",schema("array")},{"http",schema("boolean")},{"netLog",schema("boolean")},{"scripts",schema("boolean")},{"consoleEvents",schema("boolean")},{"exceptionEvents",schema("boolean")},{"contextEvents",schema("boolean")},{"hooks",schema("boolean")},{"envAbsentProbe",schema("boolean")},{"envInterfaceProbe",schema("boolean")},{"envHostMutation",schema("boolean")},{"envInventory",schema("boolean")},{"envScriptInclude",schema("string")},{"envScriptExclude",schema("string")},{"jsCallDetail",schema("boolean")},{"jsCallValues",schema("boolean")},{"nativeDetail",schema("boolean")},{"detailScriptInclude",schema("string")},{"detailScriptExclude",schema("string")},{"jsFunctionInclude",schema("string")},{"jsFunctionExclude",schema("string")},{"opcode",schema("boolean")},{"opcodeScriptInclude",schema("string")},{"opcodeScriptExclude",schema("string")},{"opcodeFunctionInclude",schema("string")},{"opcodeFunctionExclude",schema("string")},{"selectiveJit",schema("boolean")},{"wasm",schema("boolean")},{"wasmModules",schema("boolean")},{"closureBindings",schema("boolean")},{"webSocket",schema("boolean")},{"cookies",schema("boolean")},{"storage",schema("boolean")},{"indexedDB",schema("boolean")},{"vmpProbe",schema("boolean")},{"httpRootTrace",schema("boolean")},{"domTrace",schema("boolean")},{"cryptoTrace",schema("boolean")},{"recordingControl",schema("boolean")},{"startPaused",schema("boolean")},{"startTrigger",schema("object")},{"stopTrigger",schema("object")},{"deterministicSeed",schema("object")},{"scriptOverrides",schema("array")},{"wasmOverrides",schema("array")},{"networkOverrides",schema("array")},{"actions",schema("array")},{"pointerInjection",schema("boolean")},{"pointerClickAuto",schema("string")},{"pointerClickX",schema("number")},{"pointerClickY",schema("number")},{"pointerClickClientX",integer()},{"pointerClickClientY",integer()},{"pointerClickDelayMs",integer()},{"pointerHumanTrajectory",schema("boolean")},{"pointerHoldMs",integer()},{"gpuInProcess",schema("boolean")},{"gpuSoftwareComposite",schema("boolean")},{"gpuFallback",{{"type","string"},{"enum",Json::array({"none","in-process","software"})}}},{"causalNoiseFilter",{{"type","string"},{"enum",Json::array({"none","renderer-and-http"})}}},{"diagnosticGapFoldThreshold",{{"type","integer"},{"minimum",0},{"maximum",100000}}},{"traceFlushStallMs",{{"type","integer"},{"minimum",0},{"maximum",600000}}},{"maxEvents",integer(1)},{"maxBytes",integer(1)},{"nativeRecordMode",schema("string")},{"nativeTraceBufferKb",integer(4096)},{"extraOptions",schema("object")}};
  list.push_back(tool("v8trace_run_capture","Execute a bounded native zero-CDP capture directly from MCP and write the new capture folder under source-root (immediately inspectable via v8trace_open_capture or direct capture= parameter). Supports authenticated HTTP/SOCKS5 proxy bridge, geo/timezone/viewport consistency, persistent profileDir, declarative zero-CDP actions[], selectiveJit, state channels, script/WASM/network-v3/WS overrides, deterministic seed, UA/UA-CH normalization, HTTP/3 QUIC, unpacked extensions, dual-gate triggers, and extraOptions passthrough.",capture_props,Json::array({"url","output_name"}),false));
  list.push_back(tool("v8trace_stealth_selfcheck","Run the built-in 16-check loopback zero-CDP anti-detection & native override v3 self-check suite (webdriver, CDP stack trap, Headless UA normalization, UA-CH brand consistency, native ICU timezone alignment, script/WASM/network-v3 preflight mock & POST body rewrite, deterministic clocks). Optional output_path is confined under export-root.",{{"chromePath",schema("string")},{"headless",schema("boolean")},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_verify_replay","Verify replay parity between the active baseline capture (or optional capture) and another capture under source-root on target endpoint HTTP status, headers, body SHA-256, and anti-bot signals. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"other_capture",schema("string")},{"url",schema("string")},{"expectedStatus",{{"type","integer"},{"minimum",100},{"maximum",599}}},{"output_path",schema("string")}},Json::array({"other_capture"}),false));
  list.push_back(tool("v8trace_verify_purecalc","Automatically execute a local Python/JS/d8 pure-calc script against multi-sample real inputs and observed env truth extracted from the active capture (or optional capture), comparing byte-for-byte against captured outputs and pinpointing first divergence offset. Supports sinkHeader, sinkQueryParam, sinkBodyField (nested JSON/form), sinkCookie, layer deduplication, and sticky prevResponses. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"scriptFile",schema("string")},{"code",schema("string")},{"language",{{"type","string"},{"enum",Json::array({"python","js"})}}},{"engine",{{"type","string"},{"enum",Json::array({"auto","python","node","d8"})}}},{"enginePath",schema("string")},{"functionName",schema("string")},{"url",schema("string")},{"layer",{{"type","string"},{"enum",Json::array({"auto","network","document","all"})}}},{"sinkHeader",schema("string")},{"sinkQueryParam",schema("string")},{"sinkBodyField",schema("string")},{"sinkCookie",schema("string")},{"samples",schema("array")},{"maxSamples",{{"type","integer"},{"minimum",1},{"maximum",200}}},{"timeoutMs",{{"type","integer"},{"minimum",1000},{"maximum",60000}}},{"output_path",schema("string")}},empty,false));
  // v2.10.0 Discovery, Pftrace & Async Capture Workflow tools (11 tools)
  list.push_back(tool("v8trace_list_captures","List finalized capture directories under source-root with summary.json metadata (url, conclusion, integrity, startedAt, totalBytes).",{{"limit",{{"type","integer"},{"minimum",1},{"maximum",500}}}},empty,true));
  list.push_back(tool("v8trace_list_scripts","List captured scripts from catalog/scripts.jsonl (deduplicated by SHA-256) without building a SQLite index. Uses optional capture or active capture.",{{"capture",schema("string")},{"filter",schema("string")},{"limit",{{"type","integer"},{"minimum",1},{"maximum",2000}}}},empty,true));
  list.push_back(tool("v8trace_get_script","Retrieve bounded UTF-8 source slice of a captured script by scriptId, url substring, or sha256 without building a SQLite index. Uses optional capture or active capture.",{{"capture",schema("string")},{"scriptId",schema("string")},{"url",schema("string")},{"sha256",schema("string")},{"offset",integer()},{"limit",{{"type","integer"},{"minimum",1},{"maximum",262144}}}},empty,true));
  list.push_back(tool("v8trace_list_requests","List captured HTTP requests from events/http.jsonl (or catalog/resources.jsonl fallback) with requestId, method, url, status, layer, and body sizes without building a SQLite index. Supports * / ? glob url patterns.",{{"capture",schema("string")},{"url",schema("string")},{"method",schema("string")},{"layer",{{"type","string"},{"enum",Json::array({"auto","network","document","all"})}}},{"status",{{"type","integer"},{"minimum",100},{"maximum",599}}},{"limit",{{"type","integer"},{"minimum",1},{"maximum",2000}}}},empty,true));
  list.push_back(tool("v8trace_list_presets","List built-in scenario presets from scenario_presets.json with description and configured options.",Json::object(),empty,true));
  list.push_back(tool("v8trace_convert_pftrace","Convert a raw Perfetto .pftrace file under source-root to Chrome Trace JSON under export-root using the built-in pure C++ streaming protobuf decoder.",{{"input_path",schema("string")},{"output_path",schema("string")},{"maxBytes",integer(1024)}},Json::array({"input_path","output_path"}),false));
  list.push_back(tool("v8trace_jit_dump","Stream-decode binary zero-alloc JIT trace (events/jit-trace.v8jt + jit-meta.v8jm + jit-objects.v8jo) via mmap and format per-instruction disassembly with reconstructed concrete GPR/XMM/memory/Smi/HeapObject values. Uses optional capture or active capture.",{{"capture",schema("string")},{"limit",{{"type","integer"},{"minimum",1},{"maximum",50000}}},{"offset",integer()},{"filter",schema("string")},{"tier",schema("string")},{"output_path",schema("string")}},empty,true));
  list.push_back(tool("v8trace_start_capture","Start a non-blocking background native zero-CDP capture job under source-root. Returns jobId immediately; poll with v8trace_job_status, pause/resume via v8trace_pause_recording/v8trace_resume_recording, or abort with v8trace_cancel_job.",capture_props,Json::array({"url","output_name"}),false));
  list.push_back(tool("v8trace_job_status","Inspect status, progress, recordingState, and final summary of a background capture job by jobId (or list all jobs if jobId is omitted).",{{"jobId",schema("string")}},empty,true));
  list.push_back(tool("v8trace_cancel_job","Request cancellation of a running background capture job by jobId.",{{"jobId",schema("string")}},Json::array({"jobId"}),false));
  list.push_back(tool("v8trace_pause_recording","Dynamically pause recording on a running background capture job (requires recordingControl=true).",{{"jobId",schema("string")}},Json::array({"jobId"}),false));
  list.push_back(tool("v8trace_resume_recording","Dynamically resume recording on a paused background capture job (requires recordingControl=true).",{{"jobId",schema("string")}},Json::array({"jobId"}),false));
  if (!professional_edition()) return list;
  list.push_back(tool("v8trace_vmp_analyze","Multi-dispatcher JSVMP cluster discovery, isolated virtual opcode fetch histogram, CFG + structured pseudo-JS lifting (v8trace/vmp/1, vmp-decompiler/4) on the active capture (or optional capture). Professional edition only. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"script",schema("string")},{"maxIrSteps",{{"type","integer"},{"minimum",1},{"maximum",5000}}},{"maxRecords",{{"type","integer"},{"minimum",1},{"maximum",2000000}}},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_taint_slice","Offline semantic backward taint & VMP dataflow slicing (v8trace/taint/1) over Ignition Opcode, DrumBrake WASM (including JS<->WASM memory bridging, i64/BigInt, and memory.grow/global/table state), JSCall/Native, and Env catalogs on the active capture (or optional capture). Professional edition only. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"script",schema("string")},{"compare_capture",schema("string")},{"sinkKind",{{"type","string"},{"enum",Json::array({"auto","http","crypto","jscall","opcode","wasm","value"})}}},{"sinkUrl",schema("string")},{"sinkRequestId",schema("string")},{"sinkHeader",schema("string")},{"sinkValue",schema("string")},{"sinkFunction",schema("string")},{"sinkCallId",schema("string")},{"sinkSlot",schema("string")},{"sinkSeq",integer()},{"sinkOffset",integer()},{"sinkByteOffset",integer()},{"sinkByteLength",integer(1)},{"taintIndexOnLookup",schema("boolean")},{"taintControlOnBranch",schema("boolean")},{"maskVmpDispatcher",schema("boolean")},{"emitCode",{{"type","string"},{"enum",Json::array({"both","js","python","none"})}}},{"maxSliceSteps",{{"type","integer"},{"minimum",1},{"maximum",20000}}},{"maxRecords",{{"type","integer"},{"minimum",1},{"maximum",4000000}}},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_taint_forward","Sound bit-level / byte-level / multi-source forward taint propagation (v8trace/taint-forward/1) across all 657 V8 Wasm opcodes, 212 Ignition bytecodes, and 569 x64/Maglev ops over binary JIT traces (.v8jt) or JSONL timelines. Professional edition only. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"mode",{{"type","string"},{"enum",Json::array({"auto","jit","timeline"})}}},{"script",schema("string")},{"sources",schema("array")},{"propagateCarry",schema("boolean")},{"taintIndexOnLookup",schema("boolean")},{"maxRecords",{{"type","integer"},{"minimum",1},{"maximum",4000000}}},{"maxReportEvents",{{"type","integer"},{"minimum",1},{"maximum",10000}}},{"output_path",schema("string")}},empty,false));
  list.push_back(tool("v8trace_taint_intersect","Forward ∩ Backward bidirectional taint intersection algorithm extractor (v8trace/taint-intersect/1) stripping both input-independent constants/VMP-dispatchers and output-independent dead code, emitting compact core steps, multi-source influence matrix, and JS/Python pure-calc skeletons. Professional edition only. Optional output_path is confined under export-root.",{{"capture",schema("string")},{"mode",{{"type","string"},{"enum",Json::array({"auto","jit","timeline"})}}},{"script",schema("string")},{"sources",schema("array")},{"sinkReg",schema("string")},{"sinkMemAddr",schema("string")},{"sinkMemSize",integer(1)},{"sinkIdx",integer()},{"sinkValue",schema("string")},{"sinkUrl",schema("string")},{"sinkHeader",schema("string")},{"propagateCarry",schema("boolean")},{"maskVmpDispatcher",schema("boolean")},{"useValueIndex",schema("boolean")},{"maxRecords",{{"type","integer"},{"minimum",1},{"maximum",4000000}}},{"maxReportEvents",{{"type","integer"},{"minimum",1},{"maximum",10000}}},{"output_path",schema("string")}},empty,false));
  Json causal_page{{"capture",schema("string")},{"limit",{{"type","integer"},{"minimum",1},{"maximum",500}}},{"cursor",schema("string")},{"offset",integer()},{"generation",schema("string")}};
  list.push_back(tool("v8trace_causal_roots","Index native HTTP-root causal evidence and page observed roots with real completion boundaries. Read-only source; no idle-based completion or algorithm restoration claim.",causal_page,empty));
  auto causal_root=causal_page;causal_root["rootId"]=schema("string");
  causal_root["direction"]={{"type","string"},{"enum",Json::array({"upstream","downstream"})}};
  list.push_back(tool("v8trace_causal_root","Inspect an exact opaque HTTP root, pending nodes, proof status and reasons. Pass rootId and generation from causal_roots.",causal_root,Json::array({"rootId","generation"})));
  list.push_back(tool("v8trace_causal_nodes","Page exact root descendants including sync/async/resource and matched native wire edges. Missing/ambiguous bridges remain explicit gaps.",causal_root,Json::array({"rootId","generation"})));
  causal_root["kindPrefix"]={{"type","string"},{"enum",Json::array({"","crypto-","dom-","http-"})}};
  list.push_back(tool("v8trace_causal_checkpoints","Page observed crypto copied-input/result, DOM and HTTP checkpoints on the request's proven ancestor path by default. Includes exact source references and raw byte chunks. Structural provenance is not full parameter dataflow or custom-VM semantic recovery.",causal_root,Json::array({"rootId","generation"})));
  auto function_options=causal_root;function_options.erase("offset");function_options.erase("kindPrefix");function_options["limit"]={{"type","integer"},{"minimum",1},{"maximum",200}};function_options["channel"]={{"type","string"},{"enum",Json::array({"jscall","native","opcode","wasm","http"})}};function_options["includeAfterRequest"]=schema("boolean");function_options["script"]=schema("string");function_options["function"]=schema("string");
  list.push_back(tool("v8trace_request_functions","Page every recorded selected function/method activation on an HTTP root's exact sync/async causal path, including recursion and repeated calls. Use rowId and row generation with read_evidence for full arguments/results/exceptions. Request position is exact only where producer-local counters prove it; unknown positions remain explicit.",function_options,Json::array({"rootId","generation"})));
  return list;
}
void validate_arguments(const Json& definition,const Json& arguments){
  rpc_require(arguments.is_object(),-32602,"Tool arguments must be an object");auto s=definition.at("inputSchema");
  for(const auto& key:s.at("required"))rpc_require(arguments.contains(key.get<std::string>()),-32602,"Missing argument: "+key.get<std::string>());
  for(const auto& [key,val]:arguments.items()){(void)val;rpc_require(s.at("properties").contains(key),-32602,"Unknown argument: "+key);}
  for(const auto& [key,rule]:s.at("properties").items()){
    if(!arguments.contains(key))continue;const auto& item=arguments.at(key);auto type=rule.at("type");
    auto accepts=[&](const std::string& expected){if(expected=="null")return item.is_null();if(expected=="string")return item.is_string();if(expected=="boolean")return item.is_boolean();if(expected=="object")return item.is_object();if(expected=="array")return item.is_array();if(expected=="integer")return item.is_number_integer();if(expected=="number")return item.is_number();return false;};
    bool valid=false;if(type.is_array()){for(const auto& choice:type)valid=valid||accepts(choice.get<std::string>());}else valid=accepts(type.get<std::string>());
    rpc_require(valid,-32602,"Invalid argument type: "+key);
    if(item.is_number_integer()){
      if(rule.contains("minimum"))rpc_require((item.is_number_unsigned()||item.get<int64_t>()>=0)&&item.get<uint64_t>()>=rule.at("minimum").get<uint64_t>(),-32602,"Argument below minimum: "+key);
      if(rule.contains("maximum"))rpc_require(item.get<uint64_t>()<=rule.at("maximum").get<uint64_t>(),-32602,"Argument above maximum: "+key);
    }
    if(rule.contains("enum"))rpc_require(std::find(rule.at("enum").begin(),rule.at("enum").end(),item)!=rule.at("enum").end(),-32602,"Invalid argument value: "+key);
  }
}
std::string decoded_header(std::string value){
  if(value.starts_with("=?base64?")&&value.ends_with("?=")){
    try{auto encoded=value.substr(9,value.size()-11);auto decoded=unbase64(encoded);rpc_require(base64(decoded)==encoded,-32020,"Malformed encoded Mcp-Name header");return decoded;}catch(const RpcFailure&){throw;}catch(...){throw RpcFailure(-32020,"Malformed encoded Mcp-Name header");}
  }
  return value;
}
std::string era(const Json& request,McpContext& context){
  auto params=field(request,"params",Json::object()),meta=field(params,"_meta",Json::object());auto version=str(meta,version_key);auto method=str(request,"method");
  const bool is_modern=!version.empty()||method=="server/discover"||(context.http&&context.headers["mcp-protocol-version"]==modern);
  if(is_modern){
    rpc_require(!version.empty(),-32602,"Missing per-request protocol version metadata");
    if(context.http){
      rpc_require(context.headers["mcp-protocol-version"]==version&&context.headers["mcp-method"]==method,-32020,"Required protocol/method headers are missing or differ from body");
      if(method=="tools/call")rpc_require(context.headers.contains("mcp-name")&&decoded_header(context.headers["mcp-name"])==str(params,"name"),-32020,"Required Mcp-Name header is missing or differs from body");
    }
    rpc_require(version==modern,-32022,"Unsupported protocol version",400,{{"supported",Json::array({modern})},{"requested",version}});
    auto info=field(meta,"io.modelcontextprotocol/clientInfo");rpc_require(info.is_object()&&field(info,"name").is_string()&&field(info,"version").is_string()&&field(meta,"io.modelcontextprotocol/clientCapabilities").is_object(),-32602,"Per-request clientInfo and clientCapabilities metadata are required");
    return std::string(modern);
  }
  if(method=="initialize")return std::string(legacy);
  auto requested=context.http?context.headers["mcp-protocol-version"]:context.legacy_version;
  rpc_require(is_supported_legacy_version(requested),-32602,"Initialize a supported MCP legacy client (2025-03-26 / 2025-06-18 / 2025-11-25) or supply modern per-request metadata");return requested;
}
}
Json mcp_error(const Json& id,int code,std::string message,Json data){Json error{{"code",code},{"message",std::move(message)}};if(!data.is_null())error["data"]=std::move(data);return {{"jsonrpc","2.0"},{"id",id},{"error",std::move(error)}};}
struct McpServer::Impl {
  McpConfig config; TraceSearchEngine engine; Json definitions=tools();
  struct Viewer { std::unique_ptr<EvidenceViewer> value; std::unique_ptr<CausalityEngine> causal; std::mutex mutex; };
  struct CaptureJob {
    std::string id;
    std::string capture_name;
    std::string capture_path;
    std::string url;
    std::string started_at;
    std::atomic_bool stop{false};
    std::atomic_bool cancel_requested{false};
    std::unique_ptr<RecordingControl> recording;
    std::mutex mutex;
    std::string status = "running"; // running | completed | failed | cancelled
    Json progress = Json::object();
    Json summary = nullptr;
    std::string error;
    std::thread worker;
  };
  struct DirectCausalEntry {
    std::shared_ptr<CausalityEngine> engine;
    std::shared_ptr<EvidenceViewer> viewer;
    std::mutex mutex;
  };
  mutable std::mutex mutex;std::shared_ptr<Viewer> viewer;std::shared_ptr<std::atomic_bool> build_cancel;Json capture_status{{"state","no_capture"}};uint64_t generation=0;bool building=false;std::thread open_worker;
  mutable std::mutex causal_cache_mutex; std::map<std::string, std::shared_ptr<DirectCausalEntry>> direct_causal_cache;
  mutable std::mutex jobs_mutex; std::map<std::string, std::shared_ptr<CaptureJob>> capture_jobs;
  std::atomic<uint64_t> active{0},completed{0},cancelled{0};
  explicit Impl(McpConfig value):config(index_io_config(std::move(value))),engine(config.search){config.search.source_root=fs::canonical(config.search.source_root);config.search.index_dir=io_path(fs::canonical(config.search.index_dir));config.search.export_root=fs::canonical(config.search.export_root);}
  ~Impl() {
    {
      std::lock_guard lock(mutex);
      ++generation;
      if (build_cancel) *build_cancel = true;
    }
    if (open_worker.joinable()) open_worker.join();
    {
      std::lock_guard c_lock(causal_cache_mutex);
      direct_causal_cache.clear();
    }
    std::vector<std::shared_ptr<CaptureJob>> all_jobs;
    {
      std::lock_guard lock(jobs_mutex);
      for (auto& [k, j] : capture_jobs) all_jobs.push_back(j);
    }
    for (auto& j : all_jobs) j->stop = true;
    for (auto& j : all_jobs) if (j->worker.joinable()) j->worker.join();
  }
  Json status() const {std::lock_guard lock(mutex);return capture_status;}
  Json capture_open(const Json& arguments,const std::shared_ptr<std::atomic_bool>& stop){
    require(str(arguments,"capture").find('\0')==std::string::npos,"Capture path contains NUL");auto requested=path(str(arguments,"capture"));if(!requested.is_absolute())requested=config.search.source_root/requested;auto root=fs::canonical(requested);
    require((fs::equivalent(root,config.search.source_root)||inside(config.search.source_root,root))&&fs::is_directory(root),"Capture leaves source root or is not a directory");
    const bool async_mode = field(arguments, "async", false) == true;
    std::vector<std::string> only_cats, skip_fts;
    if (arguments.contains("onlyCategories") && arguments["onlyCategories"].is_array()) {
      for (const auto& c : arguments["onlyCategories"]) if (c.is_string() && !text(c).empty()) only_cats.push_back(text(c));
    }
    if (arguments.contains("skipFtsCategories") && arguments["skipFtsCategories"].is_array()) {
      for (const auto& c : arguments["skipFtsCategories"]) if (c.is_string() && !text(c).empty()) skip_fts.push_back(text(c));
    }
    std::thread stale_worker;
    uint64_t id;
    std::shared_ptr<std::atomic_bool> active_stop = async_mode ? std::make_shared<std::atomic_bool>(false) : stop;
    {
      std::lock_guard lock(mutex);
      require(!building,"A capture index is already building or stopping");
      require(!viewer,"Close the active capture before opening another");
      if (open_worker.joinable()) stale_worker = std::move(open_worker);
      building=true;build_cancel=active_stop;id=++generation;capture_status={{"state","indexing"},{"async",async_mode},{"root",utf8(root)},{"records",0}};
    }
    if (stale_worker.joinable()) stale_worker.join();
    auto run_open = [this, id, root, active_stop, only_cats, skip_fts]() -> Json {
      try{
        auto slot=std::make_shared<Viewer>();
        slot->value=std::make_unique<EvidenceViewer>(root,[&](const Json& progress){std::lock_guard lock(mutex);if(generation==id)capture_status.update(progress);},active_stop.get(),config.search.index_dir,only_cats,skip_fts);
        trace_search::cancelled(active_stop.get());
        auto stats=slot->value->stats();stats["indexOwner"]=utf8(logical_path(config.search.index_dir));stats["completeCausality"]=false;stats["algorithmRestored"]=false;
        {std::lock_guard lock(mutex);require(generation==id,"Capture index was closed before publication");building=false;build_cancel.reset();viewer=slot;capture_status=stats;capture_status["state"]="ready";}
        return stats;
      }catch(const std::exception& error){
        std::lock_guard lock(mutex);
        if(build_cancel==active_stop){building=false;build_cancel.reset();}
        if(generation==id)capture_status={{"state","failed"},{"root",utf8(root)},{"error",trace_search::lossy_utf8(error.what()).first}};
        throw;
      }
    };
    if (async_mode) {
      std::lock_guard lock(mutex);
      open_worker = std::thread([run_open]() mutable {
        try { (void)run_open(); } catch (...) {}
      });
      return {{"protocol","v8trace/capture-open/1"},{"state","indexing"},{"async",true},{"root",utf8(root)},{"generation",id},{"message","Poll v8trace_capture_status until state is ready or failed"}};
    }
    return run_open();
  }
  Json call(const std::string& name,const Json& arguments,const std::shared_ptr<std::atomic_bool>& stop){
    if(name=="open_file")return engine.open(arguments);if(name=="get_file_status")return engine.status();if(name=="close_file")return engine.close();if(name=="read_lines")return engine.read(arguments,stop.get());if(name=="search_lines")return engine.search(arguments,stop.get());if(name=="export_lines")return engine.export_lines(arguments,stop.get());
    if(name=="v8trace_open_capture")return capture_open(arguments,stop);if(name=="v8trace_capture_status")return status();
    if(name=="v8trace_close_capture"){
      std::shared_ptr<Viewer> previous;
      std::thread prev_worker;
      {
        std::lock_guard lock(mutex);
        ++generation;
        if(build_cancel)*build_cancel=true;
        if(open_worker.joinable()) prev_worker = std::move(open_worker);
        previous=std::move(viewer);
        building=false;
        capture_status={{"state","no_capture"}};
      }
      if(prev_worker.joinable()) prev_worker.join();
      {
        std::lock_guard c_lock(causal_cache_mutex);
        direct_causal_cache.clear();
      }
      return status();
    }
    auto find_assets_dir = [&]() -> fs::path {
      auto exe_dir = executable_path().parent_path();
      for (const auto& cand : {exe_dir.parent_path() / "app" / "v8-trace", exe_dir / "app" / "v8-trace", config.search.source_root, config.search.source_root.parent_path(), fs::current_path(), fs::current_path().parent_path()}) {
        std::error_code ec;
        if (fs::is_regular_file(cand / "scenario_presets.json", ec)) return cand;
      }
      return exe_dir.parent_path() / "app" / "v8-trace";
    };
    auto find_default_chrome = [&](const std::string& explicit_path) -> std::string {
      if (!explicit_path.empty()) return explicit_path;
      const char* env_chrome = std::getenv("V8TRACE_CHROME_PATH");
      if (env_chrome && *env_chrome) {
        std::error_code ec;
        auto env_p = path(env_chrome);
        if (fs::is_regular_file(env_p, ec)) return utf8(fs::canonical(env_p));
      }
      auto exe_dir = executable_path().parent_path();
      for (const auto& cand : {
               exe_dir.parent_path() / "chromium" / "chrome.exe",
               exe_dir / "chromium" / "chrome.exe",
               exe_dir.parent_path() / "chromium" / "chrome",
               exe_dir.parent_path() / "chrome" / "chrome.exe",
               exe_dir / "chrome" / "chrome.exe",
               exe_dir.parent_path() / "chrome" / "chrome",
           }) {
        std::error_code ec;
        if (fs::is_regular_file(cand, ec)) return utf8(fs::canonical(cand));
      }
      std::error_code ec;
      const auto dist_dir = find_assets_dir() / "dist";
      if (fs::is_directory(dist_dir, ec)) {
        const std::string_view preferred = professional_edition() ? "Professional" : "Community";
        fs::path fallback_chrome;
        for (const auto& rel : fs::directory_iterator(dist_dir, ec)) {
          if (!rel.is_directory(ec)) continue;
          for (const auto& pkg : fs::directory_iterator(rel.path(), ec)) {
            if (!pkg.is_directory(ec)) continue;
            for (const auto& sub : {"chromium/chrome.exe", "chrome/chrome.exe", "chromium/chrome", "chrome/chrome"}) {
              auto cand = pkg.path() / sub;
              if (!fs::is_regular_file(cand, ec)) continue;
              if (utf8(pkg.path().filename()).find(preferred) != std::string::npos) {
                return utf8(fs::canonical(cand));
              }
              if (fallback_chrome.empty()) fallback_chrome = cand;
            }
          }
        }
        if (!fallback_chrome.empty()) return utf8(fs::canonical(fallback_chrome));
      }
      throw std::runtime_error("chromePath omitted and no bundled chromium/chrome.exe was found");
    };
    auto resolve_confined_capture = [&](const std::string& raw_cap) -> fs::path {
      require(raw_cap.find('\0') == std::string::npos, "Capture path contains NUL");
      auto req = path(raw_cap);
      if (!req.is_absolute()) req = config.search.source_root / req;
      auto canon = fs::canonical(req);
      require((fs::equivalent(canon, config.search.source_root) || inside(config.search.source_root, canon)) && fs::is_directory(canon),
              "Target capture leaves source root or is not a directory");
      return canon;
    };
    auto resolve_confined_source_file = [&](const std::string& raw_file) -> fs::path {
      require(raw_file.find('\0') == std::string::npos && !raw_file.empty(), "Invalid source file path");
      auto req = path(raw_file);
      if (!req.is_absolute()) req = config.search.source_root / req;
      auto canon = fs::canonical(req);
      require((fs::equivalent(canon, config.search.source_root) || inside(config.search.source_root, canon)) && fs::is_regular_file(canon),
              "Source file leaves source-root or is not a regular file");
      return canon;
    };
    auto resolve_confined_export = [&](const std::string& raw_out) -> std::string {
      require(raw_out.find('\0') == std::string::npos && !raw_out.empty(), "Invalid export output_path");
      auto req = path(raw_out);
      if (!req.is_absolute()) req = config.search.export_root / req;
      req = fs::absolute(req).lexically_normal();
      auto parent = req.parent_path();
      require(!parent.empty() && fs::is_directory(parent), "Export output parent directory must exist under export-root");
      auto canon_parent = fs::canonical(parent);
      require(fs::equivalent(canon_parent, config.search.export_root) || inside(config.search.export_root, canon_parent),
              "Export output_path escapes export-root");
      require(!fs::exists(req) && !fs::is_symlink(req), "Export output_path already exists");
      return utf8(canon_parent / req.filename());
    };
    auto resolve_target_capture = [&](const Json& args) -> fs::path {
      if (args.contains("capture") && !str(args, "capture").empty()) {
        return resolve_confined_capture(str(args, "capture"));
      }
      std::shared_ptr<Viewer> snap;
      { std::lock_guard lock(mutex); snap = viewer; }
      require(bool(snap), "Capture is not ready; pass capture='<folder>' or call v8trace_open_capture first");
      return path(str(snap->value->stats(), "root"));
    };
    auto prepare_capture_options = [&](const Json& args, fs::path& out_dir, std::string& out_name) -> Json {
      out_name = str(args, "output_name");
      require(!out_name.empty() && out_name.size() <= 128 &&
              out_name.find('\0') == std::string::npos &&
              out_name.find_first_of("/\\:") == std::string::npos &&
              out_name != "." && out_name != "..",
              "output_name must be a single safe folder name under source-root");
      out_dir = (config.search.source_root / path(out_name)).lexically_normal();
      require(!fs::exists(out_dir) && !fs::is_symlink(out_dir), "Target capture folder already exists under source-root");
      Json opts = args;
      if (opts.contains("extraOptions") && opts["extraOptions"].is_object()) {
        auto known = supported_options();
        for (auto it = opts["extraOptions"].begin(); it != opts["extraOptions"].end(); ++it) {
          require(it.key() != "output" && it.key() != "transport", "extraOptions cannot override output or transport");
          require(std::find(known.begin(), known.end(), Json(it.key())) != known.end(), "Unknown option in extraOptions: " + it.key());
          opts[it.key()] = it.value();
        }
        opts.erase("extraOptions");
      }
      opts.erase("output_name");
      opts["output"] = utf8(out_dir);
      opts["transport"] = "native";
      opts["chromePath"] = find_default_chrome(str(opts, "chromePath"));
      if (!opts.contains("durationSeconds")) opts["durationSeconds"] = 10;
      if (!opts.contains("http") && !opts.contains("preset")) opts["http"] = true;
      if (!opts.contains("scripts") && !opts.contains("preset")) opts["scripts"] = true;
      if (!opts.contains("recordingControl")) opts["recordingControl"] = true;
      return opts;
    };

    if(name=="v8trace_preflight"){
      return preflight_capture(arguments.at("options"),find_assets_dir(),false);
    }
    if (name == "v8trace_list_presets") {
      auto presets_file = find_assets_dir() / "scenario_presets.json";
      require(fs::is_regular_file(presets_file), "scenario_presets.json not found");
      auto doc = load_json(presets_file, 1048576);
      return {{"protocol", "v8trace/presets/1"}, {"source", utf8(presets_file)}, {"presets", doc}};
    }
    if (name == "v8trace_list_captures") {
      const uint64_t lim = field(arguments, "limit", 200ULL).get<uint64_t>();
      Json items = Json::array();
      std::error_code ec;
      for (const auto& entry : fs::directory_iterator(config.search.source_root, ec)) {
        if (!entry.is_directory(ec)) continue;
        auto sum_path = entry.path() / "summary.json";
        if (!fs::is_regular_file(sum_path, ec)) continue;
        Json info{{"capture", utf8(entry.path().filename())}, {"path", utf8(entry.path())}};
        try {
          auto sum = load_json(sum_path, 16777216);
          info["url"] = field(sum, "url", "");
          info["startedAt"] = field(sum, "startedAt", "");
          info["captureConclusion"] = field(sum, "captureConclusion", "");
          info["integrityConclusion"] = field(sum, "integrityConclusion", "");
          info["transport"] = field(sum, "transport", "");
          const auto events = field(sum, "totalEvents", field(sum, "eventCount", 0));
          info["totalEvents"] = events;
          info["eventCount"] = field(sum, "eventCount", events);
        } catch (...) {
          info["summaryError"] = true;
        }
        items.push_back(std::move(info));
        if (items.size() >= lim) break;
      }
      std::stable_sort(items.begin(), items.end(), [](const Json& a, const Json& b) {
        return str(a, "startedAt") > str(b, "startedAt");
      });
      return {{"protocol", "v8trace/captures/1"}, {"sourceRoot", utf8(config.search.source_root)}, {"count", items.size()}, {"captures", std::move(items)}};
    }
    if (name == "v8trace_convert_pftrace") {
      auto src = resolve_confined_source_file(str(arguments, "input_path"));
      auto dst = resolve_confined_export(str(arguments, "output_path"));
      const uint64_t max_b = field(arguments, "maxBytes", 2147483648ULL).get<uint64_t>();
      return convert_pftrace_native(src, path(dst), max_b, stop.get());
    }
    if (name == "v8trace_list_scripts") {
      auto target_root = resolve_target_capture(arguments);
      const auto filter = lower(str(arguments, "filter"));
      const uint64_t lim = field(arguments, "limit", 500ULL).get<uint64_t>();
      Json scripts = Json::array();
      std::set<std::string> seen_sha;
      auto sfile = target_root / "catalog/scripts.jsonl";
      if (fs::is_regular_file(sfile)) {
        std::ifstream in(io_path(sfile), std::ios::binary);
        std::string line;
        while (std::getline(in, line)) {
          trace_search::cancelled(stop.get());
          if (line.empty()) continue;
          try {
            auto row = parse(line);
            const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
            const auto su = str(p, "url", str(p, "scriptUrl"));
            const auto sid = text(field(p, "scriptId", ""));
            const auto src = field(p, "source", Json::object());
            const auto sha = str(src, "sha256", str(p, "sourceSha256"));
            if (!filter.empty() && lower(su).find(filter) == std::string::npos && lower(sid).find(filter) == std::string::npos) continue;
            if (!sha.empty() && !seen_sha.insert(sha).second) continue;
            scripts.push_back({{"scriptId", sid}, {"url", su}, {"sha256", sha}, {"bytes", field(src, "bytes", 0)}, {"path", str(src, "path")}});
            if (scripts.size() >= lim) break;
          } catch (...) {}
        }
      }
      return {{"protocol", "v8trace/scripts-list/1"}, {"captureDir", utf8(target_root)}, {"count", scripts.size()}, {"scripts", std::move(scripts)}};
    }
    if (name == "v8trace_get_script") {
      auto target_root = resolve_target_capture(arguments);
      const auto want_id = str(arguments, "scriptId");
      const auto want_url = str(arguments, "url");
      const auto want_sha = lower(str(arguments, "sha256"));
      require(!want_id.empty() || !want_url.empty() || !want_sha.empty(), "v8trace_get_script requires scriptId, url, or sha256");
      const uint64_t off = field(arguments, "offset", 0ULL).get<uint64_t>();
      const uint64_t lim = field(arguments, "limit", 65536ULL).get<uint64_t>();
      std::string matched_id, matched_url, matched_sha, content;
      auto sfile = target_root / "catalog/scripts.jsonl";
      require(fs::is_regular_file(sfile), "Capture has no catalog/scripts.jsonl");
      std::ifstream in(io_path(sfile), std::ios::binary);
      std::string line;
      bool found = false;
      while (std::getline(in, line)) {
        trace_search::cancelled(stop.get());
        if (line.empty()) continue;
        try {
          auto row = parse(line);
          const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
          const auto su = str(p, "url", str(p, "scriptUrl"));
          const auto sid = text(field(p, "scriptId", ""));
          const auto src = field(p, "source", Json::object());
          const auto sha = lower(str(src, "sha256", str(p, "sourceSha256")));
          bool hit = (!want_id.empty() && sid == want_id) ||
                     (!want_sha.empty() && sha == want_sha) ||
                     (!want_url.empty() && su.find(want_url) != std::string::npos);
          if (!hit) continue;
          if (src.is_object() && !str(src, "path").empty()) {
            auto blob = fs::canonical(target_root / path(str(src, "path")));
            require(inside(target_root, blob) && fs::is_regular_file(blob), "Script blob outside capture");
            content = read_file(blob, 33554432);
          } else if (p.contains("source") && p.at("source").is_string()) {
            content = p.at("source").get<std::string>();
          }
          matched_id = sid; matched_url = su; matched_sha = sha;
          found = true;
          break;
        } catch (...) {}
      }
      require(found, "No matching script found in capture");
      const size_t total = content.size();
      const size_t start_pos = static_cast<size_t>(std::min<uint64_t>(off, total));
      const size_t take = static_cast<size_t>(std::min<uint64_t>(lim, total - start_pos));
      return {{"protocol", "v8trace/script-source/1"}, {"scriptId", matched_id}, {"url", matched_url}, {"sha256", matched_sha},
              {"totalBytes", total}, {"offset", start_pos}, {"bytes", take}, {"nextOffset", start_pos + take}, {"hasMore", start_pos + take < total},
              {"content", sanitize_utf8(std::string_view(content).substr(start_pos, take))}};
    }
    if (name == "v8trace_list_requests") {
      auto target_root = resolve_target_capture(arguments);
      const auto url_f = str(arguments, "url");
      const auto method_f = lower(str(arguments, "method"));
      const auto layer_f = lower(str(arguments, "layer", "auto"));
      const int64_t status_f = arguments.contains("status") && arguments["status"].is_number_integer() ? arguments["status"].get<int64_t>() : 0;
      const uint64_t lim = field(arguments, "limit", 500ULL).get<uint64_t>();
      struct ReqRow { Json item; std::string layer; std::string dedup_key; };
      std::vector<ReqRow> collected;
      bool has_network = false;
      std::set<std::string> net_keys;
      auto scan_http = [&](const fs::path& hf) {
        if (!fs::is_regular_file(hf)) return size_t(0);
        std::ifstream in(io_path(hf), std::ios::binary);
        std::string line;
        size_t seen = 0;
        while (std::getline(in, line)) {
          trace_search::cancelled(stop.get());
          if (line.empty()) continue;
          ++seen;
          try {
            auto row = parse(line);
            const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
            const auto req = field(p, "request", Json::object());
            const auto res = field(p, "response", Json::object());
            const auto url = str(req, "url", str(p, "url"));
            const auto method = str(req, "method", str(p, "method", "GET"));
            const int64_t st = field(res, "status").is_number_integer() ? res.at("status").get<int64_t>() : 0;
            if (url.empty()) continue;
            if (!url_f.empty() && !match_pattern_or_substr(url, url_f)) continue;
            if (!method_f.empty() && lower(method) != method_f) continue;
            if (status_f > 0 && st != status_f) continue;
            auto lay = lower(str(field(p, "captureBoundary", Json::object()), "layer", str(p, "nativeLayer")));
            if (layer_f == "network" || layer_f == "document") {
              if (lay != layer_f) continue;
            }
            const auto dkey = method + "|" + url + "|" + str(field(p, "postBody", Json::object()), "sha256");
            if (lay == "network") { has_network = true; net_keys.insert(dkey); }
            Json item{
                {"requestId", text(field(p, "requestId", ""))},
                {"method", method},
                {"url", url},
                {"status", st},
                {"layer", lay},
                {"mimeType", str(res, "mimeType")},
                {"postBytes", field(field(p, "postBody", Json::object()), "bytes", 0)},
                {"responseBytes", field(field(p, "body", field(p, "responseBody", Json::object())), "bytes", 0)},
            };
            collected.push_back({std::move(item), std::move(lay), dkey});
            if (layer_f == "all" && collected.size() >= lim) break;
          } catch (...) {}
        }
        return seen;
      };
      scan_http(target_root / "catalog/resources.jsonl");
      if (collected.empty()) scan_http(target_root / "events/http.jsonl");
      Json reqs = Json::array();
      for (auto& r : collected) {
        if (reqs.size() >= lim) break;
        if (layer_f == "auto" && has_network) {
          if (r.layer == "document" || r.layer == "renderer") continue;
          if (r.layer != "network" && net_keys.contains(r.dedup_key)) continue;
        }
        reqs.push_back(std::move(r.item));
      }
      return {{"protocol", "v8trace/requests-list/1"}, {"captureDir", utf8(target_root)}, {"layer", layer_f}, {"count", reqs.size()}, {"requests", std::move(reqs)}};
    }
    if (name == "v8trace_decode_payload" && (!str(arguments, "base64").empty() || !str(arguments, "hex").empty())) {
      Json opts = arguments;
      if (opts.contains("output_path")) {
        opts["output"] = resolve_confined_export(str(opts, "output_path"));
        opts.erase("output_path");
      }
      return decode_binary_payload(opts, stop.get());
    }
    if (name == "v8trace_stealth_selfcheck") {
      Json opts = arguments;
      opts["chromePath"] = find_default_chrome(str(opts, "chromePath"));
      if (opts.contains("output_path")) {
        opts["output"] = resolve_confined_export(str(opts, "output_path"));
        opts.erase("output_path");
      }
      return run_stealth_selfcheck(opts, find_assets_dir(), stop.get());
    }
    if (name == "v8trace_run_capture") {
      fs::path out_dir; std::string out_name;
      Json opts = prepare_capture_options(arguments, out_dir, out_name);
      RecordingControl rc(field(opts, "startPaused", false) == true);
      auto summary = capture(opts, find_assets_dir(), *stop, {}, {}, opts.at("recordingControl") == true ? &rc : nullptr);
      summary["captureName"] = out_name;
      summary["capturePath"] = utf8(out_dir);
      return summary;
    }
    if (name == "v8trace_start_capture") {
      fs::path out_dir; std::string out_name;
      Json opts = prepare_capture_options(arguments, out_dir, out_name);
      auto job = std::make_shared<CaptureJob>();
      job->id = uuid();
      job->capture_name = out_name;
      job->capture_path = utf8(out_dir);
      job->url = str(opts, "url");
      job->started_at = now();
      if (field(opts, "recordingControl", true) == true) {
        job->recording = std::make_unique<RecordingControl>(field(opts, "startPaused", false) == true);
      }
      auto assets_dir = find_assets_dir();
      {
        std::lock_guard lock(jobs_mutex);
        require(capture_jobs.size() < 64, "Too many capture jobs recorded in this MCP server process");
        capture_jobs[job->id] = job;
      }
      job->worker = std::thread([job, opts = std::move(opts), assets_dir]() mutable {
        try {
          auto summary = capture(opts, assets_dir, job->stop,
                                 [job](const Json& prog) { std::lock_guard lk(job->mutex); job->progress = prog; },
                                 {}, job->recording.get());
          summary["captureName"] = job->capture_name;
          summary["capturePath"] = job->capture_path;
          const bool cancelled_now = job->cancel_requested.load() || job->stop.load() || str(summary, "stopReason") == "interrupted";
          std::lock_guard lk(job->mutex);
          job->summary = std::move(summary);
          job->status = cancelled_now ? "cancelled" : "completed";
        } catch (const std::exception& err) {
          const bool cancelled_now = job->cancel_requested.load() || job->stop.load();
          std::lock_guard lk(job->mutex);
          job->error = trace_search::lossy_utf8(err.what()).first;
          job->status = cancelled_now ? "cancelled" : "failed";
        }
      });
      return {{"protocol", "v8trace/capture-job/1"}, {"jobId", job->id}, {"status", "running"},
              {"captureName", job->capture_name}, {"capturePath", job->capture_path}, {"url", job->url}, {"startedAt", job->started_at}};
    }
    if (name == "v8trace_job_status") {
      auto serialize_job = [](const std::shared_ptr<CaptureJob>& j) {
        std::lock_guard lk(j->mutex);
        Json out{{"jobId", j->id}, {"status", j->status}, {"captureName", j->capture_name},
                 {"capturePath", j->capture_path}, {"url", j->url}, {"startedAt", j->started_at}, {"progress", j->progress}};
        if (j->recording) out["recording"] = j->recording->status();
        if (!j->summary.is_null()) out["summary"] = j->summary;
        if (!j->error.empty()) out["error"] = j->error;
        return out;
      };
      std::lock_guard lock(jobs_mutex);
      const auto jid = str(arguments, "jobId");
      if (!jid.empty()) {
        auto it = capture_jobs.find(jid);
        require(it != capture_jobs.end(), "Unknown capture jobId: " + jid);
        return serialize_job(it->second);
      }
      Json all = Json::array();
      for (const auto& [k, j] : capture_jobs) all.push_back(serialize_job(j));
      return {{"protocol", "v8trace/capture-jobs/1"}, {"count", all.size()}, {"jobs", std::move(all)}};
    }
    if (name == "v8trace_cancel_job") {
      const auto jid = str(arguments, "jobId");
      std::shared_ptr<CaptureJob> job;
      {
        std::lock_guard lock(jobs_mutex);
        auto it = capture_jobs.find(jid);
        require(it != capture_jobs.end(), "Unknown capture jobId: " + jid);
        job = it->second;
      }
      job->cancel_requested = true;
      job->stop = true;
      return {{"jobId", jid}, {"cancelRequested", true}};
    }
    if (name == "v8trace_pause_recording" || name == "v8trace_resume_recording") {
      const auto jid = str(arguments, "jobId");
      const bool pause_flag = (name == "v8trace_pause_recording");
      std::shared_ptr<CaptureJob> job;
      {
        std::lock_guard lock(jobs_mutex);
        auto it = capture_jobs.find(jid);
        require(it != capture_jobs.end(), "Unknown capture jobId: " + jid);
        job = it->second;
      }
      require(bool(job->recording), "Target job was not started with recordingControl=true");
      auto req = job->recording->request(pause_flag, "mcp-" + uuid().substr(0, 12));
      return {{"jobId", jid}, {"pausedRequested", pause_flag}, {"generation", req.generation}, {"requestId", req.id}, {"recording", job->recording->status()}};
    }
    // Arsenal & Pro capture-scoped tools: support direct capture="..." WITHOUT requiring a blocking SQLite v8trace_open_capture!
    if (name == "v8trace_deobfuscate" || name == "v8trace_diff_env" || name == "v8trace_diff_captures" ||
        name == "v8trace_diff_external" || name == "v8trace_export_replay" || name == "v8trace_slice_root" ||
        name == "v8trace_fingerprint_radar" || name == "v8trace_export_html_report" || name == "v8trace_search_scripts" ||
        name == "v8trace_extract_crypto" || name == "v8trace_triage" ||
        name == "v8trace_decode_payload" || name == "v8trace_export_env_bundle" || name == "v8trace_verify_replay" ||
        name == "v8trace_verify_purecalc" || name == "v8trace_vmp_analyze" || name == "v8trace_taint_slice" ||
        name == "v8trace_jit_dump" || name == "v8trace_taint_forward" || name == "v8trace_taint_intersect") {
      auto active_root = resolve_target_capture(arguments);
      Json opts = arguments;
      opts.erase("capture");
      opts.erase("output");
      opts.erase("targetCapture");
      opts.erase("otherCapture");
      opts.erase("compareCapture");
      opts.erase("harPath");
      opts.erase("vmpProbeFile");
      if (opts.contains("output_path")) {
        opts["output"] = resolve_confined_export(str(opts, "output_path"));
        opts.erase("output_path");
      }
      if (name == "v8trace_deobfuscate") return deobfuscate_capture(active_root, opts, stop.get());
      if (name == "v8trace_diff_env") {
        if (opts.contains("target_capture") && !str(opts, "target_capture").empty()) {
          opts["targetCapture"] = utf8(resolve_confined_capture(str(opts, "target_capture")));
          opts.erase("target_capture");
        }
        return diff_environment(active_root, opts, stop.get());
      }
      if (name == "v8trace_diff_captures") {
        auto other = resolve_confined_capture(str(opts, "other_capture"));
        opts.erase("other_capture");
        return diff_captures(active_root, other, opts, stop.get());
      }
      if (name == "v8trace_diff_external") {
        if (opts.contains("har_path") && !str(opts, "har_path").empty()) {
          const auto raw_hp = str(opts, "har_path");
          require(raw_hp.find('\0') == std::string::npos, "Invalid har_path");
          auto req_p = path(raw_hp);
          auto try_confined = [&](const fs::path& base) -> std::optional<fs::path> {
            std::error_code ec;
            auto candidate = req_p.is_absolute() ? req_p : (base / req_p);
            auto canon = fs::canonical(candidate, ec);
            if (ec || !fs::is_regular_file(canon, ec)) return std::nullopt;
            if (fs::equivalent(canon, base, ec) || inside(base, canon)) return canon;
            return std::nullopt;
          };
          auto resolved = try_confined(config.search.source_root);
          if (!resolved) resolved = try_confined(config.search.export_root);
          require(resolved.has_value(), "har_path must exist and stay within source-root or export-root");
          opts["harPath"] = utf8(*resolved);
          opts.erase("har_path");
        }
        return diff_external_har(active_root, opts, stop.get());
      }
      if (name == "v8trace_decode_payload") {
        opts["capture"] = utf8(active_root);
        return decode_binary_payload(opts, stop.get());
      }
      if (name == "v8trace_export_env_bundle") {
        return export_env_bundle(active_root, opts, stop.get());
      }
      if (name == "v8trace_verify_purecalc") {
        return verify_purecalc(active_root, opts, stop.get());
      }
      if (name == "v8trace_verify_replay") {
        auto other = resolve_confined_capture(str(opts, "other_capture"));
        const auto url_f = str(opts, "url");
        const int64_t expected_status = opts.contains("expectedStatus") && opts["expectedStatus"].is_number_integer() ? opts["expectedStatus"].get<int64_t>() : 0;
        Json diff_opts = Json::object();
        if (!url_f.empty()) diff_opts["url"] = url_f;
        auto diff_res = diff_captures(active_root, other, diff_opts, stop.get());
        auto other_radar = fingerprint_radar(other, Json::object(), stop.get());
        bool status_parity = true;
        bool expected_ok = true;
        uint64_t diff_endpoints = 0;
        for (const auto& d : field(diff_res, "httpDiffs", Json::array())) {
          ++diff_endpoints;
          const int64_t ls = field(d, "leftStatus", 0).get<int64_t>();
          const int64_t rs = field(d, "rightStatus", 0).get<int64_t>();
          if (ls != rs) status_parity = false;
          if (expected_status > 0 && rs != expected_status) expected_ok = false;
        }
        const bool right_no_exc = !diff_res.contains("rightExceptions")
            || (diff_res["rightExceptions"].is_array() ? diff_res["rightExceptions"].empty()
                : (diff_res["rightExceptions"].is_number() && diff_res["rightExceptions"].get<uint64_t>() == 0));
        Json ver{
            {"protocol", "v8trace/verify-replay/1"},
            {"baselineCapture", utf8(active_root)},
            {"replayCapture", utf8(other)},
            {"urlFilter", url_f},
            {"expectedStatus", expected_status > 0 ? Json(expected_status) : Json(nullptr)},
            {"statusParity", status_parity},
            {"expectedStatusMatched", expected_ok},
            {"replayVerified", status_parity && expected_ok && right_no_exc},
            {"httpDiffCount", diff_endpoints},
            {"httpDiffs", field(diff_res, "httpDiffs", Json::array())},
            {"envMissingCount", field(diff_res, "envMissingCount", 0)},
            {"envFirstDivergence", field(diff_res, "envFirstDivergence")},
            {"replayAntiBotFamilies", field(other_radar, "detectedAntiBotFamilies", Json::array())},
        };
        if (opts.contains("output") && !str(opts, "output").empty()) {
          write_file(path(str(opts, "output")), dump(ver, 2) + "\n");
          ver["outputPath"] = opts["output"];
        }
        return ver;
      }
      if (name == "v8trace_export_replay") return export_http_replay(active_root, opts, stop.get());
      if (name == "v8trace_slice_root") {
        opts["indexDir"] = utf8(config.search.index_dir);
        return slice_http_root(active_root, opts, stop.get());
      }
      if (name == "v8trace_fingerprint_radar") return fingerprint_radar(active_root, opts, stop.get());
      if (name == "v8trace_export_html_report") {
        if (opts.contains("other_capture") && !str(opts, "other_capture").empty()) {
          opts["otherCapture"] = utf8(resolve_confined_capture(str(opts, "other_capture")));
          opts.erase("other_capture");
        }
        return export_html_report(active_root, opts, stop.get());
      }
      if (name == "v8trace_search_scripts") return search_capture_scripts(active_root, opts, stop.get());
      if (name == "v8trace_extract_crypto") return extract_crypto_vectors(active_root, opts, stop.get());
      if (name == "v8trace_triage") return triage_capture(active_root, opts, stop.get());
      if (name == "v8trace_jit_dump") {
        auto out_path = str(opts, "output");
        opts.erase("output");
        auto res = dump_jit_trace(active_root, opts, stop.get());
        if (!out_path.empty()) write_file(path(out_path), dump(res, 2) + "\n", true);
        return res;
      }
      if (name == "v8trace_taint_slice") {
        require_professional("Offline backward taint & VMP dataflow slicing");
        if (opts.contains("compare_capture") && !str(opts, "compare_capture").empty()) {
          opts["compareCapture"] = utf8(resolve_confined_capture(str(opts, "compare_capture")));
          opts.erase("compare_capture");
        }
        return analyze_backward_taint(active_root, opts, stop.get());
      }
      if (name == "v8trace_taint_forward") {
        require_professional("Sound bit-level / multi-source forward taint analysis");
        auto out_path = str(opts, "output");
        opts.erase("output");
        auto res = analyze_forward_taint(active_root, opts, stop.get());
        if (!out_path.empty()) write_file(path(out_path), dump(res, 2) + "\n", true);
        return res;
      }
      if (name == "v8trace_taint_intersect") {
        require_professional("Forward ∩ Backward bidirectional taint intersection");
        auto out_path = str(opts, "output");
        opts.erase("output");
        auto res = analyze_intersect_taint(active_root, opts, stop.get());
        if (!out_path.empty()) write_file(path(out_path), dump(res, 2) + "\n", true);
        return res;
      }
      require_professional("JSVMP multi-dispatcher/IR analysis");
      return analyze_vmp(active_root, opts, stop.get());
    }
    if((name.starts_with("v8trace_causal_") || name=="v8trace_request_functions") && !str(arguments,"capture").empty()) {
      require_professional("HTTP-root causal analysis");
      auto target_root = resolve_confined_capture(str(arguments,"capture"));
      const auto root_key = utf8(target_root);
      std::shared_ptr<DirectCausalEntry> entry;
      {
        std::lock_guard c_lock(causal_cache_mutex);
        auto& slot = direct_causal_cache[root_key];
        if (!slot) slot = std::make_shared<DirectCausalEntry>();
        entry = slot;
      }
      std::unique_lock lock(entry->mutex, std::defer_lock);
      while(!lock.try_lock()){trace_search::cancelled(stop.get());std::this_thread::sleep_for(std::chrono::milliseconds(20));}
      trace_search::cancelled(stop.get());
      if(!entry->engine) entry->engine = std::make_shared<CausalityEngine>(target_root, config.search.index_dir, Sink{}, stop.get(), true);
      Json clean_args = arguments;
      clean_args.erase("capture");
      if(name=="v8trace_causal_roots") return entry->engine->roots(clean_args,stop.get());
      if(name=="v8trace_causal_root") return entry->engine->root(clean_args,stop.get());
      if(name=="v8trace_causal_nodes") return entry->engine->nodes(clean_args,stop.get());
      if(name=="v8trace_causal_checkpoints") return entry->engine->checkpoints(clean_args,stop.get());
      if(!entry->viewer) entry->viewer = std::make_shared<EvidenceViewer>(target_root, Sink{}, stop.get(), config.search.index_dir, std::vector<std::string>{"jscall","native","opcode","wasm","http"}, std::vector<std::string>{"causality"});
      return causal_functions(*entry->engine, *entry->viewer, clean_args, stop.get());
    }
    std::shared_ptr<Viewer> snapshot;{std::lock_guard lock(mutex);snapshot=viewer;}require(bool(snapshot),"Capture is not ready");std::unique_lock lock(snapshot->mutex,std::defer_lock);while(!lock.try_lock()){trace_search::cancelled(stop.get());std::this_thread::sleep_for(std::chrono::milliseconds(20));}trace_search::cancelled(stop.get());
    if(name.starts_with("v8trace_causal_") || name=="v8trace_request_functions") {
      require_professional("HTTP-root causal analysis");
      if(!snapshot->causal) snapshot->causal=std::make_unique<CausalityEngine>(path(str(snapshot->value->stats(),"root")),config.search.index_dir,Sink{},stop.get(),true);
      if(name=="v8trace_causal_roots")return snapshot->causal->roots(arguments,stop.get());
      if(name=="v8trace_causal_root")return snapshot->causal->root(arguments,stop.get());
      if(name=="v8trace_causal_nodes")return snapshot->causal->nodes(arguments,stop.get());
      if(name=="v8trace_causal_checkpoints")return snapshot->causal->checkpoints(arguments,stop.get());
      if(name=="v8trace_request_functions")return causal_functions(*snapshot->causal,*snapshot->value,arguments,stop.get());
    }
    if(name=="v8trace_query")return snapshot->value->query(arguments);
    if(name=="v8trace_read_evidence"){require(arguments.contains("rowId")!=arguments.contains("reference"),"Select exactly one rowId or blob reference");if(arguments.contains("rowId"))require(arguments.contains("generation"),"Pass generation from the selected row");return snapshot->value->read(arguments);}
    throw std::runtime_error("Unknown tool");
  }
};
McpServer::McpServer(McpConfig config):impl_(std::make_unique<Impl>(std::move(config))) {require(impl_->config.max_request_bytes>=1024&&impl_->config.max_request_bytes<=16777216&&impl_->config.max_response_bytes>=4096&&impl_->config.max_response_bytes<=536870912,"Invalid MCP wire budgets");}
McpServer::~McpServer()=default;
const McpConfig& McpServer::config()const{return impl_->config;}
Json McpServer::info()const{return {{"runtime","cpp"},{"server","v8trace-search"},{"version",V8TRACE_VERSION},{"edition",edition_info()},{"sourceRoot",utf8(config().search.source_root)},{"indexRoot",utf8(logical_path(config().search.index_dir))},{"exportRoot",utf8(config().search.export_root)},{"maxRequestBytes",config().max_request_bytes},{"maxResponseBytes",config().max_response_bytes},{"protocolVersions",Json::array({modern,legacy,"2025-06-18","2025-03-26"})},{"tools",impl_->definitions.size()},{"activeRequests",impl_->active.load()},{"completedRequests",impl_->completed.load()},{"cancelledRequests",impl_->cancelled.load()}};}
McpReply McpServer::dispatch(const Json& request,McpContext& context,const std::shared_ptr<std::atomic_bool>& stop,bool validate_only){
  Json id=nullptr;
  try{
    rpc_require(request.is_object()&&str(request,"jsonrpc")=="2.0"&&field(request,"method").is_string(),-32600,"Invalid JSON-RPC request");if(request.contains("id")){auto candidate=request.at("id");rpc_require(candidate.is_string()||candidate.is_number_integer(),-32600,"Request id must be a string or integer");rpc_require(!candidate.is_string()||candidate.get_ref<const std::string&>().size()<=256,-32600,"Request id is too long");id=std::move(candidate);}
    auto params=field(request,"params",Json::object());rpc_require(params.is_object(),-32602,"Request params must be an object");auto protocol=era(request,context);bool newer=protocol==modern;auto method=str(request,"method");
    if(!request.contains("id")){rpc_require(method.starts_with("notifications/"),-32600,"Only protocol notifications may omit id");return {202,{}};}
    Json result;
    if(method=="server/discover")result={{"supportedVersions",Json::array({modern})},{"capabilities",{{"tools",Json::object()}}},{"_meta",{{"io.modelcontextprotocol/serverInfo",{{"name","v8trace-search"},{"version",V8TRACE_VERSION}}}}},{"instructions",instructions}};
    else if(method=="initialize"){
      rpc_require(!newer&&field(params,"protocolVersion").is_string()&&field(params,"capabilities").is_object()&&field(params,"clientInfo").is_object(),-32602,"Invalid legacy initialize parameters");
      const auto req_ver = str(params, "protocolVersion");
      const std::string negotiated = is_supported_legacy_version(req_ver) ? req_ver : std::string(legacy);
      context.legacy_version=negotiated;
      result={{"protocolVersion",negotiated},{"capabilities",{{"tools",Json::object()}}},{"serverInfo",{{"name","v8trace-search"},{"version",V8TRACE_VERSION}}},{"instructions",instructions}};
    }else if(method=="ping")result=Json::object();
    else if(method=="tools/list"){rpc_require(!params.contains("cursor")||params["cursor"].is_null(),-32602,"This bounded tool list has no continuation cursor");result={{"tools",impl_->definitions}};}
    else if(method=="tools/call"){
      auto name=str(params,"name");auto definition=std::find_if(impl_->definitions.begin(),impl_->definitions.end(),[&](const Json& item){return str(item,"name")==name;});rpc_require(definition!=impl_->definitions.end(),-32602,"Unknown tool name");auto arguments=field(params,"arguments",Json::object());validate_arguments(*definition,arguments);
      if(validate_only)return {200,{}};
      ++impl_->active;
      try{
        trace_search::cancelled(stop.get());
        auto data=impl_->call(name,arguments,stop);
        auto text_payload = dump(data);
        if (name.starts_with("v8trace_") && text_payload.size() > 65536) {
          Json keys = Json::array();
          if (data.is_object()) {
            for (auto it = data.begin(); it != data.end(); ++it) keys.push_back(it.key());
          }
          text_payload = dump(Json{{"summary", "Full result returned in structuredContent"}, {"tool", name}, {"structuredBytes", text_payload.size()}, {"keys", std::move(keys)}});
        }
        result={{"content",Json::array({{{"type","text"},{"text",std::move(text_payload)}}})},{"structuredContent",std::move(data)},{"isError",false}};
      }
      catch(const std::exception& error){auto message=trace_search::lossy_utf8(error.what()).first;result={{"content",Json::array({{{"type","text"},{"text",message}}})},{"structuredContent",{{"error",message},{"cancelled",stop->load()}}},{"isError",true}};}
      if(stop->load())++impl_->cancelled;--impl_->active;++impl_->completed;
    }else throw RpcFailure(-32601,"Method not found",404);
    if(newer)result["resultType"]="complete";return {200,Json{{"jsonrpc","2.0"},{"id",id},{"result",std::move(result)}}};
  }catch(const RpcFailure& error){return {error.status,mcp_error(id,error.code,error.what(),error.data)};}
  catch(const std::exception& error){return {500,mcp_error(id,-32603,trace_search::lossy_utf8(error.what()).first)};}
}
std::string McpServer::encode(McpReply& reply)const{
  if(!reply.body)return {};auto encoded=dump(*reply.body);if(encoded.size()>config().max_response_bytes){auto id=field(*reply.body,"id");bool newer=str(field(*reply.body,"result"),"resultType")=="complete";reply.status=200;reply.body=Json{{"jsonrpc","2.0"},{"id",id},{"result",{{"isError",true},{"structuredContent",{{"error","mcp-response-byte-budget"},{"maxResponseBytes",config().max_response_bytes}}},{"content",Json::array({{{"type","text"},{"text","Response exceeds MCP byte budget; request fewer lines/matches or export_lines. No raw source was truncated."}}})}}}};if(newer)(*reply.body)["result"]["resultType"]="complete";encoded=dump(*reply.body);}return encoded;
}
int mcp_stdio(McpServer& server,std::atomic_bool& stop){
  struct Job{std::string key;std::shared_ptr<std::atomic_bool> cancel=std::make_shared<std::atomic_bool>(false);std::atomic_bool done{false};std::thread thread;};
  std::vector<std::shared_ptr<Job>> jobs;std::map<std::string,std::shared_ptr<Job>> active;std::mutex output;McpContext channel;
  auto send=[&](McpReply reply){auto wire=server.encode(reply);if(wire.empty())return;std::lock_guard lock(output);std::cout<<wire<<'\n';std::cout.flush();};
  auto reap=[&]{for(auto it=jobs.begin();it!=jobs.end();)if((*it)->done){if((*it)->thread.joinable())(*it)->thread.join();active.erase((*it)->key);it=jobs.erase(it);}else++it;};
  std::string line;bool oversized=false;char c;
  while(!stop&&std::cin.get(c)){
    if(c!='\n'){if(line.size()<server.config().max_request_bytes&&!oversized)line+=c;else oversized=true;continue;}
    reap();if(oversized){send({400,mcp_error(nullptr,-32600,"Request exceeds MCP byte budget")});line.clear();oversized=false;continue;}
    try{
      if (line.size() >= 3 && static_cast<unsigned char>(line[0]) == 0xEF &&
          static_cast<unsigned char>(line[1]) == 0xBB && static_cast<unsigned char>(line[2]) == 0xBF) {
        line.erase(0, 3);
      }
      if (line.find_first_not_of(" \r\n\t") == std::string::npos) { line.clear(); continue; }
      auto request=parse(line);line.clear();auto method=str(request,"method");
      if(method=="notifications/cancelled"&&!request.contains("id")){auto id=field(field(request,"params"),"requestId");auto found=active.find(dump(id));if(found!=active.end())*found->second->cancel=true;continue;}
      if(method=="initialize"||method=="server/discover"||!request.contains("id")){send(server.dispatch(request,channel,std::make_shared<std::atomic_bool>(false)));continue;}
      auto key=dump(field(request,"id"));if(active.contains(key)){send({400,mcp_error(field(request,"id"),-32600,"Duplicate in-flight request id")});continue;}if(jobs.size()>=server.config().connections){send({429,mcp_error(field(request,"id"),-32603,"MCP request concurrency budget is busy; retry later")});continue;}
      auto job=std::make_shared<Job>();job->key=key;auto context=channel;active[key]=job;jobs.push_back(job);
      try{job->thread=std::thread([&,job,request=std::move(request),context]()mutable{auto reply=server.dispatch(request,context,job->cancel);job->done=true;send(std::move(reply));});}
      catch(const std::exception&){job->done=true;active.erase(key);send({500,mcp_error(field(request,"id"),-32603,"Start MCP worker thread failed")});}
    }catch(const std::exception&){line.clear();send({400,mcp_error(nullptr,-32700,"Parse error")});}
  }
  for(auto& job:jobs)*job->cancel=true;for(auto& job:jobs)if(job->thread.joinable())job->thread.join();return 0;
}
int run_mcp(const Json& flags,std::atomic_bool& stop){
  const std::set<std::string> accepted{"transport","source-root","index-dir","export-root","checkpoint-bytes","search-threads","query-concurrency","max-content-bytes","bind","port","token-file"};for(const auto& [key,value]:flags.items()){(void)value;require(accepted.contains(key),"Unknown MCP option: "+key);}
  McpConfig config;require(flags.contains("source-root"),"mcp requires --source-root");config.search.source_root=fs::absolute(path(str(flags,"source-root")));config.search.index_dir=fs::absolute(path(str(flags,"index-dir",".v8trace-search-index")));config.search.export_root=fs::absolute(path(str(flags,"export-root","trace-exports")));
  if(flags.contains("checkpoint-bytes"))config.search.checkpoint_bytes=decimal(str(flags,"checkpoint-bytes"));if(flags.contains("search-threads")){auto n=decimal(str(flags,"search-threads"));require(n<=32,"search-threads must be 0 through 32");config.search.search_threads=unsigned(n);}if(flags.contains("query-concurrency")){auto n=decimal(str(flags,"query-concurrency"));require(n>0&&n<=64,"query-concurrency must be 1 through 64");config.search.query_concurrency=unsigned(n);}if(flags.contains("max-content-bytes"))config.search.max_content_bytes=decimal(str(flags,"max-content-bytes"));
  config.bind=str(flags,"bind","127.0.0.1");if(flags.contains("port")){auto port=decimal(str(flags,"port"));require(port>0&&port<=65535,"MCP port must be 1 through 65535");config.port=unsigned(port);}if(flags.contains("token-file"))config.token_file=path(str(flags,"token-file"));McpServer server(std::move(config));auto transport=str(flags,"transport","stdio");if(transport=="stdio")return mcp_stdio(server,stop);require(transport=="http","MCP transport must be stdio or http");return mcp_http(server,stop);
}
}
