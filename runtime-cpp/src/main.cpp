#include "v8trace/core.h"
#include "v8trace/edition.h"
#include "v8trace/recording.h"
#include "v8trace/stream.h"
#include "v8trace/vmp_probe.h"
#include "v8trace/studio.h"
#include "v8trace/mcp.h"
#include "v8trace/causality.h"
#include "v8trace/causal_queries.h"
#include "v8trace/share.h"
#include "v8trace/pftrace_reader.h"
#include "v8trace/arsenal.h"
#include "v8trace/taint.h"
#include "v8trace/jit_trace.h"
#include <csignal>
#include <fstream>
#include <iostream>
#include <mutex>
#include <thread>

namespace v8trace {
namespace {
std::mutex output_mutex;
std::atomic_bool interrupted = false;
std::atomic_bool file_output_failed = false;
bool file_output_only = false;
fs::path file_output_path;
std::ofstream file_output_stream;
void capture_output_path(const Json& options) {
  if (!file_output_only || !field(options,"output").is_string() || str(options,"output").empty()) return;
  auto target=fs::absolute(path(str(options,"output"))).lexically_normal();
  if (!target.has_filename()) target=target.parent_path();
  if (target.empty() || target==target.root_path()) return;
  target += ".runtime.jsonl";file_output_path=std::move(target);
}
void send(const Json& value) {
  std::lock_guard lock(output_mutex);
  if (file_output_only) {
    if (file_output_failed) return;
    try {
      if (!file_output_stream.is_open()) {
        fs::create_directories(file_output_path.parent_path());
        file_output_stream.open(file_output_path,std::ios::binary|std::ios::app);
      }
      file_output_stream<<dump(Json{{"protocol","v8trace/runtime-log/1"},{"observedAt",now()},{"record",value}})<<'\n';file_output_stream.flush();
      if (!file_output_stream) throw std::runtime_error("Runtime log write failed");
    } catch (...) {file_output_failed=true;interrupted=true;}
    return;
  }
  std::cout<<dump(value)<<'\n';std::cout.flush();
}
void summary_line(const Json& summary) {
  Json line{{"type", "summary"}, {"captureId", field(summary, "captureId")}, {"captureConclusion", field(summary, "captureConclusion")}, {"integrityConclusion", field(summary, "integrityConclusion")}, {"conclusionReason", field(summary, "conclusionReason")}, {"stopReason", field(summary, "stopReason")}, {"eventCount", field(summary, "eventCount")}, {"recordedBytes", field(summary, "recordedBytes")}, {"criticalGapCount", field(summary, "criticalGapCount")}, {"totalGapCount", field(summary, "totalGapCount")}, {"noticeCount", field(summary, "noticeCount")}, {"runtimeLog", utf8(file_output_path)}};
  if (summary.contains("error")) line["error"] = summary.at("error");
  std::lock_guard lock(output_mutex); std::cout << dump(line) << '\n'; std::cout.flush();
}
void interrupt(int) { interrupted = true; }
void send_identity(Json value) { value["edition"] = edition_info(); send(value); }
Json preview(const Json& event) { return event_preview(event); }
}
int worker(const fs::path& assets) {
  std::atomic_bool active = false, cancel = false; std::thread task; std::shared_ptr<RecordingControl> recording; std::unique_ptr<EvidenceViewer> viewer; std::unique_ptr<CausalityEngine> causal;
  std::unique_ptr<EvidenceViewer> causal_viewer;
  auto join = [&] { if (task.joinable()) task.join(); };
  auto templates = load_json(assets / "case_prompt_templates.json", 1048576).at("templates"); Json choices = Json::array(); for (auto& item : templates) if (edition_prompt_available(str(item,"id"))) choices.push_back({{"id", item.at("id")}, {"label", item.at("label")}, {"description", item.at("description")}});
  send_identity({{"type", "ready"}, {"protocol", 1}, {"runtime", "cpp"}, {"runtimeVersion", V8TRACE_VERSION}, {"backend", "dual-mode"}, {"transports", Json::array({"native", "cdp"})}, {"presets", presets(assets)}, {"casePromptTemplates", choices}, {"detailFilterKinds", native_kinds()}, {"studioProtocol", "v8trace/studio/1"}, {"sharingCopyProtocol", "v8trace/sharing-copy/1"}, {"supportedOptions", supported_options()}, {"recordingControl", {{"protocol", "v8trace/recording/1"}, {"transports", Json::array({"native", "cdp"})}}}, {"tcp", {{"protocol", "v8trace/tcp/1"}, {"compression", "zstd"}, {"resume", true}, {"phase", "host-sealed-chunks-and-finalized-capture"}}}});
  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.size() >= 3 && static_cast<unsigned char>(line[0]) == 0xEF &&
        static_cast<unsigned char>(line[1]) == 0xBB && static_cast<unsigned char>(line[2]) == 0xBF) {
      line.erase(0, 3);
    }
    if (line.find_first_not_of(" \r\n\t") == std::string::npos) continue;
    Json id; std::string command;
    try {
      if (line.size() > 4194304) throw std::runtime_error("GUI command exceeds 4 MiB"); auto message = parse(line); id = field(message, "id"); if (!id.is_string() || text(id).empty() || text(id).size() > 64) throw std::runtime_error("Command ID required"); command = str(message, "command");
      if (command.starts_with("causality-") && command != "causality-close") require_professional("HTTP-root causal analysis");
      if (command == "arsenal-vmp-analyze") require_professional("JSVMP multi-dispatcher/IR analysis");
      if (command == "arsenal-taint-slice") require_professional("Backward taint / VMP dataflow slicing");
      if (command == "arsenal-taint-forward") require_professional("Sound bit-level / multi-source forward taint analysis");
      if (command == "arsenal-taint-intersect") require_professional("Forward ∩ Backward bidirectional taint intersection");
      if (command == "stop" || command == "shutdown") { cancel = true; send({{"type", "stopping"}, {"id", id}, {"active", active.load()}}); if (command == "shutdown") break; continue; }
      if (command == "case-prompt") { auto result = render_prompt(assets, message); result["type"] = "case-prompt"; result["id"] = id; send(result); continue; }
      if (command == "pause-recording" || command == "resume-recording") { if (!active || !recording) throw std::runtime_error("No controllable capture is active"); recording->request(command == "pause-recording", text(id)); auto status = recording->status(); status.update({{"type", "recording-pending"}, {"id", id}}); send(status); continue; }
      if (active) throw std::runtime_error("A task is already running"); join();
      if (command == "config-preview") { auto result=configuration_preview(field(message,"current",Json::object()),field(message,"incoming",Json::object()),str(message,"mode","replace")); result["structuralPreflight"]=preflight_capture(result.at("document"),assets,false);result.update({{"type","config-preview"},{"id",id}});send(result); }
      else if (command == "viewer-close") { viewer.reset();send({{"type","viewer-closed"},{"id",id}}); }
      else if (command == "causality-close") { causal.reset();causal_viewer.reset();send({{"type","causality-closed"},{"id",id}}); }
      else if (command == "preflight" || command == "events" || command == "share-preview" || command == "share-copy" || command.starts_with("viewer-") || command.starts_with("causality-") || command.starts_with("arsenal-")) {
        auto request=message;cancel=false;active=true;
        task=std::thread([&,request,id,command]{
          try {
            Json result;
            if (command.starts_with("arsenal-")) {
              auto options = field(request, "options", Json::object());
              if (command == "arsenal-deobfuscate") {
                result = deobfuscate_capture(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-diff-env") {
                if (request.contains("target") && !str(request, "target").empty()) options["targetCapture"] = request.at("target");
                result = diff_environment(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-diff-captures") {
                result = diff_captures(path(str(request, "left")), path(str(request, "right")), options, &cancel);
              } else if (command == "arsenal-export-replay") {
                result = export_http_replay(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-slice-root") {
                result = slice_http_root(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-fingerprint-radar") {
                result = fingerprint_radar(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-export-report") {
                if (request.contains("other") && !str(request, "other").empty()) options["otherCapture"] = request.at("other");
                result = export_html_report(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-search-scripts") {
                result = search_capture_scripts(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-extract-crypto") {
                result = extract_crypto_vectors(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-triage") {
                result = triage_capture(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-stealth-selfcheck") {
                result = run_stealth_selfcheck(options, assets, &cancel);
              } else if (command == "arsenal-decode-payload") {
                if (request.contains("capture") && !str(request, "capture").empty() && !options.contains("capture")) options["capture"] = request.at("capture");
                result = decode_binary_payload(options, &cancel);
              } else if (command == "arsenal-export-env-bundle") {
                result = export_env_bundle(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-verify-purecalc") {
                result = verify_purecalc(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-verify-replay") {
                const auto left_cap = path(str(request, "capture"));
                const auto right_cap = path(str(request, "other"));
                const auto url_f = str(options, "url");
                const int64_t expected_status = options.contains("expectedStatus") && options["expectedStatus"].is_number_integer() ? options["expectedStatus"].get<int64_t>() : 0;
                Json diff_opts = Json::object();
                if (!url_f.empty()) diff_opts["url"] = url_f;
                auto diff_res = diff_captures(left_cap, right_cap, diff_opts, &cancel);
                auto other_radar = fingerprint_radar(right_cap, Json::object(), &cancel);
                bool status_parity = true, expected_ok = true;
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
                result = {
                    {"protocol", "v8trace/verify-replay/1"},
                    {"baselineCapture", utf8(left_cap)},
                    {"replayCapture", utf8(right_cap)},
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
              } else if (command == "arsenal-vmp-analyze") {
                result = analyze_vmp(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-taint-slice") {
                result = analyze_backward_taint(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-taint-forward") {
                result = analyze_forward_taint(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-taint-intersect") {
                result = analyze_intersect_taint(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-jit-dump") {
                result = dump_jit_trace(path(str(request, "capture")), options, &cancel);
              } else if (command == "arsenal-convert-pftrace") {
                const uint64_t max_bytes = field(options, "maxBytes", 2147483648ULL).get<uint64_t>();
                result = convert_pftrace_native(path(str(request, "input")), path(str(request, "output")), max_bytes, &cancel);
              } else {
                throw std::runtime_error("Unknown arsenal command: " + command);
              }
            }
            else if(command.starts_with("causality-")) {
              if(command=="causality-index") {
                causal.reset();causal_viewer.reset();causal=std::make_unique<CausalityEngine>(path(str(request,"capture")),fs::temp_directory_path(),[&](const Json& item){auto progress=item;progress.update({{"id",id},{"type","causality-progress"}});send(progress);},&cancel);result=causal->stats();
              } else {
                if(!causal) throw std::runtime_error("Build the causal graph first");
                auto options=field(request,"options",Json::object());
                if(command=="causality-roots") result=causal->roots(options,&cancel);
                else if(command=="causality-root") result=causal->root(options,&cancel);
                else if(command=="causality-nodes") result=causal->nodes(options,&cancel);
                else if(command=="causality-checkpoints") result=causal->checkpoints(options,&cancel);
                else if(command=="causality-functions") {
                  if(!causal_viewer) causal_viewer=std::make_unique<EvidenceViewer>(path(str(causal->stats(),"capture")),[&](const Json& item){auto progress=item;progress.update({{"id",id},{"type","causality-progress"}});send(progress);},&cancel);
                  result=causal_functions(*causal,*causal_viewer,options,&cancel);
                }
                else if(command=="causality-function-read") {if(!causal_viewer)throw std::runtime_error("Query request functions first");result=causal_viewer->read(options);}
                else throw std::runtime_error("Unknown causal graph command");
              }
            }
            else if(command=="share-preview" || command=="share-copy") {
              auto observer=[&](const Json& item){auto progress=item;progress.update({{"type","share-progress"},{"id",id}});send(progress);};
              auto source=path(str(request,"source"));auto settings=field(request,"settings",Json::object());
              result=command=="share-preview"?preview_share_copy(source,settings,observer,&cancel):create_share_copy(source,path(str(request,"output")),settings,str(request,"previewBinding"),observer,&cancel);
            }
            else if(command=="preflight")result=preflight_capture(field(request,"options",Json::object()),assets);
            else if(command=="events"){
              auto directory=fs::canonical(path(str(request,"capture")));if(!viewer||str(viewer->stats(),"root")!=utf8(directory))viewer=std::make_unique<EvidenceViewer>(directory,Sink{},&cancel);
              auto page=viewer->query({{"category",request.at("category")},{"limit",field(request,"limit",200)},{"direction","backward"}});Json previews=Json::array();auto& rows=page.at("rows");
              for(auto it=rows.rbegin();it!=rows.rend();++it){auto row=*it;row["detail"]=field(row,"preview","");row["truncated"]=field(row,"previewLimited",true);previews.push_back(row);}result={{"replace",true},{"events",previews}};
            }
            else if(command=="viewer-index"){viewer.reset();viewer=std::make_unique<EvidenceViewer>(path(str(request,"capture")),[&](const Json& item){auto progress=item;progress["id"]=id;send(progress);},&cancel);result=viewer->stats();}
            else {if(!viewer)throw std::runtime_error("Build an evidence index first");auto options=field(request,"options",Json::object());if(command=="viewer-query")result=viewer->query(options);else if(command=="viewer-read")result=viewer->read(options);else if(command=="viewer-copy")result=viewer->copy(options);else throw std::runtime_error("Unknown viewer command");}
            result.update({{"type",command},{"id",id}});active=false;send(result);
          }catch(const std::exception& error){active=false;send({{"type",command=="events"?"error":"studio-error"},{"id",id},{"command",command},{"error",sanitize_utf8(error.what())}});}
        });
      }
      else if (command == "start") {
        viewer.reset();causal.reset();causal_viewer.reset();
        auto options = validate_options(field(message, "options", Json::object()), assets); recording = options.at("recordingControl") == true ? std::make_shared<RecordingControl>(options.at("startPaused") == true) : nullptr; auto control = recording; cancel = false; active = true; send({{"type", "accepted"}, {"id", id}, {"output", options.at("output")}});
        task = std::thread([&, options, id, control] {
          Json previews = Json::array(); uint64_t omitted = 0; auto previous = std::chrono::steady_clock::now(); std::string previous_phase;
          auto flush = [&] { if (!previews.empty()) { send({{"type", "events"}, {"id", id}, {"events", previews}, {"droppedPreviews", omitted}}); previews = Json::array(); } };
          try { auto summary = capture(options, assets, cancel, [&](Json progress) { if (str(progress, "type") == "recording-state") { progress["id"] = field(progress, "ready") == true && !str(progress, "requestId").empty() ? progress.at("requestId") : id; send(progress); return; } auto point = std::chrono::steady_clock::now(); auto phase = str(progress, "phase"); if (phase == previous_phase && point - previous < std::chrono::milliseconds(250)) return; previous = point; previous_phase = std::move(phase); progress.update({{"type", "progress"}, {"id", id}, {"droppedPreviews", omitted}}); send(progress); flush(); }, [&](const Json& event) { if (previews.size() < 100) previews.push_back(preview(event)); else ++omitted; }, control.get()); flush(); Json completed{{"type", str(summary, "captureConclusion") == "failed" ? "error" : "completed"}, {"id", id}, {"output", options.at("output")}, {"summary", summary}, {"droppedPreviews", omitted}}; if (summary.contains("error")) completed["error"] = summary["error"]; active = false; send(completed); }
          catch (const std::exception& e) { if (control) control->finish(true); active = false; send({{"type", "error"}, {"id", id}, {"error", sanitize_utf8(e.what())}, {"output", options.at("output")}}); }
        });
      } else if (command == "tcp-send") {
        auto directory = path(str(message, "capture")); auto options = field(message, "options", Json::object()); recording.reset(); cancel = false; active = true;
        task = std::thread([&, directory, options, id] { try { auto receipt = tcp_send(directory, options, [&](Json value) { value["id"] = id; send(value); }, &cancel); active = false; send({{"type", "transferred"}, {"id", id}, {"summary", receipt}, {"output", utf8(directory)}}); } catch (const std::exception& e) { active = false; send({{"type", "error"}, {"id", id}, {"error", sanitize_utf8(e.what())}}); } });
      } else if (command == "inspect" || command == "export") {
        auto request = message; recording.reset(); cancel = false; active = true;
        task = std::thread([&, request, id, command] {
          try {
            if (command == "inspect") {
              auto inspected = inspect_capture(path(str(request, "capture")));
              active = false;
              send({{"type", "inspected"}, {"id", id}, {"output", inspected.at("root")}, {"summary", inspected.at("summary")}});
            } else {
              auto output = fs::absolute(path(str(request, "output")));
              auto summary = export_case(path(str(request, "capture")), output);
              active = false;
              send({{"type", "exported"}, {"id", id}, {"output", utf8(output)}, {"summary", summary}});
            }
          } catch (const std::exception& e) {
            active = false;
            send({{"type", "error"}, {"id", id}, {"command", command}, {"error", sanitize_utf8(e.what())}});
          }
        });
      }
      else throw std::runtime_error("Unknown GUI command: " + command);
    } catch (const std::exception& e) { send({{"type", command == "case-prompt" ? "case-prompt-error" : (command == "pause-recording" || command == "resume-recording") ? "recording-control-error" : (command == "config-preview" || command == "preflight" || command.starts_with("viewer-") || command.starts_with("causality-") || command.starts_with("arsenal-")) ? "studio-error" : "error"}, {"id", id}, {"error", sanitize_utf8(e.what())}}); }
  }
  cancel = true; join(); return 0;
}
int runtime_main(int argc, char** argv) {
  auto arguments = platform_arguments(argc, argv); std::signal(SIGINT, interrupt); std::signal(SIGTERM, interrupt);
  Json flags = Json::object(); std::string command = arguments.size() > 1 ? arguments[1] : "help";
  file_output_only=command=="capture"||command=="import";
  if(file_output_only)file_output_path=fs::absolute(fs::path("logs") / "v8trace-runtime.jsonl");
  for (size_t i = 2; i < arguments.size(); ++i) { if (!arguments[i].starts_with("--")) throw std::runtime_error("Expected --option"); auto key = arguments[i].substr(2); if (key == "once") flags[key] = true; else { if (++i >= arguments.size()) throw std::runtime_error("Missing option value"); flags[key] = arguments[i]; } }
  auto root = executable_path().parent_path().parent_path(); auto assets = flags.contains("assets") ? path(str(flags, "assets")) : root / "app" / "v8-trace";
  if (command == "--version" || command == "version") { send_identity({{"runtime", "cpp"}, {"version", V8TRACE_VERSION}, {"platform", platform_name()}, {"tcpProtocol", "v8trace/tcp/1"}}); return 0; }
  if (command == "--worker" || command == "worker") return worker(assets);
  if (command == "mcp") return run_mcp(flags,interrupted);
  if (command == "vmp-discover") {
    require_professional("JSVMP discovery");
    Json options = Json::object();
    if (flags.contains("site")) options["site"] = flags.at("site");
    for (auto key : {"maxCandidates", "maxPendingReads"}) if (flags.contains(key)) options[key] = decimal(str(flags, key));
    auto report = discover_vmp(path(str(flags, "trace")), path(str(flags, "output")), options); send(report); return 0;
  }
  if (command == "preflight") { auto report=preflight_capture(load_configuration(path(str(flags,"config"))),assets);send(report);return report.at("ok")==true?0:2; }
  if (command == "config-preview") { auto report=configuration_preview(load_configuration(path(str(flags,"current"))),load_configuration(path(str(flags,"incoming"))),str(flags,"mode","replace"));if(flags.contains("output"))write_file(path(str(flags,"output")),dump(report.at("document"),2)+"\n",true);send(report);return 0; }
  if (command == "query") { EvidenceViewer viewer(path(str(flags,"capture")));Json options=Json::object();for(auto key:{"category","script","function","request","window","call","operation","activation","process","isolate","producer","session","context","url","identity","causalProducer","causalEpoch","causalTask","callExact","parentCall","httpResource","after"})if(flags.contains(key))options[key]=flags.at(key);if(flags.contains("limit"))options["limit"]=decimal(str(flags,"limit"));send(viewer.query(options));return 0; }
  if (command == "capture" || command == "plan" || command == "import") {
    auto options = configuration_options(load_configuration(path(str(flags, "config")))); if (flags.contains("output")) options["output"] = flags.at("output");
    capture_output_path(options);
    if (command == "plan") { auto normalized = validate_options(options, assets); send(normalized); return 0; }
    if (command == "capture") { auto summary = capture(options, assets, interrupted, send); send(summary); summary_line(summary); if (str(summary, "captureConclusion") == "failed") return 2; if (flags.contains("tcp-host")) { Json tcp_options{{"host", flags.at("tcp-host")}, {"port", flags.contains("tcp-port") ? Json(decimal(str(flags, "tcp-port"))) : Json(17880)}}; if (flags.contains("token-file")) tcp_options["tokenFile"] = flags.at("token-file"); auto receipt = tcp_send(path(str(options, "output")), tcp_options, send, &interrupted); write_json(path(str(options, "output")) / "tcp-transfer.json", receipt); send(receipt); } return 0; }
    // import rebuilds the event store from the native trace; it has no second
    // writer to feed, so a capture chunk-spool configuration is ignored instead
    // of aborting with "Chunk spool must be a new separate directory".
    const bool import_spool_ignored = command == "import" && field(options, "chunkSpool", false) == true;
    if (import_spool_ignored) { options["chunkSpool"] = false; options.erase("streamSpoolPath"); }
    auto o = validate_options(options, assets, false); auto source = fs::canonical(path(str(flags, "trace"))); if(!fs::is_regular_file(source))throw std::runtime_error("Import trace must be a regular file"); auto output = path(str(o, "output")); fs::create_directories(output.parent_path()); Store store(output, o); auto raw = store.filename("native-output/trace.json");
    Json pftrace_receipt = nullptr;
    if (lower(utf8(source.extension())) == ".pftrace") {
      pftrace_receipt = convert_pftrace_native(source, raw, o.at("maxBytes").get<uint64_t>(), &interrupted);
      store.json("native-pftrace-decode.json", pftrace_receipt);
    } else {
      fs::copy_file(source, raw);
    }
    store.json("capture-options.json", {{"schemaVersion",1},{"protocol","v8trace/capture-options/1"},{"options",o},{"importSpoolIgnored",import_spool_ignored},{"importSpoolPolicy","import rebuilds events from the native trace and never duplicates the capture chunk spool"}});
    std::string progress_env_str;
#ifdef _WIN32
    char* progress_buf = nullptr;
    size_t progress_len = 0;
    if (_dupenv_s(&progress_buf, &progress_len, "V8TRACE_DECODE_PROGRESS") == 0 && progress_buf) {
      progress_env_str = progress_buf;
      std::free(progress_buf);
    }
#else
    if (const char* progress_env = std::getenv("V8TRACE_DECODE_PROGRESS")) progress_env_str = progress_env;
#endif
    const bool progress_enabled = !progress_env_str.empty() && progress_env_str != "0"; auto decode_progress = [progress_enabled](uint64_t decoded_events, uint64_t consumed_bytes, uint64_t elapsed_ms) { if (progress_enabled) { std::cerr << "{\"type\":\"decode-progress\",\"events\":" << decoded_events << ",\"bytes\":" << consumed_bytes << ",\"elapsedMs\":" << elapsed_ms << "}\n"; } }; Trace trace(raw, "traceEvents", detail_decode_budget_bytes(o), o.value("decodeTimeout", 0ULL), decode_progress, o.value("maxDetailEvents", 0ULL), &interrupted); if (!trace.has_array) throw std::runtime_error("Trace has no traceEvents"); auto stats = diagnostics(trace.properties);
    if (field(stats, "finalFlushSucceeded") != true) store.gap("native-trace-flush-not-verified", stats);
    for (auto& loss : stats.at("losses")) store.gap("native-trace-data-loss", loss);
    record_global_counters(store, stats, o);
    store.json("native-decoder.json", {{"runtime", "cpp"}, {"eventCount", trace.event_count}, {"ordering", trace.sort_statistics}, {"streaming", true}, {"externalSortMemoryBytes", 67108864}, {"sortRunBytes", 67108864}, {"mergeFanIn", 32}, {"rawLinePassthrough", true}});
    import_trace(trace, store, o); if (o.at("correlations") == true) correlate(store); auto summary = store.finalize({{"backend", "chromium-native"}, {"transport", "native"}, {"runtime", "cpp"}, {"captureConclusion", "imported"}, {"sourceTraceSha256", file_sha256(raw)}, {"selectedCategories", o.at("categories")}, {"importSpoolIgnored", import_spool_ignored}}); send(summary); summary_line(summary); return 0;
  }
  if (command == "convert-pftrace") {
    uint64_t max_bytes = flags.contains("maxBytes") ? decimal(str(flags, "maxBytes")) : 2147483648ULL;
    send(convert_pftrace_native(path(str(flags, "input")), path(str(flags, "output")), max_bytes, &interrupted));
    return 0;
  }
  if (command == "deobfuscate") {
    Json options = Json::object();
    for (auto key : {"script", "scriptId", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    send(deobfuscate_capture(path(str(flags, "capture")), options, &interrupted));
    return 0;
  }
  if (command == "diff-env") {
    Json options = Json::object();
    if (flags.contains("target")) options["targetCapture"] = flags.at("target");
    for (auto key : {"script", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    if (flags.contains("limit")) options["limit"] = decimal(str(flags, "limit"));
    send(diff_environment(path(str(flags, "baseline")), options, &interrupted));
    return 0;
  }
  if (command == "diff-captures") {
    Json options = Json::object();
    for (auto key : {"url", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    send(diff_captures(path(str(flags, "left")), path(str(flags, "right")), options, &interrupted));
    return 0;
  }
  if (command == "export-replay") {
    Json options = Json::object();
    for (auto key : {"requestId", "url", "format", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    if (!options.contains("url")) {
      if (flags.contains("url-pattern")) options["url"] = flags.at("url-pattern");
      else if (flags.contains("urlPattern")) options["url"] = flags.at("urlPattern");
    }
    if (flags.contains("client")) options["pythonClient"] = flags.at("client");
    if (flags.contains("limit")) options["limit"] = decimal(str(flags, "limit"));
    send(export_http_replay(path(str(flags, "capture")), options, &interrupted));
    return 0;
  }
  if (command == "slice-root") {
    Json options = Json::object();
    for (auto key : {"rootId", "url", "requestId", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    send(slice_http_root(path(str(flags, "capture")), options, &interrupted));
    return 0;
  }
  if (command == "fingerprint-radar") {
    Json options = Json::object();
    for (auto key : {"script", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    if (flags.contains("limit")) options["limit"] = decimal(str(flags, "limit"));
    send(fingerprint_radar(path(str(flags, "capture")), options, &interrupted));
    return 0;
  }
  if (command == "export-report") {
    Json options = Json::object();
    if (flags.contains("other")) options["otherCapture"] = flags.at("other");
    for (auto key : {"script", "url", "sinkValue", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    send(export_html_report(path(str(flags, "capture")), options, &interrupted));
    return 0;
  }
  if (command == "search-scripts") {
    Json options = Json::object();
    for (auto key : {"pattern", "script", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    for (auto key : {"regex", "caseSensitive"}) {
      if (flags.contains(key)) { auto v = lower(str(flags, key)); options[key] = (v == "1" || v == "true" || v == "yes"); }
    }
    for (auto key : {"maxMatches", "maxMatchesPerScript"}) if (flags.contains(key)) options[key] = decimal(str(flags, key));
    send(search_capture_scripts(path(str(flags, "capture")), options, &interrupted));
    return 0;
  }
  if (command == "extract-crypto") {
    Json options = Json::object();
    for (auto key : {"script", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    if (flags.contains("limit")) options["limit"] = decimal(str(flags, "limit"));
    send(extract_crypto_vectors(path(str(flags, "capture")), options, &interrupted));
    return 0;
  }
  if (command == "triage") {
    Json options = Json::object();
    if (flags.contains("output")) options["output"] = flags.at("output");
    send(triage_capture(path(str(flags, "capture")), options, &interrupted));
    return 0;
  }
  if (command == "stealth-selfcheck") {
    Json options = Json::object();
    for (auto key : {"chromePath", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    for (auto key : {"headless", "keepCapture"}) {
      if (flags.contains(key)) { auto v = lower(str(flags, key)); options[key] = (v == "1" || v == "true" || v == "yes"); }
    }
    send(run_stealth_selfcheck(options, assets, &interrupted));
    return 0;
  }
  if (command == "decode-payload") {
    Json options = Json::object();
    for (auto key : {"capture", "requestId", "url", "bodyKind", "format", "base64", "hex", "output"}) {
      if (flags.contains(key)) options[key] = flags.at(key);
    }
    send(decode_binary_payload(options, &interrupted));
    return 0;
  }
  if (command == "export-env-bundle") {
    Json options = Json::object();
    for (auto key : {"script", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    if (flags.contains("limit")) options["limit"] = decimal(str(flags, "limit"));
    send(export_env_bundle(path(str(flags, "capture")), options, &interrupted));
    return 0;
  }
  if (command == "verify-purecalc") {
    Json options = Json::object();
    for (auto key : {"scriptFile", "code", "language", "engine", "enginePath", "functionName", "url", "sinkHeader", "sinkQueryParam", "sinkBodyField", "sinkCookie", "output"}) {
      if (flags.contains(key)) options[key] = flags.at(key);
    }
    if (flags.contains("maxSamples")) options["maxSamples"] = decimal(str(flags, "maxSamples"));
    if (flags.contains("timeoutMs")) options["timeoutMs"] = decimal(str(flags, "timeoutMs"));
    if (flags.contains("samples")) options["samples"] = parse(str(flags, "samples"));
    send(verify_purecalc(path(str(flags, "capture")), options, &interrupted));
    return 0;
  }
  if (command == "vmp-analyze") {
    require_professional("JSVMP multi-dispatcher/IR analysis");
    auto src = flags.contains("capture") ? flags.at("capture") : flags.at("input");
    Json options = Json::object();
    for (auto key : {"script", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    auto set_uint = [&](const char* canonical, const char* kebab) {
      if (flags.contains(canonical)) options[canonical] = decimal(str(flags, canonical));
      else if (flags.contains(kebab)) options[canonical] = decimal(str(flags, kebab));
    };
    set_uint("maxIrSteps", "max-ir-steps");
    set_uint("maxRecords", "max-records");
    send(analyze_vmp(path(text(src)), options, &interrupted));
    return 0;
  }
  if (command == "taint-slice") {
    require_professional("Backward taint / VMP dataflow slicing");
    auto src = flags.contains("capture") ? flags.at("capture") : flags.at("input");
    Json options = Json::object();
    auto set_str = [&](const char* canonical, const char* kebab) {
      if (flags.contains(canonical)) options[canonical] = flags.at(canonical);
      else if (flags.contains(kebab)) options[canonical] = flags.at(kebab);
    };
    auto set_uint = [&](const char* canonical, const char* kebab) {
      if (flags.contains(canonical)) options[canonical] = decimal(str(flags, canonical));
      else if (flags.contains(kebab)) options[canonical] = decimal(str(flags, kebab));
    };
    auto set_bool = [&](const char* canonical, const char* kebab) {
      if (flags.contains(canonical) || flags.contains(kebab)) {
        auto v = lower(flags.contains(canonical) ? str(flags, canonical) : str(flags, kebab));
        options[canonical] = (v == "1" || v == "true" || v == "yes");
      }
    };
    if (flags.contains("script")) options["script"] = flags.at("script");
    if (flags.contains("output")) options["output"] = flags.at("output");
    set_str("compareCapture", "compare-capture");
    set_str("sinkKind", "sink-kind");
    set_str("sinkUrl", "sink-url");
    set_str("sinkRequestId", "sink-request-id");
    set_str("sinkHeader", "sink-header");
    set_str("sinkValue", "sink-value");
    set_str("sinkFunction", "sink-function");
    set_str("sinkCallId", "sink-call-id");
    set_str("sinkSlot", "sink-slot");
    set_str("vmpProbeFile", "vmp-probe-file");
    set_str("emitCode", "emit-code");
    set_uint("sinkSeq", "sink-seq");
    set_uint("sinkOffset", "sink-offset");
    set_uint("sinkByteOffset", "sink-byte-offset");
    set_uint("sinkByteLength", "sink-byte-length");
    set_uint("maxSliceSteps", "max-slice-steps");
    set_uint("maxRecords", "max-records");
    set_bool("taintIndexOnLookup", "taint-index-on-lookup");
    set_bool("taintControlOnBranch", "taint-control-on-branch");
    set_bool("maskVmpDispatcher", "mask-vmp-dispatcher");
    send(analyze_backward_taint(path(text(src)), options, &interrupted));
    return 0;
  }
  if (command == "jit-dump") {
    auto src = flags.contains("capture") ? flags.at("capture") : flags.at("input");
    Json options = Json::object();
    for (auto key : {"filter", "tier", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    for (auto key : {"limit", "offset"}) if (flags.contains(key)) options[key] = decimal(str(flags, key));
    auto res = dump_jit_trace(path(text(src)), options, &interrupted);
    if (flags.contains("output")) write_file(path(str(flags, "output")), dump(res, 2) + "\n", true);
    send(res);
    return 0;
  }
  if (command == "jit-compact") {
    auto src = flags.contains("input") ? flags.at("input") : flags.at("capture");
    auto dst = flags.contains("output") ? flags.at("output") : src;
    int lvl = flags.contains("level") ? static_cast<int>(decimal(str(flags, "level"))) : 1;
    send(compact_jit_trace(path(text(src)), path(text(dst)), lvl));
    return 0;
  }
  if (command == "taint-forward") {
    require_professional("Sound bit-level / multi-source forward taint analysis");
    auto src = flags.contains("capture") ? flags.at("capture") : flags.at("input");
    Json options = Json::object();
    for (auto key : {"script", "mode", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    if (flags.contains("sources")) options["sources"] = parse(str(flags, "sources"));
    else if (flags.contains("source")) options["sources"] = Json::array({Json{{"kind", "value"}, {"value", str(flags, "source")}}});
    if (flags.contains("propagateCarry")) { auto v = lower(str(flags, "propagateCarry")); options["propagateCarry"] = (v == "1" || v == "true" || v == "yes"); }
    if (flags.contains("maxRecords")) options["maxRecords"] = decimal(str(flags, "maxRecords"));
    if (flags.contains("maxReportEvents")) options["maxReportEvents"] = decimal(str(flags, "maxReportEvents"));
    auto res = analyze_forward_taint(path(text(src)), options, &interrupted);
    if (flags.contains("output")) write_file(path(str(flags, "output")), dump(res, 2) + "\n", true);
    send(res);
    return 0;
  }
  if (command == "taint-intersect") {
    require_professional("Forward ∩ Backward bidirectional taint intersection");
    auto src = flags.contains("capture") ? flags.at("capture") : flags.at("input");
    Json options = Json::object();
    for (auto key : {"script", "mode", "sinkReg", "sinkMemAddr", "sinkValue", "sinkUrl", "sinkHeader", "output"}) if (flags.contains(key)) options[key] = flags.at(key);
    if (!options.contains("sinkValue") && flags.contains("target")) options["sinkValue"] = flags.at("target");
    if (flags.contains("sources")) options["sources"] = parse(str(flags, "sources"));
    else if (flags.contains("source")) options["sources"] = Json::array({Json{{"kind", "value"}, {"value", str(flags, "source")}}});
    for (auto key : {"sinkIdx", "sinkMemSize", "maxRecords", "maxReportEvents"}) if (flags.contains(key)) options[key] = decimal(str(flags, key));
    for (auto key : {"propagateCarry", "maskVmpDispatcher", "useValueIndex"}) {
      if (flags.contains(key)) { auto v = lower(str(flags, key)); options[key] = (v == "1" || v == "true" || v == "yes"); }
    }
    auto res = analyze_intersect_taint(path(text(src)), options, &interrupted);
    if (flags.contains("output")) write_file(path(str(flags, "output")), dump(res, 2) + "\n", true);
    send(res);
    return 0;
  }
  if (command == "diff-external") {
    Json options = Json::object();
    if (flags.contains("har")) options["harPath"] = flags.at("har");
    else if (flags.contains("harPath")) options["harPath"] = flags.at("harPath");
    else if (flags.contains("har-path")) options["harPath"] = flags.at("har-path");
    if (flags.contains("url")) options["url"] = flags.at("url");
    else if (flags.contains("url-pattern")) options["url"] = flags.at("url-pattern");
    else if (flags.contains("urlPattern")) options["url"] = flags.at("urlPattern");
    if (flags.contains("layer")) options["layer"] = flags.at("layer");
    if (flags.contains("output")) options["output"] = flags.at("output");
    send(diff_external_har(path(str(flags, "capture")), options, &interrupted));
    return 0;
  }
  if (command == "inspect") { send(inspect_capture(path(str(flags, "capture")))); return 0; }
  if (command == "share-preview" || command == "share-copy") { auto settings=load_json(path(str(flags,"settings")),65536);auto source=path(str(flags,"source"));send(command=="share-preview"?preview_share_copy(source,settings,{},&interrupted):create_share_copy(source,path(str(flags,"output")),settings,str(flags,"binding"),{},&interrupted));return 0; }
  if (command == "stream-pack") { send(stream_pack(path(str(flags, "capture")), path(str(flags, "spool")))); return 0; }
  if (command == "vmp-spec") { auto spec=vmp_spec_template(path(str(flags,"source")),str(flags,"url")); write_file(path(str(flags,"output")),dump(spec,2)+"\n",true);send({{"protocol","v8trace/vmp-spec/1"},{"confirmed",false},{"output",str(flags,"output")},{"requiresExplicitConfirmation",true}});return 0; }
  if (command == "stream-unpack") { send(stream_unpack(path(str(flags, "spool")), path(str(flags, "output")), str(flags, "stream-id"))); return 0; }
  if (command == "stream-decode") { send(stream_decode(path(str(flags, "chunk")), path(str(flags, "output")))); return 0; }
  if (command == "stream-send") { auto options = flags; if (flags.contains("port")) options["port"] = decimal(str(flags, "port")); if (flags.contains("token-file")) options["tokenFile"] = flags.at("token-file"); send(stream_send(path(str(flags, "spool")), options, send, &interrupted)); return 0; }
  if (command == "export") { send(export_case(path(str(flags, "capture")), path(str(flags, "output")))); return 0; }
  if (command == "send" || command == "receive") { Json options = flags; for (auto key : {"port", "maxBytes"}) if (flags.contains(key)) options[key] = decimal(str(flags, key)); if (flags.contains("token-file")) options["tokenFile"] = flags.at("token-file"); if (command == "send") { auto directory = path(str(flags, "capture")); auto receipt = tcp_send(directory, options, send, &interrupted); write_json(directory / "tcp-transfer.json", receipt); send(receipt); return 0; } return tcp_receive(options, interrupted, send); }
  std::cout << "v8trace-runtime capture|plan --config FILE [--assets DIR]\n"
    "v8trace-runtime mcp --transport stdio|http --source-root DIR [--index-dir DIR] [--export-root DIR] [--port 17881] [--token-file FILE]\n"
    "v8trace-runtime preflight --config FILE [--assets DIR]\n"
    "v8trace-runtime config-preview --current FILE --incoming FILE --mode merge|replace [--output NEW_JSON]\n"
    "v8trace-runtime query --capture DIR [--script URL_OR_ID] [--function NAME_OR_ID] [--request ID] [--window ID] [--after ID] [--limit 100]\n"
    "v8trace-runtime vmp-discover --trace FILE --output NEW_DIR [--site CANDIDATE_SHA256]\n"
    "v8trace-runtime vmp-analyze --input|--capture DIR_OR_TRACE [--script URL] [--maxIrSteps|--max-ir-steps 500] [--output NEW_JSON]\n"
    "v8trace-runtime taint-slice --input|--capture DIR_OR_TRACE [--compareCapture|--compare-capture DIR] [--sinkKind|--sink-kind auto|http|crypto|jscall|opcode|wasm|value] [--sinkValue|--sink-value VAL] [--sinkHeader|--sink-header NAME] [--sinkUrl|--sink-url SUBSTR] [--emitCode|--emit-code both|js|python|none] [--vmpProbeFile|--vmp-probe-file FILE] [--output NEW_JSON]\n"
    "v8trace-runtime taint-forward --input|--capture DIR_OR_TRACE [--mode auto|jit|timeline] [--sources JSON_ARRAY] [--script URL] [--propagateCarry 1|0] [--output NEW_JSON]\n"
    "v8trace-runtime taint-intersect --input|--capture DIR_OR_TRACE [--mode auto|jit|timeline] [--sources JSON_ARRAY] [--sinkReg REG] [--sinkMemAddr HEX --sinkMemSize N] [--sinkValue VAL] [--output NEW_JSON]\n"
    "v8trace-runtime jit-dump --input|--capture DIR_OR_V8JT [--limit N] [--offset N] [--filter SUBSTR] [--tier NAME] [--output NEW_JSON]\n"
    "v8trace-runtime jit-compact --input FILE.v8jt [--output FILE.v8jt] [--level 1..9]\n"
    "v8trace-runtime convert-pftrace --input FILE.pftrace --output NEW_JSON [--maxBytes N]\n"
    "v8trace-runtime deobfuscate --capture DIR [--script URL_OR_ID] [--output NEW_JS]\n"
    "v8trace-runtime diff-env --baseline DIR [--target DIR] [--script URL] [--output NEW_JS]\n"
    "v8trace-runtime diff-captures --left DIR --right DIR [--url SUBSTR] [--output NEW_JSON]\n"
    "v8trace-runtime diff-external --capture DIR --har FILE.har [--url PATTERN] [--layer auto|network|document|all] [--output NEW_JSON]\n"
    "v8trace-runtime export-replay --capture DIR [--requestId ID] [--url PATTERN] [--format har|python|both] [--client chrome_tls|curl_cffi|requests] [--output NEW_FILE]\n"
    "v8trace-runtime slice-root --capture DIR [--rootId ID] [--url SUBSTR] [--requestId ID] [--output NEW_JSON]\n"
    "v8trace-runtime fingerprint-radar --capture DIR [--script URL] [--output NEW_JSON]\n"
    "v8trace-runtime export-report --capture DIR [--other DIR] [--script URL] [--url SUBSTR] [--sinkValue VAL] [--output NEW_HTML]\n"
    "v8trace-runtime search-scripts --capture DIR --pattern STR [--regex 1] [--caseSensitive 1] [--script SUBSTR] [--maxMatches 200] [--output NEW_JSON]\n"
    "v8trace-runtime extract-crypto --capture DIR [--script URL] [--limit 500] [--output NEW_JSON]\n"
    "v8trace-runtime triage --capture DIR [--output NEW_JSON]\n"
    "v8trace-runtime stealth-selfcheck --chromePath CHROME_EXE [--headless 1] [--keepCapture 0] [--output NEW_JSON]\n"
    "v8trace-runtime decode-payload [--capture DIR --url SUBSTR|--requestId ID --bodyKind auto|post|response | --base64 B64 | --hex HEX] [--format auto|protobuf|grpc|msgpack|cbor]\n"
    "v8trace-runtime export-env-bundle --capture DIR [--script URL] [--limit 100000] [--output NEW_JSON]\n"
    "v8trace-runtime verify-purecalc --capture DIR --scriptFile FILE [--engine auto|python|node|d8] [--url SUBSTR] [--sinkHeader HDR|--sinkQueryParam KEY|--sinkBodyField KEY] [--output NEW_JSON]\n"
    "v8trace-runtime vmp-spec --source FILE --url SCRIPT_URL --output NEW_JSON\n"
    "v8trace-runtime import --config FILE --trace FILE --output DIR\n"
    "v8trace-runtime inspect|export --capture DIR [--output DIR]\n"
    "v8trace-runtime send --capture DIR --host HOST --port 17880 [--token-file FILE]\n"
    "v8trace-runtime receive --root DIR --bind 127.0.0.1 --port 17880 [--once]\n"
    "v8trace-runtime stream-pack --capture DIR --spool NEW_DIR\n"
    "v8trace-runtime stream-unpack --spool DIR --output NEW_DIR [--stream-id ID]\n"
    "v8trace-runtime stream-send --spool DIR --host HOST --port 17880 [--token-file FILE]\n"
    "v8trace-runtime stream-decode --chunk DIR --output NEW_FILE\n"
    "v8trace-runtime --worker [--assets DIR]\n"; return command == "help" || command == "--help" ? 0 : 1;
}
}
int main(int argc, char** argv) { try { auto result=v8trace::runtime_main(argc,argv);return v8trace::file_output_failed?74:result; } catch (const std::exception& e) {auto error=v8trace::Json{{"type","error"},{"error",v8trace::sanitize_utf8(e.what())}};if(v8trace::file_output_only){v8trace::send(error);return v8trace::file_output_failed?74:1;}std::cerr<<v8trace::dump(error)<<'\n';return 1;} }
