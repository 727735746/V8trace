#include "v8trace/arsenal.h"
#include "v8trace/edition.h"
#include "v8trace/js_ast.h"
#include "v8trace/mcp.h"
#include "v8trace/studio.h"
#include "v8trace/vmp_probe.h"
#include <algorithm>
#include <cmath>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace v8trace;

void require_test(bool cond, const std::string& msg) {
  if (!cond) throw std::runtime_error("arsenal_tests failed: " + msg);
}

void create_fixture_capture(const fs::path& dir, int status_code, const std::string& ua_val,
                            const std::string& sig_header, bool include_webdriver) {
  fs::create_directories(dir / "events");
  fs::create_directories(dir / "blobs");
  write_json(dir / "summary.json", {
      {"schemaVersion", 1},
      {"captureId", "cap-" + std::to_string(status_code)},
      {"captureConclusion", "completed"},
      {"integrityConclusion", "complete"},
  });

  // Script with hex/unicode escapes, _0x decryptor call, constant concat, boolean folding, bracket access.
  const std::string obfuscated =
      "function _0x1a(a){return a;}\n"
      "var h = \"\\x78\\x2d\\x73\\x69\\x67\";\n"
      "var ok = !![] && ![];\n"
      "var msg = \"he\" + \"llo\";\n"
      "var m = window[_0x1a(0x1)](\"tok\");\n"
      "var n = navigator[\"userAgent\"];\n";
  const std::string script_sha = sha256(obfuscated);
  write_file(dir / "blobs" / (script_sha + ".txt"), obfuscated, true);
  write_file(dir / "events/script.jsonl",
             dump(Json{
                 {"seq", 1},
                 {"category", "script"},
                 {"payload", {
                     {"scriptId", "101"},
                     {"url", "https://target.example/app.obf.js"},
                     {"source", {{"path", "blobs/" + script_sha + ".txt"}, {"bytes", obfuscated.size()}, {"sha256", script_sha}}},
                 }},
             }) + "\n",
             true);

  // JSCall rows showing deterministic _0x1a(1) -> "btoa"
  write_file(dir / "events/jscall.jsonl",
             dump(Json{
                 {"seq", 10},
                 {"category", "jscall"},
                 {"payload", {
                     {"phase", "entry"},
                     {"callId", "c1"},
                     {"scriptUrl", "https://target.example/app.obf.js"},
                     {"functionName", "_0x1a"},
                     {"arguments", Json::array({Json{{"type", "number"}, {"value", 1}}})},
                 }},
             }) + "\n" +
             dump(Json{
                 {"seq", 11},
                 {"category", "jscall"},
                 {"payload", {
                     {"phase", "exit"},
                     {"callId", "c1"},
                     {"scriptUrl", "https://target.example/app.obf.js"},
                     {"functionName", "_0x1a"},
                     {"returnValue", {{"type", "string"}, {"value", "btoa"}}},
                 }},
             }) + "\n",
             true);

  // Env rows
  std::string env_lines;
  env_lines += dump(Json{
      {"seq", 20},
      {"category", "env"},
      {"payload", {
          {"target", "navigator"},
          {"property", "userAgent"},
          {"valueType", "string"},
          {"valuePreview", ua_val},
          {"scriptUrl", "https://target.example/app.obf.js"},
      }},
  }) + "\n";
  if (include_webdriver) {
    env_lines += dump(Json{
        {"seq", 21},
        {"category", "env"},
        {"payload", {
            {"target", "navigator"},
            {"property", "webdriver"},
            {"valueType", "boolean"},
            {"valuePreview", "false"},
            {"scriptUrl", "https://target.example/app.obf.js"},
        }},
    }) + "\n";
  }
  write_file(dir / "events/env.jsonl", env_lines, true);

  // HTTP row with binary postBody blob
  const std::string body = "{\"token\":\"abc\",\"n\":42}";
  const std::string body_sha = sha256(body);
  write_file(dir / "blobs" / (body_sha + ".bin"), body, true);
  write_file(dir / "events/http.jsonl",
             dump(Json{
                 {"seq", 30},
                 {"category", "http"},
                 {"payload", {
                     {"requestId", "req-1"},
                     {"request", {
                         {"method", "POST"},
                         {"url", "https://target.example/api/submit?v=1"},
                         {"headers", {{"Content-Type", "application/json"}, {"X-Sig", sig_header}}},
                     }},
                     {"response", {
                         {"status", status_code},
                         {"headers", {{"Content-Type", "application/json"}}},
                     }},
                     {"postBody", {{"path", "blobs/" + body_sha + ".bin"}, {"bytes", body.size()}, {"sha256", body_sha}}},
                 }},
             }) + "\n",
             true);

  // Opcode rows simulating a small JSVMP dispatcher loop (GetKeyedProperty entry/exit + SwitchOnSmi + Add + JumpLoop)
  std::string op_lines;
  auto emit_op = [&](uint64_t seq, uint64_t inst_off, const std::string& op, const std::string& phase, const Json& acc, const Json& regs = Json::array()) {
    Json payload{
        {"schema", "v8trace/opcode/1"},
        {"producerSeq", seq},
        {"isolateId", "iso1"},
        {"frameAddress", "0x1000"},
        {"bytecodeAddress", "0x2000"},
        {"scriptId", "101"},
        {"scriptUrl", "https://target.example/app.obf.js"},
        {"functionStart", 0},
        {"instructionOffset", inst_off},
        {"semanticOpcode", op},
        {"phase", phase},
        {"accumulator", acc},
    };
    if (!regs.empty()) payload["registers"] = regs;
    op_lines += dump(Json{{"seq", 100 + seq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", payload}}) + "\n";
  };
  Json recv = Json::array({Json{{"value", {{"type", "heap-reference"}, {"address", "0xdead"}}}}});
  emit_op(1, 10, "GetKeyedProperty", "entry", {{"type", "number"}, {"value", 0}}, recv);
  emit_op(2, 10, "GetKeyedProperty", "exit", {{"type", "number"}, {"value", 17}});
  emit_op(3, 14, "SwitchOnSmiNoFeedback", "entry", {{"type", "number"}, {"value", 17}});
  emit_op(4, 18, "Add", "entry", {{"type", "number"}, {"value", 42}});
  emit_op(5, 22, "JumpLoop", "entry", {{"type", "number"}, {"value", 0}});
  emit_op(6, 10, "GetKeyedProperty", "entry", {{"type", "number"}, {"value", 1}}, recv);
  emit_op(7, 10, "GetKeyedProperty", "exit", {{"type", "number"}, {"value", 33}});
  emit_op(8, 26, "BitwiseXor", "entry", {{"type", "number"}, {"value", 9}});
  emit_op(9, 22, "JumpLoop", "entry", {{"type", "number"}, {"value", 0}});
  write_file(dir / "events/opcode.jsonl", op_lines, true);
}

}  // namespace

int main() {
  const auto temp = fs::temp_directory_path() / ("v8trace-arsenal-test-" + uuid());
  const auto cap_ok = temp / "cap-200";
  const auto cap_403 = temp / "cap-403";
  fs::create_directories(temp);
  try {
    create_fixture_capture(cap_ok, 200, "Mozilla/5.0 Chrome/151", "sig-good", true);
    create_fixture_capture(cap_403, 403, "Mozilla/5.0 HeadlessChrome/151", "sig-bad", false);

    // 1. Deobfuscation test
    const auto deobf_out = temp / "app.deobf.js";
    auto deobf = deobfuscate_capture(cap_ok, {{"script", "app.obf.js"}, {"output", utf8(deobf_out)}});
    require_test(str(deobf, "protocol") == "v8trace/deobfuscate/1", "deobf protocol");
    require_test(deobf.at("escapeDecodes").get<uint64_t>() >= 1, "expected escape decode");
    require_test(deobf.at("callSubstitutions").get<uint64_t>() == 1, "expected 1 jscall decryptor substitution");
    require_test(deobf.at("constantFolds").get<uint64_t>() >= 3, "expected concat + !![] + ![] folds");
    require_test(deobf.at("bracketSimplifications").get<uint64_t>() >= 2, "expected window.btoa and navigator.userAgent bracket simplifications");
    const auto js_out = read_file(deobf_out);
    require_test(js_out.find("\"x-sig\"") != std::string::npos, "hex escape not decoded");
    require_test(js_out.find("\"hello\"") != std::string::npos, "string concat not folded");
    require_test(js_out.find("var ok = false") != std::string::npos || js_out.find("true && false") != std::string::npos, "boolean fold failed");
    require_test(js_out.find("window.btoa") != std::string::npos, "jscall + bracket simplification failed");
    require_test(js_out.find("navigator.userAgent") != std::string::npos, "navigator bracket simplification failed");

    // 2. Environment diff & patch synthesizer test
    const auto env_js = temp / "env-patch.js";
    auto ediff = diff_environment(cap_ok, {{"targetCapture", utf8(cap_403)}, {"output", utf8(env_js)}});
    require_test(str(ediff, "protocol") == "v8trace/env-diff/2", "env-diff protocol");
    require_test(str(ediff, "mode") == "two-capture-diff", "expected two-capture-diff mode");
    require_test(!ediff.at("firstDivergence").is_null(), "expected firstDivergence");
    require_test(ediff.at("valueMismatches").size() == 1, "expected navigator.userAgent value mismatch");
    require_test(ediff.at("missingInTarget").size() == 1, "expected navigator.webdriver missing in target");
    require_test(ediff.contains("truncated") && ediff.at("truncated") == false, "expected explicit truncated=false telemetry");
    const auto patch_text = read_file(env_js);
    require_test(patch_text.find("Object.defineProperty") != std::string::npos && patch_text.find("userAgent") != std::string::npos, "patch skeleton missing userAgent");
    require_test(patch_text.find("makeNative") != std::string::npos && patch_text.find("ensureInterface") != std::string::npos, "WebIDL patch skeleton missing makeNative/ensureInterface");

    // 3. Cross-capture diff test (200 vs 403)
    auto cdiff = diff_captures(cap_ok, cap_403);
    require_test(str(cdiff, "protocol") == "v8trace/capture-diff/1", "capture-diff protocol");
    require_test(cdiff.at("httpDiffs").size() == 1, "expected 1 HTTP diff");
    require_test(cdiff.at("httpDiffs")[0].at("leftStatus").get<int64_t>() == 200 &&
                 cdiff.at("httpDiffs")[0].at("rightStatus").get<int64_t>() == 403, "status diff mismatch");
    require_test(cdiff.at("httpDiffs")[0].at("requestHeaderDiffs").size() == 1, "expected x-sig header diff");

    // 4. HTTP replay exporter (HAR 1.2 + Python chrome_tls)
    const auto py_out = temp / "replay.py";
    auto replay = export_http_replay(cap_ok, {{"url", "/api/submit"}, {"format", "python"}, {"pythonClient", "chrome_tls"}, {"output", utf8(py_out)}});
    require_test(str(replay, "protocol") == "v8trace/http-replay/2", "http-replay protocol");
    require_test(replay.at("matchedRequests").get<uint64_t>() == 1, "expected 1 matched request");
    const auto py_code = read_file(py_out);
    require_test(py_code.find("import chrome_tls") != std::string::npos &&
                 (py_code.find("json.loads") != std::string::npos || py_code.find("base64.b64decode") != std::string::npos),
                 "python replay script malformed");
    auto har_res = export_http_replay(cap_ok, {{"format", "har"}});
    require_test(har_res.at("har").at("log").at("version") == "1.2", "HAR version must be 1.2");
    require_test(har_res.at("har").at("log").at("entries").size() == 1, "HAR entries mismatch");

    // 5. Root slice test (fallback / request-window when causality.jsonl absent)
    auto sliced = slice_http_root(cap_ok, {{"url", "/api/submit"}});
    require_test(str(sliced, "protocol") == "v8trace/root-slice/1", "root-slice protocol");
    require_test(sliced.at("causalityProofAvailable") == false, "fallback slice must report causalityProofAvailable=false");
    require_test(sliced.at("matchedRequests").get<uint64_t>() == 1, "slice matchedRequests mismatch");

    // 6. VMP multi-dispatcher & Tracelet IR test (edition-aware!)
    if (professional_edition()) {
      auto vmp = analyze_vmp(cap_ok);
      require_test(str(vmp, "protocol") == "v8trace/vmp/1", "vmp protocol");
      require_test(vmp.at("dispatcherCount").get<uint64_t>() == 1, "expected 1 dispatcher cluster");
      require_test(str(vmp.at("dispatchers")[0], "classification") == "switch-dispatch-loop", "expected switch-dispatch-loop classification");
      require_test(vmp.at("dispatchers")[0].at("forwardOneReads").get<uint64_t>() == 1, "expected forwardOneReads=1");
      require_test(vmp.at("distinctVirtualOpcodes").get<uint64_t>() == 2, "expected 2 virtual opcodes (17 and 33)");
      require_test(!vmp.at("traceletIR").empty(), "traceletIR must be populated");
    } else {
      bool rejected = false;
      try { analyze_vmp(cap_ok); }
      catch (const std::exception&) { rejected = true; }
      require_test(rejected, "Community build must reject analyze_vmp");
    }

    // 7. Stealth / Network / Trigger option validation & Chrome launch flag wiring
    {
      auto known = supported_options();
      for (const char* opt : {"nativeFastDecode", "disableQuic", "language", "proxyServer", "proxyBypassList", "userAgent", "webrtcPolicy", "ignoreCertErrors", "trigger"}) {
        require_test(std::find(known.begin(), known.end(), Json(opt)) != known.end(), std::string("supported_options missing ") + opt);
      }
      const auto plan_dir = temp / "stealth-plan";
      Json raw{
          {"url", "https://target.example/"},
          {"output", utf8(plan_dir)},
          {"http", true},
          {"nativeFastDecode", true},
          {"disableQuic", false},
          {"language", "zh-CN"},
          {"proxyServer", "socks5://127.0.0.1:1080"},
          {"proxyBypassList", "localhost;127.0.0.1"},
          {"userAgent", "Mozilla/5.0 CustomAgent"},
          {"webrtcPolicy", "disable_non_proxied_udp"},
          {"ignoreCertErrors", true},
          {"trigger", {{"urlPattern", "/api/submit"}, {"headerName", "X-Sig"}, {"statusCodes", Json::array({200, 403})}, {"postTriggerMs", 1500}}},
      };
      auto norm = validate_options(raw, path(V8TRACE_ARSENAL_ASSETS), false);
      Store store(plan_dir, norm);
      auto launch = launch_config(norm, store);
      const auto args_s = dump(launch.at("args"));
      require_test(args_s.find("--disable-quic") == std::string::npos, "disableQuic=false must omit --disable-quic");
      require_test(args_s.find("--lang=zh-CN") != std::string::npos, "language flag not wired");
      require_test(args_s.find("--proxy-server=socks5://127.0.0.1:1080") != std::string::npos, "proxyServer flag not wired");
      require_test(args_s.find("--proxy-bypass-list=localhost;127.0.0.1") != std::string::npos, "proxyBypassList flag not wired");
      require_test(args_s.find("--user-agent=Mozilla/5.0 CustomAgent") != std::string::npos, "userAgent flag not wired");
      require_test(args_s.find("--force-webrtc-ip-handling-policy=disable_non_proxied_udp") != std::string::npos, "webrtcPolicy flag not wired");
      require_test(args_s.find("--ignore-certificate-errors") != std::string::npos, "ignoreCertErrors flag not wired");
      // Invalid webrtcPolicy must be rejected.
      bool bad_webrtc = false;
      try {
        auto bad = raw;
        bad["output"] = utf8(temp / "bad-webrtc");
        bad["webrtcPolicy"] = "invalid_policy";
        validate_options(bad, path(V8TRACE_ARSENAL_ASSETS), false);
      } catch (const std::exception&) { bad_webrtc = true; }
      require_test(bad_webrtc, "invalid webrtcPolicy must throw");
      // Empty trigger object without conditions must be rejected.
      bool bad_trigger = false;
      try {
        auto bad = raw;
        bad["output"] = utf8(temp / "bad-trigger");
        bad["trigger"] = Json::object();
        validate_options(bad, path(V8TRACE_ARSENAL_ASSETS), false);
      } catch (const std::exception&) { bad_trigger = true; }
      require_test(bad_trigger, "empty trigger object must throw");
    }

    // 8. True JS Lexical AST Deobfuscator (proxy objects, wrappers, control-flow unflattening, dead branch, debugger strip)
    {
      const std::string ast_sample =
          "var _p = { 'abc': 'tok', 'xor': function(a, b) { return a ^ b; }, 'call': function(f, x) { return f(x); } };\n"
          "function _w(a) { return dec(a - 0x10); }\n"
          "var keepStr = \"debugger; do not strip\";\n"
          "debugger;\n"
          "var r1 = _p['abc'];\n"
          "var r2 = _p.xor(0x10, 0x05);\n"
          "var r3 = _p.call(fn, 1);\n"
          "var r4 = _w(0x12);\n"
          "if (\"a\" === \"b\") { deadCall(); } else { liveCall(); }\n"
          "var _ord = \"2|0|1\".split(\"|\"), _idx = 0;\n"
          "while (!![]) {\n"
          "  switch (_ord[_idx++]) {\n"
          "    case \"0\": stepB(); continue;\n"
          "    case \"1\": stepC(); continue;\n"
          "    case \"2\": stepA(); continue;\n"
          "  }\n"
          "  break;\n"
          "}\n"
          "var _st = 10;\n"
          "while (_st !== 99) {\n"
          "  switch (_st) {\n"
          "    case 10: initX(); _st = 20; break;\n"
          "    case 20: finX(); _st = 99; break;\n"
          "  }\n"
          "}\n";
      auto ast_res = run_js_ast_deobfuscate(ast_sample);
      require_test(ast_res.proxy_functions_folded >= 4, "expected >=4 proxy/wrapper folds");
      require_test(ast_res.control_flow_unflattened >= 2, "expected both string-split and numeric state-machine switches unflattened");
      require_test(ast_res.dead_branches_pruned >= 1, "expected dead if(false) branch pruned");
      require_test(ast_res.debugger_stripped >= 1, "expected standalone debugger statement stripped");
      require_test(ast_res.code.find("var r1 = 'tok'") != std::string::npos, "proxy literal fold failed");
      require_test(ast_res.code.find("fn(1)") != std::string::npos, "proxy call forward fold failed");
      require_test(ast_res.code.find("dec(2)") != std::string::npos, "wrapper arithmetic delta fold failed");
      require_test(ast_res.code.find("liveCall();") != std::string::npos && ast_res.code.find("deadCall") == std::string::npos, "dead branch pruning failed");
      require_test(ast_res.code.find("\"debugger; do not strip\"") != std::string::npos, "string literal containing debugger must remain intact");
      const auto posA = ast_res.code.find("stepA();");
      const auto posB = ast_res.code.find("stepB();");
      const auto posC = ast_res.code.find("stepC();");
      require_test(posA != std::string::npos && posB != std::string::npos && posC != std::string::npos && posA < posB && posB < posC,
                   "Obfuscator.io split control-flow unflattening order wrong");
      const auto posInit = ast_res.code.find("initX();");
      const auto posFin = ast_res.code.find("finX();");
      require_test(posInit != std::string::npos && posFin != std::string::npos && posInit < posFin,
                   "Numeric state-machine control-flow unflattening order wrong");
    }

    // 9. WebIDL EnvDiff v2 with catalog/env-inventory.jsonl + confirmedAbsent
    {
      const auto cap_webidl = temp / "cap-webidl";
      create_fixture_capture(cap_webidl, 200, "Mozilla/5.0 Chrome/151", "sig-webidl", true);
      fs::create_directories(cap_webidl / "catalog");
      write_file(cap_webidl / "catalog/env-inventory.jsonl",
                 dump(Json{{"target", "Navigator.prototype"}, {"property", "userAgent"}, {"kind", "accessor"}, {"enumerable", true}, {"configurable", true}, {"hasGetter", true}, {"hasSetter", false}}) + "\n",
                 true);
      write_file(cap_webidl / "events/env-absent.jsonl",
                 dump(Json{{"seq", 25}, {"category", "env"}, {"kind", "env-absent"}, {"payload", {{"target", "window"}, {"property", "__playwright__binding__"}, {"exists", false}, {"scriptUrl", "https://target.example/app.obf.js"}}}}) + "\n",
                 true);
      auto wdiff = diff_environment(cap_webidl);
      require_test(str(wdiff, "protocol") == "v8trace/env-diff/2", "webidl env-diff protocol");
      require_test(wdiff.at("confirmedAbsentCount").get<uint64_t>() >= 1, "expected confirmedAbsentCount >= 1");
      const auto skel = str(wdiff, "patchSkeleton");
      require_test(skel.find("[REAL ABSENT]") != std::string::npos && skel.find("__playwright__binding__") != std::string::npos,
                   "WebIDL patch skeleton must annotate confirmed absent property");
      require_test(skel.find("Illegal invocation") != std::string::npos, "WebIDL patch skeleton must include brand-check guard");
    }

    // 10. Fingerprint Radar (12 categories + anti-bot family detection)
    {
      const auto cap_radar = temp / "cap-radar";
      create_fixture_capture(cap_radar, 200, "Mozilla/5.0 Chrome/151", "sig-r", true);
      std::string extra_env = read_file(cap_radar / "events/env.jsonl");
      extra_env += dump(Json{{"seq", 22}, {"category", "env"}, {"payload", {{"target", "WebGLRenderingContext"}, {"property", "getParameter"}, {"valueType", "function"}, {"valuePreview", "ANGLE"}, {"scriptUrl", "https://challenges.cloudflare.com/turnstile/v0/api.js"}}}}) + "\n";
      extra_env += dump(Json{{"seq", 23}, {"category", "env"}, {"payload", {{"target", "HTMLCanvasElement"}, {"property", "toDataURL"}, {"valueType", "function"}, {"valuePreview", "data:image/png"}, {"scriptUrl", "https://challenges.cloudflare.com/turnstile/v0/api.js"}}}}) + "\n";
      extra_env += dump(Json{{"seq", 24}, {"category", "env"}, {"payload", {{"target", "AudioContext"}, {"property", "createOscillator"}, {"valueType", "function"}, {"valuePreview", "[object]"}, {"scriptUrl", "https://challenges.cloudflare.com/turnstile/v0/api.js"}}}}) + "\n";
      write_file(cap_radar / "events/env.jsonl", extra_env, false);
      std::string extra_http = read_file(cap_radar / "events/http.jsonl");
      extra_http += dump(Json{{"seq", 31}, {"category", "http"}, {"payload", {{"requestId", "req-cf"}, {"request", {{"method", "POST"}, {"url", "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/g/orchestrate"}, {"headers", {{"Cookie", "cf_clearance=abc"}}}}}, {"response", {{"status", 200}, {"headers", {{"Set-Cookie", "cf_clearance=xyz"}}}}}}}}) + "\n";
      extra_http += dump(Json{{"seq", 32}, {"category", "http"}, {"payload", {{"requestId", "req-rc"}, {"request", {{"method", "POST"}, {"url", "https://www.google.com/recaptcha/enterprise/reload?k=sitekey"}, {"headers", {{"Cookie", "_grecaptcha=tok"}}}}}, {"response", {{"status", 200}, {"headers", Json::object()}}}}}}) + "\n";
      extra_http += dump(Json{{"seq", 33}, {"category", "http"}, {"payload", {{"requestId", "req-hc"}, {"request", {{"method", "POST"}, {"url", "https://api2.hcaptcha.com/getcaptcha/sitekey"}, {"headers", {{"Referer", "https://newassets.hcaptcha.com/captcha/v1/hsw.js"}}}}}, {"response", {{"status", 200}, {"headers", Json::object()}}}}}}) + "\n";
      write_file(cap_radar / "events/http.jsonl", extra_http, false);
      const auto radar_out = temp / "radar.json";
      auto radar = fingerprint_radar(cap_radar, {{"output", utf8(radar_out)}});
      require_test(str(radar, "protocol") == "v8trace/fingerprint-radar/1", "fingerprint radar protocol");
      require_test(radar.at("categories").size() == 12, "expected exactly 12 fingerprint categories");
      require_test(radar.at("activeCategories").get<uint64_t>() >= 4, "expected >=4 active categories");
      bool saw_turnstile = false, saw_recaptcha = false, saw_hcaptcha = false;
      for (const auto& f : radar.at("detectedAntiBotFamilies")) {
        const auto fid = str(f, "id");
        if (fid == "cloudflare-turnstile") saw_turnstile = true;
        if (fid == "google-recaptcha") saw_recaptcha = true;
        if (fid == "hcaptcha") saw_hcaptcha = true;
      }
      require_test(saw_turnstile, "expected cloudflare-turnstile family detected");
      require_test(saw_recaptcha, "expected google-recaptcha family detected");
      require_test(saw_hcaptcha, "expected hcaptcha family detected");
      require_test(fs::is_regular_file(radar_out), "radar output file must be created");
    }

    // 11. Interactive Zero-CDN Offline HTML Arsenal Report (with XSS escape check)
    {
      const auto html_out = temp / "report.html";
      auto rep = export_html_report(cap_ok, {{"otherCapture", utf8(cap_403)}, {"script", "app.obf.js"}, {"output", utf8(html_out)}});
      require_test(str(rep, "protocol") == "v8trace/html-report/1", "html report protocol");
      require_test(rep.at("zeroExternalCdn") == true, "html report must declare zeroExternalCdn=true");
      require_test(rep.at("includesCaptureDiff") == true, "html report must include capture diff when otherCapture given");
      const auto html = read_file(html_out);
      require_test(html.find("<!DOCTYPE html>") == 0, "html must start with doctype");
      require_test(html.find("<script src=\"http") == std::string::npos && html.find("<link rel=\"stylesheet\" href=\"http") == std::string::npos,
                   "html report must not reference any external CDN");
      require_test(html.find("V8 Trace") != std::string::npos && html.find("tab-radar") != std::string::npos && html.find("tab-diff") != std::string::npos,
                   "html report missing interactive tabs");
    }

    // 12. Dual-gate triggers, deterministicSeed, scriptOverrides, and human Bezier pointer trajectory
    {
      auto known = supported_options();
      for (const char* opt : {"startTrigger", "stopTrigger", "deterministicSeed", "scriptOverrides", "pointerHumanTrajectory", "pointerHoldMs"}) {
        require_test(std::find(known.begin(), known.end(), Json(opt)) != known.end(), std::string("supported_options missing ") + opt);
      }
      Json cdp_raw{
          {"url", "https://target.example/"},
          {"output", utf8(temp / "dual-gate-cdp")},
          {"transport", "cdp"},
          {"http", true},
          {"startTrigger", {{"urlPattern", "/api/init"}, {"cookieName", "bm_sz"}, {"preRollTimeoutMs", 30000}}},
          {"stopTrigger", {{"urlPattern", "/api/submit"}, {"cookieName", "cf_clearance"}, {"postTriggerMs", 1200}}},
          {"deterministicSeed", {{"enabled", true}, {"seed", 4242}, {"stepMs", 25}, {"freezePerformanceNow", true}}},
          {"scriptOverrides", Json::array({Json{{"urlPattern", "*.obf.js"}, {"stripDebugger", true}}})},
          {"pointerHumanTrajectory", true},
          {"pointerHoldMs", 3500},
      };
      auto cdp_norm = validate_options(cdp_raw, path(V8TRACE_ARSENAL_ASSETS), false);
      require_test(cdp_norm.at("recordingControl") == true && cdp_norm.at("startPaused") == true,
                   "startTrigger must auto-enable recordingControl=true and startPaused=true");
      require_test(cdp_norm.at("pointerHumanTrajectory") == true && cdp_norm.at("pointerHoldMs").get<uint64_t>() == 3500,
                   "pointerHumanTrajectory and pointerHoldMs not preserved");
      // Mutual exclusion of trigger + stopTrigger
      bool conflict_caught = false;
      try {
        auto bad = cdp_raw;
        bad["output"] = utf8(temp / "conflict-trig");
        bad["trigger"] = Json{{"urlPattern", "/api/x"}};
        validate_options(bad, path(V8TRACE_ARSENAL_ASSETS), false);
      } catch (const std::exception&) { conflict_caught = true; }
      require_test(conflict_caught, "setting both trigger and stopTrigger must throw");
      // Native transport without script-override protocol must reject scriptOverrides cleanly at launch_config (no silent ignore)
      bool native_ov_rejected = false;
      try {
        auto bad = cdp_raw;
        const auto bad_dir = temp / "native-ov-bad";
        bad["output"] = utf8(bad_dir);
        bad["transport"] = "native";
        auto bad_norm = validate_options(bad, path(V8TRACE_ARSENAL_ASSETS), false);
        Store bad_store(bad_dir, bad_norm);
        launch_config(bad_norm, bad_store);
      } catch (const std::exception&) { native_ov_rejected = true; }
      require_test(native_ov_rejected, "scriptOverrides on native transport without Chromium protocol must fail explicitly");

      // Pure Bezier + Fitts trajectory verification
      auto pts = generate_human_pointer_trajectory(100, 100, 520, 380, 1337);
      require_test(pts.size() >= 14, "human trajectory must have >=14 interpolated waypoints");
      require_test(pts.back().x == 520 && pts.back().y == 380, "human trajectory must converge on exact target pixel");
      double max_perp_dev = 0.0;
      const double dx = 420.0, dy = 280.0, len = std::hypot(dx, dy);
      for (const auto& pt : pts) {
        const double dev = std::abs((double(pt.x - 100) * dy) - (double(pt.y - 100) * dx)) / len;
        if (dev > max_perp_dev) max_perp_dev = dev;
      }
      require_test(max_perp_dev > 3.0, "cubic Bezier trajectory must curve organically rather than move in a straight line");

      // 13. Native zero-CDP Trio + contextEvents (v8trace/script-override/1, deterministic-seed/1, lifecycle/1, trigger/2)
      const auto native_dir = temp / "native-trio-ok";
      Json native_raw = cdp_raw;
      native_raw["output"] = utf8(native_dir);
      native_raw["transport"] = "native";
      native_raw["contextEvents"] = true;
      native_raw["scripts"] = true;
      native_raw["scriptOverrides"] = Json::array({
          Json{{"urlPattern", "*"}, {"stripDebugger", true}},
          Json{{"urlPattern", "target.js"}, {"replacementSource", "window.__patched = 42;"}, {"stripDebugger", false}},
      });
      auto native_norm = validate_options(native_raw, path(V8TRACE_ARSENAL_ASSETS), false);
      native_norm["browserIdentity"] = {
          {"scriptOverrideProtocol", "v8trace/script-override/1"},
          {"deterministicSeedProtocol", "v8trace/deterministic-seed/1"},
          {"lifecycleProtocol", "v8trace/lifecycle/1"},
          {"nativeTriggerProtocol", "v8trace/trigger/2"},
          {"recordingControlProtocol", "v8trace/recording/1"},
          {"browserFeatures", Json::array({"env", "http", "script", "console", "exception", "lifecycle"})},
      };
      auto caps = capabilities(native_norm);
      require_test(str(caps, "context") == "native-v8-lifecycle", "native context capability mismatch");
      require_test(str(caps, "trigger.start") == "native-browser-trigger-v2-standby-arm", "native trigger.start capability mismatch");
      require_test(str(caps, "trigger.stop") == "native-browser-trigger-v2-stop", "native trigger.stop capability mismatch");
      require_test(str(caps, "deterministic.seed") == "native-v8-blink-deterministic-prng-clock", "native deterministic.seed capability mismatch");
      require_test(str(caps, "script.overrides") == "native-v8-script-override-and-strip-debugger", "native script.overrides capability mismatch");
      Store native_store(native_dir, native_norm);
      auto launch = launch_config(native_norm, native_store);
      require_test(launch.at("controlled") == true, "native v8trace/trigger/2 must enable controlled recording");
      const auto& launch_args = launch.at("args");
      auto has_arg_prefix = [&](std::string_view prefix) {
        for (const auto& a : launch_args) if (str(a, "").empty() && a.is_string() && a.get<std::string>().starts_with(prefix)) return true;
        return false;
      };
      require_test(has_arg_prefix("--v8-trace-deterministic-seed=4242:1700000000000:25:1"), "missing --v8-trace-deterministic-seed switch");
      require_test(has_arg_prefix("--v8-trace-script-overrides="), "missing --v8-trace-script-overrides switch");
      require_test(has_arg_prefix("--v8-trace-strip-debugger"), "missing --v8-trace-strip-debugger switch for wildcard rule");
      require_test(has_arg_prefix("--v8-trace-native-triggers"), "missing --v8-trace-native-triggers switch");
      const auto& cats = launch.at("config").at("trace_config").at("included_categories");
      require_test(std::find(cats.begin(), cats.end(), Json("disabled-by-default-v8.lifecycle")) != cats.end(),
                   "missing disabled-by-default-v8.lifecycle category");
      auto ctrl_cfg = load_json(native_dir / "native-control/config.json");
      require_test(str(ctrl_cfg, "nativeTriggerProtocol") == "v8trace/trigger/2" &&
                   ctrl_cfg.contains("startTrigger") && ctrl_cfg.contains("stopTrigger"),
                   "native-control/config.json missing startTrigger/stopTrigger");
      auto ov_cfg = load_json(native_dir / "native-control/script-overrides.json");
      require_test(str(ov_cfg, "protocol") == "v8trace/script-override/1" && ov_cfg.at("rules").size() == 2,
                   "native-control/script-overrides.json invalid");

      // Native browser_import must import lifecycle + script-override-applied cleanly
      const auto imp_dir = temp / "native-trio-import";
      Json imp_opts = native_norm;
      imp_opts["output"] = utf8(imp_dir);
      imp_opts["http"] = false;
      Store imp_store(imp_dir, imp_opts);
      const auto raw_trace = imp_dir / "raw-trio.json";
      Json ev1{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.lifecycle"}, {"pid", 101}, {"tid", 202}, {"ts", 1000},
               {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "lifecycle"}, {"producer", "chromium"}, {"producerSeq", "1"}, {"kind", "context-created"}, {"lifecycleProtocol", "v8trace/lifecycle/1"}, {"url", "https://target.example/"}, {"realmKind", "window"}, {"isMainWorld", true}, {"isMainFrame", true}, {"worldId", 0}, {"contextId", 7}, {"isolateAddress", "1234"}})}}}};
      Json ev2{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.script"}, {"pid", 101}, {"tid", 202}, {"ts", 1050},
               {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "script"}, {"producer", "v8"}, {"producerSeq", "1"}, {"kind", "script-override-applied"}, {"scriptOverrideProtocol", "v8trace/script-override/1"}, {"url", "https://target.example/target.js"}, {"urlPattern", "target.js"}, {"replaced", true}, {"debuggerStripped", true}, {"originalSha256", "aaa"}, {"overrideSha256", "bbb"}, {"bytes", 21}})}}}};
      Json ev3{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.lifecycle"}, {"pid", 101}, {"tid", 202}, {"ts", 2000},
               {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "lifecycle"}, {"producer", "chromium"}, {"producerSeq", "2"}, {"kind", "context-destroyed"}, {"lifecycleProtocol", "v8trace/lifecycle/1"}, {"url", "https://target.example/"}, {"realmKind", "window"}, {"isMainWorld", true}, {"isMainFrame", true}, {"worldId", 0}, {"contextId", 7}, {"isolateAddress", "1234"}})}}}};
      write_file(raw_trace, dump(Json{{"traceEvents", Json::array({ev1, ev2, ev3})}}), true);
      Trace parsed_trace(raw_trace);
      import_browser(parsed_trace, imp_store, imp_opts, nullptr);
      imp_store.flush();
      require_test(fs::is_regular_file(imp_dir / "catalog/contexts.jsonl"), "native context-created must write catalog/contexts.jsonl");
      require_test(read_file(imp_dir / "events/lifecycle.jsonl").find("context-created") != std::string::npos &&
                   read_file(imp_dir / "events/lifecycle.jsonl").find("context-destroyed") != std::string::npos,
                   "native lifecycle events missing from events/lifecycle.jsonl");
      require_test(read_file(imp_dir / "events/script.jsonl").find("script-override-applied") != std::string::npos,
                   "native script-override-applied missing from events/script.jsonl");
    }

    // 14. v2.7.0 JS AST upgrades: lexical scope isolation, conditional/XOR CFF, OB string-array decode, comma-split & dead pruning
    {
      const std::string scope_js =
          "function f1() { var p = { 'k': 'from_f1' }; return p['k']; }\n"
          "function f2() { var p = { 'k': 'from_f2' }; return p['k']; }\n";
      auto scope_res = run_js_ast_deobfuscate(scope_js);
      require_test(scope_res.code.find("return 'from_f1'") != std::string::npos &&
                   scope_res.code.find("return 'from_f2'") != std::string::npos,
                   "lexical scope isolation must keep f1 and f2 proxy objects independent");

      const std::string cond_cff =
          "var _st = 1;\n"
          "while (_st !== 0) {\n"
          "  switch (_st) {\n"
          "    case 1: stepInit(); _st = ok ? 2 : 3; break;\n"
          "    case 2: stepTrue(); _st ^= 2; break;\n"
          "    case 3: stepFalse(); _st = 0; break;\n"
          "  }\n"
          "}\n";
      auto cff_res = run_js_ast_deobfuscate(cond_cff);
      require_test(cff_res.control_flow_unflattened >= 1, "conditional/XOR CFF must unflatten");
      require_test(cff_res.code.find("if (ok)") != std::string::npos &&
                   cff_res.code.find("stepTrue();") != std::string::npos &&
                   cff_res.code.find("stepFalse();") != std::string::npos,
                   "conditional CFF must recover structured if/else branch");

      const std::string ob_str_js =
          "var _0xarr = ['alpha', 'beta', 'gamma'];\n"
          "(function(a, n) { while (--n) { a.push(a.shift()); } })(_0xarr, 1);\n"
          "function _0xdec(i) { i = i - 0x10; return _0xarr[i]; }\n"
          "var val = _0xdec(0x10);\n";
      auto ob_res = run_js_ast_deobfuscate(ob_str_js);
      require_test(ob_res.string_arrays_decoded >= 1, "offline OB string array decoder must decode rotated entry");
      require_test(ob_res.code.find("\"beta\"") != std::string::npos || ob_res.code.find("'beta'") != std::string::npos,
                   "rotated OB array index 0 should decode to beta");

      const std::string comma_js =
          "function clean() {\n"
          "  foo(1), bar(2), baz(3);\n"
          "  \"unused literal\";\n"
          "  42;\n"
          "}\n";
      auto comma_res = run_js_ast_deobfuscate(comma_js);
      require_test(comma_res.comma_expressions_split >= 1, "comma expression statement must split");
      require_test(comma_res.dead_branches_pruned >= 1, "pure literal dead statement must prune");
      require_test(comma_res.code.find("foo(1);") != std::string::npos &&
                   comma_res.code.find("bar(2);") != std::string::npos &&
                   comma_res.code.find("baz(3);") != std::string::npos,
                   "comma statements must expand into separate statements");
    }

    // 15. v2.7.0 HTTP Replay v2 (cross-request Token/Cookie chaining + WebSocket frame replay) & Search/Crypto/Triage
    {
      const auto cap_v27 = temp / "cap-v27";
      create_fixture_capture(cap_v27, 200, "Mozilla/5.0 Chrome/151", "sig-v27", true);
      const std::string login_resp = "{\"access_token\":\"tok_chain_998877665544\",\"ok\":true}";
      const std::string login_resp_sha = sha256(login_resp);
      write_file(cap_v27 / "blobs" / (login_resp_sha + ".bin"), login_resp, true);
      const std::string post_json = "{\"token\":\"tok_chain_998877665544\",\"count\":7}";
      const std::string post_json_sha = sha256(post_json);
      write_file(cap_v27 / "blobs" / (post_json_sha + ".bin"), post_json, true);
      std::string http_v2;
      http_v2 += dump(Json{{"seq", 30}, {"category", "http"}, {"payload", {
          {"requestId", "req-login"},
          {"request", {{"method", "POST"}, {"url", "https://target.example/api/login"}, {"headers", {{"Content-Type", "application/json"}}}}},
          {"response", {{"status", 200}, {"headers", {{"Content-Type", "application/json"}, {"Set-Cookie", "sid=sess_chained_123456; Path=/"}}}}},
          {"responseBody", {{"path", "blobs/" + login_resp_sha + ".bin"}, {"bytes", login_resp.size()}, {"sha256", login_resp_sha}}},
      }}}) + "\n";
      http_v2 += dump(Json{{"seq", 31}, {"category", "http"}, {"payload", {
          {"requestId", "req-submit"},
          {"request", {{"method", "POST"}, {"url", "https://target.example/api/submit"}, {"headers", {{"Content-Type", "application/json"}, {"Authorization", "Bearer tok_chain_998877665544"}, {"Cookie", "sid=sess_chained_123456"}}}}},
          {"response", {{"status", 200}, {"headers", {{"Content-Type", "application/json"}}}}},
          {"postBody", {{"path", "blobs/" + post_json_sha + ".bin"}, {"bytes", post_json.size()}, {"sha256", post_json_sha}}},
      }}}) + "\n";
      write_file(cap_v27 / "events/http.jsonl", http_v2, false);
      write_file(cap_v27 / "events/websocket.jsonl",
                 dump(Json{{"seq", 40}, {"category", "websocket"}, {"kind", "ws-frame-sent"}, {"payload", {{"url", "wss://target.example/ws"}, {"direction", "send"}, {"opcode", 1}, {"payloadPreview", "{\"ping\":1}"}}}}) + "\n",
                 true);
      write_file(cap_v27 / "events/crypto.jsonl",
                 dump(Json{{"seq", 50}, {"category", "causality"}, {"kind", "crypto-copied-input"}, {"payload", {{"kind", "crypto-copied-input"}, {"producerId", "1"}, {"operationId", "9"}, {"data", {{"api", "SubtleCrypto.digest"}, {"algorithm", "SHA-256"}, {"base64", "YWJj"}}}}}}) + "\n" +
                 dump(Json{{"seq", 51}, {"category", "causality"}, {"kind", "crypto-result"}, {"payload", {{"kind", "crypto-result"}, {"producerId", "1"}, {"operationId", "9"}, {"data", {{"api", "SubtleCrypto.digest"}, {"algorithm", "SHA-256"}, {"base64", "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="}}}}}}) + "\n",
                 true);

      auto rep2 = export_http_replay(cap_v27, {{"format", "python"}, {"pythonClient", "chrome_tls"}});
      require_test(str(rep2, "protocol") == "v8trace/http-replay/2", "http-replay v2 protocol");
      require_test(rep2.at("chainedDependencies").size() >= 1, "expected automatic cross-request token chaining");
      require_test(rep2.at("websocketFrameCount").get<uint64_t>() >= 1, "expected WebSocket frame replay count >= 1");
      const auto py2 = str(rep2, "pythonScript");
      require_test(py2.find("tok_1") != std::string::npos && py2.find("WS_SEND_FRAMES") != std::string::npos, "replay v2 script missing token chaining or WS_SEND_FRAMES");

      auto sr = search_capture_scripts(cap_v27, {{"pattern", "navigator\\[\""}, {"regex", true}});
      require_test(str(sr, "protocol") == "v8trace/script-search/1", "script-search protocol");
      require_test(sr.at("matchCount").get<uint64_t>() >= 1, "regex script search must match navigator[\"userAgent\"]");

      auto cr = extract_crypto_vectors(cap_v27);
      require_test(str(cr, "protocol") == "v8trace/crypto-vectors/1", "crypto-vectors protocol");
      require_test(cr.at("webCryptoCount").get<uint64_t>() >= 1, "extract_crypto_vectors must find SHA-256 event");

      auto tr = triage_capture(cap_v27);
      require_test(str(tr, "protocol") == "v8trace/triage/1", "triage protocol");
      require_test(tr.at("httpStats").at("totalRequests").get<uint64_t>() >= 1, "triage must surface HTTP stats");
      require_test(!tr.at("recommendedNextTools").empty(), "triage must provide recommendedNextTools");
    }

    // 16. v2.7.0 Native Options (wasmOverrides, sourceSha256, evalPattern, maxTrackedObjects, opcodeScriptInclude) & wasm-override-applied import
    {
      auto known = supported_options();
      for (const char* opt : {"wasmOverrides", "maxTrackedObjects", "opcodeScriptInclude", "opcodeScriptExclude", "opcodeFunctionInclude", "opcodeFunctionExclude"}) {
        require_test(std::find(known.begin(), known.end(), Json(opt)) != known.end(), std::string("supported_options missing ") + opt);
      }
      const auto v27_dir = temp / "native-v27-opts";
      Json raw{
          {"url", "https://target.example/"},
          {"output", utf8(v27_dir)},
          {"transport", "native"},
          {"scripts", true},
          {"maxTrackedObjects", 131072},
          {"scriptOverrides", Json::array({
              Json{{"sourceSha256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, {"replacementSource", "window.__inline = 1;"}, {"stripDebugger", false}},
              Json{{"evalPattern", "secretEval"}, {"replacementSource", "window.__eval = 2;"}, {"stripDebugger", true}},
          })},
          {"wasmOverrides", Json::array({
              Json{{"urlPattern", "*.wasm"}, {"replacementBytesBase64", "AGFzbQEAAA=="}},
          })},
      };
      auto norm = validate_options(raw, path(V8TRACE_ARSENAL_ASSETS), false);
      norm["browserIdentity"] = {
          {"scriptOverrideProtocol", "v8trace/script-override/1"},
          {"wasmOverrideProtocol", "v8trace/wasm-override/1"},
          {"deterministicSeedProtocol", "v8trace/deterministic-seed/1"},
          {"lifecycleProtocol", "v8trace/lifecycle/1"},
          {"nativeTriggerProtocol", "v8trace/trigger/2"},
          {"recordingControlProtocol", "v8trace/recording/1"},
          {"browserFeatures", Json::array({"env", "http", "script", "console", "exception", "lifecycle"})},
      };
      Store v27_store(v27_dir, norm);
      auto launch = launch_config(norm, v27_store);
      const auto args_s = dump(launch.at("args"));
      require_test(args_s.find("--v8-trace-max-tracked-objects=131072") != std::string::npos, "missing --v8-trace-max-tracked-objects switch");
      require_test(args_s.find("--v8-trace-script-overrides=") != std::string::npos, "missing --v8-trace-script-overrides switch");
      auto ov_cfg = load_json(v27_dir / "native-control/script-overrides.json");
      require_test(ov_cfg.at("rules").size() == 2 && ov_cfg.at("wasmOverrides").size() == 1, "script-overrides.json must include rules and wasmOverrides");

      // Import wasm-override-applied alongside normal script seq=1 without triggering browser-duplicate-sequence gap
      const auto imp27_dir = temp / "native-v27-imp";
      Json imp27_opts = norm;
      imp27_opts["output"] = utf8(imp27_dir);
      Store imp27_store(imp27_dir, imp27_opts);
      const auto raw_t = imp27_dir / "raw-wasm-ov.json";
      Json w1{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.script"}, {"pid", 11}, {"tid", 22}, {"ts", 100},
              {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "script"}, {"producer", "v8"}, {"producerSeq", "1"}, {"kind", "script-override-applied"}, {"url", "https://target.example/a.js"}, {"urlPattern", "*.js"}, {"replaced", true}, {"originalSha256", "aaa"}, {"overrideSha256", "bbb"}, {"bytes", 10}})}}}};
      Json w2{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.script"}, {"pid", 11}, {"tid", 22}, {"ts", 120},
              {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "script"}, {"producer", "v8"}, {"producerSeq", "1"}, {"kind", "wasm-override-applied"}, {"wasmOverrideProtocol", "v8trace/wasm-override/1"}, {"url", "https://target.example/probe.wasm"}, {"urlPattern", "*.wasm"}, {"originalSha256", "ccc"}, {"overrideSha256", "ddd"}, {"originalBytes", 39}, {"overrideBytes", 39}})}}}};
      write_file(raw_t, dump(Json{{"traceEvents", Json::array({w1, w2})}}), true);
      Trace parsed_w(raw_t);
      import_browser(parsed_w, imp27_store, imp27_opts, nullptr);
      imp27_store.flush();
      require_test(imp27_store.critical_gaps == 0, "wasm-override-applied seq=1 must not collide with script seq=1");
      require_test(read_file(imp27_dir / "notices.jsonl").find("wasm-override-applied") != std::string::npos, "wasm-override-applied must be recorded in notices.jsonl");
    }

    // 17. v2.8.0 Deep AST Deobfuscator: Unicode normalization, OB Base64 + RC4 string decoders, Self-Defending neutralization
    {
      // Build RC4("secret_token", "k9") encoded in standard base64
      auto rc4_enc = [](const std::string& plain, const std::string& key) {
        uint8_t s[256];
        for (int i = 0; i < 256; ++i) s[i] = static_cast<uint8_t>(i);
        uint8_t j = 0;
        for (int i = 0; i < 256; ++i) {
          j = static_cast<uint8_t>(j + s[i] + static_cast<uint8_t>(key[static_cast<size_t>(i) % key.size()]));
          std::swap(s[i], s[j]);
        }
        std::string out(plain.size(), '\0');
        uint8_t a = 0, b = 0;
        for (size_t k = 0; k < plain.size(); ++k) {
          a = static_cast<uint8_t>(a + 1);
          b = static_cast<uint8_t>(b + s[a]);
          std::swap(s[a], s[b]);
          out[k] = static_cast<char>(static_cast<uint8_t>(plain[k]) ^ s[static_cast<uint8_t>(s[a] + s[b])]);
        }
        return out;
      };
      const std::string rc4_b64 = base64(rc4_enc("secret_token", "k9"));
      const std::string b64_plain = base64("hello_v28");
      const std::string ast_v28 =
          "var u = \"\\x68\\x65\\u006c\\u006c\\u{6f}\";\n"
          "var _arr1 = ['" + b64_plain + "'];\n"
          "function _b64dec(i) { i = i - 0x2; return atob(_arr1[i]); }\n"
          "var s1 = _b64dec(0x2);\n"
          "var _arr2 = ['" + rc4_b64 + "'];\n"
          "function _rc4dec(i, k) { var d = atob(_arr2[i]); var t = (256 % 256) ^ d.charCodeAt(0); return String.fromCharCode(t); }\n"
          "var s2 = _rc4dec(0, 'k9');\n"
          "var trap = /(((.+)+)+)+$/.test('abc');\n"
          "var dbg = window.constructor('debugger');\n";
      auto r28 = run_js_ast_deobfuscate(ast_v28, true);
      require_test(r28.unicode_normalized >= 1 && r28.code.find("hello") != std::string::npos, "Unicode escape normalization failed");
      require_test(r28.base64_strings_decoded >= 1 && r28.code.find("hello_v28") != std::string::npos, "OB Base64 string decoder failed");
      require_test(r28.rc4_strings_decoded >= 1 && r28.code.find("secret_token") != std::string::npos, "OB RC4 string decoder failed");
      require_test(r28.self_defend_neutralized >= 2 && r28.code.find("(((.+)+)+)+") == std::string::npos &&
                   r28.code.find("neutralized-debugger-ctor") != std::string::npos, "Self-defending trap neutralization failed");
    }

    // 18. v2.8.0 Zero-Schema Binary Payload Decoder (Protobuf, gRPC frame, MessagePack, CBOR)
    {
      // Protobuf: field 1 varint 150 (08 96 01), field 2 string "hello" (12 05 68 65 6c 6c 6f)
      auto pb = decode_binary_payload({{"hex", "089601120568656c6c6f"}, {"format", "auto"}});
      require_test(str(pb, "protocol") == "v8trace/binary-decode/1" && str(pb, "detectedFormat") == "protobuf" && pb.at("decodedSuccessfully") == true,
                   "Protobuf auto decode failed");
      require_test(pb.at("decoded").size() == 2 && pb.at("decoded")[0].at("uint64").get<uint64_t>() == 150 &&
                   str(pb.at("decoded")[1], "value") == "hello", "Protobuf field values mismatch");

      // gRPC 5-byte frame wrapping the same 10-byte protobuf payload
      auto grpc = decode_binary_payload({{"hex", "000000000a089601120568656c6c6f"}, {"format", "auto"}});
      require_test(str(grpc, "detectedFormat") == "grpc" && grpc.at("decoded").size() == 1 &&
                   grpc.at("decoded")[0].at("protobuf").size() == 2, "gRPC frame decode failed");

      // MessagePack: {"a": 1, "b": "hi"} -> 82 a1 61 01 a1 62 a2 68 69
      auto mp = decode_binary_payload({{"hex", "82a16101a162a26869"}, {"format", "auto"}});
      require_test(str(mp, "detectedFormat") == "msgpack" && mp.at("decoded").at("a").get<int>() == 1 &&
                   str(mp.at("decoded"), "b") == "hi", "MessagePack decode failed");

      // CBOR: {"ok": true, "n": 7} -> a2 62 6f 6b f5 61 6e 07
      auto cb = decode_binary_payload({{"hex", "a2626f6bf5616e07"}, {"format", "auto"}});
      require_test(str(cb, "detectedFormat") == "cbor" && cb.at("decoded").at("ok") == true &&
                   cb.at("decoded").at("n").get<int>() == 7, "CBOR decode failed");
    }

    // 19. v2.8.0 12-family Radar (F5 Shape + Aliyun) + High-Order Crypto (Whitebox T-box, Modified AES S-Box, RSA PEM/JWK/Modulus)
    {
      const auto cap_v28 = temp / "cap-v28-radar-crypto";
      create_fixture_capture(cap_v28, 200, "Mozilla/5.0 Chrome/151", "sig-v28", false);
      // Compute AES S-box mathematically in GF(2^8) and mutate 2 entries
      auto gf_mul = [](uint8_t a, uint8_t b) -> uint8_t {
        uint8_t p = 0;
        for (int i = 0; i < 8; ++i) { if (b & 1u) p ^= a; bool hi = (a & 0x80u) != 0; a <<= 1; if (hi) a ^= 0x1bu; b >>= 1; }
        return p;
      };
      auto gf_inv = [&](uint8_t x) -> uint8_t {
        if (x == 0) return 0;
        uint8_t r = 1, base = x;
        for (uint8_t e = 254; e > 0; e >>= 1) { if (e & 1u) r = gf_mul(r, base); base = gf_mul(base, base); }
        return r;
      };
      auto rotl8 = [](uint8_t x, int s) -> uint8_t { return static_cast<uint8_t>((x << s) | (x >> (8 - s))); };
      std::string mod_sbox = "var MOD_SBOX = [";
      for (int i = 0; i < 256; ++i) {
        uint8_t inv = gf_inv(static_cast<uint8_t>(i));
        uint8_t sb = static_cast<uint8_t>(inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63u);
        if (i == 0 || i == 255) sb ^= 0x01u;
        if (i) mod_sbox += ",";
        mod_sbox += std::to_string(sb);
      }
      mod_sbox += "];\nvar WB_TBOX = [";
      for (int i = 0; i < 520; ++i) { if (i) mod_sbox += ","; mod_sbox += std::to_string(0x10000 + i * 7); }
      mod_sbox += "];\nvar PEM = '-----BEGIN PUBLIC KEY-----\\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\\n-----END PUBLIC KEY-----';\n";
      mod_sbox += "var JWK = {\"kty\":\"RSA\",\"e\":\"AQAB\"};\n";
      mod_sbox += "var E = 65537, MOD = '" + std::string(132, 'a') + "';\n";
      const std::string csha = sha256(mod_sbox);
      write_file(cap_v28 / "blobs" / (csha + ".txt"), mod_sbox, true);
      fs::create_directories(cap_v28 / "catalog");
      write_file(cap_v28 / "catalog/scripts.jsonl",
                 dump(Json{{"payload", {{"scriptId", "777"}, {"url", "https://g.alicdn.com/awsc/awsc.js"},
                                        {"source", {{"path", "blobs/" + csha + ".txt"}, {"bytes", mod_sbox.size()}, {"sha256", csha}}}}}}) + "\n",
                 true);
      const std::string pb_raw = std::string("\x08\x96\x01\x12\x05hello", 10);
      const std::string pb_sha = sha256(pb_raw);
      write_file(cap_v28 / "blobs" / (pb_sha + ".bin"), pb_raw, true);
      write_file(cap_v28 / "events/http.jsonl",
                 dump(Json{{"seq", 90}, {"category", "http"}, {"payload", {
                     {"requestId", "req-shape-ali"},
                     {"startedAtTraceMicroseconds", 1000}, {"finishedAtTraceMicroseconds", 5500},
                     {"request", {{"method", "POST"}, {"url", "https://target.example/api/x"},
                                  {"headers", {{"x-shape-token", "abc"}, {"bx-ua", "ali123"}}}}},
                     {"response", {{"status", 200}, {"mimeType", "application/x-protobuf"},
                                   {"headers", {{"Set-Cookie", "_imp_apg_r_=1; acw_sc__v2=xyz"}}}}},
                     {"postBody", {{"path", "blobs/" + pb_sha + ".bin"}, {"bytes", pb_raw.size()}, {"sha256", pb_sha}}},
                 }}}) + "\n",
                 false);

      auto rad28 = fingerprint_radar(cap_v28);
      bool saw_f5 = false, saw_ali = false;
      for (const auto& f : rad28.at("detectedAntiBotFamilies")) {
        if (str(f, "id") == "f5-shape") saw_f5 = true;
        if (str(f, "id") == "aliyun-captcha") saw_ali = true;
      }
      require_test(saw_f5 && saw_ali, "12-family radar must detect F5 Shape and Aliyun Captcha/WAF");

      auto cr28 = extract_crypto_vectors(cap_v28);
      require_test(cr28.at("modifiedCryptoCount").get<uint64_t>() >= 1 &&
                   str(cr28.at("modifiedCryptoConstants")[0], "kind") == "modified-aes-sbox" &&
                   cr28.at("modifiedCryptoConstants")[0].at("diffCount").get<uint64_t>() == 2,
                   "High-order crypto must detect modified AES S-Box with diffCount==2");
      require_test(cr28.at("whiteboxCount").get<uint64_t>() >= 1, "High-order crypto must detect Whitebox uint32 T-box");
      require_test(cr28.at("asymmetricKeyCount").get<uint64_t>() >= 3, "High-order crypto must detect PEM + DER + JWK + hex modulus");

      // 20. v2.8.0 P2: export_env_bundle (profile tree + contextsByRealm + applyEnvProfile) + Interactive HTML Report v2 (Joint Waterfall + Zoom/Pan DAG + Applied Overrides)
      write_file(cap_v28 / "catalog/contexts.jsonl",
                 dump(Json{{"context", {{"realmKind", "window"}, {"isMainFrame", true}, {"url", "https://target.example/"}}}}) + "\n" +
                 dump(Json{{"context", {{"realmKind", "worker"}, {"isMainFrame", false}, {"url", "https://target.example/sw.js"}}}}) + "\n",
                 true);
      write_file(cap_v28 / "notices.jsonl",
                 dump(Json{{"kind", "network-override-applied"}, {"details", {{"kind", "network-override-applied"}, {"url", "https://target.example/api/x"}, {"urlPattern", "*/api/*"}, {"cspStripped", true}}}}) + "\n",
                 true);
      const auto eb_out = temp / "env-out/env-bundle.json";
      auto eb = export_env_bundle(cap_v28, {{"output", utf8(eb_out)}});
      require_test(str(eb, "protocol") == "v8trace/env-bundle/1" && eb.at("observedPropertyCount").get<uint64_t>() >= 1, "export_env_bundle failed");
      require_test(eb.at("bundle").contains("profile") && eb.at("bundle").at("profile").contains("navigator") &&
                   eb.at("bundle").at("contextsByRealm").at("worker").size() == 1,
                   "export_env_bundle must include structured profile tree and contextsByRealm");
      require_test(str(eb, "verifyScript").find("applyEnvProfile") != std::string::npos,
                   "verify-env-bundle.js must include applyEnvProfile helper");
      require_test(fs::is_regular_file(eb_out) && fs::is_regular_file(eb_out.parent_path() / "verify-env-bundle.js"),
                   "export_env_bundle must emit both env-bundle.json and verify-env-bundle.js");

      auto rep_v2 = export_html_report(cap_v28);
      require_test(rep_v2.at("reportVersion").get<int>() == 2 && rep_v2.at("waterfallCount").get<uint64_t>() >= 2 &&
                   rep_v2.at("appliedOverrideCount").get<uint64_t>() >= 1 &&
                   rep_v2.at("binaryPayloadCount").get<uint64_t>() >= 1 && rep_v2.at("zeroExternalCdn") == true &&
                   str(rep_v2, "html").find("dagZoomIn") != std::string::npos &&
                   str(rep_v2, "html").find("__wfFilter") != std::string::npos,
                   "Interactive HTML Report v2 must include joint waterfall, applied overrides, zoom/pan DAG, and auto-decoded binary payloads with zero CDN");
    }

    // 21. v2.8.0 Native Options (networkOverrides, normalizeHeadlessUa, uaBrandProfile, nativeFastDecode default=true) + network-override-applied import
    {
      auto known = supported_options();
      for (const char* opt : {"normalizeHeadlessUa", "uaBrandProfile", "networkOverrides", "forceQuicOrigins", "extensions"}) {
        require_test(std::find(known.begin(), known.end(), Json(opt)) != known.end(), std::string("supported_options missing ") + opt);
      }
      const auto v28_dir = temp / "native-v28-opts";
      const auto ext_dir = temp / "fake-mv3-ext";
      fs::create_directories(ext_dir);
      write_json(ext_dir / "manifest.json", {{"manifest_version", 3}, {"name", "V8TraceExtTest"}, {"version", "1.0"}});
      Json raw{
          {"url", "https://target.example/"},
          {"output", utf8(v28_dir)},
          {"transport", "native"},
          {"headless", true},
          {"http", true},
          {"disableQuic", false},
          {"forceQuicOrigins", Json::array({"target.example:443"})},
          {"extensions", Json::array({utf8(ext_dir)})},
          {"networkOverrides", Json::array({
              Json{{"urlPattern", "*/api/*"}, {"stripCsp", true},
                   {"setRequestHeaders", {{"X-Req-Inject", "1"}}},
                   {"setResponseHeaders", {{"X-Res-Inject", "ok"}}},
                   {"overrideStatusCode", 200},
                   {"overrideContentType", "application/json"},
                   {"replacementBody", "{\"ok\":true}"}},
          })},
      };
      auto norm = validate_options(raw, path(V8TRACE_ARSENAL_ASSETS), false);
      require_test(norm.at("nativeFastDecode") == true, "nativeFastDecode must default to true in v2.8.0");
      require_test(norm.at("normalizeHeadlessUa") == true, "normalizeHeadlessUa must default to true in native headless mode");
      require_test(str(norm, "uaBrandProfile") == "Google Chrome", "uaBrandProfile must default to Google Chrome in native mode");
      norm["browserIdentity"] = {
          {"networkOverrideProtocol", "v8trace/network-override/2"},
          {"wsOverrideProtocol", "v8trace/ws-override/1"},
          {"envConsistencyProtocol", "v8trace/env-consistency/1"},
          {"uaNormalizationProtocol", "v8trace/ua-consistency/1"},
          {"browserFeatures", Json::array({"env", "http", "script", "console", "exception", "lifecycle"})},
      };
      Store v28_store(v28_dir, norm);
      auto launch = launch_config(norm, v28_store);
      const auto args_s = dump(launch.at("args"));
      require_test(args_s.find("--v8-trace-normalize-headless-ua") != std::string::npos, "missing --v8-trace-normalize-headless-ua");
      require_test(args_s.find("--v8-trace-ua-brand=Google Chrome") != std::string::npos, "missing --v8-trace-ua-brand=Google Chrome");
      require_test(args_s.find("--v8-trace-network-overrides=") != std::string::npos, "missing --v8-trace-network-overrides");
      require_test(args_s.find("--enable-quic") != std::string::npos && args_s.find("--origin-to-force-quic-on=target.example:443") != std::string::npos,
                   "HTTP/3 mode must emit --enable-quic and --origin-to-force-quic-on");
      require_test(args_s.find("--load-extension=") != std::string::npos, "extensions option must emit --load-extension");
      auto nov_cfg = load_json(v28_dir / "native-control/network-overrides.json");
      require_test(str(nov_cfg, "protocol") == "v8trace/network-override/2" && nov_cfg.at("rules").size() == 1,
                   "native-control/network-overrides.json invalid");

      const auto imp28_dir = temp / "native-v28-imp";
      Json imp28_opts = norm;
      imp28_opts["output"] = utf8(imp28_dir);
      Store imp28_store(imp28_dir, imp28_opts);
      const auto raw_t = imp28_dir / "raw-net-ov.json";
      Json h1{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.http"}, {"pid", 12}, {"tid", 34}, {"ts", 100},
              {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "http"}, {"producer", "chromium"}, {"producerSeq", "1"}, {"kind", "request"}, {"requestId", "network:1:1"}, {"layer", "network"}, {"url", "https://target.example/api/x"}, {"method", "GET"}, {"headers", Json::object()}, {"requestBodyPresent", false}})}}}};
      Json h2{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.http"}, {"pid", 12}, {"tid", 34}, {"ts", 110},
              {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "http"}, {"producer", "chromium"}, {"producerSeq", "2"}, {"kind", "response"}, {"requestId", "network:1:1"}, {"url", "https://target.example/api/x"}, {"status", 200}, {"statusText", "OK"}, {"headers", {{"Content-Type", "application/json"}}}, {"bodyRepresentation", "decoded-browser-bytes"}})}}}};
      Json n1{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.http"}, {"pid", 12}, {"tid", 34}, {"ts", 115},
              {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "http"}, {"producer", "chromium"}, {"producerSeq", "3"}, {"kind", "network-override-applied"}, {"networkOverrideProtocol", "v8trace/network-override/1"}, {"url", "https://target.example/api/x"}, {"urlPattern", "*/api/*"}, {"phase", "response-body"}, {"cspStripped", true}, {"bodyReplaced", true}, {"replacementBytes", 11}})}}}};
      Json h3{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.http"}, {"pid", 12}, {"tid", 34}, {"ts", 120},
              {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "http"}, {"producer", "chromium"}, {"producerSeq", "4"}, {"kind", "complete"}, {"requestId", "network:1:1"}, {"success", true}, {"errorCode", 0}, {"bytes", "0"}, {"termination", "network-override-body-replaced"}})}}}};
      write_file(raw_t, dump(Json{{"traceEvents", Json::array({h1, h2, n1, h3})}}), true);
      Trace parsed_n(raw_t);
      import_browser(parsed_n, imp28_store, imp28_opts, nullptr);
      imp28_store.flush();
      require_test(imp28_store.critical_gaps == 0, "network-override-applied must not produce critical gaps");
      require_test(read_file(imp28_dir / "notices.jsonl").find("network-override-applied") != std::string::npos,
                   "network-override-applied must be recorded in notices.jsonl");
    }

    // 22. v2.8.0 Professional JSVMP CFG + Handler Clustering + Pseudo-JS Decompiler
    if (professional_edition()) {
      const auto vmp_dir = temp / "vmp-cfg-v28";
      fs::create_directories(vmp_dir / "events");
      write_json(vmp_dir / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      std::string op_lines;
      uint64_t seq = 0;
      auto add_vstep = [&](int vpc, int vop, const std::string& host_op) {
        op_lines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", {
            {"schema", "v8trace/opcode/1"}, {"producerSeq", seq}, {"phase", "entry"}, {"engine", "Ignition"},
            {"frameAddress", "0x1000"}, {"bytecodeAddress", "0x2000"}, {"scriptUrl", "https://target.example/vm.js"},
            {"offset", 10}, {"opcode", "GetKeyedProperty"}, {"accumulator", {{"type", "number"}, {"value", vpc}}},
            {"registers", Json::array({Json{{"name", "r0"}, {"value", {{"type", "heap-reference"}, {"address", "0xdead"}}}}})},
        }}}) + "\n";
        op_lines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", {
            {"schema", "v8trace/opcode/1"}, {"producerSeq", seq}, {"phase", "exit"}, {"engine", "Ignition"},
            {"frameAddress", "0x1000"}, {"bytecodeAddress", "0x2000"}, {"scriptUrl", "https://target.example/vm.js"},
            {"offset", 10}, {"opcode", "GetKeyedProperty"}, {"accumulator", {{"type", "number"}, {"value", vop}}},
        }}}) + "\n";
        op_lines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", {
            {"schema", "v8trace/opcode/1"}, {"producerSeq", seq}, {"phase", "entry"}, {"engine", "Ignition"},
            {"frameAddress", "0x1000"}, {"bytecodeAddress", "0x2000"}, {"scriptUrl", "https://target.example/vm.js"},
            {"offset", 14}, {"opcode", "SwitchOnSmiNoFeedback"}, {"accumulator", {{"type", "number"}, {"value", vop}}},
        }}}) + "\n";
        op_lines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", {
            {"schema", "v8trace/opcode/1"}, {"producerSeq", seq}, {"phase", "exit"}, {"engine", "Ignition"},
            {"frameAddress", "0x1000"}, {"bytecodeAddress", "0x2000"}, {"scriptUrl", "https://target.example/vm.js"},
            {"offset", 20 + vop * 4}, {"opcode", host_op}, {"accumulator", {{"type", "number"}, {"value", 99}}},
        }}}) + "\n";
        op_lines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", {
            {"schema", "v8trace/opcode/1"}, {"producerSeq", seq}, {"phase", "entry"}, {"engine", "Ignition"},
            {"frameAddress", "0x1000"}, {"bytecodeAddress", "0x2000"}, {"scriptUrl", "https://target.example/vm.js"},
            {"offset", 90}, {"opcode", "JumpLoop"}, {"accumulator", {{"type", "number"}, {"value", 0}}},
        }}}) + "\n";
      };
      // Execute loop vPC 0 -> 1 -> 2 -> 0 -> 1 -> 2 -> 3
      for (int iter = 0; iter < 2; ++iter) {
        add_vstep(0, 1, "Add");
        add_vstep(1, 2, "BitwiseXor");
        add_vstep(2, 3, "TestLessThan");
      }
      add_vstep(3, 4, "Return");
      // Also simulate register-file keyed read + write + immediate for v2.9.0 JSVMP v3 architecture classification
      op_lines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", {
          {"schema", "v8trace/opcode/1"}, {"producerSeq", seq}, {"phase", "entry"}, {"engine", "Ignition"},
          {"frameAddress", "0x1000"}, {"bytecodeAddress", "0x2000"}, {"scriptUrl", "https://target.example/vm.js"},
          {"offset", 10}, {"opcode", "GetKeyedProperty"}, {"accumulator", {{"type", "number"}, {"value", 4}}},
          {"registers", Json::array({Json{{"name", "r0"}, {"value", {{"type", "heap-reference"}, {"address", "0xdead"}}}}})},
      }}}) + "\n";
      op_lines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", {
          {"schema", "v8trace/opcode/1"}, {"producerSeq", seq}, {"phase", "exit"}, {"engine", "Ignition"},
          {"frameAddress", "0x1000"}, {"bytecodeAddress", "0x2000"}, {"scriptUrl", "https://target.example/vm.js"},
          {"offset", 10}, {"opcode", "GetKeyedProperty"}, {"accumulator", {{"type", "number"}, {"value", 2}}},
      }}}) + "\n";
      op_lines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", {
          {"schema", "v8trace/opcode/1"}, {"producerSeq", seq}, {"phase", "entry"}, {"engine", "Ignition"},
          {"frameAddress", "0x1000"}, {"bytecodeAddress", "0x2000"}, {"scriptUrl", "https://target.example/vm.js"},
          {"offset", 26}, {"opcode", "GetKeyedProperty"}, {"accumulator", {{"type", "number"}, {"value", 3}}},
          {"registers", Json::array({Json{{"name", "r0"}, {"value", {{"type", "heap-reference"}, {"address", "0xbeef"}}}}})},
      }}}) + "\n";
      op_lines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", {
          {"schema", "v8trace/opcode/1"}, {"producerSeq", seq}, {"phase", "exit"}, {"engine", "Ignition"},
          {"frameAddress", "0x1000"}, {"bytecodeAddress", "0x2000"}, {"scriptUrl", "https://target.example/vm.js"},
          {"offset", 26}, {"opcode", "GetKeyedProperty"}, {"accumulator", {{"type", "number"}, {"value", 77}}},
      }}}) + "\n";
      op_lines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", {
          {"schema", "v8trace/opcode/1"}, {"producerSeq", seq}, {"phase", "entry"}, {"engine", "Ignition"},
          {"frameAddress", "0x1000"}, {"bytecodeAddress", "0x2000"}, {"scriptUrl", "https://target.example/vm.js"},
          {"offset", 30}, {"opcode", "BitwiseXorSmi"}, {"accumulator", {{"type", "number"}, {"value", 77}}},
          {"operands", Json::array({Json{{"kind", "imm"}, {"value", 90}}})},
      }}}) + "\n";
      op_lines += dump(Json{{"seq", ++seq}, {"pid", 1}, {"tid", 1}, {"category", "opcode"}, {"payload", {
          {"schema", "v8trace/opcode/1"}, {"producerSeq", seq}, {"phase", "entry"}, {"engine", "Ignition"},
          {"frameAddress", "0x1000"}, {"bytecodeAddress", "0x2000"}, {"scriptUrl", "https://target.example/vm.js"},
          {"offset", 34}, {"opcode", "SetKeyedProperty"}, {"accumulator", {{"type", "number"}, {"value", 23}}},
          {"registers", Json::array({Json{{"name", "r0"}, {"value", {{"type", "heap-reference"}, {"address", "0xbeef"}}}},
                                     Json{{"name", "r1"}, {"value", {{"type", "number"}, {"value", 5}}}}})},
      }}}) + "\n";
      write_file(vmp_dir / "events/opcode.jsonl", op_lines, true);
      auto vmp_res = analyze_vmp(vmp_dir);
      require_test(str(vmp_res, "decompilerVersion") == "v8trace/vmp-decompiler/4", "JSVMP decompilerVersion mismatch");
      require_test(str(vmp_res, "vmArchitecture") == "register-machine", "JSVMP v4 must classify register-machine architecture");
      require_test(vmp_res.at("cfg").at("blockCount").get<uint64_t>() >= 1 &&
                   vmp_res.at("cfg").at("backEdgeCount").get<uint64_t>() >= 1,
                   "JSVMP CFG must reconstruct blocks and loop back-edge");
      require_test(!vmp_res.at("handlerClusters").empty(), "JSVMP handlerClusters must be populated");
      require_test(str(vmp_res, "decompiledPseudoJs").find("BB_0:") != std::string::npos &&
                   str(vmp_res, "decompiledPseudoJs").find("while (__bb >= 0") != std::string::npos &&
                   str(vmp_res, "decompiledPseudoJs").find("v_regs[5]") != std::string::npos &&
                   str(vmp_res, "decompiledPseudoJs").find("90") != std::string::npos,
                   "JSVMP v4 decompiledPseudoJs must emit structured switch CFG with concrete register slots and immediates");
    }

    // 23. v2.9.0 Native Geo/Timezone/Viewport/ProfileDir/Actions/NetworkOverrides v2 & WS Overrides
    {
      auto known = supported_options();
      for (const char* opt : {"profileDir", "acceptLanguage", "timezone", "geoProfile", "viewport", "actions"}) {
        require_test(std::find(known.begin(), known.end(), Json(opt)) != known.end(), std::string("supported_options missing ") + opt);
      }
      const auto v29_dir = temp / "native-v29-opts";
      const auto prof_dir = temp / "persistent-profile";
      Json raw{
          {"url", "https://target.example/"},
          {"output", utf8(v29_dir)},
          {"transport", "native"},
          {"http", true},
          {"geoProfile", "us-ny"},
          {"viewport", {{"width", 1440}, {"height", 900}, {"deviceScaleFactor", 2}}},
          {"profileDir", utf8(prof_dir)},
          {"actions", Json::array({
              Json{{"type", "sleep"}, {"ms", 120}},
              Json{{"type", "typeText"}, {"text", "hello"}},
              Json{{"type", "keyPress"}, {"key", "Enter"}},
          })},
          {"networkOverrides", Json::array({
              Json{{"urlPattern", "*/offline-mock*"}, {"mockResponse", true}, {"delayMs", 25}, {"overrideStatusCode", 200}, {"replacementBody", "{\"mock\":true}"}},
              Json{{"urlPattern", "*/rewrite-post*"}, {"replacementRequestBody", "{\"patched\":1}"}},
              Json{{"urlPattern", "wss://target.example/ws*"}, {"wsDirection", "send"}, {"matchPayload", "ping"}, {"replacementPayload", "pong"}},
          })},
      };
      auto norm = validate_options(raw, path(V8TRACE_ARSENAL_ASSETS), false);
      require_test(str(norm, "timezone") == "America/New_York" && str(norm, "language") == "en-US", "geoProfile us-ny expansion failed");
      require_test(norm.at("actions").size() == 3, "actions array validation failed");
      norm["browserIdentity"] = {
          {"networkOverrideProtocol", "v8trace/network-override/2"},
          {"wsOverrideProtocol", "v8trace/ws-override/1"},
          {"envConsistencyProtocol", "v8trace/env-consistency/1"},
          {"uaNormalizationProtocol", "v8trace/ua-consistency/1"},
          {"browserFeatures", Json::array({"env", "http", "script", "console", "exception", "lifecycle"})},
      };
      Store v29_store(v29_dir, norm);
      auto launch = launch_config(norm, v29_store);
      const auto args_s = dump(launch.at("args"));
      require_test(args_s.find("--v8-trace-timezone=America/New_York") != std::string::npos, "missing --v8-trace-timezone");
      require_test(args_s.find("--v8-trace-accept-language=en-US,en") != std::string::npos, "missing --v8-trace-accept-language");
      require_test(args_s.find("--window-size=1440,900") != std::string::npos &&
                   args_s.find("--force-device-scale-factor=2") != std::string::npos, "missing viewport switches");
      require_test(args_s.find("--user-data-dir=") != std::string::npos && args_s.find("persistent-profile") != std::string::npos,
                   "missing persistent profileDir --user-data-dir");
      auto nov2 = load_json(v29_dir / "native-control/network-overrides.json");
      require_test(str(nov2, "protocol") == "v8trace/network-override/2" && nov2.at("rules").size() == 3 &&
                   nov2.at("rules")[0].at("mockResponse") == true &&
                   str(nov2.at("rules")[1], "replacementRequestBody") == "{\"patched\":1}" &&
                   str(nov2.at("rules")[2], "wsDirection") == "send",
                   "network-overrides.json v2 schema mismatch");
    }

    // 24. v2.9.0 Compressed gRPC (gzip) + Indefinite-Length CBOR + Replay headers_order & async WebSocket
    {
      // Real RFC 1952 gzip wrapping protobuf bytes (08 96 01 12 05 "hello") with uncompressed stored deflate block
      // Gzip header (10B) + deflate final stored block (01 0a 00 f5 ff + 10B payload) + CRC32 + ISIZE(10)
      const std::string raw_pb("\x08\x96\x01\x12\x05hello", 10);
      auto crc32_ieee = [](std::string_view s) {
        uint32_t c = 0xFFFFFFFFu;
        for (unsigned char b : s) {
          c ^= b;
          for (int k = 0; k < 8; ++k) c = (c & 1u) ? ((c >> 1) ^ 0xEDB88320u) : (c >> 1);
        }
        return ~c;
      };
      std::string gz("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff", 10);
      gz.push_back(0x01); // BFINAL=1, BTYPE=00 (stored)
      gz.push_back(0x0a); gz.push_back(0x00); // LEN = 10
      gz.push_back(static_cast<char>(0xf5)); gz.push_back(static_cast<char>(0xff)); // NLEN = ~10
      gz += raw_pb;
      uint32_t crc = crc32_ieee(raw_pb);
      uint32_t isz = static_cast<uint32_t>(raw_pb.size());
      for (int i = 0; i < 4; ++i) gz.push_back(static_cast<char>((crc >> (i * 8)) & 0xFFu));
      for (int i = 0; i < 4; ++i) gz.push_back(static_cast<char>((isz >> (i * 8)) & 0xFFu));
      std::string grpc_gz;
      grpc_gz.push_back(0x01); // compressed flag == 1
      uint32_t glen = static_cast<uint32_t>(gz.size());
      grpc_gz.push_back(static_cast<char>((glen >> 24) & 0xFFu));
      grpc_gz.push_back(static_cast<char>((glen >> 16) & 0xFFu));
      grpc_gz.push_back(static_cast<char>((glen >> 8) & 0xFFu));
      grpc_gz.push_back(static_cast<char>(glen & 0xFFu));
      grpc_gz += gz;
      auto d_grpc = decode_binary_payload({{"base64", base64(grpc_gz)}, {"format", "grpc"}});
      require_test(d_grpc.at("decodedSuccessfully") == true && d_grpc.at("decoded").size() == 1 &&
                   str(d_grpc.at("decoded")[0], "compression") == "gzip" &&
                   d_grpc.at("decoded")[0].at("protobuf").size() == 2 &&
                   str(d_grpc.at("decoded")[0].at("protobuf")[1], "value") == "hello",
                   "Compressed gRPC gzip auto-decompression failed");

      // Indefinite-length CBOR map: bf 61 61 9f 01 02 ff 61 73 7f 62 68 69 61 21 ff ff -> {"a": [1, 2], "s": "hi!"}
      auto d_cbor = decode_binary_payload({{"hex", "bf61619f0102ff61737f6268696121ffff"}, {"format", "cbor"}});
      require_test(d_cbor.at("decodedSuccessfully") == true &&
                   d_cbor.at("decoded").at("a").size() == 2 &&
                   str(d_cbor.at("decoded"), "s") == "hi!",
                   "Indefinite-length CBOR decode failed");

      // Export replay with headers_order + WebSocket async replay
      const auto cap_ws = temp / "cap-v29-replay";
      create_fixture_capture(cap_ws, 200, "Mozilla/5.0 Chrome/151", "sig-v29", false);
      write_file(cap_ws / "events/websocket.jsonl",
                 dump(Json{{"seq", 50}, {"category", "websocket"}, {"payload", {{"kind", "created"}, {"url", "wss://target.example/live"}}}}) + "\n" +
                 dump(Json{{"seq", 51}, {"category", "websocket"}, {"payload", {{"kind", "send"}, {"url", "wss://target.example/live"}, {"payload", "{\"op\":\"sub\"}"}}}}) + "\n",
                 true);
      const auto ws_py_out = temp / "replay_ws.py";
      auto rep_py = export_http_replay(cap_ws, {{"format", "python"}, {"pythonClient", "chrome_tls"}, {"output", utf8(ws_py_out)}});
      const auto py_code = read_file(ws_py_out);
      require_test(py_code.find("headers_order=") != std::string::npos &&
                   py_code.find("async def replay_websocket") != std::string::npos &&
                   py_code.find("wss://target.example/live") != std::string::npos,
                   "export_replay v2.9.0 must emit chrome_tls headers_order and replay_websocket()");
    }

    // 25. v2.9.0 P0-4 verify_purecalc automated multi-sample verifier (PASS + exact firstDiffOffset)
    {
      const auto cap_pc = temp / "cap-v29-purecalc";
      create_fixture_capture(cap_pc, 200, "Mozilla/5.0 Chrome/151", "abc12345", false);
      const auto ok_py = temp / "pure_ok.py";
      const auto bad_py = temp / "pure_bad.py";
      write_file(ok_py, "def sign(sample, env):\n    return 'abc12345'\n", true);
      write_file(bad_py, "def sign(sample, env):\n    return 'abc99999'\n", true);
      auto vp_ok = verify_purecalc(cap_pc, {{"scriptFile", utf8(ok_py)}, {"engine", "python"}, {"sinkHeader", "X-Sig"}});
      require_test(str(vp_ok, "protocol") == "v8trace/verify-purecalc/1" && vp_ok.at("verified") == true &&
                   vp_ok.at("matchedSamples").get<uint64_t>() >= 1,
                   "verify_purecalc passing script failed");
      auto vp_bad = verify_purecalc(cap_pc, {{"scriptFile", utf8(bad_py)}, {"engine", "python"}, {"sinkHeader", "X-Sig"}});
      require_test(vp_bad.at("verified") == false &&
                   vp_bad.at("results")[0].at("firstDiffOffset").get<size_t>() == 3,
                   "verify_purecalc failing script must report exact firstDiffOffset==3");
    }

    // 26. v2.9.0 P1-6 Numeric Array CFF + Opaque Predicate/Ternary Pruning + OB fn-expr Proxy + Runtime-Assisted Deobf
    {
      const std::string ast_v29 =
          "const _wrap = function(x) { return _dec(x - 0x4); };\n"
          "var _ord = [2, 0, 1]; var _i = 0;\n"
          "while (true) { switch (_ord[_i++]) { case 0: b(); continue; case 1: c(); continue; case 2: a(); continue; } break; }\n"
          "var v1 = ('x' === 'x') ? 42 : 99;\n"
          "var v2 = (1 + 2 === 4) ? 'bad' : 'good';\n"
          "var callv = _wrap(0x14);\n";
      auto r29 = run_js_ast_deobfuscate(ast_v29, true);
      require_test(r29.control_flow_unflattened >= 1 && r29.code.find("a();") < r29.code.find("b();") && r29.code.find("b();") < r29.code.find("c();"),
                   "Numeric array CFF unflattening failed");
      require_test(r29.opaque_predicates_pruned >= 2 && r29.code.find("42") != std::string::npos &&
                   r29.code.find("99") == std::string::npos && r29.code.find("'good'") != std::string::npos &&
                   r29.code.find("'bad'") == std::string::npos,
                   "Opaque predicate & ternary constant branch pruning failed");
      require_test(r29.proxy_functions_folded >= 1 && r29.code.find("_dec(16)") != std::string::npos,
                   "OB function-expression proxy inlining failed");

      // Runtime-assisted vs static-only deobfuscation toggle
      const auto cap_deob = temp / "cap-v29-deob";
      create_fixture_capture(cap_deob, 200, "Mozilla/5.0", "sig", false);
      auto d_on = deobfuscate_capture(cap_deob, {{"runtimeAssisted", true}});
      auto d_off = deobfuscate_capture(cap_deob, {{"runtimeAssisted", false}});
      require_test(d_on.at("runtimeAssisted") == true && d_on.at("runtimeSubstitutions").get<uint64_t>() >= 1 &&
                   d_off.at("runtimeAssisted") == false && d_off.at("runtimeSubstitutions").get<uint64_t>() == 0,
                   "runtimeAssisted toggle must control JSCall runtime literal substitution");
    }

    // 27. v2.10.0 NUL/CRLF validation, selectiveJit, networkOverrides v3 (autoCors / matchPayloadHex / >32 rules), LocalAuthProxy redaction & WebRTC auto-policy
    {
      auto expect_throws = [](auto&& fn, const std::string& label) {
        bool threw = false;
        try { fn(); } catch (const std::exception&) { threw = true; }
        require_test(threw, "Expected validation failure: " + label);
      };
      expect_throws([&] {
        validate_options({{"url", "https://target.example/"}, {"output", utf8(temp / "nul-ua")}, {"userAgent", std::string("bad\0ua", 6)}},
                         path(V8TRACE_ARSENAL_ASSETS), false);
      }, "embedded NUL in userAgent must be rejected");
      expect_throws([&] {
        validate_options({{"url", "https://target.example/"}, {"output", utf8(temp / "crlf-lang")}, {"acceptLanguage", "en-US\r\nX-Injected: 1"}},
                         path(V8TRACE_ARSENAL_ASSETS), false);
      }, "CRLF in acceptLanguage must be rejected");
      expect_throws([&] {
        validate_options({{"url", "https://target.example/"}, {"output", utf8(temp / "conflict-prof")},
                          {"profileDir", utf8(temp / "p1")}, {"profileSeed", utf8(temp / "p2")}},
                         path(V8TRACE_ARSENAL_ASSETS), false);
      }, "profileDir + profileSeed conflict must be rejected");

      require_test(redact_proxy_credentials("http://alice:s3cr3t@proxy.local:8080") == "http://***@proxy.local:8080",
                   "redact_proxy_credentials must strip HTTP user:pass");
      require_test(redact_proxy_credentials("socks5://bob:pw@127.0.0.1:1080") == "socks5://***@127.0.0.1:1080",
                   "redact_proxy_credentials must strip SOCKS5 user:pass");
      require_test(redact_proxy_credentials("http://127.0.0.1:8888") == "http://127.0.0.1:8888",
                   "redact_proxy_credentials must preserve unauthenticated proxy");

      Json rules_v3 = Json::array();
      for (int i = 0; i < 40; ++i) {
        rules_v3.push_back(Json{{"urlPattern", "*/rule-" + std::to_string(i) + "*"}, {"stripCsp", true}});
      }
      rules_v3[0]["autoCors"] = true;
      rules_v3[0]["mockResponse"] = true;
      rules_v3[0]["overrideStatusCode"] = 200;
      rules_v3[0]["replacementBody"] = "{\"cors\":true}";
      rules_v3[1]["wsDirection"] = "send";
      rules_v3[1]["matchPayloadHex"] = "deadbeef";
      rules_v3[1]["replacementPayloadBase64"] = "q83v";

      const auto v210_dir = temp / "native-v210-opts";
      Json raw210{
          {"url", "https://target.example/"},
          {"output", utf8(v210_dir)},
          {"transport", "native"},
          {"http", true},
          {"jsCallDetail", true},
          {"selectiveJit", true},
          {"proxyServer", "http://127.0.0.1:8888"},
          {"actions", Json::array({Json{{"type", "moveClick"}, {"x", 10}, {"y", 20}}})},
          {"networkOverrides", rules_v3},
      };
      auto norm210 = validate_options(raw210, path(V8TRACE_ARSENAL_ASSETS), false);
      require_test(norm210.at("selectiveJit") == true, "selectiveJit must normalize to true");
      require_test(str(norm210, "webrtcPolicy") == "disable_non_proxied_udp", "proxyServer must auto-default webrtcPolicy");
      require_test(norm210.at("headless") == false, "interactive actions[] must auto-disable headless when unset");
      norm210["browserIdentity"] = {
          {"networkOverrideProtocol", "v8trace/network-override/3"},
          {"wsOverrideProtocol", "v8trace/ws-override/1"},
          {"selectiveJitProtocol", "v8trace/selective-jit/1"},
          {"callProtocol", "v8trace/call/2"},
          {"detailFilterProtocol", "v8trace/detail-filter/2"},
          {"browserFeatures", Json::array({"env", "http", "script", "console", "exception", "lifecycle"})},
      };
      Store v210_store(v210_dir, norm210);
      auto launch210 = launch_config(norm210, v210_store);
      const auto args210 = dump(launch210.at("args"));
      require_test(args210.find("--trace-selective-jit") != std::string::npos, "selectiveJit must emit --trace-selective-jit");
      auto nov3 = load_json(v210_dir / "native-control/network-overrides.json");
      require_test(str(nov3, "protocol") == "v8trace/network-override/3" && nov3.at("rules").size() == 40 &&
                   nov3.at("rules")[0].at("autoCors") == true &&
                   str(nov3.at("rules")[1], "matchPayloadHex") == "deadbeef",
                   "network-overrides.json v3 schema mismatch");
    }

    // 28. v2.10.0 AST OB parseInt Checksum Rotation Guard + Numeric Separators + Optional Chaining + Nested Templates
    {
      const std::string ob_rotated =
          "function _0xarr(){var a=['first','second','third','fourth'];_0xarr=function(){return a;};return a;}\n"
          "(function(fn,target){var a=fn();while(true){try{var v=parseInt(_0xdec(0))+parseInt(_0xdec(1));if(v===target)break;else a.push(a.shift());}catch(e){a.push(a.shift());}}}(_0xarr,0x12345));\n"
          "function _0xdec(i){return _0xarr()[i];}\n"
          "var s = _0xdec(0); var n = 1_000 + 2_500; var opt = obj?.['prop']; var tpl = `a${`b${1+2}`}c`;\n";
      auto r_guard = run_js_ast_deobfuscate(ob_rotated, false);
      require_test(r_guard.code.find("_0xdec(0)") != std::string::npos,
                   "OB parseInt checksum rotation array must NOT be statically substituted with wrong unrotated index");
      require_test(r_guard.code.find("3500") != std::string::npos || r_guard.code.find("1_000") != std::string::npos,
                   "Numeric separators must tokenize cleanly");
      require_test(r_guard.code.find("obj?.['prop']") != std::string::npos,
                   "Optional chaining obj?.['prop'] must NOT be corrupted to obj?.prop without care");
    }

    // 29. v2.10.0 export_http_replay real catalog/resources.jsonl payload.body + multi-token chaining + HAR response.content.text
    {
      const auto cap_chain = temp / "cap-v210-chain";
      fs::create_directories(cap_chain / "events");
      fs::create_directories(cap_chain / "catalog");
      write_json(cap_chain / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      // Include raw split events in events/http.jsonl to prove catalog/resources.jsonl takes priority on real native captures!
      write_file(cap_chain / "events/http.jsonl",
                 dump(Json{{"seq", 1}, {"category", "http"}, {"payload", {{"kind", "request"}, {"requestId", "r1"}, {"url", "https://api.example/init"}}}}) + "\n", true);
      std::string rlines;
      rlines += dump(Json{
          {"requestId", "r1"},
          {"request", {{"method", "GET"}, {"url", "https://api.example/init"}, {"headers", Json::object()}}},
          {"response", {{"status", 200}, {"mimeType", "application/json"}, {"headers", {{"Content-Type", "application/json"}}}}},
          {"body", "{\"csrf\":\"CSRF_AAA111222\",\"nonce\":\"NONCE_BBB333444\"}"}}) + "\n";
      rlines += dump(Json{
          {"requestId", "r2"},
          {"request", {{"method", "POST"}, {"url", "https://api.example/submit"},
                       {"headers", {{"X-Combo", "tok=CSRF_AAA111222&n=NONCE_BBB333444"}, {"Content-Type", "application/json"}}}}},
          {"response", {{"status", 200}, {"mimeType", "application/json"}, {"headers", {{"Content-Type", "application/json"}}}}},
          {"postBody", "{\"c\":\"CSRF_AAA111222\",\"n\":\"NONCE_BBB333444\"}"},
          {"body", "{\"ok\":1}"}}) + "\n";
      write_file(cap_chain / "catalog/resources.jsonl", rlines, true);
      auto rep = export_http_replay(cap_chain, {{"format", "both"}, {"pythonClient", "chrome_tls"}});
      require_test(rep.at("chainedDependencies").size() >= 2, "export_http_replay must extract tokens from real payload.body and chain both tokens");
      const auto py_s = str(rep, "pythonScript");
      require_test(py_s.find(" + ") != std::string::npos, "Multi-token string must chain BOTH variables");
      require_test(py_s.find("str(tok_1)") != std::string::npos && py_s.find("str(tok_2)") != std::string::npos,
                   "Both chained tokens must be replaced with dynamic variables tok_1 & tok_2");
      const auto& har_entries = rep.at("har").at("log").at("entries");
      require_test(har_entries.size() == 2 &&
                   str(har_entries[0].at("response").at("content"), "text").find("CSRF_AAA111222") != std::string::npos,
                   "HAR response.content.text must include real captured response body");
    }

    // 30. v2.10.0 verify_purecalc sinkCookie + nested JSON dot-path + form-urlencoded + reconstruct_signature + prevResponses
    {
      const auto cap_vp2 = temp / "cap-v210-purecalc";
      fs::create_directories(cap_vp2 / "catalog");
      write_json(cap_vp2 / "summary.json", {{"schemaVersion", 1}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      std::string rlines;
      rlines += dump(Json{
          {"requestId", "r0"},
          {"request", {{"method", "GET"}, {"url", "https://api.example/seed"}, {"headers", Json::object()}}},
          {"response", {{"status", 200}, {"headers", Json::object()}}},
          {"body", "SEED42"}}) + "\n";
      rlines += dump(Json{
          {"requestId", "r1"},
          {"request", {{"method", "POST"}, {"url", "https://api.example/sign"},
                       {"headers", {{"Cookie", "session=s1; _sig=CK_SEED42"}, {"Content-Type", "application/json"}}}}},
          {"response", {{"status", 200}, {"headers", Json::object()}}},
          {"postBody", "{\"auth\":{\"sig\":\"NESTED_SEED42\"}}"}}) + "\n";
      rlines += dump(Json{
          {"requestId", "r2"},
          {"request", {{"method", "POST"}, {"url", "https://api.example/form"},
                       {"headers", {{"Content-Type", "application/x-www-form-urlencoded"}}}}},
          {"response", {{"status", 200}, {"headers", Json::object()}}},
          {"postBody", "a=1&token=FORM%2BOK"}}) + "\n";
      write_file(cap_vp2 / "catalog/resources.jsonl", rlines, true);
      const auto py_ck = temp / "reconstruct_ck.py";
      write_file(py_ck, "def reconstruct_signature(inp, env=None):\n    return 'CK_' + inp['prevResponses'][0]['bodyText']\n", true);
      auto r_ck = verify_purecalc(cap_vp2, {{"scriptFile", utf8(py_ck)}, {"engine", "python"}, {"url", "/sign"}, {"sinkCookie", "_sig"}});
      require_test(r_ck.at("verified") == true && r_ck.at("matchedSamples").get<uint64_t>() == 1,
                   "verify_purecalc sinkCookie + prevResponses + reconstruct_signature failed");
      auto r_dot = verify_purecalc(cap_vp2, {{"code", "def reconstruct_signature(inp, env=None):\n    return 'NESTED_' + inp['prevResponses'][0]['bodyText']\n"},
                                             {"language", "python"}, {"engine", "python"}, {"url", "/sign"}, {"sinkBodyField", "auth.sig"}});
      require_test(r_dot.at("verified") == true && r_dot.at("matchedSamples").get<uint64_t>() == 1,
                   "verify_purecalc nested JSON dot-path auth.sig failed");
      auto r_form = verify_purecalc(cap_vp2, {{"code", "def solve(inp, env=None):\n    return 'FORM+OK'\n"},
                                              {"language", "python"}, {"engine", "python"}, {"url", "/form"}, {"sinkBodyField", "token"}});
      require_test(r_form.at("verified") == true && r_form.at("matchedSamples").get<uint64_t>() == 1,
                   "verify_purecalc form-urlencoded sinkBodyField URL-decode failed");
    }

    // 31. v2.10.0 decode_binary_payload: CBOR float16, MsgPack Timestamp ext, JWT, grpc-web-text, standalone gzip
    {
      // CBOR float16 1.5 => 0xf9 0x3e 0x00
      auto d_f16 = decode_binary_payload({{"hex", "f93e00"}, {"format", "cbor"}});
      require_test(d_f16.at("decodedSuccessfully") == true && std::abs(d_f16.at("decoded").get<double>() - 1.5) < 1e-6,
                   "CBOR float16 1.5 decode failed");
      // MsgPack fixext4 timestamp (-1) for epoch 1700000000 (0x6553F100): d6 ff 65 53 f1 00
      auto d_ts = decode_binary_payload({{"hex", "d6ff6553f100"}, {"format", "msgpack"}});
      require_test(d_ts.at("decodedSuccessfully") == true &&
                   d_ts.at("decoded").at("seconds").get<int64_t>() == 1700000000LL,
                   "MsgPack Timestamp ext (-1) decode failed");
      // JWT decode
      const std::string jwt_tok = base64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + base64("{\"sub\":\"u123\",\"exp\":1900000000}") + ".sigbytes";
      auto d_jwt = decode_binary_payload({{"base64", base64(jwt_tok)}, {"format", "auto"}});
      require_test(d_jwt.at("decodedSuccessfully") == true && str(d_jwt, "detectedFormat") == "jwt" &&
                   str(d_jwt.at("decoded").at("payload"), "sub") == "u123",
                   "JWT auto-decode failed");
      // grpc-web-text (base64 of uncompressed gRPC frame containing protobuf 08 96 01)
      const std::string raw_gframe("\x00\x00\x00\x00\x03\x08\x96\x01", 8);
      const std::string gwt = base64(raw_gframe);
      auto d_gwt = decode_binary_payload({{"base64", base64(gwt)}, {"format", "grpc"}});
      require_test(d_gwt.at("decodedSuccessfully") == true && d_gwt.at("decoded").size() == 1 &&
                   d_gwt.at("decoded")[0].at("protobuf")[0].at("uint64").get<uint64_t>() == 150ULL,
                   "grpc-web-text base64 decode failed");
      // Output file export
      const auto dec_out = temp / "decoded-f16.json";
      auto d_out = decode_binary_payload({{"hex", "f93e00"}, {"format", "cbor"}, {"output", utf8(dec_out)}});
      require_test(fs::is_regular_file(dec_out) && str(d_out, "outputPath") == utf8(dec_out),
                   "decode_binary_payload output file write failed");
    }

    // 32. v2.10.0 browser_import exact request-upload-rebind deduplication
    {
      const auto cap_reb = temp / "cap-v210-rebind";
      auto ropts = validate_options({{"url", "https://target.example/"}, {"output", utf8(cap_reb)}, {"transport", "native"}, {"http", true}},
                                    path(V8TRACE_ARSENAL_ASSETS), false);
      Store rstore(cap_reb, ropts);
      const auto rtrace = cap_reb / "rebind.json";
      Json ev1{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.http"}, {"pid", 1}, {"tid", 1}, {"ts", 10},
               {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "http"}, {"producer", "chromium"}, {"producerSeq", "1"},
                                              {"kind", "request"}, {"requestId", "net:1"}, {"layer", "network"}, {"url", "https://target.example/p"}, {"method", "POST"},
                                              {"headers", Json::object()}, {"uploadStreamId", "orig-up-1"}, {"requestBodyPresent", true}})}}}};
      Json ev2{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.http"}, {"pid", 1}, {"tid", 1}, {"ts", 11},
               {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "http"}, {"producer", "chromium"}, {"producerSeq", "2"},
                                              {"kind", "request-upload-rebind"}, {"requestId", "net:1"}, {"uploadStreamId", "new-up-2"},
                                              {"url", "https://target.example/p"}})}}}};
      Json ev3{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.http"}, {"pid", 1}, {"tid", 1}, {"ts", 12},
               {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "http"}, {"producer", "chromium"}, {"producerSeq", "3"},
                                              {"kind", "response"}, {"requestId", "net:1"}, {"url", "https://target.example/p"},
                                              {"status", 200}, {"statusText", "OK"}, {"headers", Json::object()}, {"bodyRepresentation", "decoded-browser-bytes"}})}}}};
      Json ev4{{"name", "V8TraceBrowser"}, {"cat", "disabled-by-default-v8.http"}, {"pid", 1}, {"tid", 1}, {"ts", 13},
               {"args", {{"record", dump(Json{{"schema", "v8trace/browser/1"}, {"channel", "http"}, {"producer", "chromium"}, {"producerSeq", "4"},
                                              {"kind", "complete"}, {"requestId", "net:1"}, {"success", true}, {"errorCode", 0}, {"bytes", "0"}})}}}};
      write_file(rtrace, dump(Json{{"traceEvents", Json::array({ev1, ev2, ev3, ev4})}}), true);
      Trace parsed_reb(rtrace);
      import_browser(parsed_reb, rstore, ropts, nullptr);
      rstore.flush();
      const auto http_txt = read_file(cap_reb / "events/http.jsonl");
      require_test(http_txt.find("request-upload-rebind") != std::string::npos && http_txt.find("new-up-2") != std::string::npos,
                   "request-upload-rebind must be recorded and rebind uploadStreamId cleanly");
    }

    // 33. Regression tests for Trace canonical group routing, export_http_replay glob filtering, and McpServer list_captures (>256 KiB summary)
    {
      const auto cap_reg = temp / "cap-reg-fixes";
      fs::create_directories(cap_reg / "events");
      fs::create_directories(cap_reg / "blobs");
      // 33a. Trace canonical group routing when collided annotation/name labels V8TraceDetail + args.dataJson for a V8TraceFilter payload
      const auto col_trace_path = cap_reg / "collided.json";
      Json col_ev{
          {"name", "V8TraceDetail"},
          {"cat", "disabled-by-default-v8.detail"},
          {"pid", 1},
          {"tid", 2},
          {"ts", 100},
          {"args", {{"dataJson", "{\"protocol\":\"v8trace/detail-filter/1\",\"token\":\"t1\",\"valid\":true,\"jscallAccepted\":0,\"jscallFiltered\":0,\"nativeAccepted\":0,\"nativeFiltered\":0,\"unknownSource\":0}"}}}
      };
      write_file(col_trace_path, dump(Json{{"traceEvents", Json::array({col_ev})}}), true);
      Trace col_tr(col_trace_path);
      int filter_rows = 0, detail_rows = 0;
      col_tr.each("filter", [&](const Json& row) {
        ++filter_rows;
        require_test(str(row.at("event"), "name") == "V8TraceFilter", "Trace must canonicalize collided event name");
        require_test(str(row.at("record"), "protocol") == "v8trace/detail-filter/1", "Trace must recover dataJson record");
      });
      col_tr.each("detail", [&](const Json&) { ++detail_rows; });
      require_test(filter_rows == 1 && detail_rows == 0, "Trace must route canonicalized V8TraceFilter to filter group only");

      // 33b. export_http_replay wildcard glob url/urlPattern filtering + >256 KiB summary.json in v8trace_list_captures
      std::string huge_pad(300000, 'x');
      write_json(cap_reg / "summary.json", {
          {"schemaVersion", 1},
          {"captureId", "cap-reg-33"},
          {"url", "https://api.example/app"},
          {"startedAt", "2026-12-15T00:00:00Z"},
          {"captureConclusion", "completed"},
          {"integrityConclusion", "complete"},
          {"transport", "native"},
          {"eventCount", 42},
          {"padding", huge_pad}
      });
      write_file(cap_reg / "events/http.jsonl",
                 dump(Json{{"requestId", "r1"}, {"kind", "request-complete"}, {"method", "POST"}, {"url", "https://be.example/29.32/Api/search/search"}, {"status", 200}, {"request", {{"method", "POST"}, {"url", "https://be.example/29.32/Api/search/search"}, {"headers", Json::object()}}}, {"response", {{"status", 200}, {"headers", Json::object()}}}, {"postBody", "{\"ok\":1}"}}) + "\n" +
                 dump(Json{{"requestId", "r2"}, {"kind", "request-complete"}, {"method", "GET"}, {"url", "https://be.example/static/app.js"}, {"status", 200}, {"request", {{"method", "GET"}, {"url", "https://be.example/static/app.js"}, {"headers", Json::object()}}}, {"response", {{"status", 200}, {"headers", Json::object()}}}}) + "\n",
                 true);
      auto rep_glob = export_http_replay(cap_reg, {{"urlPattern", "*Api/search/search*"}, {"format", "har"}});
      require_test(rep_glob.at("matchedRequests").get<uint64_t>() == 1,
                   "export_http_replay urlPattern glob must match only Api/search/search");

      McpConfig mcfg;
      mcfg.search.source_root = temp;
      mcfg.search.index_dir = temp / "mcp-idx";
      mcfg.search.export_root = temp / "mcp-exp";
      fs::create_directories(mcfg.search.index_dir);
      fs::create_directories(mcfg.search.export_root);
      McpServer srv(mcfg);
      McpContext ctx;
      auto cancel = std::make_shared<std::atomic_bool>(false);
      auto init_reply = srv.dispatch(
          {{"jsonrpc", "2.0"}, {"id", 0}, {"method", "initialize"},
           {"params", {{"protocolVersion", "2025-11-25"}, {"capabilities", Json::object()}, {"clientInfo", {{"name", "test"}, {"version", "1"}}}}}},
          ctx, cancel);
      require_test(init_reply.status == 200 && init_reply.body.has_value(), "McpServer initialize failed");
      srv.dispatch({{"jsonrpc", "2.0"}, {"method", "notifications/initialized"}, {"params", Json::object()}}, ctx, cancel);
      auto reply = srv.dispatch({{"jsonrpc", "2.0"}, {"id", 1}, {"method", "tools/call"},
                                 {"params", {{"name", "v8trace_list_captures"}, {"arguments", Json::object()}}}},
                                ctx, cancel);
      require_test(reply.status == 200 && reply.body.has_value() && reply.body->contains("result"),
                   "McpServer list_captures failed");
      auto res_doc = reply.body->at("result").at("structuredContent");
      bool found_large = false;
      for (const auto& c : res_doc.at("captures")) {
        if (str(c, "capture") == "cap-reg-fixes") {
          require_test(str(c, "captureConclusion") == "completed" &&
                       c.at("totalEvents").get<uint64_t>() == 42,
                       "v8trace_list_captures must parse >256 KiB summary.json and read eventCount");
          found_large = true;
        }
      }
      require_test(found_large, "v8trace_list_captures missed cap-reg-fixes");

      // 34. Layer dedup, sticky prevResponses (>8 intervening), prerequisites, & diff_external_har
      auto cap_b3 = temp / "cap-batch3";
      fs::create_directories(cap_b3 / "events");
      fs::create_directories(cap_b3 / "catalog");
      write_json(cap_b3 / "summary.json", {{"schemaVersion", 1}, {"captureId", "b3"}, {"captureConclusion", "completed"}, {"integrityConclusion", "complete"}});
      std::string res_lines;
      // Prerequisite step 1: sets sid cookie + culture token
      res_lines += dump(Json{
          {"requestId", "r-pre"}, {"captureBoundary", {{"layer", "network"}}},
          {"request", {{"method", "GET"}, {"url", "https://api.example/init"}, {"headers", {{"Accept", "application/json"}}}}},
          {"response", {{"status", 200}, {"mimeType", "application/json"}, {"headers", {{"Set-Cookie", "sid=cookie_val_999; Path=/"}, {"X-Init-Token", "tok_hdr_abc"}}}}},
          {"body", "{\"csrf\":\"csrf_json_val_123\"}"}}) + "\n";
      // 12 intervening noisy asset requests (evicting a plain 8-entry sliding window!)
      for (int k = 0; k < 12; ++k) {
        res_lines += dump(Json{
            {"requestId", "r-js-" + std::to_string(k)}, {"captureBoundary", {{"layer", "network"}}},
            {"request", {{"method", "GET"}, {"url", "https://api.example/static/chunk_" + std::to_string(k) + ".js"}, {"headers", Json::object()}}},
            {"response", {{"status", 200}, {"mimeType", "application/javascript"}, {"headers", Json::object()}}},
            {"body", "console.log(" + std::to_string(k) + ");"}}) + "\n";
      }
      // Target request: BOTH document layer (incomplete) and network layer (complete!)
      res_lines += dump(Json{
          {"requestId", "r-target-doc"}, {"captureBoundary", {{"layer", "document"}}},
          {"request", {{"method", "POST"}, {"url", "https://api.example/v2/search"}, {"headers", Json::object()}}},
          {"response", {{"status", 200}, {"headers", Json::object()}}},
          {"postBody", "{\"sig\":\"cookie_val_999\"}"}}) + "\n";
      res_lines += dump(Json{
          {"requestId", "r-target-net"}, {"captureBoundary", {{"layer", "network"}}},
          {"request", {{"method", "POST"}, {"url", "https://api.example/v2/search"}, {"headers", {{"Cookie", "sid=cookie_val_999"}, {"x-kpsdk-ct", "dynamic_1"}, {"X-Sig", "cookie_val_999"}}}}},
          {"response", {{"status", 200}, {"mimeType", "application/json"}, {"headers", Json::object()}}},
          {"postBody", "{\"sig\":\"cookie_val_999\"}"}}) + "\n";
      write_file(cap_b3 / "catalog/resources.jsonl", res_lines, true);

      auto rep_b3 = export_http_replay(cap_b3, {{"urlPattern", "*/v2/search*"}, {"format", "both"}});
      require_test(rep_b3.at("matchedRequests").get<uint64_t>() == 1 && rep_b3.at("prerequisiteCount").get<uint64_t>() == 1,
                   "export_http_replay deduplicates document/network layers and prepends cookie prerequisite");
      require_test(str(rep_b3, "pythonScript").find("dynamic/single-use anti-bot header") != std::string::npos,
                   "export_http_replay annotates volatile anti-bot headers");

      auto vp_b3 = verify_purecalc(cap_b3, {
          {"url", "*/v2/search*"},
          {"sinkHeader", "X-Sig"},
          {"language", "python"},
          {"engine", "python"},
          {"code",
           "def solve(inp):\n"
           "    for pr in inp.get('prevResponses', []):\n"
           "        if '/init' in pr.get('url', ''):\n"
           "            sc = pr.get('headers', {}).get('Set-Cookie', '')\n"
           "            if 'sid=' in sc:\n"
           "                return sc.split('sid=', 1)[1].split(';', 1)[0]\n"
           "    return ''\n"}});
      require_test(vp_b3.at("totalSamples").get<uint64_t>() == 1 && vp_b3.at("matchedSamples").get<uint64_t>() == 1 && vp_b3.at("verified") == true,
                   "verify_purecalc layer dedup avoids document-layer duplicate and sticky prevResponses retains /init past 12 assets");

      Json ext_har{{"log", {{"version", "1.2"}, {"entries", Json::array({
          Json{{"request", {{"method", "POST"}, {"url", "https://api.example/v2/search?q=1"}, {"headers", Json::array({Json{{"name", "Cookie"}, {"value", "sid=cookie_val_999; extra_ck=abc"}}})}, {"postData", {{"text", "{\"sig\":\"other\"}"}}}}},
               {"response", {{"status", 429}, {"headers", Json::array()}}}}
      })}}}};
      auto dext = diff_external_har(cap_b3, {{"har", ext_har}, {"url", "*v2/search*"}});
      require_test(dext.at("protocol") == "v8trace/external-diff/1" && dext.at("matchedEndpoints").get<uint64_t>() == 1 &&
                   dext.at("statusMismatchCount").get<uint64_t>() == 1 &&
                   dext.at("endpointDiffs").at(0).at("missingInCaptureCookies") == Json::array({"extra_ck"}),
                   "diff_external_har aligns path, detects status mismatch, and reports missing cookies");
    }

    // 34. Production env-inventory schema, dynamic objectId chaining, query-exit non-null preservation, and JSON+embedded-JWT decode
    {
      const auto cap_prod = temp / "cap-prod-env-jwt";
      fs::create_directories(cap_prod / "catalog");
      fs::create_directories(cap_prod / "events");
      write_file(cap_prod / "summary.json", "{\"captureConclusion\":\"collected\",\"integrityConclusion\":\"complete\",\"url\":\"https://target.example/\"}", true);
      Json nav_prop{{"key", {{"type", "string"}, {"value", "userAgent"}}}, {"kind", "accessor"}, {"configurable", true}, {"enumerable", true}};
      Json nav_iface{
          {"name", {{"type", "string"}, {"value", "Navigator"}}},
          {"prototype", {{"object", {{"type", "heap-reference"}, {"objectId", "p-nav"}}}, {"properties", Json::array({nav_prop})}}},
          {"statics", {{"object", {{"type", "heap-reference"}, {"objectId", "s-nav"}}}, {"properties", Json::array()}}},
      };
      Json inv_row{
          {"processId", 1},
          {"threadId", 1},
          {"record", {
              {"interfaces", Json::array({nav_iface})},
              {"global", {{"object", {{"type", "heap-reference"}, {"objectId", "win-1"}}}, {"properties", Json::array()}}},
          }},
      };
      write_file(cap_prod / "catalog/env-inventory.jsonl", dump(inv_row) + "\n", true);
      std::string env_rows;
      auto add_env = [&](uint64_t seq, std::string kind, Json pl) {
        env_rows += dump(Json{{"seq", seq}, {"category", "env"}, {"kind", std::move(kind)}, {"payload", std::move(pl)}}) + "\n";
      };
      add_env(1, "native-property-entry", {{"realmId", 2}, {"operationId", "10"}, {"operation", "global-get"}, {"receiver", {{"type", "heap-reference"}, {"instanceType", 299}}}, {"key", {{"type", "string"}, {"value", "navigator"}}}, {"scriptUrl", "https://t.example/app.js"}});
      add_env(2, "native-property-exit", {{"realmId", 2}, {"operationId", "10"}, {"result", {{"type", "heap-reference"}, {"objectId", "1208"}, {"instanceType", 1058}}}});
      add_env(3, "native-property-entry", {{"realmId", 2}, {"operationId", "11"}, {"operation", "get-named"}, {"receiver", {{"type", "heap-reference"}, {"objectId", "1208"}, {"instanceType", 1058}}}, {"key", {{"type", "string"}, {"value", "userAgent"}}}, {"scriptUrl", "https://t.example/app.js"}});
      add_env(4, "native-property-exit", {{"realmId", 2}, {"operationId", "11"}, {"result", {{"type", "string"}, {"value", "Mozilla/5.0 Chrome/151"}}}});
      add_env(5, "native-property-entry", {{"realmId", 2}, {"operationId", "12"}, {"operation", "global-get"}, {"receiver", {{"type", "heap-reference"}, {"instanceType", 299}}}, {"key", {{"type", "string"}, {"value", "fetch"}}}, {"scriptUrl", "https://t.example/app.js"}});
      add_env(6, "native-property-exit", {{"realmId", 2}, {"operationId", "12"}, {"result", {{"type", "heap-reference"}, {"objectId", "658"}, {"instanceType", 2064}}}});
      add_env(7, "native-query-entry", {{"realmId", 2}, {"operationId", "13"}, {"operation", "has"}, {"receiver", {{"type", "heap-reference"}, {"instanceType", 299}}}, {"key", {{"type", "string"}, {"value", "fetch"}}}, {"scriptUrl", "https://t.example/app.js"}});
      add_env(8, "native-query-exit", {{"realmId", 2}, {"operationId", "13"}, {"outcome", "present"}});
      write_file(cap_prod / "events/env.jsonl", env_rows, true);

      auto pradar = fingerprint_radar(cap_prod);
      const auto& nav_top = pradar.at("categories").at("Navigator_UACH").at("topApis");
      require_test(!nav_top.empty() && str(nav_top.at(0), "api") == "Navigator.userAgent",
                   "fingerprint_radar must resolve chained Navigator objectId instead of heap-reference");
      auto pbundle = export_env_bundle(cap_prod);
      require_test(str(pbundle.at("bundle").at("profile").at("navigator"), "userAgent") == "Mozilla/5.0 Chrome/151",
                   "export_env_bundle must classify chained Navigator properties into profile.navigator");
      require_test(str(pbundle.at("bundle").at("interfaces").at("Window").at("fetch"), "type") == "heap-reference",
                   "native-query-exit without result must not overwrite real fetch value with null");
      require_test(str(pbundle, "verifyScript").find("root.navigator.permissions") != std::string::npos &&
                   str(pbundle, "verifyScript").find("root[key] ?? root[name]") != std::string::npos,
                   "verifyEnvBundle must prefer live instance before DOM constructor");

      const std::string inner_jwt = base64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + base64("{\"mode\":\"hsw\"}") + ".sig123";
      const std::string wrapped_json = "{\"features\":{\"enc\":true},\"c\":{\"type\":\"hsw\",\"req\":\"" + inner_jwt + "\"}}";
      auto djson = decode_binary_payload({{"base64", base64(wrapped_json)}, {"format", "auto"}});
      require_test(djson.at("decodedSuccessfully") == true && str(djson, "detectedFormat") == "json" &&
                   djson.at("decoded").at("embeddedJwts").size() == 1 &&
                   str(djson.at("decoded").at("embeddedJwts").at(0), "path") == "c.req",
                   "decode_binary_payload must auto-decode JSON payloads with embedded JWTs");
    }

    fs::remove_all(temp);
    std::cout << "arsenal_tests PASSED (" << edition_id() << ")\n";
    return 0;
  } catch (const std::exception& e) {
    std::error_code ignored;
    fs::remove_all(temp, ignored);
    std::cerr << e.what() << "\n";
    return 1;
  }
}
