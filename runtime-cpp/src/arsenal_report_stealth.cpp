#include "arsenal_internal.h"

namespace v8trace {
using namespace v8trace::arsenal_detail;

Json export_html_report(const fs::path& capture_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto root = fs::canonical(capture_dir);
  require_arsenal(fs::is_regular_file(root / "summary.json"), "Capture directory must contain finalized summary.json");
  const auto summary = load_json(root / "summary.json", 16777216);
  const auto script_filter = str(options, "script");
  const auto url_filter = str(options, "url");
  const auto other_cap = str(options, "otherCapture");
  const auto sink_value = str(options, "sinkValue");

  Json payload{
      {"capture", utf8(root)},
      {"edition", std::string(edition_id())},
      {"summary", {{"url", field(summary, "url")}, {"transport", field(summary, "transport")}, {"captureConclusion", field(summary, "captureConclusion")}, {"integrityConclusion", field(summary, "integrityConclusion")}, {"eventCount", field(summary, "eventCount")}, {"criticalGapCount", field(summary, "criticalGapCount")}}},
      {"radar", fingerprint_radar(root, {{"script", script_filter}}, stop)},
  };
  try {
    Json env_opts{{"script", script_filter}, {"limit", 50000ULL}};
    if (!other_cap.empty()) env_opts["targetCapture"] = other_cap;
    payload["envDiff"] = diff_environment(root, env_opts, stop);
  } catch (const std::exception& e) { payload["envDiffError"] = e.what(); }

  if (!other_cap.empty()) {
    try { payload["captureDiff"] = diff_captures(root, path(other_cap), {{"url", url_filter}}, stop); }
    catch (const std::exception& e) { payload["captureDiffError"] = e.what(); }
  }
  try {
    auto deob = deobfuscate_capture(root, {{"script", script_filter}}, stop);
    payload["deobfuscate"] = deob;
  } catch (const std::exception& e) { payload["deobfuscateNote"] = e.what(); }

  try {
    payload["envBundle"] = export_env_bundle(root, {{"script", script_filter}}, stop);
  } catch (const std::exception& e) { payload["envBundleNote"] = e.what(); }

  Json waterfall = Json::array();
  Json binary_payloads = Json::array();
  auto scan_http_wf = [&](const fs::path& file) {
    return stream_jsonl_file(file, stop, [&](const Json& row) {
      if (waterfall.size() >= 200) return false;
      const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
      const auto req = field(p, "request", Json::object());
      const auto res = field(p, "response", Json::object());
      const auto url = str(req, "url");
      if (url.empty()) return true;
      const double s_us = field(p, "startedAtTraceMicroseconds").is_number() ? p.at("startedAtTraceMicroseconds").get<double>() : 0.0;
      const double e_us = field(p, "finishedAtTraceMicroseconds").is_number() ? p.at("finishedAtTraceMicroseconds").get<double>() : s_us;
      const uint64_t body_sz = field(p, "body").is_object() ? field(p.at("body"), "bytes", 0ULL).get<uint64_t>() : 0ULL;
      const uint64_t post_sz = field(p, "postBody").is_object() ? field(p.at("postBody"), "bytes", 0ULL).get<uint64_t>() : 0ULL;
      const auto proto = str(res, "protocol", str(res, "alpn", str(p, "protocol", "")));
      waterfall.push_back({
          {"lane", "HTTP"},
          {"requestId", str(p, "requestId")},
          {"method", str(req, "method", "GET")},
          {"url", url.substr(0, 220)},
          {"status", field(res, "status", 0)},
          {"type", proto.empty() ? str(p, "type", "Fetch") : (str(p, "type", "Fetch") + " [" + proto + "]")},
          {"protocol", proto},
          {"startUs", s_us},
          {"endUs", e_us},
          {"bodyBytes", body_sz},
          {"postBytes", post_sz},
      });
      if (binary_payloads.size() < 20) {
        const auto mime = lower(str(res, "mimeType"));
        auto try_inspect = [&](const char* kind_lbl, const Json& blob_field) {
          if (!blob_field.is_object() || binary_payloads.size() >= 20) return;
          const uint64_t sz = field(blob_field, "bytes", 0ULL).get<uint64_t>();
          if (sz < 2 || sz > 262144) return;
          auto bytes = read_blob_or_string(root, blob_field, 262144);
          if (bytes.empty()) return;
          bool has_non_ascii = false;
          for (unsigned char c : bytes) {
            if (c < 0x09 || (c > 0x0D && c < 0x20)) { has_non_ascii = true; break; }
          }
          if (!has_non_ascii && mime.find("protobuf") == std::string::npos && mime.find("grpc") == std::string::npos &&
              mime.find("msgpack") == std::string::npos && mime.find("cbor") == std::string::npos &&
              mime.find("octet-stream") == std::string::npos) return;
          try {
            auto dec = decode_binary_payload({{"base64", base64(bytes)}, {"format", "auto"}}, stop);
            dec["requestId"] = str(p, "requestId");
            dec["url"] = url.substr(0, 180);
            dec["bodyKind"] = kind_lbl;
            binary_payloads.push_back(std::move(dec));
          } catch (...) {}
        };
        try_inspect("post", field(p, "postBody"));
        try_inspect("response", field(p, "body"));
      }
      return true;
    });
  };
  scan_http_wf(root / "catalog/resources.jsonl");
  if (waterfall.empty()) scan_http_wf(root / "events/http.jsonl");
  // Add JS Script, WASM Module, and Execution Context lanes to unified Joint Waterfall
  stream_jsonl_file(root / "events/script.jsonl", stop, [&](const Json& row) {
    if (waterfall.size() >= 320) return false;
    const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
    const auto u = str(p, "url", str(p, "scriptUrl"));
    if (u.empty()) return true;
    const double ts = field(row, "ts", field(p, "timestamp", 0.0)).get<double>();
    const uint64_t bsz = field(p, "source").is_object() ? field(p.at("source"), "bytes", 0ULL).get<uint64_t>() : 0ULL;
    waterfall.push_back({{"lane", "JS"}, {"method", "SCRIPT"}, {"status", 200}, {"type", str(p, "kind", "compile")}, {"url", u.substr(0, 220)}, {"startUs", ts}, {"endUs", ts + 500.0}, {"bodyBytes", bsz}});
    return true;
  });
  stream_jsonl_file(root / "events/wasm-module.jsonl", stop, [&](const Json& row) {
    if (waterfall.size() >= 360) return false;
    const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
    const double ts = field(row, "ts", 0.0).get<double>();
    const uint64_t bsz = field(p, "bytes", 0ULL).get<uint64_t>();
    waterfall.push_back({{"lane", "WASM"}, {"method", "WASM"}, {"status", 200}, {"type", str(p, "kind", "module")}, {"url", str(p, "url", str(p, "sha256", "wasm://module")).substr(0, 220)}, {"startUs", ts}, {"endUs", ts + 800.0}, {"bodyBytes", bsz}});
    return true;
  });
  stream_jsonl_file(root / "events/lifecycle.jsonl", stop, [&](const Json& row) {
    if (waterfall.size() >= 400) return false;
    const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
    const double ts = field(row, "ts", 0.0).get<double>();
    waterfall.push_back({{"lane", "Context"}, {"method", str(p, "realmKind", "window")}, {"status", 200}, {"type", str(p, "kind", "context")}, {"url", str(p, "url", "about:blank").substr(0, 220)}, {"startUs", ts}, {"endUs", ts + 200.0}, {"bodyBytes", 0}});
    return true;
  });
  std::stable_sort(waterfall.begin(), waterfall.end(), [](const Json& a, const Json& b) {
    return field(a, "startUs", 0.0).get<double>() < field(b, "startUs", 0.0).get<double>();
  });

  // Collect applied hot-swap override audit entries (script/WASM/network overrides)
  Json applied_overrides = Json::array();
  auto collect_override = [&](const fs::path& f) {
    stream_jsonl_file(f, stop, [&](const Json& row) {
      if (applied_overrides.size() >= 64) return false;
      const auto k = str(row, "kind");
      const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : (row.contains("details") && row.at("details").is_object() ? row.at("details") : row);
      const auto pk = str(p, "kind", k);
      if (pk == "script-override-applied" || pk == "wasm-override-applied" || pk == "network-override-applied") {
        applied_overrides.push_back({
            {"kind", pk},
            {"url", str(p, "url")},
            {"urlPattern", str(p, "urlPattern")},
            {"phase", str(p, "phase", "compile")},
            {"replaced", field(p, "replaced", field(p, "bodyReplaced", true))},
            {"cspStripped", field(p, "cspStripped", false)},
            {"debuggerStripped", field(p, "debuggerStripped", false)},
        });
      }
      return true;
    });
  };
  collect_override(root / "notices.jsonl");
  collect_override(root / "events/script.jsonl");
  payload["appliedOverrides"] = std::move(applied_overrides);
  payload["waterfall"] = std::move(waterfall);
  payload["binaryPayloads"] = std::move(binary_payloads);

  if (professional_edition()) {
    try {
      Json taint_opts{{"script", script_filter}, {"emitCode", "both"}};
      if (!sink_value.empty()) taint_opts["sinkValue"] = sink_value;
      if (!url_filter.empty()) taint_opts["sinkUrl"] = url_filter;
      payload["taint"] = analyze_backward_taint(root, taint_opts, stop);
    } catch (const std::exception& e) { payload["taintNote"] = e.what(); }
  }

  std::ostringstream html;
  html << "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"UTF-8\">"
       << "<title>V8 Trace Arsenal Interactive Report</title>"
       << "<style>"
       << ":root{--bg:#090b12;--card:#121625;--bd:#2c3554;--ink:#e9eefc;--muted:#9aa7c7;--cyan:#56bcff;--pink:#f05de0;--green:#4de69b;--red:#ff6b7a;--amber:#ffc966;}"
       << "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 'Segoe UI','Microsoft YaHei UI',sans-serif}"
       << "header{padding:16px 24px;border-bottom:1px solid var(--bd);display:flex;justify-content:space-between;align-items:center;background:#0e1220}"
       << "header h1{margin:0;font-size:18px;letter-spacing:.5px;color:var(--cyan)}.badge{padding:3px 10px;border-radius:999px;border:1px solid var(--bd);font-size:12px;color:var(--pink)}"
       << "nav{display:flex;gap:8px;padding:12px 24px;border-bottom:1px solid var(--bd);background:#0c101b;flex-wrap:wrap}"
       << "nav button{background:var(--card);color:var(--ink);border:1px solid var(--bd);padding:7px 14px;border-radius:6px;cursor:pointer;font-weight:600}"
       << "nav button.active{border-color:var(--cyan);color:var(--cyan);box-shadow:0 0 12px rgba(86,188,255,.2)}"
       << "main{padding:20px 24px}.panel{display:none}.panel.active{display:block}"
       << ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-bottom:18px}"
       << ".card{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:14px}"
       << ".kpi{font-size:24px;font-weight:700;color:var(--cyan)}.muted{color:var(--muted);font-size:12px}"
       << ".bar-row{display:flex;align-items:center;gap:10px;margin:6px 0}.bar-lbl{width:190px;font-family:Consolas,monospace;font-size:12px}"
       << ".bar-bg{flex:1;height:14px;background:#1b2238;border-radius:4px;overflow:hidden}.bar-fill{height:100%;background:linear-gradient(90deg,var(--cyan),var(--pink))}"
       << "table{width:100%;border-collapse:collapse;margin:10px 0;font-size:13px}th,td{border:1px solid var(--bd);padding:7px 10px;text-align:left;vertical-align:top}"
       << "th{background:#161c30;color:var(--cyan)}.diff-l{color:var(--green)}.diff-r{color:var(--red)}"
       << "pre{background:#0b0e18;border:1px solid var(--bd);border-radius:6px;padding:12px;overflow:auto;max-height:520px;font:12.5px/1.45 Consolas,monospace;margin:8px 0}"
       << ".split{display:grid;grid-template-columns:1fr 1fr;gap:14px}.toolbar{display:flex;gap:8px;margin-bottom:8px;align-items:center}"
       << ".btn{background:#182038;color:var(--ink);border:1px solid var(--bd);padding:5px 12px;border-radius:5px;cursor:pointer}.btn:hover{border-color:var(--cyan)}"
       << "#dagSvg{width:100%;height:420px;background:#0b0e18;border:1px solid var(--bd);border-radius:6px}"
       << "</style></head><body>"
       << "<header><h1>V8 TRACE ARSENAL INTERACTIVE REPORT</h1><span class=\"badge\">" << html_escape(std::string(edition_id())) << " | v" << V8TRACE_VERSION << "</span></header>"
       << "<nav id=\"tabs\">"
       << "<button class=\"active\" data-tab=\"radar\">1. 指纹画像与概览</button>"
       << "<button data-tab=\"waterfall\">2. 联合瀑布流 (HTTP/JS/WASM)</button>"
       << "<button data-tab=\"diff\">3. 200 vs 403 Diff</button>"
       << "<button data-tab=\"deob\">4. AST 反混淆对照</button>"
       << "<button data-tab=\"dag\">5. 反向污点 DAG & 伪代码</button>"
       << "<button data-tab=\"env\">6. WebIDL 补环境 & 真值包</button>"
       << "<button data-tab=\"binary\">7. Hex / 二进制协议</button>"
       << "</nav><main>"
       << "<section id=\"tab-radar\" class=\"panel active\"></section>"
       << "<section id=\"tab-waterfall\" class=\"panel\"></section>"
       << "<section id=\"tab-diff\" class=\"panel\"></section>"
       << "<section id=\"tab-deob\" class=\"panel\"></section>"
       << "<section id=\"tab-dag\" class=\"panel\"></section>"
       << "<section id=\"tab-env\" class=\"panel\"></section>"
       << "<section id=\"tab-binary\" class=\"panel\"></section>"
       << "</main><script>const DATA=" << script_safe_json(payload) << ";\n"
       << "const esc=s=>String(s??'').replace(/[&<>\"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[m]));\n"
       << "function copyText(t){navigator.clipboard&&navigator.clipboard.writeText(t);}\n"
       << "document.querySelectorAll('#tabs button').forEach(b=>b.onclick=()=>{document.querySelectorAll('#tabs button,.panel').forEach(x=>x.classList.remove('active'));b.classList.add('active');document.getElementById('tab-'+b.dataset.tab).classList.add('active');});\n"
       << "// 1. Radar\n(function(){\n"
       << "const r=DATA.radar||{},s=DATA.summary||{};let h='<div class=\"grid\">';"
       << "h+=`<div class=\"card\"><div class=\"muted\">目标 URL</div><div style=\"word-break:break-all\">${esc(s.url||'N/A')}</div></div>`;"
       << "h+=`<div class=\"card\"><div class=\"muted\">采集完整性</div><div class=\"kpi\">${esc(s.integrityConclusion||'unknown')}</div><div class=\"muted\">关键缺口: ${s.criticalGapCount||0}</div></div>`;"
       << "h+=`<div class=\"card\"><div class=\"muted\">指纹探测总数</div><div class=\"kpi\">${r.totalFingerprintProbes||0}</div><div class=\"muted\">推荐预设: ${esc(r.recommendedEnvPreset||'')}</div></div>`;"
       << "h+=`<div class=\"card\"><div class=\"muted\">检测到的风控家族 (12 家族)</div><div>${(r.detectedAntiBotFamilies||[]).map(f=>`<span class=\"badge\" style=\"display:inline-block;margin:2px\">${esc(f.family)} (${f.confidenceScore})</span>`).join('')||'<span class=\"muted\">未命中已知商业家族特征</span>'}</div></div></div>`;"
       << "const cats=r.categories||{};const maxH=Math.max(1,...Object.values(cats).map(c=>c.hits||0));"
       << "h+='<div class=\"card\"><h3>12 维风控指纹探测分布</h3>';"
       << "for(const [k,v] of Object.entries(cats)){const pct=Math.round((v.hits||0)*100/maxH);h+=`<div class=\"bar-row\"><div class=\"bar-lbl\">${esc(k)}</div><div class=\"bar-bg\"><div class=\"bar-fill\" style=\"width:${pct}%\"></div></div><div style=\"width:60px;text-align:right\">${v.hits||0}</div></div>`;}"
       << "h+='</div>';document.getElementById('tab-radar').innerHTML=h;\n})();\n"
       << "// 2. Joint HTTP/JS/WASM/Context Waterfall\n(function(){\n"
       << "const wf=DATA.waterfall||[];if(!wf.length){document.getElementById('tab-waterfall').innerHTML='<div class=\"card muted\">当前采集包未记录瀑布流事件。</div>';return;}"
       << "const renderWf=(lane)=>{"
       << "const rows=lane==='ALL'?wf:wf.filter(x=>(x.lane||'HTTP')===lane);"
       << "const minT=Math.min(...rows.map(x=>x.startUs||0)),maxT=Math.max(minT+1,...rows.map(x=>x.endUs||x.startUs||0));const span=maxT-minT;"
       << "let h=`<div class=\"card\"><div class=\"toolbar\"><b>联合时间轴瀑布流 (${rows.length}/${wf.length})</b>`;"
       << "for(const ln of ['ALL','HTTP','JS','WASM','Context'])h+=`<button class=\"btn\" onclick=\"window.__wfFilter('${ln}')\" style=\"${lane===ln?'border-color:var(--cyan);color:var(--cyan)':''}\">${ln}</button>`;"
       << "h+='</div><table><tr><th>Lane</th><th>Method</th><th>Status</th><th>Type / Proto</th><th>URL</th><th>Bytes</th><th style=\"width:240px\">Timeline</th></tr>';"
       << "for(const r of rows){const ln=r.lane||'HTTP';const left=Math.max(0,Math.min(96,Math.round(((r.startUs||minT)-minT)*100/span)));const wid=Math.max(3,Math.min(100-left,Math.round(((r.endUs||r.startUs||minT)-(r.startUs||minT))*100/span)));const col=ln==='JS'?'var(--cyan)':(ln==='WASM'?'var(--pink)':(ln==='Context'?'var(--amber)':(r.status>=400?'var(--red)':(r.status>=300?'var(--amber)':'var(--green)'))));const ms=Math.max(0,Math.round(((r.endUs||r.startUs||0)-(r.startUs||0))/1000));h+=`<tr><td><span class=\"badge\">${esc(ln)}</span></td><td><b>${esc(r.method)}</b></td><td style=\"color:${col}\">${r.status||'-'}</td><td>${esc(r.type)}</td><td style=\"word-break:break-all;max-width:360px\">${esc(r.url)}</td><td>${r.bodyBytes||0}B</td><td><div class=\"bar-bg\" style=\"position:relative\"><div style=\"position:absolute;left:${left}%;width:${wid}%;height:100%;background:${col}\"></div></div><div class=\"muted\">${ms} ms</div></td></tr>`;}"
       << "h+='</table></div>';document.getElementById('tab-waterfall').innerHTML=h;};"
       << "window.__wfFilter=renderWf;renderWf('ALL');\n})();\n"
       << "// 3. Diff\n(function(){\n"
       << "const d=DATA.captureDiff;if(!d){document.getElementById('tab-diff').innerHTML='<div class=\"card muted\">未传入对照采集包（otherCapture），跳过 200 vs 403 跨次 Diff。</div>';return;}"
       << "let h=`<div class=\"card\"><h3>HTTP 端点差异 (${(d.httpDiffs||[]).length})</h3><table><tr><th>端点</th><th>左状态</th><th>右状态</th><th>Body 变化</th><th>Header 差异</th></tr>`;"
       << "for(const x of (d.httpDiffs||[])){const hd=(x.requestHeaderDiffs||[]).map(y=>`<div><b>${esc(y.header)}</b>: <span class=\"diff-l\">${esc(y.left)}</span> -> <span class=\"diff-r\">${esc(y.right)}</span></div>`).join('');h+=`<tr><td>${esc(x.endpoint)}</td><td class=\"diff-l\">${x.leftStatus}</td><td class=\"diff-r\">${x.rightStatus}</td><td>${x.postBodyChanged?'YES':'no'}</td><td>${hd}</td></tr>`;}"
       << "h+='</table></div>';document.getElementById('tab-diff').innerHTML=h;\n})();\n"
       << "// 4. Deob Side-by-Side Diff + Applied Overrides Audit\n(function(){\n"
       << "const ov=DATA.appliedOverrides||[];let oh='';"
       << "if(ov.length){oh='<div class=\"card\" style=\"margin-bottom:12px\"><h3>已生效零-CDP 热替换审计 ('+ov.length+' 条)</h3><table><tr><th>类型</th><th>匹配规则</th><th>URL</th><th>CSP剥离</th><th>去Debugger</th></tr>';for(const x of ov){oh+=`<tr><td><span class=\"badge\">${esc(x.kind)}</span></td><td>${esc(x.urlPattern)}</td><td style=\"word-break:break-all\">${esc(x.url)}</td><td>${x.cspStripped?'YES':'-'}</td><td>${x.debuggerStripped?'YES':'-'}</td></tr>`;}oh+='</table></div>';}"
       << "const o=DATA.deobfuscate;if(!o){document.getElementById('tab-deob').innerHTML=oh+'<div class=\"card muted\">'+esc(DATA.deobfuscateNote||'无脚本反混淆数据')+'</div>';return;}"
       << "document.getElementById('tab-deob').innerHTML=oh+`<div class=\"card\"><div class=\"toolbar\"><b>${esc(o.scriptUrl)}</b><span class=\"muted\">Proxy:${o.proxyFunctionsFolded||0} | CFF:${o.controlFlowUnflattened||0} | Base64:${o.base64StringsDecoded||0} | RC4:${o.rc4StringsDecoded||0} | Unicode:${o.unicodeNormalized||0} | SelfDefend:${o.selfDefendNeutralized||0} | JSCall:${o.callSubstitutions||0}</span><button class=\"btn\" onclick=\"copyText(DATA.deobfuscate.preview||'')\">复制反混淆代码</button></div><div class=\"split\"><div><div class=\"muted\">原始混淆脚本预览</div><pre>${esc(o.originalPreview||'')}</pre></div><div><div class=\"muted\">反混淆结果</div><pre>${esc(o.preview||'')}</pre></div></div></div>`;\n})();\n"
       << "// 5. Zoomable & Pannable SVG Taint DAG & Reconstructed Code\n(function(){\n"
       << "const t=DATA.taint;if(!t){document.getElementById('tab-dag').innerHTML='<div class=\"card muted\">'+esc(DATA.taintNote||'需要 Professional 专业版及 Opcode/WASM/JSCall 证据以渲染反向污点 DAG。')+'</div>';return;}"
       << "const nodes=(t.dag&&t.dag.nodes)||[],edges=(t.dag&&t.dag.edges)||[],opt=t.ssaOptimization||{},gc=t.generatedCode||{};"
       << "let h=`<div class=\"card\"><div class=\"toolbar\"><b>byteDataflowProven=${t.byteDataflowProven}</b><span class=\"muted\">SSA:${opt.originalNodes||nodes.length}->${opt.optimizedNodes||nodes.length} | Rotate:${opt.rotatesFused||0} | Async桥:${t.asyncBridgesCrossed||0} | Proxy:${t.proxyTrapsCrossed||0} | SIMD:${t.wasmSimdOpsSliced||0}</span><button class=\"btn\" id=\"dagZoomIn\">放大 +</button><button class=\"btn\" id=\"dagZoomOut\">缩小 -</button><button class=\"btn\" id=\"dagReset\">重置</button></div>`;"
       << "h+='<svg id=\"dagSvg\" viewBox=\"0 0 1100 420\" style=\"cursor:grab\"></svg><div id=\"nodeDetail\" class=\"muted\" style=\"margin-top:8px\">支持滚轮缩放与拖拽平移；点击任意 DAG 节点查看原值与指令</div></div>';"
       << "h+=`<div class=\"split\"><div class=\"card\"><div class=\"toolbar\"><b>重构 JavaScript</b><button class=\"btn\" onclick=\"copyText((DATA.taint.generatedCode||{}).javascript||'')\">复制 JS</button></div><pre>${esc(gc.javascript||'')}</pre></div>`;"
       << "h+=`<div class=\"card\"><div class=\"toolbar\"><b>重构 Python</b><button class=\"btn\" onclick=\"copyText((DATA.taint.generatedCode||{}).python||'')\">复制 Python</button></div><pre>${esc(gc.python||'')}</pre></div></div>`;"
       << "document.getElementById('tab-dag').innerHTML=h;"
       << "const svg=document.getElementById('dagSvg');const show=nodes.slice(0,80);const pos={};"
       << "show.forEach((n,i)=>{const col=i%6,row=Math.floor(i/6);pos[n.id]={x:30+col*175,y:25+row*58,n};});"
       << "let sh='';edges.forEach(e=>{const a=pos[e.from],b=pos[e.to];if(a&&b)sh+=`<line x1=\"${a.x+70}\" y1=\"${a.y+18}\" x2=\"${b.x+70}\" y2=\"${b.y+18}\" stroke=\"#3c4b75\" stroke-width=\"1.4\"/>`;});"
       << "show.forEach(n=>{const p=pos[n.id];const col=n.engine==='AsyncBridge'?'#4de69b':(n.engine==='ProxyTrap'?'#ffc966':(n.externalSource?'#f05de0':'#56bcff'));sh+=`<g style=\"cursor:pointer\" data-id=\"${esc(n.id)}\"><rect x=\"${p.x}\" y=\"${p.y}\" width=\"150\" height=\"36\" rx=\"6\" fill=\"#151b2e\" stroke=\"${col}\"/><text x=\"${p.x+8}\" y=\"${p.y+15}\" fill=\"${col}\" font-size=\"11\" font-family=\"Consolas\">${esc(n.id)}: ${esc(n.op)}</text><text x=\"${p.x+8}\" y=\"${p.y+29}\" fill=\"#c8d4f0\" font-size=\"10\" font-family=\"Consolas\">${esc((n.label||'').slice(0,22))}</text></g>`;});"
       << "svg.innerHTML=sh;svg.querySelectorAll('g').forEach(g=>g.onclick=()=>{const id=g.dataset.id;const s=(t.ssa||[]).find(x=>x.id===id);document.getElementById('nodeDetail').textContent=s?JSON.stringify(s):id;});"
       << "let vb={x:0,y:0,w:1100,h:420},drag=null;const applyVb=()=>svg.setAttribute('viewBox',`${vb.x} ${vb.y} ${vb.w} ${vb.h}`);"
       << "document.getElementById('dagZoomIn').onclick=()=>{vb.w*=0.8;vb.h*=0.8;applyVb();};"
       << "document.getElementById('dagZoomOut').onclick=()=>{vb.w*=1.25;vb.h*=1.25;applyVb();};"
       << "document.getElementById('dagReset').onclick=()=>{vb={x:0,y:0,w:1100,h:420};applyVb();};"
       << "svg.onwheel=(e)=>{e.preventDefault();const f=e.deltaY>0?1.15:0.87;vb.w*=f;vb.h*=f;applyVb();};"
       << "svg.onmousedown=(e)=>{drag={x:e.clientX,y:e.clientY,vx:vb.x,vy:vb.y};};"
       << "window.addEventListener('mousemove',(e)=>{if(!drag)return;const s=vb.w/Math.max(1,svg.clientWidth);vb.x=drag.vx-(e.clientX-drag.x)*s;vb.y=drag.vy-(e.clientY-drag.y)*s;applyVb();});"
       << "window.addEventListener('mouseup',()=>{drag=null;});\n})();\n"
       << "// 6. Env & Truth Bundle\n(function(){\n"
       << "const e=DATA.envDiff,b=DATA.envBundle;let h='';"
       << "if(e){h+=`<div class=\"card\"><div class=\"toolbar\"><b>WebIDL 补环境骨架 (${e.baselineAccessCount||0} 条观测)</b><button class=\"btn\" onclick=\"copyText(DATA.envDiff.patchSkeleton||'')\">复制骨架</button></div><pre>${esc(e.patchSkeleton||'')}</pre></div>`;}"
       << "if(b){h+=`<div class=\"card\"><div class=\"toolbar\"><b>标准补环境真值校验脚本 (${b.observedPropertyCount||0} 项真值 / ${b.absentPropertyCount||0} 项缺失属性)</b><button class=\"btn\" onclick=\"copyText(DATA.envBundle.verifyScript||'')\">复制 verify-env-bundle.js</button></div><pre>${esc((b.verifyScript||'').slice(0,16000))}</pre></div>`;}"
       << "document.getElementById('tab-env').innerHTML=h||'<div class=\"card muted\">无环境证据。</div>';\n})();\n"
       << "// 7. Binary Inspector\n(function(){\n"
       << "const bp=DATA.binaryPayloads||[];if(!bp.length){document.getElementById('tab-binary').innerHTML='<div class=\"card muted\">未检测到二进制 HTTP 载荷（Protobuf / gRPC / MsgPack / CBOR）。</div>';return;}"
       << "let h='';for(const x of bp){h+=`<div class=\"card\"><div class=\"toolbar\"><b>${esc(x.bodyKind)} | ${esc(x.url)}</b><span class=\"badge\">${esc(x.detectedFormat)} (${x.byteLength} B)</span></div><div class=\"split\"><div><div class=\"muted\">Hex 预览</div><pre>${esc(x.hexPreview||'')}</pre></div><div><div class=\"muted\">自动结构化解码</div><pre>${esc(JSON.stringify(x.decoded,null,2))}</pre></div></div></div>`;}"
       << "document.getElementById('tab-binary').innerHTML=h;\n})();\n"
       << "</script></body></html>\n";

  const std::string html_text = html.str();
  std::string written_path;
  write_optional_output(options, html_text, written_path);

  Json out{
      {"protocol", "v8trace/html-report/1"},
      {"reportVersion", 2},
      {"sourceModified", false},
      {"zeroExternalCdn", true},
      {"capture", utf8(root)},
      {"bytes", html_text.size()},
      {"htmlBytes", html_text.size()},
      {"htmlSha256", sha256(html_text)},
      {"includesCaptureDiff", payload.contains("captureDiff")},
      {"includesTaint", payload.contains("taint")},
      {"waterfallCount", payload.at("waterfall").size()},
      {"appliedOverrideCount", payload.at("appliedOverrides").size()},
      {"binaryPayloadCount", payload.at("binaryPayloads").size()},
      {"outputPath", written_path.empty() ? Json(nullptr) : Json(written_path)},
      {"sections", Json::array({"radar", "waterfall", "captureDiff", "deobfuscate", "taintDag", "envDiff", "binaryPayloads"})},
      {"preview", html_text.size() > 32768 ? html_text.substr(0, 32768) : html_text},
      {"previewTruncated", html_text.size() > 32768},
  };
  if (written_path.empty() && html_text.size() <= 4 * 1024 * 1024) {
    out["html"] = html_text;
  }
  return out;
}


Json run_stealth_selfcheck(const Json& options, const fs::path& assets, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  std::string chrome_path = str(options, "chromePath");
  if (chrome_path.empty()) {
    auto exe_dir = executable_path().parent_path();
    for (const auto& cand : {
             exe_dir.parent_path() / "chromium" / "chrome.exe",
             exe_dir / "chromium" / "chrome.exe",
             exe_dir.parent_path() / "chromium" / "chrome",
             exe_dir.parent_path() / "chrome" / "chrome.exe",
             exe_dir / "chrome" / "chrome.exe",
         }) {
      std::error_code ec;
      if (fs::is_regular_file(cand, ec)) {
        chrome_path = utf8(fs::canonical(cand));
        break;
      }
    }
  }
  require_arsenal(!chrome_path.empty() && fs::is_regular_file(path(chrome_path)),
                  "stealth-selfcheck requires an existing --chromePath (or bundled chromium/chrome.exe)");
  const bool headless = field(options, "headless", true) == true;
  const bool keep_capture = field(options, "keepCapture", false) == true;

  // Minimal valid 39-byte WASM modules exporting answer() -> i32 (7 original, 42 overridden)
  static constexpr uint8_t kWasmOrig[39] = {
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
      0x03, 0x02, 0x01, 0x00,
      0x07, 0x0a, 0x01, 0x06, 0x61, 0x6e, 0x73, 0x77, 0x65, 0x72, 0x00, 0x00,
      0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x07, 0x0b};
  static constexpr uint8_t kWasmPatched[39] = {
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
      0x03, 0x02, 0x01, 0x00,
      0x07, 0x0a, 0x01, 0x06, 0x61, 0x6e, 0x73, 0x77, 0x65, 0x72, 0x00, 0x00,
      0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b};

  const std::string orig_probe_js = "debugger; window.__SELFCHECK_OVERRIDE__ = 'original';\n";
  const std::string patched_probe_js = "window.__SELFCHECK_OVERRIDE__ = 'native-patched-ok';\n";
  const std::string orig_net_json = "{\"status\":\"original\"}";
  const std::string patched_net_json = "{\"status\":\"net-override-ok\"}";
  const std::string html_page =
      "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>V8Trace Stealth SelfCheck</title></head><body>"
      "<script src=\"/probe.js\"></script>"
      "<script>\n"
      "(async () => {\n"
      "  const out = {};\n"
      "  out.webdriver = navigator.webdriver === false;\n"
      "  out.noCdcGlobals = !Object.keys(window).some(k => k.startsWith('cdc_') || k.includes('__puppeteer') || k.includes('__playwright'));\n"
      "  let cdpStackLeak = false;\n"
      "  try { const err = new Error('probe'); Object.defineProperty(err, 'stack', { get() { cdpStackLeak = true; return ''; } }); console.debug(err); } catch (_) {}\n"
      "  out.noCdpStackTrap = !cdpStackLeak;\n"
      "  out.nativeToString = Function.prototype.toString.call(Date.now).includes('[native code]') &&\n"
      "                       Function.prototype.toString.call(Math.random).includes('[native code]') &&\n"
      "                       Function.prototype.toString.call(performance.now).includes('[native code]');\n"
      "  out.userAgent = navigator.userAgent;\n"
      "  out.noHeadlessUaLeak = !navigator.userAgent.includes('HeadlessChrome');\n"
      "  const brands = (navigator.userAgentData && Array.isArray(navigator.userAgentData.brands)) ? navigator.userAgentData.brands.map(b => b.brand) : [];\n"
      "  out.uaBrands = brands;\n"
      "  out.uaBrandJsConsistent = brands.includes('Google Chrome');\n"
      "  out.scriptOverrideApplied = (window.__SELFCHECK_OVERRIDE__ === 'native-patched-ok');\n"
      "  out.dateDeterministic = (Date.now() >= 1700000000000 && Date.now() < 1700000010000);\n"
      "  const p1 = performance.now(), p2 = performance.now();\n"
      "  out.perfDeterministic = (p1 >= 0 && p2 > p1 && p2 < 1000);\n"
      "  const ev = new Event('v8trace-check');\n"
      "  out.eventTsDeterministic = (ev.timeStamp >= 0 && ev.timeStamp < 1000);\n"
      "  out.languagesValid = Array.isArray(navigator.languages) && navigator.languages.length > 0;\n"
      "  out.timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;\n"
      "  out.tzOffset = new Date(1700000000000).getTimezoneOffset();\n"
      "  out.nativeTimezoneAligned = (out.timeZone === 'America/New_York' && out.tzOffset === 300);\n"
      "  try {\n"
      "    const w = await WebAssembly.instantiateStreaming(fetch('/probe.wasm'));\n"
      "    out.wasmAnswer = w.instance.exports.answer();\n"
      "    out.wasmOverrideApplied = (out.wasmAnswer === 42);\n"
      "  } catch (e) { out.wasmError = String(e); out.wasmOverrideApplied = false; }\n"
      "  try {\n"
      "    const nr = await fetch('/netprobe.json');\n"
      "    const nj = await nr.json();\n"
      "    out.netOverrideBody = nj.status;\n"
      "    out.netOverrideHeader = nr.headers.get('X-V8Trace-Injected') || '';\n"
      "    out.netOverrideCspStripped = !nr.headers.get('Content-Security-Policy');\n"
      "    out.networkOverrideApplied = (nj.status === 'net-override-ok' && out.netOverrideHeader === 'v28' && out.netOverrideCspStripped);\n"
      "  } catch (e) { out.netError = String(e); out.networkOverrideApplied = false; }\n"
      "  try {\n"
      "    const mr = await fetch('/mock-offline.json');\n"
      "    const mj = await mr.json();\n"
      "    out.mockStatus = mr.status;\n"
      "    out.mockHeader = mr.headers.get('X-V8Trace-Mock') || '';\n"
      "    out.preflightMockOk = (mr.status === 200 && mj.mocked === 'preflight-v29' && out.mockHeader === 'v29');\n"
      "  } catch (e) { out.mockError = String(e); out.preflightMockOk = false; }\n"
      "  try {\n"
      "    const pr = await fetch('/post-rewrite', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({orig: true}) });\n"
      "    const pj = await pr.json();\n"
      "    out.postBodyRewritten = (pj.echoRewritten === true);\n"
      "  } catch (e) { out.postError = String(e); out.postBodyRewritten = false; }\n"
      "  console.log('V8TRACE_SELFCHECK_JSON:' + JSON.stringify(out));\n"
      "})();\n"
      "</script></body></html>";

#ifdef _WIN32
  WSADATA wsa{};
  WSAStartup(MAKEWORD(2, 2), &wsa);
  SOCKET srv = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  require_arsenal(srv != INVALID_SOCKET, "stealth-selfcheck failed to create loopback socket");
  auto close_sock = [](SOCKET s) { ::closesocket(s); };
#else
  int srv = ::socket(AF_INET, SOCK_STREAM, 0);
  require_arsenal(srv >= 0, "stealth-selfcheck failed to create loopback socket");
  auto close_sock = [](int s) { ::close(s); };
#endif
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  int bind_rc = ::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  if (bind_rc != 0 || ::listen(srv, 16) != 0) {
    close_sock(srv);
    throw std::runtime_error("stealth-selfcheck failed to bind loopback HTTP server");
  }
  socklen_t alen = sizeof(addr);
  ::getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen);
  const uint16_t port = ntohs(addr.sin_port);

  std::atomic_bool srv_stop{false};
  std::atomic_bool saw_net_req_header{false};
  std::atomic_bool saw_google_chrome_uach{false};
  std::atomic_bool saw_rewritten_post{false};
  std::atomic_int mock_upstream_hits{0};
  std::thread srv_thread([&] {
    while (!srv_stop.load(std::memory_order_relaxed)) {
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(srv, &rfds);
      timeval tv{0, 100000};
      int ready = ::select(static_cast<int>(srv) + 1, &rfds, nullptr, nullptr, &tv);
      if (ready <= 0) continue;
      auto cli = ::accept(srv, nullptr, nullptr);
#ifdef _WIN32
      if (cli == INVALID_SOCKET) continue;
      DWORD rcv_to = 500;
      ::setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcv_to), sizeof(rcv_to));
#else
      if (cli < 0) continue;
      timeval rcv_to{0, 500000};
      ::setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &rcv_to, sizeof(rcv_to));
#endif
      std::string req_data;
      char req_buf[4096];
      size_t header_end = std::string::npos;
      size_t content_length = 0;
      while (req_data.size() < 16384) {
        int n = ::recv(cli, req_buf, sizeof(req_buf), 0);
        if (n <= 0) break;
        req_data.append(req_buf, static_cast<size_t>(n));
        if (header_end == std::string::npos) {
          header_end = req_data.find("\r\n\r\n");
          if (header_end != std::string::npos) {
            auto hdr_lc = lower(req_data.substr(0, header_end));
            auto cl_pos = hdr_lc.find("content-length:");
            if (cl_pos != std::string::npos) {
              cl_pos += 15;
              while (cl_pos < hdr_lc.size() && (hdr_lc[cl_pos] == ' ' || hdr_lc[cl_pos] == '\t')) ++cl_pos;
              content_length = static_cast<size_t>(std::strtoull(hdr_lc.c_str() + cl_pos, nullptr, 10));
            }
          }
        }
        if (header_end != std::string::npos && req_data.size() >= header_end + 4 + content_length) break;
      }
      if (!req_data.empty()) {
        std::string_view req_sv(req_data);
        auto req_lc = lower(req_data);
        if (req_lc.find("x-v8trace-req: v28") != std::string::npos) saw_net_req_header = true;
        if (req_lc.find("sec-ch-ua:") != std::string::npos && req_lc.find("google chrome") != std::string::npos) saw_google_chrome_uach = true;
        std::string resp;
        if (req_sv.find("GET /probe.js") == 0) {
          resp = "HTTP/1.1 200 OK\r\nContent-Type: application/javascript; charset=utf-8\r\nContent-Length: " +
                 std::to_string(orig_probe_js.size()) + "\r\nConnection: close\r\n\r\n" + orig_probe_js;
        } else if (req_sv.find("GET /probe.wasm") == 0) {
          std::string wb(reinterpret_cast<const char*>(kWasmOrig), sizeof(kWasmOrig));
          resp = "HTTP/1.1 200 OK\r\nContent-Type: application/wasm\r\nContent-Length: " +
                 std::to_string(wb.size()) + "\r\nConnection: close\r\n\r\n" + wb;
        } else if (req_sv.find("GET /netprobe.json") == 0) {
          resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Security-Policy: default-src 'none'\r\nContent-Length: " +
                 std::to_string(orig_net_json.size()) + "\r\nConnection: close\r\n\r\n" + orig_net_json;
        } else if (req_sv.find("GET /mock-offline.json") == 0) {
          mock_upstream_hits.fetch_add(1);
          const std::string fallback = "{\"mocked\":\"upstream-leaked\"}";
          resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                 std::to_string(fallback.size()) + "\r\nConnection: close\r\n\r\n" + fallback;
        } else if (req_sv.find("POST /post-rewrite") == 0) {
          if (req_sv.find("post-rewritten-v29") != std::string_view::npos) saw_rewritten_post = true;
          const std::string ok_json = saw_rewritten_post.load() ? "{\"echoRewritten\":true}" : "{\"echoRewritten\":false}";
          resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                 std::to_string(ok_json.size()) + "\r\nConnection: close\r\n\r\n" + ok_json;
        } else {
          resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " +
                 std::to_string(html_page.size()) + "\r\nConnection: close\r\n\r\n" + html_page;
        }
        ::send(cli, resp.data(), static_cast<int>(resp.size()), 0);
      }
      close_sock(cli);
    }
  });

  const auto tmp_dir = fs::temp_directory_path() / ("v8trace-stealth-selfcheck-" + uuid());
  Json cap_summary;
  try {
    std::string wasm_patched_b64 = base64(std::string_view(reinterpret_cast<const char*>(kWasmPatched), sizeof(kWasmPatched)));
    Json cap_opts{
        {"url", "http://127.0.0.1:" + std::to_string(port) + "/"},
        {"output", utf8(tmp_dir)},
        {"chromePath", chrome_path},
        {"transport", "native"},
        {"headless", headless},
        {"durationSeconds", 5},
        {"drainGraceMs", 500},
        {"recordingControl", true},
        {"nativeFastDecode", true},
        {"http", true},
        {"scripts", true},
        {"consoleEvents", true},
        {"exceptionEvents", true},
        {"normalizeHeadlessUa", true},
        {"uaBrandProfile", "Google Chrome"},
        {"timezone", "America/New_York"},
        {"acceptLanguage", "en-US,en"},
        {"deterministicSeed", {{"enabled", true}, {"seed", 4242}, {"baseEpochMs", 1700000000000ULL}, {"stepMs", 1}, {"freezePerformanceNow", false}}},
        {"scriptOverrides", Json::array({{{"urlPattern", "*/probe.js"}, {"replacementSource", patched_probe_js}, {"stripDebugger", true}}})},
        {"wasmOverrides", Json::array({{{"urlPattern", "*/probe.wasm"}, {"replacementBytesBase64", wasm_patched_b64}}})},
        {"networkOverrides", Json::array({
            {{"urlPattern", "*/netprobe.json"}, {"stripCsp", true}, {"setRequestHeaders", {{"X-V8Trace-Req", "v28"}}}, {"setResponseHeaders", {{"X-V8Trace-Injected", "v28"}}}, {"replacementBody", patched_net_json}},
            {{"urlPattern", "*/mock-offline.json"}, {"mockResponse", true}, {"overrideStatusCode", 200}, {"overrideContentType", "application/json"}, {"setResponseHeaders", {{"X-V8Trace-Mock", "v29"}}}, {"replacementBody", "{\"mocked\":\"preflight-v29\"}"}},
            {{"urlPattern", "*/post-rewrite"}, {"method", "POST"}, {"replacementRequestBody", "{\"tag\":\"post-rewritten-v29\"}"}},
        })},
    };
    std::atomic_bool local_stop{false};
    RecordingControl selfcheck_rc(false);
    cap_summary = capture(cap_opts, assets, local_stop, {}, {}, &selfcheck_rc);
  } catch (...) {
    srv_stop = true;
    close_sock(srv);
    if (srv_thread.joinable()) srv_thread.join();
    if (!keep_capture) { std::error_code ec; fs::remove_all(tmp_dir, ec); }
    throw;
  }
  srv_stop = true;
  close_sock(srv);
  if (srv_thread.joinable()) srv_thread.join();

  Json page_checks = Json::object();
  stream_jsonl_file(tmp_dir / "events/console.jsonl", stop, [&](const Json& row) {
    const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
    for (const auto& arg : field(p, "arguments", Json::array())) {
      std::string s = arg.is_string() ? arg.get<std::string>() : (arg.is_object() && arg.contains("value") && arg["value"].is_string() ? arg["value"].get<std::string>() : "");
      if (auto pos = s.find("V8TRACE_SELFCHECK_JSON:"); pos != std::string::npos) {
        try { page_checks = parse(s.substr(pos + 23)); } catch (...) {}
      }
    }
    return true;
  });

  bool script_notice = false, wasm_notice = false, network_notice = false;
  for (const auto& n : field(cap_summary, "notices", Json::array())) {
    const auto r = str(n, "reason", str(n, "kind"));
    if (r == "script-override-applied") script_notice = true;
    if (r == "wasm-override-applied") wasm_notice = true;
    if (r == "network-override-applied") network_notice = true;
  }
  if (!script_notice || !wasm_notice || !network_notice) {
    stream_jsonl_file(tmp_dir / "notices.jsonl", stop, [&](const Json& n) {
      const auto r = str(n, "reason", str(n, "kind"));
      if (r == "script-override-applied") script_notice = true;
      if (r == "wasm-override-applied") wasm_notice = true;
      if (r == "network-override-applied") network_notice = true;
      return !(script_notice && wasm_notice && network_notice);
    });
  }
  const std::vector<std::pair<std::string, bool>> check_list{
      {"zeroCdpTransport", field(cap_summary, "cdpConnected", true) == false && field(cap_summary, "remoteDebugging", true) == false},
      {"navigatorWebdriverFalse", field(page_checks, "webdriver", false) == true},
      {"noAutomationGlobals", field(page_checks, "noCdcGlobals", false) == true},
      {"noCdpStackTrapLeak", field(page_checks, "noCdpStackTrap", false) == true},
      {"nativeFunctionToString", field(page_checks, "nativeToString", false) == true},
      {"noHeadlessUaLeak", field(page_checks, "noHeadlessUaLeak", false) == true},
      {"uaBrandConsistent", field(page_checks, "uaBrandJsConsistent", false) == true && saw_google_chrome_uach.load()},
      {"nativeScriptOverride", field(page_checks, "scriptOverrideApplied", false) == true && script_notice},
      {"nativeWasmOverride", field(page_checks, "wasmOverrideApplied", false) == true && wasm_notice},
      {"nativeNetworkOverride", field(page_checks, "networkOverrideApplied", false) == true && saw_net_req_header.load() && network_notice},
      {"deterministicDateClock", field(page_checks, "dateDeterministic", false) == true},
      {"deterministicPerfClock", field(page_checks, "perfDeterministic", false) == true},
      {"deterministicEventTimestamp", field(page_checks, "eventTsDeterministic", false) == true},
      {"languagesSanity", field(page_checks, "languagesValid", false) == true},
      {"nativeTimezoneAligned", field(page_checks, "nativeTimezoneAligned", false) == true},
      {"preflightMockAndPostBodyOverride", field(page_checks, "preflightMockOk", false) == true && mock_upstream_hits.load() == 0 && field(page_checks, "postBodyRewritten", false) == true && saw_rewritten_post.load()},
  };
  uint64_t passed = 0;
  Json checks_json = Json::object();
  for (const auto& [k, ok] : check_list) {
    if (ok) ++passed;
    checks_json[k] = ok;
  }
  const uint64_t score = check_list.empty() ? 0 : (passed * 100ULL) / check_list.size();

  if (!keep_capture) {
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
  }
  Json report{
      {"protocol", "v8trace/stealth-selfcheck/1"},
      {"chromePath", chrome_path},
      {"transport", "native"},
      {"cdpConnected", false},
      {"score", score},
      {"passedChecks", passed},
      {"totalChecks", check_list.size()},
      {"allPassed", passed == check_list.size()},
      {"checks", checks_json},
      {"pageDetails", page_checks},
      {"captureConclusion", field(cap_summary, "captureConclusion")},
      {"captureRetained", keep_capture ? Json(utf8(tmp_dir)) : Json(nullptr)},
  };
  std::string written_path;
  write_optional_output(options, dump(report, 2) + "\n", written_path);
  if (!written_path.empty()) report["outputPath"] = written_path;
  return report;
}


}  // namespace v8trace
