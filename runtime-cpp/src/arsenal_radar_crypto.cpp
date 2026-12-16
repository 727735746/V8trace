#include "arsenal_internal.h"

namespace v8trace {
using namespace v8trace::arsenal_detail;

Json fingerprint_radar(const fs::path& capture_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto root = fs::canonical(capture_dir);
  require_arsenal(fs::is_regular_file(root / "summary.json"), "Capture directory must contain finalized summary.json");
  const auto script_filter = str(options, "script");

  static const std::vector<std::string> kCategories{
      "Canvas", "WebGL", "Audio", "WebRTC", "Navigator_UACH", "Screen_Layout",
      "Fonts", "Performance_Timing", "Integrity_toString_Stack", "Worker_SW",
      "Storage_Cookie", "Headless_Automation"};

  struct CatStat {
    uint64_t hits = 0;
    std::map<std::string, uint64_t> props;
  };
  std::map<std::string, CatStat> cat_stats;
  for (const auto& c : kCategories) cat_stats[c] = {};

  auto classify_probe = [&](const std::string& target, const std::string& prop) {
    const std::string lt = lower(target), lp = lower(prop), combo = lt + "." + lp;
    auto mark = [&](const std::string& cat) {
      auto& cs = cat_stats[cat];
      ++cs.hits;
      cs.props[target + "." + prop]++;
    };
    if (lt.find("canvas") != std::string::npos || lp == "todataurl" || lp == "getimagedata" || lp == "filltext" || lp == "measuretext" || lp == "toblob") mark("Canvas");
    if (lt.find("webgl") != std::string::npos || lp == "getparameter" || lp == "getextension" || lp == "getsupportedextensions" || lp == "readpixels" || lp == "getshaderprecisionformat") mark("WebGL");
    if (lt.find("audio") != std::string::npos || lp == "createoscillator" || lp == "createdynamicscompressor" || lp == "createanalyser" || lp == "startrendering") mark("Audio");
    if (lt.find("rtc") != std::string::npos || lp == "createoffer" || lp == "createdatachannel" || lp == "setlocaldescription") mark("WebRTC");
    if (lt.find("navigator") != std::string::npos || lp == "useragent" || lp == "useragentdata" || lp == "hardwareconcurrency" || lp == "devicememory" || lp == "languages" || lp == "platform" || lp == "plugins" || lp == "mimetypes" || lp == "maxtouchpoints") mark("Navigator_UACH");
    if (lt.find("screen") != std::string::npos || lp == "getboundingclientrect" || lp == "devicepixelratio" || lp == "innerwidth" || lp == "outerwidth" || lp == "availwidth" || lp == "colordepth" || lp == "offsetwidth") mark("Screen_Layout");
    if (lp.find("font") != std::string::npos || lp == "measuretext") mark("Fonts");
    if (lt.find("performance") != std::string::npos || lp == "now" || lp == "getentries" || lp == "timing" || lp == "memory") mark("Performance_Timing");
    if (lp == "tostring" || lp == "stack" || lp == "getownpropertydescriptor" || lp == "getprototypeof" || lp == "hasownproperty" || lp == "preparestacktrace") mark("Integrity_toString_Stack");
    if (lt.find("worker") != std::string::npos || lt.find("broadcastchannel") != std::string::npos || lp == "serviceworker" || lp == "postmessage") mark("Worker_SW");
    if (lt.find("storage") != std::string::npos || lp == "cookie" || lp == "localstorage" || lp == "sessionstorage" || lp == "indexeddb") mark("Storage_Cookie");
    if (lp == "webdriver" || lp == "cdc_" || lp.find("playwright") != std::string::npos || lp.find("puppeteer") != std::string::npos || lp.find("selenium") != std::string::npos || lp == "callphantom" || lp == "_phantom" || lp == "chrome" || lp == "permissions") mark("Headless_Automation");
  };

  struct FamilyHit {
    std::string id;
    std::string family;
    uint64_t score = 0;
    std::set<std::string> evidence;
  };
  std::map<std::string, FamilyHit> families;
  auto hit_family = [&](const std::string& id, const std::string& fam, uint64_t weight, const std::string& ev) {
    auto& f = families[id];
    f.id = id;
    f.family = fam;
    f.score += weight;
    if (f.evidence.size() < 12) f.evidence.insert(ev);
  };

  auto check_text_sigs = [&](const std::string& text_lc, const std::string& source_label) {
    if (text_lc.find("challenges.cloudflare.com") != std::string::npos || text_lc.find("cf_clearance") != std::string::npos || text_lc.find("/cdn-cgi/challenge-platform") != std::string::npos || text_lc.find("turnstile") != std::string::npos)
      hit_family("cloudflare-turnstile", "Cloudflare Turnstile", 30, source_label);
    if (text_lc.find("_abck") != std::string::npos || text_lc.find("bm_sz") != std::string::npos || text_lc.find("bm_sc") != std::string::npos || text_lc.find("bmak") != std::string::npos || text_lc.find("sensor_data") != std::string::npos)
      hit_family("akamai-bot-manager", "Akamai Bot Manager / SBSD", 30, source_label);
    if (text_lc.find("x-kpsdk-ct") != std::string::npos || text_lc.find("x-kpsdk-cd") != std::string::npos || text_lc.find("x-kpsdk-st") != std::string::npos || text_lc.find("ips.js") != std::string::npos || text_lc.find("149e9513-01fa-4fb0-aad4-566afd725d1b") != std::string::npos)
      hit_family("kasada-kpsdk", "Kasada KPSDK", 35, source_label);
    if (text_lc.find("_px2") != std::string::npos || text_lc.find("_px3") != std::string::npos || text_lc.find("_pxhd") != std::string::npos || text_lc.find("_pxvid") != std::string::npos || text_lc.find("px-cdn.net") != std::string::npos || text_lc.find("/api/v2/collector") != std::string::npos)
      hit_family("perimeterx-human", "PerimeterX / HUMAN Security", 30, source_label);
    if (text_lc.find("datadome") != std::string::npos || text_lc.find("captcha-delivery.com") != std::string::npos || text_lc.find("x-datadome") != std::string::npos)
      hit_family("datadome", "DataDome", 30, source_label);
    if (text_lc.find("reese84") != std::string::npos || text_lc.find("visid_incap") != std::string::npos || text_lc.find("incap_ses") != std::string::npos || text_lc.find("_incapsula_resource") != std::string::npos || text_lc.find("x-iinfo") != std::string::npos)
      hit_family("imperva-reese84", "Imperva Reese84 / Incapsula", 30, source_label);
    if (text_lc.find("geetest") != std::string::npos || text_lc.find("gt4.js") != std::string::npos || text_lc.find("gcaptcha4") != std::string::npos)
      hit_family("geetest", "Geetest", 25, source_label);
    if (text_lc.find("$_ts") != std::string::npos || text_lc.find("fssbbil1ugzbn7n") != std::string::npos)
      hit_family("ruishu", "Ruishu (瑞数)", 35, source_label);
    if (text_lc.find("google.com/recaptcha") != std::string::npos || text_lc.find("recaptcha.net/recaptcha") != std::string::npos || text_lc.find("gstatic.com/recaptcha") != std::string::npos || text_lc.find("recaptcha/api.js") != std::string::npos || text_lc.find("recaptcha/enterprise.js") != std::string::npos || text_lc.find("recaptcha/api2/") != std::string::npos || text_lc.find("recaptcha/enterprise/") != std::string::npos || text_lc.find("g-recaptcha-response") != std::string::npos || text_lc.find("_grecaptcha") != std::string::npos || text_lc.find("grecaptcha") != std::string::npos)
      hit_family("google-recaptcha", "Google reCAPTCHA (v2 / v3 / Enterprise)", 30, source_label);
    if (text_lc.find("hcaptcha.com") != std::string::npos || text_lc.find("newassets.hcaptcha.com") != std::string::npos || text_lc.find("h-captcha-response") != std::string::npos || text_lc.find("checksiteconfig") != std::string::npos || text_lc.find("/getcaptcha") != std::string::npos || text_lc.find("hsw.js") != std::string::npos || text_lc.find("hsl.js") != std::string::npos || text_lc.find("hc_accessibility") != std::string::npos)
      hit_family("hcaptcha", "hCaptcha", 30, source_label);
    if (text_lc.find("_imp_apg_r_") != std::string::npos || text_lc.find("f5_cspm") != std::string::npos || text_lc.find("shape_security") != std::string::npos || text_lc.find("x-shape-") != std::string::npos || text_lc.find("ts01") != std::string::npos || text_lc.find("ib-s-") != std::string::npos)
      hit_family("f5-shape", "F5 Shape Security", 30, source_label);
    if (text_lc.find("awsc.js") != std::string::npos || text_lc.find("aliyun_nc") != std::string::npos || text_lc.find("bx-ua") != std::string::npos || text_lc.find("x5sec") != std::string::npos || text_lc.find("aliyungf_tc") != std::string::npos || text_lc.find("acw_sc__v2") != std::string::npos || text_lc.find("g.alicdn.com/sd/ncpc") != std::string::npos || text_lc.find("g.alicdn.com/awsc") != std::string::npos)
      hit_family("aliyun-captcha", "Aliyun Captcha / WAF (阿里云无痕/滑块)", 30, source_label);
  };

  std::unordered_map<std::string, EnvInvDesc> inv_map;
  std::unordered_map<std::string, std::string> oid_map;
  load_env_inventory(root, inv_map, oid_map, stop);
  std::unordered_map<std::string, std::pair<std::string, std::string>> pending_ops;
  uint64_t env_rows = 0, native_rows = 0, http_rows = 0, script_rows = 0;
  env_rows = stream_jsonl_file(root / "events/env.jsonl", stop, [&](const Json& row) {
    const auto kind = str(row, "kind");
    const auto p = field(row, "payload", Json::object());
    const auto op_id = str(p, "operationId");
    if (kind == "native-property-exit" || kind == "native-query-exit") {
      if (!op_id.empty()) {
        if (auto it = pending_ops.find(op_id); it != pending_ops.end()) {
          propagate_env_result_oid(it->second.first, it->second.second, p, oid_map);
          pending_ops.erase(it);
        }
      }
      return true;
    }
    const auto src = field(p, "source", Json::object());
    const auto su = !str(p, "scriptUrl").empty() ? str(p, "scriptUrl")
                    : (!str(src, "scriptUrl").empty() ? str(src, "scriptUrl") : str(src, "url"));
    const auto t = env_receiver_name(p, &oid_map), pr = env_property_name(p);
    if (!op_id.empty() && !pr.empty() && (kind == "native-property-entry" || kind == "native-query-entry")) {
      pending_ops[op_id] = {t, pr};
    }
    if (!script_filter.empty() && su.find(script_filter) == std::string::npos) return true;
    if (!pr.empty()) classify_probe(t, pr);
    return true;
  });
  native_rows = stream_jsonl_file(root / "events/native.jsonl", stop, [&](const Json& row) {
    const auto p = field(row, "payload", Json::object());
    const auto src = field(p, "source", Json::object());
    const auto su = !str(p, "scriptUrl").empty() ? str(p, "scriptUrl")
                    : (!str(src, "scriptUrl").empty() ? str(src, "scriptUrl") : str(src, "url"));
    if (!script_filter.empty() && su.find(script_filter) == std::string::npos) return true;
    const auto fn = str(p, "functionName", str(p, "name"));
    if (!fn.empty()) {
      auto dot = fn.rfind('.');
      if (dot != std::string::npos) classify_probe(fn.substr(0, dot), fn.substr(dot + 1));
      else classify_probe("Native", fn);
    }
    return true;
  });
  auto scan_http_sig = [&](const fs::path& file) {
    return stream_jsonl_file(file, stop, [&](const Json& row) {
      const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
      const auto req = field(p, "request", Json::object());
      const auto res = field(p, "response", Json::object());
      const auto url = str(req, "url");
      if (!url.empty()) check_text_sigs(lower(url), "http-url:" + url.substr(0, 120));
      auto scan_headers = [&](const Json& hdrs, const std::string& tag) {
        if (!hdrs.is_object()) return;
        for (const auto& [hk, hv] : hdrs.items()) {
          check_text_sigs(lower(hk + ":" + text(hv)), tag + ":" + hk);
        }
      };
      scan_headers(field(req, "headers", Json::object()), "req-hdr");
      scan_headers(field(res, "headers", Json::object()), "res-hdr");
      return true;
    });
  };
  http_rows = scan_http_sig(root / "catalog/resources.jsonl");
  if (http_rows == 0) http_rows = scan_http_sig(root / "events/http.jsonl");
  script_rows = stream_jsonl_file(root / "catalog/scripts.jsonl", stop, [&](const Json& row) {
    const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
    const auto url = str(p, "url", str(p, "scriptUrl"));
    if (!url.empty()) check_text_sigs(lower(url), "script:" + url.substr(0, 120));
    return true;
  });
  if (script_rows == 0) {
    script_rows = stream_jsonl_file(root / "events/script.jsonl", stop, [&](const Json& row) {
      const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
      const auto url = str(p, "url", str(p, "scriptUrl"));
      if (!url.empty()) check_text_sigs(lower(url), "script:" + url.substr(0, 120));
      return true;
    });
  }

  Json categories_json = Json::object();
  uint64_t total_probes = 0;
  uint64_t active_categories = 0;
  for (const auto& c : kCategories) {
    const auto& cs = cat_stats[c];
    total_probes += cs.hits;
    if (cs.hits > 0) ++active_categories;
    std::vector<std::pair<std::string, uint64_t>> top(cs.props.begin(), cs.props.end());
    std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    Json top_arr = Json::array();
    for (size_t i = 0; i < top.size() && i < 10; ++i) {
      top_arr.push_back({{"api", top[i].first}, {"hits", top[i].second}});
    }
    categories_json[c] = {{"hits", cs.hits}, {"distinctApis", cs.props.size()}, {"topApis", top_arr}};
  }

  Json families_json = Json::array();
  for (const auto& [fid, fh] : families) {
    families_json.push_back({
        {"id", fh.id},
        {"family", fh.family},
        {"confidenceScore", std::min<uint64_t>(100, fh.score)},
        {"evidence", Json(fh.evidence)},
    });
  }
  std::sort(families_json.begin(), families_json.end(), [](const Json& a, const Json& b) {
    return a.at("confidenceScore").get<uint64_t>() > b.at("confidenceScore").get<uint64_t>();
  });

  const bool high_integrity_risk = cat_stats["Integrity_toString_Stack"].hits > 0 || !families_json.empty();
  const std::string recommended_preset = high_integrity_risk ? "env-native-probes" : "env-protocol";

  Json report{
      {"protocol", "v8trace/fingerprint-radar/1"},
      {"sourceModified", false},
      {"capture", utf8(root)},
      {"scannedRows", {{"env", env_rows}, {"native", native_rows}, {"http", http_rows}, {"scripts", script_rows}}},
      {"totalFingerprintProbes", total_probes},
      {"totalObservedAccesses", total_probes},
      {"activeCategories", active_categories},
      {"integrityCheckDetected", cat_stats["Integrity_toString_Stack"].hits > 0},
      {"recommendedEnvPreset", recommended_preset},
      {"categories", categories_json},
      {"detectedAntiBotFamilies", families_json},
  };
  std::string written_path;
  write_optional_output(options, dump(report, 2) + "\n", written_path);
  if (!written_path.empty()) report["outputPath"] = written_path;
  return report;
}


Json search_capture_scripts(const fs::path& capture_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto root = fs::canonical(capture_dir);
  require_arsenal(fs::is_regular_file(root / "summary.json"), "Capture directory must contain finalized summary.json");
  const auto pattern = str(options, "pattern");
  require_arsenal(!pattern.empty(), "search_capture_scripts requires a non-empty pattern");
  const bool use_regex = field(options, "regex", false) == true;
  const bool case_sensitive = field(options, "caseSensitive", true) == true;
  const auto script_filter = str(options, "script");
  const uint64_t max_matches = std::clamp<uint64_t>(field(options, "maxMatches", 200ULL).get<uint64_t>(), 1ULL, 2000ULL);
  const uint64_t max_per_script = std::clamp<uint64_t>(field(options, "maxMatchesPerScript", 25ULL).get<uint64_t>(), 1ULL, 200ULL);

  std::unique_ptr<RE2> compiled_re;
  if (use_regex) {
    RE2::Options ropts;
    ropts.set_case_sensitive(case_sensitive);
    ropts.set_log_errors(false);
    compiled_re = std::make_unique<RE2>(pattern, ropts);
    require_arsenal(compiled_re->ok(), "Invalid RE2 pattern: " + compiled_re->error());
  }
  const std::string needle = case_sensitive ? pattern : lower(pattern);

  std::unordered_set<std::string> seen_sha;
  Json matches = Json::array();
  uint64_t scripts_scanned = 0;
  uint64_t scripts_matched = 0;
  bool truncated = false;

  auto scan_file = [&](const fs::path& file) {
    stream_jsonl_file(file, stop, [&](const Json& row) {
      if (matches.size() >= max_matches) { truncated = true; return false; }
      const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
      const auto url = str(p, "url", str(p, "scriptUrl"));
      const auto sid = text(field(p, "scriptId", ""));
      if (!script_filter.empty() && url.find(script_filter) == std::string::npos && sid != script_filter) return true;
      auto src_field = field(p, "source");
      std::string digest = src_field.is_object() ? str(src_field, "sha256") : "";
      if (!digest.empty() && !seen_sha.insert(digest).second) return true;
      std::string src = read_blob_or_string(root, src_field, 16777216);
      if (src.empty()) return true;
      if (digest.empty()) {
        digest = sha256(src);
        if (!seen_sha.insert(digest).second) return true;
      }
      ++scripts_scanned;

      uint64_t script_hits = 0;
      size_t line_no = 1;
      size_t line_start = 0;
      auto advance_lines = [&](size_t target_pos) {
        while (line_start < target_pos) {
          auto nl = src.find('\n', line_start);
          if (nl == std::string::npos || nl >= target_pos) break;
          ++line_no;
          line_start = nl + 1;
        }
      };

      auto record_hit = [&](size_t pos, size_t len) {
        advance_lines(pos);
        const size_t col = (pos >= line_start) ? (pos - line_start + 1) : 1;
        const size_t ctx_start = pos > 96 ? pos - 96 : 0;
        const size_t ctx_end = std::min(src.size(), pos + len + 96);
        matches.push_back({
            {"scriptUrl", url},
            {"scriptId", sid},
            {"sourceSha256", digest},
            {"scriptBytes", src.size()},
            {"byteOffset", pos},
            {"line", line_no},
            {"column", col},
            {"matchText", sanitize_utf8(src.substr(pos, std::min<size_t>(len, 256)))},
            {"snippet", sanitize_utf8(src.substr(ctx_start, ctx_end - ctx_start))},
        });
        ++script_hits;
      };

      if (use_regex) {
        size_t base_offset = 0;
        re2::StringPiece groups[1];
        while (script_hits < max_per_script && matches.size() < max_matches &&
               compiled_re->Match(src, base_offset, src.size(), RE2::UNANCHORED, groups, 1)) {
          const size_t pos = static_cast<size_t>(groups[0].data() - src.data());
          const size_t len = groups[0].size();
          record_hit(pos, len);
          base_offset = pos + std::max<size_t>(len, 1);
          if (base_offset >= src.size()) break;
        }
      } else {
        const std::string hay = case_sensitive ? src : lower(src);
        size_t pos = 0;
        while (script_hits < max_per_script && matches.size() < max_matches) {
          auto f = hay.find(needle, pos);
          if (f == std::string::npos) break;
          record_hit(f, needle.size());
          pos = f + std::max<size_t>(needle.size(), 1);
        }
      }
      if (script_hits > 0) ++scripts_matched;
      if (matches.size() >= max_matches) { truncated = true; return false; }
      return true;
    });
  };
  scan_file(root / "catalog/scripts.jsonl");
  if (scripts_scanned == 0) scan_file(root / "events/script.jsonl");

  Json report{
      {"protocol", "v8trace/script-search/1"},
      {"sourceModified", false},
      {"capture", utf8(root)},
      {"pattern", pattern},
      {"regex", use_regex},
      {"caseSensitive", case_sensitive},
      {"scriptsScanned", scripts_scanned},
      {"scriptsMatched", scripts_matched},
      {"matchCount", matches.size()},
      {"truncated", truncated},
      {"matches", matches},
  };
  std::string written_path;
  write_optional_output(options, dump(report, 2) + "\n", written_path);
  if (!written_path.empty()) report["outputPath"] = written_path;
  return report;
}

Json extract_crypto_vectors(const fs::path& capture_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto root = fs::canonical(capture_dir);
  require_arsenal(fs::is_regular_file(root / "summary.json"), "Capture directory must contain finalized summary.json");
  const auto script_filter = str(options, "script");
  const uint64_t limit = std::clamp<uint64_t>(field(options, "limit", 500ULL).get<uint64_t>(), 1ULL, 5000ULL);

  Json webcrypto_vectors = Json::array();
  Json js_crypto_calls = Json::array();
  Json script_magic_hits = Json::array();

  // 1. Native WebCrypto checkpoints from events/causality.jsonl or events/crypto.jsonl
  struct WebCryptoOp {
    std::string api, algorithm, input_b64, result_b64, error;
  };
  std::map<std::string, WebCryptoOp> wc_map;
  auto scan_crypto_file = [&](const fs::path& file) {
    stream_jsonl_file(file, stop, [&](const Json& row) {
      const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
      const auto k = str(p, "kind", str(row, "kind"));
      if (!k.starts_with("crypto-")) return true;
      const auto& data = p.contains("data") && p.at("data").is_object() ? p.at("data") : p;
      const std::string key = str(p, "producerId", "0") + ":" + text(field(data, "operationId", field(p, "operationId", "0")));
      auto& op = wc_map[key];
      if (!str(data, "api").empty()) op.api = str(data, "api");
      if (data.contains("algorithm")) op.algorithm = text(data.at("algorithm"));
      auto b64 = str(data, "base64");
      if (k == "crypto-copied-input" && !b64.empty()) op.input_b64 += b64;
      else if (k == "crypto-result" && !b64.empty()) op.result_b64 += b64;
      else if (k == "crypto-error") op.error = str(data, "error", "crypto-error");
      return wc_map.size() < limit;
    });
  };
  scan_crypto_file(root / "events/causality.jsonl");
  scan_crypto_file(root / "events/crypto.jsonl");
  for (const auto& [op_key, cv] : wc_map) {
    std::string in_hex, out_hex;
    try { if (!cv.input_b64.empty()) in_hex = hex_encode(unbase64(cv.input_b64)); } catch (...) {}
    try { if (!cv.result_b64.empty()) out_hex = hex_encode(unbase64(cv.result_b64)); } catch (...) {}
    webcrypto_vectors.push_back({
        {"source", "native-webcrypto"},
        {"operationKey", op_key},
        {"api", cv.api},
        {"algorithm", cv.algorithm},
        {"inputBase64", cv.input_b64},
        {"inputHex", in_hex},
        {"resultBase64", cv.result_b64},
        {"resultHex", out_hex},
        {"error", cv.error},
    });
  }

  // 2. JSCall & Native crypto/encoding calls (SubtleCrypto, CryptoJS, sha/md5/aes/hmac/rc4/sm4/atob/btoa/TextEncoder)
  auto is_crypto_fn = [](const std::string& name) -> bool {
    const std::string ln = lower(name);
    for (const char* kw : {"subtle", "digest", "encrypt", "decrypt", "importkey", "derivebits", "derivekey",
                           "sha256", "sha1", "sha512", "md5", "hmac", "aes", "rc4", "sm3", "sm4", "chacha",
                           "xxtea", "crc32", "murmur", "pbkdf2", "cryptojs", "btoa", "atob", "textencoder", "textdecoder"}) {
      if (ln.find(kw) != std::string::npos) return true;
    }
    return false;
  };
  auto scan_calls = [&](const fs::path& file, const char* source_tag) {
    stream_jsonl_file(file, stop, [&](const Json& row) {
      if (js_crypto_calls.size() >= limit) return false;
      const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
      const auto su = str(p, "scriptUrl", str(p, "url"));
      if (!script_filter.empty() && su.find(script_filter) == std::string::npos) return true;
      const auto fn = str(p, "functionName", str(p, "name"));
      if (fn.empty() || !is_crypto_fn(fn)) return true;
      const auto phase = str(p, "phase", str(row, "kind"));
      if (phase == "entry" || phase == "enter" || phase == "call-entry") return true;
      js_crypto_calls.push_back({
          {"source", source_tag},
          {"functionName", fn},
          {"scriptUrl", su},
          {"callId", str(p, "callId")},
          {"arguments", field(p, "arguments", Json::array())},
          {"result", p.contains("result") ? p.at("result") : field(p, "returnValue")},
          {"seq", field(row, "seq", 0)},
      });
      return true;
    });
  };
  scan_calls(root / "events/jscall.jsonl", "jscall");
  scan_calls(root / "events/native.jsonl", "native");

  // 3. Static crypto magic constants, Whitebox lookup tables, S-Box diffs & RSA/ECC key candidates
  auto compute_aes_sbox = []() -> std::array<uint8_t, 256> {
    std::array<uint8_t, 256> box{};
    auto gf_mul = [](uint8_t a, uint8_t b) -> uint8_t {
      uint8_t p = 0;
      for (int i = 0; i < 8; ++i) {
        if (b & 1u) p ^= a;
        bool hi = (a & 0x80u) != 0;
        a = static_cast<uint8_t>(a << 1);
        if (hi) a ^= 0x1Bu;
        b >>= 1;
      }
      return p;
    };
    auto gf_inv = [&](uint8_t x) -> uint8_t {
      if (x == 0) return 0;
      uint8_t res = 1, base = x;
      for (int exp = 254; exp > 0; exp >>= 1) {
        if (exp & 1) res = gf_mul(res, base);
        base = gf_mul(base, base);
      }
      return res;
    };
    auto rotl8 = [](uint8_t x, int s) -> uint8_t { return static_cast<uint8_t>((x << s) | (x >> (8 - s))); };
    for (int i = 0; i < 256; ++i) {
      uint8_t inv = gf_inv(static_cast<uint8_t>(i));
      box[static_cast<size_t>(i)] = static_cast<uint8_t>(inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63u);
    }
    return box;
  };
  const auto std_aes_sbox = compute_aes_sbox();

  static const std::vector<std::pair<std::string, std::string>> kMagicPatterns{
      {"67452301", "MD5/SHA-1 H0 (0x67452301)"},
      {"efcdab89", "MD5/SHA-1 H1 (0xefcdab89)"},
      {"6a09e667", "SHA-256 H0 (0x6a09e667)"},
      {"428a2f98", "SHA-256 K0 (0x428a2f98)"},
      {"9e3779b9", "TEA/XXTEA Delta (0x9e3779b9)"},
      {"7380166f", "SM3 IV0 (0x7380166f)"},
      {"a3b1bac6", "SM4 FK0 (0xa3b1bac6)"},
      {"edb88320", "CRC32 Polynomial (0xedb88320)"},
      {"811c9dc5", "FNV-1a Offset Basis (0x811c9dc5)"},
      {"61707865", "ChaCha20/Salsa20 Sigma0 (0x61707865)"},
      {"1732584193", "MD5/SHA-1 H0 (dec 1732584193)"},
      {"1779033703", "SHA-256 H0 (dec 1779033703)"},
      {"2654435769", "TEA/XXTEA Delta (dec 2654435769)"},
  };
  Json whitebox_candidates = Json::array();
  Json modified_crypto_constants = Json::array();
  Json asymmetric_keys = Json::array();
  std::unordered_set<std::string> seen_scripts;
  auto scan_script_crypto = [&](const fs::path& script_file) {
    return stream_jsonl_file(script_file, stop, [&](const Json& row) {
    if (script_magic_hits.size() >= 100) return false;
    const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
    const auto url = str(p, "url", str(p, "scriptUrl"));
    if (!script_filter.empty() && url.find(script_filter) == std::string::npos) return true;
    auto src_f = field(p, "source");
    auto sha = src_f.is_object() ? str(src_f, "sha256") : "";
    if (!sha.empty() && !seen_scripts.insert(sha).second) return true;
    auto src = read_blob_or_string(root, src_f, 8388608);
    if (src.empty()) return true;
    const auto sid = text(field(p, "scriptId", ""));
    auto lc = lower(src);
    Json hits = Json::array();
    for (const auto& [pat, label] : kMagicPatterns) {
      if (lc.find(pat) != std::string::npos) hits.push_back(label);
    }
    if (!hits.empty()) {
      script_magic_hits.push_back({{"scriptUrl", url}, {"scriptId", sid}, {"sourceSha256", sha}, {"constants", hits}});
    }

    // 3a. Scan numeric bracket arrays for 256-byte S-Box diffs & Whitebox T-box tables
    for (size_t pos = 0; pos < src.size() && (whitebox_candidates.size() < 40 || modified_crypto_constants.size() < 40);) {
      auto lb = src.find('[', pos);
      if (lb == std::string::npos) break;
      auto rb = src.find(']', lb + 1);
      if (rb == std::string::npos || rb - lb < 200) { pos = lb + 1; continue; }
      if (rb - lb > 262144) { pos = lb + 1; continue; }
      std::vector<uint32_t> nums;
      nums.reserve(512);
      bool all_nums = true, all_bytes = true;
      size_t cur = lb + 1;
      while (cur < rb) {
        while (cur < rb && (std::isspace(static_cast<unsigned char>(src[cur])) || src[cur] == ',')) ++cur;
        if (cur >= rb) break;
        size_t s0 = cur;
        if (src[cur] == '-') ++cur;
        while (cur < rb && (std::isxdigit(static_cast<unsigned char>(src[cur])) || src[cur] == 'x' || src[cur] == 'X')) ++cur;
        if (cur == s0 || (cur < rb && !std::isspace(static_cast<unsigned char>(src[cur])) && src[cur] != ',')) {
          all_nums = false; break;
        }
        try {
          std::string tok = src.substr(s0, cur - s0);
          size_t used = 0;
          long long v = std::stoll(tok, &used, 0);
          if (used != tok.size()) { all_nums = false; break; }
          if (v < 0 || v > 255) all_bytes = false;
          nums.push_back(static_cast<uint32_t>(v));
        } catch (...) { all_nums = false; break; }
        if (nums.size() > 16384) break;
      }
      if (all_nums && nums.size() == 256 && all_bytes) {
        uint32_t aes_matches = 0;
        Json first_diffs = Json::array();
        for (size_t idx = 0; idx < 256; ++idx) {
          if (static_cast<uint8_t>(nums[idx]) == std_aes_sbox[idx]) {
            ++aes_matches;
          } else if (first_diffs.size() < 16) {
            first_diffs.push_back({{"index", idx}, {"observed", nums[idx]}, {"standardAes", std_aes_sbox[idx]}});
          }
        }
        if (aes_matches == 256) {
          modified_crypto_constants.push_back({{"kind", "standard-aes-sbox"}, {"scriptUrl", url}, {"scriptId", sid}, {"byteOffset", lb}, {"diffCount", 0}});
        } else if (aes_matches >= 200) {
          modified_crypto_constants.push_back({{"kind", "modified-aes-sbox"}, {"scriptUrl", url}, {"scriptId", sid}, {"byteOffset", lb}, {"matchedEntries", aes_matches}, {"diffCount", 256 - aes_matches}, {"firstDiffs", first_diffs}});
        }
      } else if (all_nums && nums.size() >= 512 && whitebox_candidates.size() < 40) {
        whitebox_candidates.push_back({{"kind", all_bytes ? "large-byte-lookup-table" : "whitebox-uint32-tbox"}, {"scriptUrl", url}, {"scriptId", sid}, {"byteOffset", lb}, {"entryCount", nums.size()}});
      }
      pos = rb + 1;
    }

    // 3b. Scan RSA / ECC PEM, ASN.1 DER Base64 & JWK key material
    if (asymmetric_keys.size() < 40) {
      if (auto ppos = src.find("-----BEGIN "); ppos != std::string::npos) {
        if (src.find("KEY-----", ppos) != std::string::npos) {
          asymmetric_keys.push_back({{"kind", "pem-key"}, {"scriptUrl", url}, {"scriptId", sid}, {"byteOffset", ppos}, {"preview", sanitize_utf8(src.substr(ppos, std::min<size_t>(160, src.size() - ppos)))}});
        }
      }
      for (const char* der_pfx : {"MIIBIjAN", "MIGfMA0G", "MFkwEwYH"}) {
        if (auto dpos = src.find(der_pfx); dpos != std::string::npos && asymmetric_keys.size() < 40) {
          asymmetric_keys.push_back({{"kind", std::string(der_pfx) == "MFkwEwYH" ? "ecc-spki-der-b64" : "rsa-spki-der-b64"}, {"scriptUrl", url}, {"scriptId", sid}, {"byteOffset", dpos}, {"preview", sanitize_utf8(src.substr(dpos, std::min<size_t>(96, src.size() - dpos)))}});
        }
      }
      if ((lc.find("\"kty\":\"rsa\"") != std::string::npos || lc.find("\"kty\": \"rsa\"") != std::string::npos ||
           lc.find("\"kty\":\"ec\"") != std::string::npos || lc.find("\"kty\": \"ec\"") != std::string::npos) && asymmetric_keys.size() < 40) {
        asymmetric_keys.push_back({{"kind", "jwk-asymmetric-key"}, {"scriptUrl", url}, {"scriptId", sid}});
      }
      if ((lc.find("0x10001") != std::string::npos || lc.find("65537") != std::string::npos) && asymmetric_keys.size() < 40) {
        // Look for >= 128-char hex RSA modulus in the same script
        size_t run = 0, run_start = 0;
        for (size_t i = 0; i < src.size(); ++i) {
          if (std::isxdigit(static_cast<unsigned char>(src[i]))) {
            if (run == 0) run_start = i;
            if (++run >= 128) {
              size_t end = i + 1;
              while (end < src.size() && std::isxdigit(static_cast<unsigned char>(src[end]))) ++end;
              asymmetric_keys.push_back({{"kind", "rsa-hex-modulus"}, {"scriptUrl", url}, {"scriptId", sid}, {"byteOffset", run_start}, {"hexLength", end - run_start}, {"modulusPrefix", src.substr(run_start, 64)}});
              break;
            }
          } else {
            run = 0;
          }
        }
      }
    }
    return true;
  });
  };
  if (scan_script_crypto(root / "catalog/scripts.jsonl") == 0) scan_script_crypto(root / "events/script.jsonl");

  Json report{
      {"protocol", "v8trace/crypto-vectors/1"},
      {"sourceModified", false},
      {"capture", utf8(root)},
      {"webCryptoCount", webcrypto_vectors.size()},
      {"jsCryptoCallCount", js_crypto_calls.size()},
      {"scriptMagicHitCount", script_magic_hits.size()},
      {"whiteboxCount", whitebox_candidates.size()},
      {"modifiedCryptoCount", modified_crypto_constants.size()},
      {"asymmetricKeyCount", asymmetric_keys.size()},
      {"webCryptoVectors", webcrypto_vectors},
      {"jsCryptoCalls", js_crypto_calls},
      {"scriptMagicConstants", script_magic_hits},
      {"whiteboxCandidates", whitebox_candidates},
      {"modifiedCryptoConstants", modified_crypto_constants},
      {"asymmetricKeyCandidates", asymmetric_keys},
  };
  std::string written_path;
  write_optional_output(options, dump(report, 2) + "\n", written_path);
  if (!written_path.empty()) report["outputPath"] = written_path;
  return report;
}

Json triage_capture(const fs::path& capture_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto root = fs::canonical(capture_dir);
  require_arsenal(fs::is_regular_file(root / "summary.json"), "Capture directory must contain finalized summary.json");
  const auto summary = load_json(root / "summary.json", 16777216);
  auto radar = fingerprint_radar(root, Json::object(), stop);
  auto crypto = extract_crypto_vectors(root, {{"limit", 100ULL}}, stop);

  // Top API / non-static HTTP endpoints
  Json top_endpoints = Json::array();
  uint64_t total_http = 0, blocked_http = 0;
  auto scan_http = [&](const fs::path& file) {
    return stream_jsonl_file(file, stop, [&](const Json& row) {
      ++total_http;
      const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
      const auto req = field(p, "request", Json::object());
      const auto res = field(p, "response", Json::object());
      const auto url = str(req, "url");
      if (url.empty()) return true;
      const auto method = str(req, "method", "GET");
      const int64_t status = field(res, "status").is_number_integer() ? res.at("status").get<int64_t>() : 0;
      if (status == 403 || status == 429 || status == 503) ++blocked_http;
      const auto lu = lower(url);
      const bool is_static = lu.ends_with(".png") || lu.ends_with(".jpg") || lu.ends_with(".jpeg") ||
                             lu.ends_with(".gif") || lu.ends_with(".svg") || lu.ends_with(".css") ||
                             lu.ends_with(".woff2") || lu.ends_with(".ico");
      if (!is_static && (method != "GET" || status >= 400 || lu.find("api") != std::string::npos ||
                         lu.find("token") != std::string::npos || lu.find("challenge") != std::string::npos ||
                         lu.find("sign") != std::string::npos || lu.find("auth") != std::string::npos)) {
        if (top_endpoints.size() < 40) {
          top_endpoints.push_back({{"requestId", str(p, "requestId")}, {"method", method}, {"status", status}, {"url", url.substr(0, 240)}});
        }
      }
      return true;
    });
  };
  scan_http(root / "catalog/resources.jsonl");
  if (total_http == 0 || top_endpoints.empty()) {
    const uint64_t prev_total = total_http;
    if (prev_total == 0) scan_http(root / "events/http.jsonl");
  }

  // Top scripts ranked by obfuscation score + size
  struct ScriptRank {
    std::string url, script_id, sha;
    uint64_t bytes = 0;
    uint64_t obf_score = 0;
    Json signals = Json::array();
  };
  std::vector<ScriptRank> scripts;
  std::unordered_set<std::string> seen_shas;
  auto scan_scripts = [&](const fs::path& file) {
    return stream_jsonl_file(file, stop, [&](const Json& row) {
      const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
      const auto url = str(p, "url", str(p, "scriptUrl"));
      auto src_f = field(p, "source");
      auto sha = src_f.is_object() ? str(src_f, "sha256") : "";
      if (!sha.empty() && !seen_shas.insert(sha).second) return true;
      auto src = read_blob_or_string(root, src_f, 4194304);
      if (src.empty()) return true;
      ScriptRank sr{url, text(field(p, "scriptId", "")), sha.empty() ? sha256(src) : sha, src.size(), 0, Json::array()};
      auto count_sub = [&](std::string_view sub) -> uint64_t {
        uint64_t c = 0;
        for (size_t pos = 0; (pos = src.find(sub, pos)) != std::string::npos; pos += sub.size()) {
          if (++c >= 50) break;
        }
        return c;
      };
      if (auto n = count_sub("_0x"); n >= 5) { sr.obf_score += 30; sr.signals.push_back("obfuscator-hex-idents"); }
      if (auto n = count_sub("\\x"); n >= 8) { sr.obf_score += 25; sr.signals.push_back("hex-string-escapes"); }
      if (count_sub("while (true)") > 0 || count_sub("while(true)") > 0 || count_sub("while(!![])") > 0) { sr.obf_score += 20; sr.signals.push_back("cff-or-vm-loop"); }
      if (count_sub("debugger") > 0) { sr.obf_score += 15; sr.signals.push_back("anti-debug-debugger"); }
      if (count_sub("WebAssembly") > 0) { sr.obf_score += 15; sr.signals.push_back("wasm-loader"); }
      if (count_sub("eval(") > 0 || count_sub("Function(") > 0) { sr.obf_score += 10; sr.signals.push_back("dynamic-eval"); }
      scripts.push_back(std::move(sr));
      return scripts.size() < 300;
    });
  };
  if (scan_scripts(root / "catalog/scripts.jsonl") == 0) scan_scripts(root / "events/script.jsonl");
  std::sort(scripts.begin(), scripts.end(), [](const ScriptRank& a, const ScriptRank& b) {
    if (a.obf_score != b.obf_score) return a.obf_score > b.obf_score;
    return a.bytes > b.bytes;
  });
  Json top_scripts = Json::array();
  for (size_t i = 0; i < scripts.size() && i < 20; ++i) {
    top_scripts.push_back({{"scriptUrl", scripts[i].url}, {"scriptId", scripts[i].script_id}, {"sourceSha256", scripts[i].sha},
                           {"bytes", scripts[i].bytes}, {"obfuscationScore", scripts[i].obf_score}, {"signals", scripts[i].signals}});
  }

  Json next_tools = Json::array();
  if (!top_scripts.empty() && top_scripts[0].at("obfuscationScore").get<uint64_t>() >= 20) next_tools.push_back("v8trace_deobfuscate");
  if (!top_endpoints.empty()) next_tools.push_back("v8trace_slice_root");
  if (field(radar, "totalFingerprintProbes", 0ULL).get<uint64_t>() > 0) {
    next_tools.push_back("v8trace_diff_env");
    next_tools.push_back("v8trace_export_env_bundle");
  }
  if (professional_edition() && fs::is_regular_file(root / "events/opcode.jsonl")) next_tools.push_back("v8trace_taint_slice");
  if (crypto.at("webCryptoCount").get<uint64_t>() > 0 || crypto.at("jsCryptoCallCount").get<uint64_t>() > 0 ||
      field(crypto, "whiteboxCount", 0ULL).get<uint64_t>() > 0 || field(crypto, "asymmetricKeyCount", 0ULL).get<uint64_t>() > 0) {
    next_tools.push_back("v8trace_extract_crypto");
  }
  next_tools.push_back("v8trace_export_replay");

  Json report{
      {"protocol", "v8trace/triage/1"},
      {"sourceModified", false},
      {"capture", utf8(root)},
      {"edition", std::string(edition_id())},
      {"summary", {{"url", field(summary, "url")}, {"transport", field(summary, "transport")},
                   {"captureConclusion", field(summary, "captureConclusion")},
                   {"integrityConclusion", field(summary, "integrityConclusion")},
                   {"eventCount", field(summary, "eventCount")},
                   {"criticalGapCount", field(summary, "criticalGapCount")}}},
      {"httpStats", {{"totalRequests", total_http}, {"blockedOrRateLimited", blocked_http}, {"suspiciousEndpoints", top_endpoints}}},
      {"topScripts", top_scripts},
      {"antiBotRadar", {{"totalProbes", field(radar, "totalFingerprintProbes", 0)},
                        {"recommendedEnvPreset", field(radar, "recommendedEnvPreset", "env-native-probes")},
                        {"detectedAntiBotFamilies", field(radar, "detectedAntiBotFamilies", Json::array())}}},
      {"cryptoSummary", {{"webCryptoCount", crypto.at("webCryptoCount")},
                         {"jsCryptoCallCount", crypto.at("jsCryptoCallCount")},
                         {"scriptMagicHitCount", crypto.at("scriptMagicHitCount")},
                         {"whiteboxCount", field(crypto, "whiteboxCount", 0)},
                         {"modifiedCryptoCount", field(crypto, "modifiedCryptoCount", 0)},
                         {"asymmetricKeyCount", field(crypto, "asymmetricKeyCount", 0)}}},
      {"recommendedNextTools", next_tools},
  };
  std::string written_path;
  write_optional_output(options, dump(report, 2) + "\n", written_path);
  if (!written_path.empty()) report["outputPath"] = written_path;
  return report;
}


}  // namespace v8trace
