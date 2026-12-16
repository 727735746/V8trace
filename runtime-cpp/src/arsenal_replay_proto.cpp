#include "arsenal_internal.h"
#include <brotli/decode.h>
#include <zlib.h>
#include <zstd.h>

namespace v8trace {
using namespace v8trace::arsenal_detail;

namespace {
std::string http_row_layer(const Json& payload) {
  auto layer = lower(str(field(payload, "captureBoundary", Json::object()), "layer"));
  if (layer.empty()) layer = lower(str(payload, "nativeLayer"));
  return layer;
}

std::vector<Json> select_http_layer_rows(const std::vector<Json>& raw_rows, std::string_view mode, bool deduplicate_layers) {
  if (mode == "all" || (!deduplicate_layers && mode == "auto")) return raw_rows;
  if (mode == "network" || mode == "document") {
    std::vector<Json> out;
    for (const auto& r : raw_rows) {
      const auto& p = r.contains("payload") && r.at("payload").is_object() ? r.at("payload") : r;
      if (http_row_layer(p) == mode) out.push_back(r);
    }
    return out;
  }
  bool has_network = false;
  std::set<std::string> network_keys;
  for (const auto& r : raw_rows) {
    const auto& p = r.contains("payload") && r.at("payload").is_object() ? r.at("payload") : r;
    if (http_row_layer(p) == "network") {
      has_network = true;
      const auto req = field(p, "request", Json::object());
      const auto pb = field(p, "postBody", Json::object());
      network_keys.insert(str(req, "method", "GET") + "|" + str(req, "url") + "|" + str(pb, "sha256"));
    }
  }
  if (!has_network) return raw_rows;
  std::vector<Json> out;
  out.reserve(raw_rows.size());
  for (const auto& r : raw_rows) {
    const auto& p = r.contains("payload") && r.at("payload").is_object() ? r.at("payload") : r;
    const auto layer = http_row_layer(p);
    if (layer == "network") {
      out.push_back(r);
    } else if (layer != "document" && layer != "renderer") {
      const auto req = field(p, "request", Json::object());
      const auto pb = field(p, "postBody", Json::object());
      const std::string key = str(req, "method", "GET") + "|" + str(req, "url") + "|" + str(pb, "sha256");
      if (!network_keys.contains(key)) out.push_back(r);
    }
  }
  return out;
}

bool is_volatile_antibot_header(std::string_view name_lower) {
  return name_lower.starts_with("x-kpsdk-") || name_lower.starts_with("x-px-") ||
         name_lower == "x-csrf-token" || name_lower == "x-xsrf-token" ||
         name_lower == "cf-turnstile-response";
}

bool is_sticky_prev_response(const Json& req, const Json& res, std::string_view resp_bytes) {
  const auto res_headers = field(res, "headers", Json::object());
  if (res_headers.is_object()) {
    for (auto it = res_headers.begin(); it != res_headers.end(); ++it) {
      const auto lk = lower(it.key());
      if (lk == "set-cookie" || lk.starts_with("x-kpsdk") || lk.find("token") != std::string::npos || lk == "authorization") {
        return true;
      }
    }
  }
  const auto boundary = field(res, "captureBoundary", Json::object());
  const auto mime = lower(str(res, "mimeType"));
  const auto req_url = lower(str(req, "url"));
  if (mime.find("html") != std::string::npos || req_url.ends_with("/") || str(boundary, "secFetchDest") == "document") {
    return true;
  }
  if (!resp_bytes.empty() && (resp_bytes.front() == '{' || resp_bytes.front() == '[')) return true;
  if (resp_bytes.find("<html") != std::string::npos || resp_bytes.find("csrf") != std::string::npos) return true;
  return false;
}
}  // namespace

Json export_http_replay(const fs::path& capture_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto root = fs::canonical(capture_dir);
  require_arsenal(fs::is_regular_file(root / "summary.json"), "Capture directory must contain finalized summary.json");
  const auto request_filter = str(options, "requestId");
  const auto url_filter = !str(options, "url").empty() ? str(options, "url") : (!str(options, "urlPattern").empty() ? str(options, "urlPattern") : str(options, "url_pattern"));
  const auto format = str(options, "format", "both");
  require_arsenal(format == "har" || format == "python" || format == "both", "format must be har, python, or both");
  const auto client = str(options, "pythonClient", "chrome_tls");
  require_arsenal(client == "chrome_tls" || client == "curl_cffi" || client == "requests", "pythonClient must be chrome_tls, curl_cffi, or requests");
  const auto layer_mode = lower(str(options, "layer", "auto"));
  require_arsenal(layer_mode == "auto" || layer_mode == "network" || layer_mode == "document" || layer_mode == "all",
                  "layer must be auto, network, document, or all");
  const bool dedup_layers = field(options, "deduplicateLayers", true) == true;
  const bool include_prereqs = field(options, "includePrerequisites", true) == true;
  const uint64_t limit = field(options, "limit", 500ULL).get<uint64_t>();

  std::vector<Json> all_raw_rows;
  uint64_t http_scanned = 0;
  auto scan_all_http = [&](const fs::path& file) {
    return stream_jsonl_file(file, stop, [&](Json row) {
      ++http_scanned;
      const auto& payload = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
      const auto url = str(field(payload, "request", Json::object()), "url");
      if (url.empty()) return true;
      all_raw_rows.push_back(std::move(row));
      return true;
    });
  };
  scan_all_http(root / "catalog/resources.jsonl");
  if (all_raw_rows.empty()) scan_all_http(root / "events/http.jsonl");
  auto layer_rows = select_http_layer_rows(all_raw_rows, layer_mode, dedup_layers);

  std::vector<size_t> matched_indices;
  bool http_truncated = false;
  for (size_t idx = 0; idx < layer_rows.size(); ++idx) {
    const auto& payload = layer_rows[idx].contains("payload") && layer_rows[idx].at("payload").is_object() ? layer_rows[idx].at("payload") : layer_rows[idx];
    const auto req_id = str(payload, "requestId");
    const auto url = str(field(payload, "request", Json::object()), "url");
    if (!request_filter.empty() && req_id != request_filter) continue;
    if (!url_filter.empty() && !match_pattern_or_substr(url, url_filter)) continue;
    if (matched_indices.size() >= limit) { http_truncated = true; break; }
    matched_indices.push_back(idx);
  }

  std::set<size_t> prereq_indices;
  Json prerequisite_info = Json::array();
  if (include_prereqs && (!request_filter.empty() || !url_filter.empty()) && !matched_indices.empty()) {
    const size_t max_target_idx = matched_indices.back();
    std::set<size_t> matched_set(matched_indices.begin(), matched_indices.end());
    std::set<std::string> target_cookie_names;
    std::set<std::string> target_header_vals;
    for (size_t mi : matched_indices) {
      const auto& p = layer_rows[mi].contains("payload") && layer_rows[mi].at("payload").is_object() ? layer_rows[mi].at("payload") : layer_rows[mi];
      const auto req = field(p, "request", Json::object());
      const auto hdrs = field(req, "headers", Json::object());
      if (hdrs.is_object()) {
        for (auto it = hdrs.begin(); it != hdrs.end(); ++it) {
          const auto lk = lower(it.key());
          const auto val = text(it.value());
          if (lk == "cookie") {
            for (const auto& part : split(val, ';')) {
              auto eq = part.find('=');
              if (eq != std::string::npos) {
                auto cn = lower(trim(part.substr(0, eq)));
                if (!cn.empty()) target_cookie_names.insert(cn);
              }
            }
          } else if (val.size() >= 8) {
            target_header_vals.insert(val);
          }
        }
      }
    }
    for (size_t ci = 0; ci < max_target_idx && prereq_indices.size() < 20; ++ci) {
      if (matched_set.contains(ci)) continue;
      const auto& p = layer_rows[ci].contains("payload") && layer_rows[ci].at("payload").is_object() ? layer_rows[ci].at("payload") : layer_rows[ci];
      const auto res = field(p, "response", Json::object());
      const auto rhdrs = field(res, "headers", Json::object());
      std::vector<std::string> reasons;
      if (rhdrs.is_object()) {
        for (auto it = rhdrs.begin(); it != rhdrs.end(); ++it) {
          const auto lk = lower(it.key());
          if (lk == "set-cookie") {
            for (const auto& part : split(text(it.value()), '\n')) {
              auto eq = part.find('=');
              if (eq != std::string::npos) {
                auto cn = lower(trim(part.substr(0, eq)));
                if (target_cookie_names.contains(cn)) reasons.push_back("set-cookie:" + cn);
              }
            }
          } else if (target_header_vals.contains(text(it.value()))) {
            reasons.push_back("response-header:" + it.key());
          }
        }
      }
      if (!reasons.empty()) {
        prereq_indices.insert(ci);
        prerequisite_info.push_back({{"requestId", str(p, "requestId")}, {"url", str(field(p, "request", Json::object()), "url")}, {"reasons", reasons}});
      }
    }
  }

  Json rows = Json::array();
  for (size_t pi : prereq_indices) rows.push_back(layer_rows[pi]);
  for (size_t mi : matched_indices) rows.push_back(layer_rows[mi]);
  const size_t prereq_count = prereq_indices.size();

  Json har_entries = Json::array();
  Json chained_deps = Json::array();
  std::ostringstream py;
  py << "# Auto-generated HTTP replay script (v8trace/http-replay/2)\n"
     << "import base64\n"
     << "import json\n"
     << "import urllib.parse\n";
  if (client == "chrome_tls") py << "import chrome_tls\nsession = chrome_tls.Session()\n\n";
  else if (client == "curl_cffi") py << "from curl_cffi import requests as cffi_requests\nsession = cffi_requests.Session(impersonate='chrome')\n\n";
  else py << "import requests\nsession = requests.Session()\n\n";

  // Track extracted tokens/cookies from prior responses for automatic request-chain linking
  struct ExtractedToken {
    std::string var_name;
    std::string value;
    uint64_t source_req = 0;
    std::string source_kind; // cookie | json | header
    std::string source_key;
  };
  std::vector<ExtractedToken> known_tokens;
  std::unordered_set<std::string> known_token_values;
  uint64_t token_seq = 0;

  auto extract_json_tokens = [&](const Json& obj, const std::string& path_prefix, uint64_t req_idx, auto& self) -> void {
    if (!obj.is_object()) return;
    static const std::unordered_set<std::string> kTokenKeys{
        "token", "access_token", "accesstoken", "csrf", "csrftoken", "csrf_token",
        "nonce", "ticket", "session", "session_id", "sessionid", "clearance",
        "signature", "sign", "auth", "jwt", "challenge", "challenge_token"};
    for (auto it = obj.begin(); it != obj.end(); ++it) {
      const std::string lk = lower(it.key());
      const std::string full_path = path_prefix.empty() ? it.key() : (path_prefix + "." + it.key());
      if (it.value().is_string()) {
        const std::string& val = it.value().get_ref<const std::string&>();
        if (val.size() >= 8 && val.size() <= 512 && kTokenKeys.contains(lk) && known_token_values.insert(val).second) {
          std::string vname = "tok_" + std::to_string(++token_seq);
          known_tokens.push_back({vname, val, req_idx, "json", full_path});
        }
      } else if (it.value().is_object() && path_prefix.size() < 64) {
        self(it.value(), full_path, req_idx, self);
      }
    }
  };

  auto format_py_chained_string = [&](const std::string& raw, uint64_t cur_req, const std::string& target_where) -> std::string {
    std::vector<const ExtractedToken*> eligible;
    for (const auto& tok : known_tokens) {
      if (tok.source_req < cur_req && !tok.value.empty()) eligible.push_back(&tok);
    }
    if (eligible.empty()) return py_quote_string(raw);
    std::sort(eligible.begin(), eligible.end(), [](const ExtractedToken* a, const ExtractedToken* b) {
      return a->value.size() > b->value.size();
    });
    for (const auto* tok : eligible) {
      if (raw == tok->value) {
        chained_deps.push_back({{"fromRequest", tok->source_req}, {"toRequest", cur_req}, {"sourceKind", tok->source_kind},
                                {"sourceKey", tok->source_key}, {"targetField", target_where}, {"varName", tok->var_name}});
        return tok->var_name;
      }
    }
    struct MatchSpan { size_t start; size_t len; const ExtractedToken* tok; };
    std::vector<MatchSpan> spans;
    size_t cursor = 0;
    while (cursor < raw.size()) {
      size_t best_pos = std::string::npos;
      const ExtractedToken* best_tok = nullptr;
      for (const auto* tok : eligible) {
        auto pos = raw.find(tok->value, cursor);
        if (pos == std::string::npos) continue;
        if (pos < best_pos || (pos == best_pos && best_tok && tok->value.size() > best_tok->value.size())) {
          best_pos = pos;
          best_tok = tok;
        }
      }
      if (!best_tok || best_pos == std::string::npos) break;
      spans.push_back({best_pos, best_tok->value.size(), best_tok});
      cursor = best_pos + best_tok->value.size();
    }
    if (spans.empty()) return py_quote_string(raw);
    std::string expr;
    size_t emitted = 0;
    auto append_term = [&](const std::string& t) {
      if (!expr.empty()) expr += " + ";
      expr += t;
    };
    for (const auto& sp : spans) {
      if (sp.start > emitted) append_term(py_quote_string(raw.substr(emitted, sp.start - emitted)));
      append_term("str(" + sp.tok->var_name + ")");
      chained_deps.push_back({{"fromRequest", sp.tok->source_req}, {"toRequest", cur_req}, {"sourceKind", sp.tok->source_kind},
                              {"sourceKey", sp.tok->source_key}, {"targetField", target_where}, {"varName", sp.tok->var_name}});
      emitted = sp.start + sp.len;
    }
    if (emitted < raw.size()) append_term(py_quote_string(raw.substr(emitted)));
    return expr.empty() ? py_quote_string(raw) : expr;
  };

  uint64_t matched = 0;
  for (size_t row_idx = 0; row_idx < rows.size(); ++row_idx) {
    const auto& row = rows[row_idx];
    const bool is_prereq = (row_idx < prereq_count);
    check_arsenal_cancel(stop);
    const auto& payload = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
    const auto req_id = str(payload, "requestId");
    const auto req = field(payload, "request", Json::object());
    const auto res = field(payload, "response", Json::object());
    const auto url = str(req, "url");
    if (url.empty()) continue;
    if (!is_prereq && !request_filter.empty() && req_id != request_filter) continue;
    if (!is_prereq && !url_filter.empty() && !match_pattern_or_substr(url, url_filter)) continue;

    const auto method = str(req, "method", "GET");
    Json req_headers_arr = Json::array();
    std::vector<std::pair<std::string, std::string>> ordered_headers;
    std::string req_content_type;
    if (field(req, "headerPairs").is_array() && !req.at("headerPairs").empty()) {
      for (const auto& pair : req.at("headerPairs")) {
        auto n = str(pair, "name"), v = str(pair, "value");
        if (!n.empty()) {
          if (lower(n) == "content-type") req_content_type = lower(v);
          req_headers_arr.push_back({{"name", n}, {"value", v}});
          ordered_headers.emplace_back(n, v);
        }
      }
    } else if (field(req, "headers").is_object()) {
      for (auto& [k, v] : req.at("headers").items()) {
        if (lower(k) == "content-type") req_content_type = lower(text(v));
        req_headers_arr.push_back({{"name", k}, {"value", text(v)}});
        ordered_headers.emplace_back(k, text(v));
      }
    }

    std::string post_bytes = read_blob_or_string_safe(root, field(payload, "postBody"), 16777216);
    std::string resp_bytes = read_blob_or_string_safe(root, field(payload, "body"), 33554432);
    if (resp_bytes.empty()) resp_bytes = read_blob_or_string_safe(root, field(payload, "responseBody"), 33554432);
    Json res_headers_arr = Json::array();
    std::vector<std::string> set_cookies;
    std::string resp_mime = str(res, "mimeType");
    if (field(res, "headers").is_object()) {
      for (auto& [k, v] : res.at("headers").items()) {
        for (const auto& part : split(text(v), '\n')) {
          res_headers_arr.push_back({{"name", k}, {"value", part}});
          if (lower(k) == "set-cookie" && !part.empty()) set_cookies.push_back(part);
          if (resp_mime.empty() && lower(k) == "content-type" && !part.empty()) {
            auto semi = part.find(';');
            resp_mime = trim(semi == std::string::npos ? part : part.substr(0, semi));
          }
        }
      }
    }
    const int64_t status = field(res, "status").is_number_integer() ? res.at("status").get<int64_t>() : 0;

    Json har_req{
        {"method", method},
        {"url", url},
        {"httpVersion", "HTTP/1.1"},
        {"headers", req_headers_arr},
        {"queryString", Json::array()},
        {"headersSize", -1},
        {"bodySize", post_bytes.size()},
    };
    if (!post_bytes.empty()) {
      har_req["postData"] = {{"mimeType", req_content_type.empty() ? "application/octet-stream" : req_content_type}, {"text", base64(post_bytes)}, {"encoding", "base64"}};
    }
    Json har_resp_content{{"size", resp_bytes.size()}, {"mimeType", resp_mime}};
    if (!resp_bytes.empty()) {
      const bool resp_is_text = [&]() {
        if (resp_bytes.size() > 1048576) return false;
        for (unsigned char c : resp_bytes) {
          if (c == 0) return false;
        }
        return resp_mime.find("text/") == 0 || resp_mime.find("json") != std::string::npos ||
               resp_mime.find("javascript") != std::string::npos || resp_mime.find("xml") != std::string::npos ||
               resp_mime.find("html") != std::string::npos ||
               (!resp_bytes.empty() && (resp_bytes.front() == '{' || resp_bytes.front() == '[' || resp_bytes.front() == '<'));
      }();
      if (resp_is_text) {
        har_resp_content["text"] = sanitize_utf8(resp_bytes);
      } else {
        har_resp_content["text"] = base64(resp_bytes);
        har_resp_content["encoding"] = "base64";
      }
    }
    har_entries.push_back({
        {"startedDateTime", now()},
        {"time", 0},
        {"request", har_req},
        {"response", {{"status", status}, {"statusText", ""}, {"httpVersion", "HTTP/1.1"}, {"headers", res_headers_arr}, {"content", std::move(har_resp_content)}, {"headersSize", -1}, {"bodySize", static_cast<int64_t>(resp_bytes.size())}}},
        {"cache", Json::object()},
        {"timings", {{"send", 0}, {"wait", 0}, {"receive", 0}}},
    });

    ++matched;
    py << "# Request " << matched << (is_prereq ? " [PREREQUISITE]" : "") << " (requestId=" << req_id << ", observedStatus=" << status << ")\n";
    py << "headers_" << matched << " = {\n";
    std::vector<std::string> emitted_header_order;
    std::vector<std::string> volatile_notes;
    for (const auto& [hk, hv] : ordered_headers) {
      if (lower(hk) == "content-length" || lower(hk) == "host" || hk.starts_with(':')) continue;
      if (is_volatile_antibot_header(lower(hk))) volatile_notes.push_back(hk);
      emitted_header_order.push_back(hk);
      py << "    " << py_quote_string(hk) << ": " << format_py_chained_string(hv, matched, "header:" + hk) << ",\n";
    }
    py << "}\n";
    if (!volatile_notes.empty()) {
      py << "# NOTE: dynamic/single-use anti-bot header(s) detected: ";
      for (size_t vi = 0; vi < volatile_notes.size(); ++vi) {
        if (vi) py << ", ";
        py << volatile_notes[vi];
      }
      py << " (regenerate from pure-calc/challenge before replay)\n";
    }
    std::string order_kw;
    if (client == "chrome_tls" && !emitted_header_order.empty()) {
      py << "headers_order_" << matched << " = [";
      for (size_t hi = 0; hi < emitted_header_order.size(); ++hi) {
        if (hi) py << ", ";
        py << py_quote_string(emitted_header_order[hi]);
      }
      py << "]\n";
      order_kw = ", headers_order=headers_order_" + std::to_string(matched);
    }
    const std::string py_url = format_py_chained_string(url, matched, "url");
    if (!post_bytes.empty()) {
      bool emitted_typed = false;
      if (req_content_type.find("application/json") != std::string::npos ||
          (!post_bytes.empty() && (post_bytes.front() == '{' || post_bytes.front() == '['))) {
        try {
          auto parsed_body = parse(post_bytes);
          py << "body_" << matched << " = json.loads(" << format_py_chained_string(dump(parsed_body), matched, "jsonBody") << ")\n";
          py << "resp_" << matched << " = session.request(" << py_quote_string(method) << ", " << py_url
             << ", headers=headers_" << matched << order_kw << ", json=body_" << matched << ")\n";
          emitted_typed = true;
        } catch (...) {}
      }
      if (!emitted_typed && req_content_type.find("application/x-www-form-urlencoded") != std::string::npos) {
        py << "body_" << matched << " = dict(urllib.parse.parse_qsl(" << format_py_chained_string(post_bytes, matched, "formBody") << ", keep_blank_values=True))\n";
        py << "resp_" << matched << " = session.request(" << py_quote_string(method) << ", " << py_url
           << ", headers=headers_" << matched << order_kw << ", data=body_" << matched << ")\n";
        emitted_typed = true;
      }
      if (!emitted_typed && req_content_type.find("multipart/form-data") != std::string::npos) {
        py << "# Multipart payload (" << post_bytes.size() << " bytes; content-type=" << req_content_type << ")\n";
        py << "body_" << matched << " = base64.b64decode(" << py_quote_string(base64(post_bytes)) << ")\n";
        py << "resp_" << matched << " = session.request(" << py_quote_string(method) << ", " << py_url
           << ", headers=headers_" << matched << order_kw << ", data=body_" << matched << ")\n";
        emitted_typed = true;
      }
      if (!emitted_typed) {
        if (req_content_type.find("protobuf") != std::string::npos || req_content_type.find("grpc") != std::string::npos ||
            req_content_type.find("octet-stream") != std::string::npos) {
          py << "# Binary/Protobuf payload (" << post_bytes.size() << " bytes, hex preview: "
             << hex_encode(std::string_view(post_bytes).substr(0, std::min<size_t>(post_bytes.size(), 48))) << ")\n";
        }
        py << "body_" << matched << " = base64.b64decode(" << py_quote_string(base64(post_bytes)) << ")\n";
        py << "resp_" << matched << " = session.request(" << py_quote_string(method) << ", " << py_url
           << ", headers=headers_" << matched << order_kw << ", data=body_" << matched << ")\n";
      }
    } else {
      py << "resp_" << matched << " = session.request(" << py_quote_string(method) << ", " << py_url
         << ", headers=headers_" << matched << order_kw << ")\n";
    }
    py << "print(" << matched << ", resp_" << matched << ".status_code, len(resp_" << matched << ".content))\n";

    // Extract Set-Cookie and JSON tokens from this response for downstream request chaining
    const size_t before_toks = known_tokens.size();
    for (const auto& sc : set_cookies) {
      auto eq = sc.find('=');
      if (eq == std::string::npos || eq == 0) continue;
      auto semi = sc.find(';', eq + 1);
      std::string cname = trim(sc.substr(0, eq));
      std::string cval = trim(sc.substr(eq + 1, semi == std::string::npos ? std::string::npos : semi - eq - 1));
      if (cval.size() >= 6 && cval.size() <= 512 && known_token_values.insert(cval).second) {
        std::string vname = "tok_" + std::to_string(++token_seq);
        known_tokens.push_back({vname, cval, matched, "cookie", cname});
      }
    }
    if (!resp_bytes.empty() && resp_bytes.size() <= 262144 && (resp_bytes.front() == '{' || resp_bytes.front() == '[')) {
      try {
        auto rj = parse(resp_bytes);
        extract_json_tokens(rj, "", matched, extract_json_tokens);
      } catch (...) {}
    }
    for (size_t ti = before_toks; ti < known_tokens.size(); ++ti) {
      const auto& t = known_tokens[ti];
      if (t.source_kind == "cookie") {
        py << t.var_name << " = resp_" << matched << ".cookies.get(" << py_quote_string(t.source_key) << ", " << py_quote_string(t.value) << ")\n";
      } else if (t.source_kind == "json") {
        py << "try:\n    " << t.var_name << " = resp_" << matched << ".json()";
        for (const auto& seg : split(t.source_key, '.')) py << ".get(" << py_quote_string(seg) << ", {})";
        py << "\nexcept Exception:\n    " << t.var_name << " = " << py_quote_string(t.value) << "\n";
        py << "if not isinstance(" << t.var_name << ", str): " << t.var_name << " = " << py_quote_string(t.value) << "\n";
      }
    }
    py << "\n";
    if (matched >= limit) break;
  }

  // Optional WebSocket frame replay export when events/websocket.jsonl is present
  Json ws_frames = Json::array();
  std::string ws_url;
  stream_jsonl_file(root / "events/websocket.jsonl", stop, [&](const Json& row) {
    if (ws_frames.size() >= 200) return false;
    const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
    if (ws_url.empty() && !str(p, "url").empty()) ws_url = str(p, "url");
    const auto kind = str(p, "kind", str(row, "kind"));
    if (kind.find("send") != std::string::npos || kind.find("receive") != std::string::npos || kind.find("frame") != std::string::npos) {
      const std::string dir = kind.find("send") != std::string::npos ? "send" : "receive";
      std::string text_payload = str(p, "text", str(p, "payloadPreview"));
      std::string b64_payload = str(p, "base64", str(p, "payloadBase64"));
      ws_frames.push_back({{"direction", dir}, {"url", str(p, "url", ws_url)}, {"text", text_payload}, {"base64", b64_payload}});
    }
    return true;
  });
  if (!ws_frames.empty()) {
    py << "# WebSocket frames observed (" << ws_frames.size() << " frames)\n"
       << "WS_URL = " << py_quote_string(ws_url) << "\n"
       << "WS_FRAMES = [\n";
    for (const auto& wf : ws_frames) {
      const std::string dir = str(wf, "direction");
      if (!str(wf, "text").empty()) {
        py << "    (" << py_quote_string(dir) << ", " << py_quote_string(str(wf, "text")) << "),\n";
      } else if (!str(wf, "base64").empty()) {
        py << "    (" << py_quote_string(dir) << ", base64.b64decode(" << py_quote_string(str(wf, "base64")) << ")),\n";
      }
    }
    py << "]\n"
       << "WS_SEND_FRAMES = [frame for direction, frame in WS_FRAMES if direction == 'send']\n"
       << "async def replay_websocket():\n"
       << "    import websockets\n"
       << "    async with websockets.connect(WS_URL) as ws:\n"
       << "        for direction, frame in WS_FRAMES:\n"
       << "            if direction == 'send':\n"
       << "                await ws.send(frame)\n"
       << "            else:\n"
       << "                received = await ws.recv()\n"
       << "                print('ws recv:', len(received))\n";
  }

  Json har{{"log", {{"version", "1.2"}, {"creator", {{"name", "v8trace"}, {"version", V8TRACE_VERSION}}}, {"entries", har_entries}}}};
  const std::string py_text = py.str();
  std::string written_path;
  if (!str(options, "output").empty()) {
    if (format == "har") write_optional_output(options, dump(har, 2) + "\n", written_path);
    else if (format == "python") write_optional_output(options, py_text, written_path);
    else {
      Json bundle{{"har", har}, {"pythonScript", py_text}, {"chainedDependencies", chained_deps}, {"websocketFrames", ws_frames}};
      write_optional_output(options, dump(bundle, 2) + "\n", written_path);
    }
  }
  Json out{
      {"protocol", "v8trace/http-replay/2"},
      {"sourceModified", false},
      {"capture", utf8(root)},
      {"layer", layer_mode},
      {"deduplicateLayers", dedup_layers},
      {"includePrerequisites", include_prereqs},
      {"prerequisiteCount", prereq_count},
      {"prerequisites", prerequisite_info},
      {"matchedRequests", matched - prereq_count},
      {"exportedEntries", matched},
      {"chainedDependencies", chained_deps},
      {"websocketFrameCount", ws_frames.size()},
      {"websocketFrames", ws_frames},
      {"scannedRows", http_scanned},
      {"limit", limit},
      {"truncated", http_truncated},
      {"format", format},
      {"pythonClient", client},
      {"outputPath", written_path.empty() ? Json(nullptr) : Json(written_path)},
  };
  if (format == "har" || format == "both") out["har"] = har;
  if (format == "python" || format == "both") out["pythonScript"] = py_text.size() > 65536 ? py_text.substr(0, 65536) : py_text;
  return out;
}

Json slice_http_root(const fs::path& capture_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto root = fs::canonical(capture_dir);
  require_arsenal(fs::is_regular_file(root / "summary.json"), "Capture directory must contain finalized summary.json");
  const auto req_root_id = str(options, "rootId");
  const auto url_filter = !str(options, "url").empty() ? str(options, "url") : (!str(options, "urlPattern").empty() ? str(options, "urlPattern") : str(options, "url_pattern"));
  const auto req_id_filter = str(options, "requestId");

  Json slice{
      {"protocol", "v8trace/root-slice/1"},
      {"sourceModified", false},
      {"capture", utf8(root)},
      {"edition", std::string(edition_id())},
  };

  const bool can_causal = professional_edition() && fs::is_regular_file(root / "events/causality.jsonl") &&
                          (!req_root_id.empty() || !url_filter.empty());
  if (can_causal) {
    std::atomic_bool local_cancel = false;
    const fs::path causal_idx_dir = !str(options, "indexDir").empty()
        ? path(str(options, "indexDir"))
        : (fs::temp_directory_path() / "v8trace-causal-cache");
    CausalityEngine engine(root, causal_idx_dir, Sink{}, &local_cancel, true);
    auto roots_page = engine.roots({{"limit", 500}}, &local_cancel);
    const auto gen = str(roots_page, "generation");
    std::string chosen_root = req_root_id;
    if (chosen_root.empty()) {
      for (const auto& r : roots_page.at("rows")) {
        auto u = str(field(r, "request", Json::object()), "url");
        if (match_pattern_or_substr(u, url_filter)) {
          chosen_root = str(r, "rootId");
          break;
        }
      }
    }
    if (!chosen_root.empty()) {
      EvidenceViewer viewer(root, Sink{}, stop, !str(options, "indexDir").empty() ? causal_idx_dir : fs::path{}, {"http", "jscall"});
      auto root_info = engine.root({{"rootId", chosen_root}, {"generation", gen}, {"limit", 50}}, &local_cancel);
      auto checkpoints = engine.checkpoints({{"rootId", chosen_root}, {"generation", gen}, {"direction", "upstream"}, {"limit", 500}}, &local_cancel);
      auto funcs = causal_functions(engine, viewer, {{"rootId", chosen_root}, {"generation", gen}, {"channel", "jscall"}, {"direction", "upstream"}, {"limit", 200}}, &local_cancel);

      // Pair crypto checkpoints into clean test vectors by (producerId, operation).
      struct CryptoVec {
        std::string api, algorithm, input_b64, input_hex, result_b64, result_hex, error;
      };
      std::map<std::string, CryptoVec> crypto_map;
      for (const auto& cp : checkpoints.at("rows")) {
        auto k = str(cp, "kind");
        if (!k.starts_with("crypto-")) continue;
        auto data = field(cp, "data", Json::object());
        auto key = str(cp, "producerId") + ":" + text(field(data, "operationId", field(cp, "operationId", "0")));
        auto& cv = crypto_map[key];
        if (!str(data, "api").empty()) cv.api = str(data, "api");
        if (data.contains("algorithm")) cv.algorithm = text(data.at("algorithm"));
        auto b64 = str(data, "base64");
        if (k == "crypto-copied-input" && !b64.empty()) {
          cv.input_b64 += b64;
        } else if (k == "crypto-result" && !b64.empty()) {
          cv.result_b64 += b64;
        } else if (k == "crypto-error") {
          cv.error = str(data, "error", "crypto-error");
        }
      }
      Json crypto_vectors = Json::array();
      for (auto& [op_key, cv] : crypto_map) {
        if (!cv.input_b64.empty()) {
          try { cv.input_hex = hex_encode(unbase64(cv.input_b64)); } catch (...) {}
        }
        if (!cv.result_b64.empty()) {
          try { cv.result_hex = hex_encode(unbase64(cv.result_b64)); } catch (...) {}
        }
        crypto_vectors.push_back({
            {"operationKey", op_key},
            {"api", cv.api},
            {"algorithm", cv.algorithm},
            {"inputBase64", cv.input_b64},
            {"inputHex", cv.input_hex},
            {"resultBase64", cv.result_b64},
            {"resultHex", cv.result_hex},
            {"error", cv.error},
        });
      }

      std::set<std::string> scripts;
      Json call_dag = Json::array();
      for (const auto& fn : funcs.at("rows")) {
        auto su = str(fn, "scriptUrl");
        if (!su.empty()) scripts.insert(su);
        call_dag.push_back({
            {"rowId", field(fn, "rowId")},
            {"functionName", str(fn, "functionName")},
            {"scriptUrl", su},
            {"requestPosition", str(fn, "requestPosition")},
            {"causalNodeId", str(fn, "causalNodeId")},
        });
      }

      slice["mode"] = "proven-causal-root-slice";
      slice["causalityProofAvailable"] = true;
      slice["root"] = root_info.at("root");
      slice["httpTarget"] = field(funcs, "httpEvidence", Json::object());
      slice["referencedScripts"] = Json(scripts);
      slice["callDAG"] = call_dag;
      slice["cryptoVectors"] = crypto_vectors;
      slice["checkpointCount"] = checkpoints.at("rows").size();
      std::string written_path;
      write_optional_output(options, dump(slice, 2) + "\n", written_path);
      if (!written_path.empty()) slice["outputPath"] = written_path;
      return slice;
    }
  }

  // Fallback / Community request-window slice (explicitly declares causalityProofAvailable=false).
  auto replay = export_http_replay(root, {{"requestId", req_id_filter}, {"url", url_filter}, {"format", "har"}, {"limit", 50}}, stop);
  std::set<std::string> scripts;
  Json calls = Json::array();
  for (const auto& row : read_jsonl_rows(root / "events/jscall.jsonl", 5000, stop)) {
    const auto p = field(row, "payload", Json::object());
    const auto src = field(p, "source", Json::object());
    auto su = str(p, "scriptUrl", str(src, "url", str(src, "scriptUrl")));
    auto fn = str(p, "functionName", str(field(p, "function", Json::object()), "name"));
    if (!su.empty()) scripts.insert(su);
    if (calls.size() < 500 && (!fn.empty() || !su.empty())) {
      calls.push_back({{"functionName", fn}, {"scriptUrl", su}, {"phase", str(p, "phase")}});
    }
  }
  slice["mode"] = "request-window-slice";
  slice["causalityProofAvailable"] = false;
  slice["matchedRequests"] = replay.at("matchedRequests");
  slice["har"] = replay.at("har");
  slice["referencedScripts"] = Json(scripts);
  slice["sampledCalls"] = calls;
  std::string written_path;
  write_optional_output(options, dump(slice, 2) + "\n", written_path);
  if (!written_path.empty()) slice["outputPath"] = written_path;
  return slice;
}

namespace {

std::optional<std::string> hex_decode_strict(std::string_view hex) {
  std::string clean;
  clean.reserve(hex.size());
  for (char c : hex) {
    if (std::isspace(static_cast<unsigned char>(c)) || c == ':' || c == '-') continue;
    clean.push_back(c);
  }
  if (clean.size() >= 2 && clean[0] == '0' && (clean[1] == 'x' || clean[1] == 'X')) clean.erase(0, 2);
  if (clean.empty() || (clean.size() & 1u) != 0) return std::nullopt;
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  std::string out;
  out.reserve(clean.size() / 2);
  for (size_t i = 0; i < clean.size(); i += 2) {
    int h = nib(clean[i]), l = nib(clean[i + 1]);
    if (h < 0 || l < 0) return std::nullopt;
    out.push_back(static_cast<char>((h << 4) | l));
  }
  return out;
}

bool is_clean_utf8_text(std::string_view s) {
  if (s.empty()) return true;
  size_t printable = 0;
  for (size_t i = 0; i < s.size();) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    if (c < 0x80) {
      if (c >= 0x20 && c < 0x7F) ++printable;
      else if (c == '\n' || c == '\r' || c == '\t') ++printable;
      else return false;
      ++i;
    } else if ((c & 0xE0) == 0xC0 && i + 1 < s.size() && (static_cast<unsigned char>(s[i + 1]) & 0xC0) == 0x80) {
      printable += 2; i += 2;
    } else if ((c & 0xF0) == 0xE0 && i + 2 < s.size() &&
               (static_cast<unsigned char>(s[i + 1]) & 0xC0) == 0x80 &&
               (static_cast<unsigned char>(s[i + 2]) & 0xC0) == 0x80) {
      printable += 3; i += 3;
    } else if ((c & 0xF8) == 0xF0 && i + 3 < s.size() &&
               (static_cast<unsigned char>(s[i + 1]) & 0xC0) == 0x80 &&
               (static_cast<unsigned char>(s[i + 2]) & 0xC0) == 0x80 &&
               (static_cast<unsigned char>(s[i + 3]) & 0xC0) == 0x80) {
      printable += 4; i += 4;
    } else {
      return false;
    }
  }
  return printable * 10 >= s.size() * 8;
}

bool decode_protobuf_msg(const uint8_t* data, size_t len, Json& out_fields, int depth = 0, bool* truncated = nullptr) {
  if (depth > 16 || len == 0) return false;
  out_fields = Json::array();
  size_t pos = 0;
  auto read_varint = [&](uint64_t& val) -> bool {
    val = 0;
    unsigned shift = 0;
    while (pos < len && shift < 64) {
      uint8_t b = data[pos++];
      val |= static_cast<uint64_t>(b & 0x7Fu) << shift;
      if ((b & 0x80u) == 0) return true;
      shift += 7;
    }
    return false;
  };
  auto try_packed_varints = [](const uint8_t* buf, size_t n, Json& out_arr) -> bool {
    if (n < 2) return false;
    out_arr = Json::array();
    size_t p = 0;
    while (p < n) {
      uint64_t v = 0;
      unsigned shift = 0;
      bool done = false;
      while (p < n && shift < 64) {
        uint8_t b = buf[p++];
        v |= static_cast<uint64_t>(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) { done = true; break; }
        shift += 7;
      }
      if (!done) return false;
      out_arr.push_back(v);
      if (out_arr.size() > 512) break;
    }
    return p == n && out_arr.size() >= 2;
  };
  bool hit_cap = false;
  while (pos < len) {
    uint64_t tag = 0;
    if (!read_varint(tag) || tag == 0) return false;
    const uint64_t field_no = tag >> 3;
    const uint32_t wire = static_cast<uint32_t>(tag & 7u);
    if (field_no == 0 || field_no > 536870911ULL) return false;
    Json item{{"field", field_no}, {"wireType", wire}};
    if (wire == 0) {
      uint64_t v = 0;
      if (!read_varint(v)) return false;
      item["type"] = "varint";
      item["uint64"] = v;
      item["sint64"] = static_cast<int64_t>((v >> 1) ^ (~(v & 1ULL) + 1ULL));
    } else if (wire == 1) {
      if (pos + 8 > len) return false;
      uint64_t u64 = 0;
      std::memcpy(&u64, data + pos, 8);
      pos += 8;
      double d = 0.0;
      std::memcpy(&d, &u64, 8);
      item["type"] = "fixed64";
      item["uint64"] = u64;
      item["sfixed64"] = static_cast<int64_t>(u64);
      if (std::isfinite(d)) item["double"] = d;
    } else if (wire == 2) {
      uint64_t blen = 0;
      if (!read_varint(blen) || blen > len - pos) return false;
      std::string_view sv(reinterpret_cast<const char*>(data + pos), static_cast<size_t>(blen));
      const bool clean_text = is_clean_utf8_text(sv);
      Json nested;
      const bool nested_ok = blen >= 2 && decode_protobuf_msg(data + pos, static_cast<size_t>(blen), nested, depth + 1) && !nested.empty();
      bool prefer_nested = nested_ok;
      if (nested_ok && clean_text) {
        // Avoid accidental 2-byte/short printable ASCII strings being misclassified as nested messages
        bool plausible_msg = nested.size() >= 2;
        if (!plausible_msg && nested.size() == 1 && nested[0].contains("field") && nested[0]["field"].get<uint64_t>() <= 32) {
          const auto t = str(nested[0], "type");
          plausible_msg = (t == "message" || (t == "string" && blen >= 6));
        }
        if (plausible_msg) {
          for (const auto& nf : nested) {
            if (nf.contains("field") && nf["field"].get<uint64_t>() > 1000) { plausible_msg = false; break; }
          }
        }
        prefer_nested = plausible_msg;
      }
      if (prefer_nested) {
        item["type"] = "message";
        item["fields"] = std::move(nested);
        if (clean_text) item["asString"] = std::string(sv);
      } else if (clean_text) {
        item["type"] = "string";
        item["value"] = std::string(sv);
        if (nested_ok) item["asMessage"] = std::move(nested);
      } else {
        item["type"] = "bytes";
        item["length"] = blen;
        item["hex"] = hex_encode(sv.substr(0, std::min<size_t>(sv.size(), 512)));
        Json packed;
        if (try_packed_varints(data + pos, static_cast<size_t>(blen), packed)) {
          item["packedVarints"] = std::move(packed);
        }
      }
      pos += static_cast<size_t>(blen);
    } else if (wire == 5) {
      if (pos + 4 > len) return false;
      uint32_t u32 = 0;
      std::memcpy(&u32, data + pos, 4);
      pos += 4;
      float f = 0.0f;
      std::memcpy(&f, &u32, 4);
      item["type"] = "fixed32";
      item["uint32"] = u32;
      item["sfixed32"] = static_cast<int32_t>(u32);
      if (std::isfinite(f)) item["float"] = f;
    } else {
      return false;
    }
    out_fields.push_back(std::move(item));
    if (out_fields.size() >= 4096) {
      hit_cap = (pos < len);
      break;
    }
  }
  if (truncated) *truncated = hit_cap;
  return (pos == len || hit_cap) && !out_fields.empty();
}

bool try_decompress_grpc(const uint8_t* data, size_t len, std::string& out, std::string& codec, bool allow_raw_fallback = true) {
  static constexpr size_t kMaxDecompressed = 16 * 1024 * 1024;
  out.clear();
  codec.clear();
  if (len == 0) return false;
  auto try_zlib = [&](int window_bits, const char* name) -> bool {
    z_stream st{};
    if (inflateInit2(&st, window_bits) != Z_OK) return false;
    struct End { z_stream* s; ~End() { inflateEnd(s); } } end{&st};
    st.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(data));
    st.avail_in = static_cast<uInt>(len);
    std::string buf;
    uint8_t chunk[16384];
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
      st.next_out = chunk;
      st.avail_out = sizeof(chunk);
      rc = inflate(&st, Z_NO_FLUSH);
      if (rc != Z_OK && rc != Z_STREAM_END) return false;
      const size_t got = sizeof(chunk) - st.avail_out;
      if (buf.size() + got > kMaxDecompressed) return false;
      buf.append(reinterpret_cast<const char*>(chunk), got);
      if (st.avail_in == 0 && got == 0 && rc != Z_STREAM_END) return false;
    }
    out = std::move(buf);
    codec = name;
    return true;
  };
  if (len >= 2 && data[0] == 0x1F && data[1] == 0x8B && try_zlib(31, "gzip")) return true;
  if (len >= 4 && data[0] == 0x28 && data[1] == 0xB5 && data[2] == 0x2F && data[3] == 0xFD) {
    ZSTD_DStream* ds = ZSTD_createDStream();
    if (ds) {
      struct Guard { ZSTD_DStream* d; ~Guard() { ZSTD_freeDStream(d); } } guard{ds};
      ZSTD_initDStream(ds);
      ZSTD_inBuffer in{data, len, 0};
      uint8_t chunk[16384];
      std::string buf;
      size_t rem = 1;
      bool ok = true;
      while (in.pos < in.size || rem != 0) {
        ZSTD_outBuffer ob{chunk, sizeof(chunk), 0};
        const size_t before = in.pos;
        rem = ZSTD_decompressStream(ds, &ob, &in);
        if (ZSTD_isError(rem) || buf.size() + ob.pos > kMaxDecompressed) { ok = false; break; }
        buf.append(reinterpret_cast<const char*>(chunk), ob.pos);
        if (before == in.pos && ob.pos == 0 && rem != 0) { ok = false; break; }
      }
      if (ok && !buf.empty()) { out = std::move(buf); codec = "zstd"; return true; }
    }
  }
  if (len >= 2 && data[0] == 0x78 && try_zlib(15, "deflate")) return true;
  if (!allow_raw_fallback) return false;
  if (try_zlib(-15, "raw-deflate")) return true;
  // Streaming Brotli decode (handles arbitrary compression ratios up to 16 MiB)
  {
    BrotliDecoderState* state = BrotliDecoderCreateInstance(nullptr, nullptr, nullptr);
    if (state) {
      struct BrGuard { BrotliDecoderState* s; ~BrGuard() { BrotliDecoderDestroyInstance(s); } } guard{state};
      size_t avail_in = len;
      const uint8_t* next_in = data;
      std::string buf;
      uint8_t chunk[16384];
      BrotliDecoderResult rc = BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT;
      while (rc == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) {
        size_t avail_out = sizeof(chunk);
        uint8_t* next_out = chunk;
        rc = BrotliDecoderDecompressStream(state, &avail_in, &next_in, &avail_out, &next_out, nullptr);
        const size_t got = sizeof(chunk) - avail_out;
        if (buf.size() + got > kMaxDecompressed) { rc = BROTLI_DECODER_RESULT_ERROR; break; }
        buf.append(reinterpret_cast<const char*>(chunk), got);
      }
      if (rc == BROTLI_DECODER_RESULT_SUCCESS && avail_in == 0) {
        out = std::move(buf);
        codec = "br";
        return true;
      }
    }
  }
  return false;
}

bool decode_grpc_frames(const uint8_t* data, size_t len, Json& out_frames) {
  if (len < 5) return false;
  out_frames = Json::array();
  size_t pos = 0;
  while (pos + 5 <= len) {
    uint8_t flag = data[pos];
    if (flag != 0 && flag != 1 && flag != 0x80 && flag != 0x81) return false;
    uint32_t flen = (static_cast<uint32_t>(data[pos + 1]) << 24) |
                    (static_cast<uint32_t>(data[pos + 2]) << 16) |
                    (static_cast<uint32_t>(data[pos + 3]) << 8) |
                    static_cast<uint32_t>(data[pos + 4]);
    pos += 5;
    if (flen > len - pos) return false;
    const bool is_compressed = (flag & 0x01u) != 0;
    const bool is_trailer = (flag & 0x80u) != 0;
    Json frame{{"flag", flag}, {"compressed", is_compressed}, {"isTrailer", is_trailer}, {"length", flen}};
    std::string_view payload(reinterpret_cast<const char*>(data + pos), flen);
    if (is_trailer) {
      if (is_compressed) {
        std::string decompressed, codec;
        if (try_decompress_grpc(data + pos, flen, decompressed, codec)) {
          frame["compression"] = codec;
          frame["decompressedBytes"] = decompressed.size();
          frame["trailers"] = sanitize_utf8(decompressed);
        } else {
          frame["hex"] = hex_encode(payload.substr(0, std::min<size_t>(payload.size(), 512)));
        }
      } else {
        frame["trailers"] = sanitize_utf8(payload);
      }
    } else if (!is_compressed) {
      Json pb;
      if (flen == 0) frame["protobuf"] = Json::array();
      else if (decode_protobuf_msg(data + pos, flen, pb)) frame["protobuf"] = std::move(pb);
      else frame["hex"] = hex_encode(payload.substr(0, std::min<size_t>(payload.size(), 512)));
    } else {
      std::string decompressed, codec;
      if (try_decompress_grpc(data + pos, flen, decompressed, codec)) {
        frame["compression"] = codec;
        frame["decompressedBytes"] = decompressed.size();
        Json pb;
        if (decompressed.empty()) {
          frame["protobuf"] = Json::array();
        } else if (decode_protobuf_msg(reinterpret_cast<const uint8_t*>(decompressed.data()), decompressed.size(), pb)) {
          frame["protobuf"] = std::move(pb);
        } else {
          frame["decompressedHex"] = hex_encode(std::string_view(decompressed).substr(0, std::min<size_t>(decompressed.size(), 512)));
        }
      } else {
        frame["hex"] = hex_encode(payload.substr(0, std::min<size_t>(payload.size(), 512)));
      }
    }
    out_frames.push_back(std::move(frame));
    pos += flen;
  }
  return pos == len && !out_frames.empty();
}

bool decode_msgpack_ext(const uint8_t* data, size_t len, size_t& pos, size_t payload_len, Json& out) {
  if (pos + 1 + payload_len > len) return false;
  const int8_t ext_type = static_cast<int8_t>(data[pos++]);
  const uint8_t* ptr = data + pos;
  pos += payload_len;
  if (ext_type == -1) {
    // Standard MessagePack Timestamp extension
    if (payload_len == 4) {
      uint32_t sec = (static_cast<uint32_t>(ptr[0]) << 24) | (static_cast<uint32_t>(ptr[1]) << 16) |
                     (static_cast<uint32_t>(ptr[2]) << 8) | ptr[3];
      out = {{"_msgpackExt", -1}, {"type", "timestamp"}, {"seconds", sec}, {"nanoseconds", 0}};
      return true;
    }
    if (payload_len == 8) {
      uint64_t v = 0;
      for (int i = 0; i < 8; ++i) v = (v << 8) | ptr[i];
      const uint32_t nsec = static_cast<uint32_t>(v >> 34);
      const uint64_t sec = v & 0x00000003FFFFFFFFULL;
      out = {{"_msgpackExt", -1}, {"type", "timestamp"}, {"seconds", sec}, {"nanoseconds", nsec}};
      return true;
    }
    if (payload_len == 12) {
      uint32_t nsec = (static_cast<uint32_t>(ptr[0]) << 24) | (static_cast<uint32_t>(ptr[1]) << 16) |
                      (static_cast<uint32_t>(ptr[2]) << 8) | ptr[3];
      uint64_t sec_u = 0;
      for (int i = 4; i < 12; ++i) sec_u = (sec_u << 8) | ptr[i];
      out = {{"_msgpackExt", -1}, {"type", "timestamp"}, {"seconds", static_cast<int64_t>(sec_u)}, {"nanoseconds", nsec}};
      return true;
    }
  }
  out = {
      {"_msgpackExt", static_cast<int>(ext_type)},
      {"length", payload_len},
      {"_bytesHex", hex_encode(std::string_view(reinterpret_cast<const char*>(ptr), std::min<size_t>(payload_len, 512)))},
  };
  return true;
}

double decode_ieee754_half(uint16_t h) {
  const uint32_t sign = (h >> 15) & 1u;
  const uint32_t exp = (h >> 10) & 0x1Fu;
  const uint32_t mant = h & 0x3FFu;
  double val = 0.0;
  if (exp == 0) {
    val = std::ldexp(static_cast<double>(mant), -24);
  } else if (exp == 31) {
    return mant == 0 ? (sign ? -std::numeric_limits<double>::infinity() : std::numeric_limits<double>::infinity())
                     : std::numeric_limits<double>::quiet_NaN();
  } else {
    val = std::ldexp(static_cast<double>(mant + 1024u), static_cast<int>(exp) - 25);
  }
  return sign ? -val : val;
}

bool decode_msgpack_value(const uint8_t* data, size_t len, size_t& pos, Json& out, int depth = 0) {
  if (depth > 24 || pos >= len) return false;
  const uint8_t b = data[pos++];
  auto read_be = [&](size_t n, uint64_t& v) -> bool {
    if (pos + n > len) return false;
    v = 0;
    for (size_t i = 0; i < n; ++i) v = (v << 8) | data[pos++];
    return true;
  };
  if (b <= 0x7F) { out = static_cast<uint64_t>(b); return true; }
  if (b >= 0xE0) { out = static_cast<int64_t>(static_cast<int8_t>(b)); return true; }
  if ((b & 0xF0) == 0x80) {
    size_t cnt = b & 0x0Fu;
    out = Json::object();
    for (size_t i = 0; i < cnt; ++i) {
      Json k, v;
      if (!decode_msgpack_value(data, len, pos, k, depth + 1) || !decode_msgpack_value(data, len, pos, v, depth + 1)) return false;
      out[k.is_string() ? k.get<std::string>() : dump(k)] = std::move(v);
    }
    return true;
  }
  if ((b & 0xF0) == 0x90) {
    size_t cnt = b & 0x0Fu;
    out = Json::array();
    for (size_t i = 0; i < cnt; ++i) {
      Json v;
      if (!decode_msgpack_value(data, len, pos, v, depth + 1)) return false;
      out.push_back(std::move(v));
    }
    return true;
  }
  if ((b & 0xE0) == 0xA0) {
    size_t slen = b & 0x1Fu;
    if (pos + slen > len) return false;
    out = sanitize_utf8(std::string_view(reinterpret_cast<const char*>(data + pos), slen));
    pos += slen;
    return true;
  }
  uint64_t u = 0;
  switch (b) {
    case 0xC0: out = nullptr; return true;
    case 0xC2: out = false; return true;
    case 0xC3: out = true; return true;
    case 0xC4: case 0xC5: case 0xC6: {
      size_t nb = (b == 0xC4) ? 1 : (b == 0xC5 ? 2 : 4);
      if (!read_be(nb, u) || pos + u > len) return false;
      out = {{"_bytesHex", hex_encode(std::string_view(reinterpret_cast<const char*>(data + pos), static_cast<size_t>(std::min<uint64_t>(u, 512))))}, {"length", u}};
      pos += static_cast<size_t>(u);
      return true;
    }
    case 0xC7: case 0xC8: case 0xC9: {
      size_t nb = (b == 0xC7) ? 1 : (b == 0xC8 ? 2 : 4);
      if (!read_be(nb, u) || u > len - pos) return false;
      return decode_msgpack_ext(data, len, pos, static_cast<size_t>(u), out);
    }
    case 0xD4: return decode_msgpack_ext(data, len, pos, 1, out);
    case 0xD5: return decode_msgpack_ext(data, len, pos, 2, out);
    case 0xD6: return decode_msgpack_ext(data, len, pos, 4, out);
    case 0xD7: return decode_msgpack_ext(data, len, pos, 8, out);
    case 0xD8: return decode_msgpack_ext(data, len, pos, 16, out);
    case 0xCA: {
      if (!read_be(4, u)) return false;
      uint32_t u32 = static_cast<uint32_t>(u);
      float f = 0.0f; std::memcpy(&f, &u32, 4);
      out = std::isfinite(f) ? Json(f) : Json(nullptr);
      return true;
    }
    case 0xCB: {
      if (!read_be(8, u)) return false;
      double d = 0.0; std::memcpy(&d, &u, 8);
      out = std::isfinite(d) ? Json(d) : Json(nullptr);
      return true;
    }
    case 0xCC: if (!read_be(1, u)) return false; out = u; return true;
    case 0xCD: if (!read_be(2, u)) return false; out = u; return true;
    case 0xCE: if (!read_be(4, u)) return false; out = u; return true;
    case 0xCF: if (!read_be(8, u)) return false; out = u; return true;
    case 0xD0: if (!read_be(1, u)) return false; out = static_cast<int64_t>(static_cast<int8_t>(u)); return true;
    case 0xD1: if (!read_be(2, u)) return false; out = static_cast<int64_t>(static_cast<int16_t>(u)); return true;
    case 0xD2: if (!read_be(4, u)) return false; out = static_cast<int64_t>(static_cast<int32_t>(u)); return true;
    case 0xD3: if (!read_be(8, u)) return false; out = static_cast<int64_t>(u); return true;
    case 0xD9: case 0xDA: case 0xDB: {
      size_t nb = (b == 0xD9) ? 1 : (b == 0xDA ? 2 : 4);
      if (!read_be(nb, u) || pos + u > len) return false;
      out = sanitize_utf8(std::string_view(reinterpret_cast<const char*>(data + pos), static_cast<size_t>(u)));
      pos += static_cast<size_t>(u);
      return true;
    }
    case 0xDC: case 0xDD: {
      if (!read_be(b == 0xDC ? 2 : 4, u) || u > 65536) return false;
      out = Json::array();
      for (uint64_t i = 0; i < u; ++i) {
        Json v;
        if (!decode_msgpack_value(data, len, pos, v, depth + 1)) return false;
        out.push_back(std::move(v));
      }
      return true;
    }
    case 0xDE: case 0xDF: {
      if (!read_be(b == 0xDE ? 2 : 4, u) || u > 65536) return false;
      out = Json::object();
      for (uint64_t i = 0; i < u; ++i) {
        Json k, v;
        if (!decode_msgpack_value(data, len, pos, k, depth + 1) || !decode_msgpack_value(data, len, pos, v, depth + 1)) return false;
        out[k.is_string() ? k.get<std::string>() : dump(k)] = std::move(v);
      }
      return true;
    }
    default: return false;
  }
}

bool decode_cbor_value(const uint8_t* data, size_t len, size_t& pos, Json& out, int depth = 0) {
  if (depth > 24 || pos >= len) return false;
  const uint8_t ib = data[pos++];
  const uint8_t major = ib >> 5;
  const uint8_t add = ib & 0x1Fu;
  auto read_arg = [&](uint64_t& val) -> bool {
    if (add < 24) { val = add; return true; }
    size_t nb = 0;
    if (add == 24) nb = 1;
    else if (add == 25) nb = 2;
    else if (add == 26) nb = 4;
    else if (add == 27) nb = 8;
    else return false;
    if (pos + nb > len) return false;
    val = 0;
    for (size_t i = 0; i < nb; ++i) val = (val << 8) | data[pos++];
    return true;
  };
  uint64_t arg = 0;
  if (major == 0) { if (!read_arg(arg)) return false; out = arg; return true; }
  if (major == 1) { if (!read_arg(arg)) return false; out = -1 - static_cast<int64_t>(arg); return true; }
  if (major == 2) {
    if (add == 31) {
      std::string joined;
      while (pos < len && data[pos] != 0xFF) {
        const uint8_t cb = data[pos++];
        if ((cb >> 5) != 2) return false;
        const uint8_t cadd = cb & 0x1Fu;
        uint64_t clen = 0;
        if (cadd < 24) {
          clen = cadd;
        } else {
          size_t nb = (cadd == 24) ? 1 : (cadd == 25 ? 2 : (cadd == 26 ? 4 : (cadd == 27 ? 8 : 0)));
          if (nb == 0 || pos + nb > len) return false;
          for (size_t i = 0; i < nb; ++i) clen = (clen << 8) | data[pos++];
        }
        if (clen > len - pos || joined.size() + clen > 4194304) return false;
        joined.append(reinterpret_cast<const char*>(data + pos), static_cast<size_t>(clen));
        pos += static_cast<size_t>(clen);
      }
      if (pos >= len || data[pos] != 0xFF) return false;
      ++pos;
      out = {{"_bytesHex", hex_encode(std::string_view(joined).substr(0, std::min<size_t>(joined.size(), 512)))}, {"length", joined.size()}, {"indefinite", true}};
      return true;
    }
    if (!read_arg(arg) || pos + arg > len) return false;
    out = {{"_bytesHex", hex_encode(std::string_view(reinterpret_cast<const char*>(data + pos), static_cast<size_t>(std::min<uint64_t>(arg, 512))))}, {"length", arg}};
    pos += static_cast<size_t>(arg);
    return true;
  }
  if (major == 3) {
    if (add == 31) {
      std::string joined;
      while (pos < len && data[pos] != 0xFF) {
        Json chunk_val;
        if (!decode_cbor_value(data, len, pos, chunk_val, depth + 1) || !chunk_val.is_string()) return false;
        joined += chunk_val.get<std::string>();
        if (joined.size() > 4194304) return false;
      }
      if (pos >= len || data[pos] != 0xFF) return false;
      ++pos;
      out = std::move(joined);
      return true;
    }
    if (!read_arg(arg) || pos + arg > len) return false;
    out = sanitize_utf8(std::string_view(reinterpret_cast<const char*>(data + pos), static_cast<size_t>(arg)));
    pos += static_cast<size_t>(arg);
    return true;
  }
  if (major == 4) {
    if (add == 31) {
      out = Json::array();
      while (pos < len && data[pos] != 0xFF) {
        if (out.size() >= 65536) return false;
        Json v;
        if (!decode_cbor_value(data, len, pos, v, depth + 1)) return false;
        out.push_back(std::move(v));
      }
      if (pos >= len || data[pos] != 0xFF) return false;
      ++pos;
      return true;
    }
    if (!read_arg(arg) || arg > 65536) return false;
    out = Json::array();
    for (uint64_t i = 0; i < arg; ++i) {
      Json v;
      if (!decode_cbor_value(data, len, pos, v, depth + 1)) return false;
      out.push_back(std::move(v));
    }
    return true;
  }
  if (major == 5) {
    if (add == 31) {
      out = Json::object();
      while (pos < len && data[pos] != 0xFF) {
        if (out.size() >= 65536) return false;
        Json k, v;
        if (!decode_cbor_value(data, len, pos, k, depth + 1) || !decode_cbor_value(data, len, pos, v, depth + 1)) return false;
        out[k.is_string() ? k.get<std::string>() : dump(k)] = std::move(v);
      }
      if (pos >= len || data[pos] != 0xFF) return false;
      ++pos;
      return true;
    }
    if (!read_arg(arg) || arg > 65536) return false;
    out = Json::object();
    for (uint64_t i = 0; i < arg; ++i) {
      Json k, v;
      if (!decode_cbor_value(data, len, pos, k, depth + 1) || !decode_cbor_value(data, len, pos, v, depth + 1)) return false;
      out[k.is_string() ? k.get<std::string>() : dump(k)] = std::move(v);
    }
    return true;
  }
  if (major == 6) {
    if (!read_arg(arg)) return false;
    Json inner;
    if (!decode_cbor_value(data, len, pos, inner, depth + 1)) return false;
    out = {{"_cborTag", arg}, {"value", std::move(inner)}};
    return true;
  }
  if (major == 7) {
    if (add < 20) { out = {{"_cborSimple", static_cast<int>(add)}}; return true; }
    if (add == 20) { out = false; return true; }
    if (add == 21) { out = true; return true; }
    if (add == 22 || add == 23) { out = nullptr; return true; }
    if (add == 24 && pos + 1 <= len) { out = {{"_cborSimple", static_cast<int>(data[pos++])}}; return true; }
    if (add == 25 && pos + 2 <= len) {
      const uint16_t h = static_cast<uint16_t>((static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1]);
      pos += 2;
      const double d = decode_ieee754_half(h);
      out = std::isfinite(d) ? Json(d) : Json(nullptr);
      return true;
    }
    if (add == 26 && pos + 4 <= len) {
      uint32_t u32 = (static_cast<uint32_t>(data[pos]) << 24) | (static_cast<uint32_t>(data[pos + 1]) << 16) |
                     (static_cast<uint32_t>(data[pos + 2]) << 8) | data[pos + 3];
      pos += 4;
      float f = 0.0f; std::memcpy(&f, &u32, 4);
      out = std::isfinite(f) ? Json(f) : Json(nullptr);
      return true;
    }
    if (add == 27 && pos + 8 <= len) {
      uint64_t u64 = 0;
      for (int i = 0; i < 8; ++i) u64 = (u64 << 8) | data[pos++];
      double d = 0.0; std::memcpy(&d, &u64, 8);
      out = std::isfinite(d) ? Json(d) : Json(nullptr);
      return true;
    }
  }
  return false;
}

}  // namespace

Json decode_binary_payload(const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const std::string fmt = lower(str(options, "format", "auto"));
  std::string raw;
  std::string source_label = "inline";
  if (!str(options, "base64").empty()) {
    raw = unbase64(str(options, "base64"));
    source_label = "base64";
  } else if (!str(options, "hex").empty()) {
    auto dec = hex_decode_strict(str(options, "hex"));
    require_arsenal(dec.has_value(), "Invalid hex input for decode_binary_payload");
    raw = std::move(*dec);
    source_label = "hex";
  } else if (!str(options, "capture").empty()) {
    const auto root = fs::canonical(path(str(options, "capture")));
    const auto req_id = str(options, "requestId");
    const auto url_filter = !str(options, "url").empty() ? str(options, "url") : (!str(options, "urlPattern").empty() ? str(options, "urlPattern") : str(options, "url_pattern"));
    const auto body_kind = lower(str(options, "bodyKind", "auto"));
    auto scan = [&](const fs::path& file) {
      return stream_jsonl_file(file, stop, [&](const Json& row) {
        const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
        const auto rid = str(p, "requestId");
        const auto url = str(field(p, "request", Json::object()), "url", str(p, "url"));
        if (!req_id.empty() && rid != req_id) return true;
        if (!url_filter.empty() && !match_pattern_or_substr(url, url_filter)) return true;
        auto try_blob = [&](const char* field_name) -> bool {
          if (!p.contains(field_name) || p[field_name].is_null()) return false;
          auto b = read_blob_or_string(root, p[field_name], 4194304);
          if (b.empty()) return false;
          raw = std::move(b);
          source_label = std::string(field_name) + ":" + (!rid.empty() ? rid : url.substr(0, 80));
          return true;
        };
        if (body_kind == "post") { if (try_blob("postBody") || try_blob("sourcePostBody")) return false; }
        else if (body_kind == "response") { if (try_blob("body") || try_blob("responseBody")) return false; }
        else { if (try_blob("postBody") || try_blob("body") || try_blob("responseBody")) return false; }
        return true;
      });
    };
    scan(root / "catalog/resources.jsonl");
    if (raw.empty()) scan(root / "events/http.jsonl");
    require_arsenal(!raw.empty(), "No matching binary HTTP body found in capture");
  }
  require_arsenal(!raw.empty(), "decode_binary_payload requires base64, hex, or capture payload");

  const auto* bytes = reinterpret_cast<const uint8_t*>(raw.data());
  const size_t n = raw.size();
  std::string detected = "raw";
  Json decoded = nullptr;
  Json candidates = Json::array();

  auto b64url_decode = [](std::string s) -> std::string {
    for (char& c : s) {
      if (c == '-') c = '+';
      else if (c == '_') c = '/';
    }
    while (s.size() % 4 != 0) s.push_back('=');
    return unbase64(s);
  };
  auto try_jwt = [&](std::string_view sv, Json& out_jwt) -> bool {
    std::string trimmed = trim(std::string(sv));
    if (trimmed.size() < 16 || trimmed.size() > 65536) return false;
    auto parts = split(trimmed, '.');
    if (parts.size() != 3 && parts.size() != 5) return false;
    auto valid_b64url = [](const std::string& p) {
      if (p.empty()) return false;
      for (unsigned char c : p) {
        if (!std::isalnum(c) && c != '-' && c != '_' && c != '=') return false;
      }
      return true;
    };
    for (const auto& pt : parts) {
      if (!pt.empty() && !valid_b64url(pt)) return false;
    }
    if (parts[0].empty()) return false;
    try {
      auto hdr = parse(b64url_decode(parts[0]));
      if (!hdr.is_object() || (!hdr.contains("alg") && !hdr.contains("typ") && !hdr.contains("enc"))) return false;
      if (parts.size() == 3) {
        Json pl = nullptr;
        std::string raw_pl = b64url_decode(parts[1]);
        try { pl = parse(raw_pl); } catch (...) { pl = sanitize_utf8(raw_pl); }
        out_jwt = {{"kind", "jws"}, {"header", hdr}, {"payload", pl}, {"signatureLength", parts[2].size()}};
        return true;
      }
      out_jwt = {{"kind", "jwe"}, {"header", hdr}, {"encryptedKeyLength", parts[1].size()}, {"ivLength", parts[2].size()}, {"ciphertextLength", parts[3].size()}, {"tagLength", parts[4].size()}};
      return true;
    } catch (...) {
      return false;
    }
  };

  auto try_fmt = [&](const std::string& name) {
    if (name == "jwt") {
      Json jwt;
      if (try_jwt(raw, jwt)) {
        candidates.push_back({{"format", "jwt"}, {"decoded", jwt}});
        if (detected == "raw") { detected = "jwt"; decoded = std::move(jwt); }
      }
    } else if (name == "compressed") {
      std::string dec, codec;
      if (try_decompress_grpc(bytes, n, dec, codec, fmt == "compressed")) {
        Json inner_decoded = nullptr;
        std::string inner_fmt = "raw";
        const auto* db = reinterpret_cast<const uint8_t*>(dec.data());
        const size_t dn = dec.size();
        Json tmp;
        size_t pos = 0;
        if (!dec.empty() && (dec.front() == '{' || dec.front() == '[')) {
          try { inner_decoded = parse(dec); inner_fmt = "json"; } catch (...) {}
        }
        if (inner_fmt == "raw" && decode_grpc_frames(db, dn, tmp)) { inner_decoded = std::move(tmp); inner_fmt = "grpc"; }
        if (inner_fmt == "raw" && decode_msgpack_value(db, dn, pos, tmp) && pos == dn && (tmp.is_object() || tmp.is_array())) { inner_decoded = std::move(tmp); inner_fmt = "msgpack"; }
        pos = 0;
        if (inner_fmt == "raw" && decode_cbor_value(db, dn, pos, tmp) && pos == dn && (tmp.is_object() || tmp.is_array())) { inner_decoded = std::move(tmp); inner_fmt = "cbor"; }
        if (inner_fmt == "raw" && decode_protobuf_msg(db, dn, tmp)) { inner_decoded = std::move(tmp); inner_fmt = "protobuf"; }
        if (inner_fmt == "raw" && is_clean_utf8_text(dec)) { inner_decoded = sanitize_utf8(dec.substr(0, std::min<size_t>(dn, 16384))); inner_fmt = "text"; }
        Json comp{{"compression", codec}, {"decompressedBytes", dn}, {"innerFormat", inner_fmt}, {"innerDecoded", inner_decoded}};
        candidates.push_back({{"format", "compressed"}, {"decoded", comp}});
        if (detected == "raw") { detected = "compressed"; decoded = std::move(comp); }
      }
    } else if (name == "grpc") {
      Json frames;
      if (decode_grpc_frames(bytes, n, frames)) {
        candidates.push_back({{"format", "grpc"}, {"frameCount", frames.size()}, {"decoded", frames}});
        if (detected == "raw") { detected = "grpc"; decoded = std::move(frames); }
      } else if (n >= 8 && is_clean_utf8_text(raw)) {
        // Auto-detect grpc-web-text (base64-encoded gRPC-Web frames)
        std::string stripped;
        stripped.reserve(n);
        bool ok_b64 = true;
        for (unsigned char c : raw) {
          if (std::isspace(c)) continue;
          if (!std::isalnum(c) && c != '+' && c != '/' && c != '=') { ok_b64 = false; break; }
          stripped.push_back(static_cast<char>(c));
        }
        if (ok_b64 && stripped.size() >= 8 && stripped.size() % 4 == 0) {
          std::string b64bin = unbase64(stripped);
          Json wt_frames;
          if (!b64bin.empty() && decode_grpc_frames(reinterpret_cast<const uint8_t*>(b64bin.data()), b64bin.size(), wt_frames)) {
            candidates.push_back({{"format", "grpc-web-text"}, {"frameCount", wt_frames.size()}, {"decoded", wt_frames}});
            if (detected == "raw") { detected = "grpc-web-text"; decoded = std::move(wt_frames); }
          }
        }
      }
    } else if (name == "protobuf") {
      Json fields;
      bool trunc = false;
      if (decode_protobuf_msg(bytes, n, fields, 0, &trunc)) {
        Json cand{{"format", "protobuf"}, {"fieldCount", fields.size()}, {"decoded", fields}};
        if (trunc) cand["truncated"] = true;
        candidates.push_back(std::move(cand));
        if (detected == "raw") { detected = "protobuf"; decoded = std::move(fields); }
      }
    } else if (name == "msgpack") {
      size_t pos = 0; Json val;
      if (decode_msgpack_value(bytes, n, pos, val) && pos == n && (fmt == "msgpack" || val.is_object() || val.is_array())) {
        candidates.push_back({{"format", "msgpack"}, {"decoded", val}});
        if (detected == "raw") { detected = "msgpack"; decoded = std::move(val); }
      }
    } else if (name == "json") {
      auto t = trim(raw);
      if (!t.empty() && (t.front() == '{' || t.front() == '[')) {
        try {
          Json parsed = parse(t);
          Json embedded_jwts = Json::array();
          std::function<void(const Json&, const std::string&, int)> scan_jwts = [&](const Json& v, const std::string& path_acc, int depth) {
            if (depth > 6 || embedded_jwts.size() >= 16) return;
            if (v.is_string()) {
              Json jwt;
              const auto& sv = v.get_ref<const std::string&>();
              if (sv.size() >= 16 && sv.find('.') != std::string::npos && try_jwt(sv, jwt)) {
                embedded_jwts.push_back({{"path", path_acc}, {"jwt", std::move(jwt)}});
              }
            } else if (v.is_object()) {
              for (auto it = v.begin(); it != v.end() && embedded_jwts.size() < 16; ++it) {
                scan_jwts(it.value(), path_acc.empty() ? it.key() : (path_acc + "." + it.key()), depth + 1);
              }
            } else if (v.is_array()) {
              for (size_t idx = 0; idx < v.size() && idx < 64 && embedded_jwts.size() < 16; ++idx) {
                scan_jwts(v[idx], path_acc + "[" + std::to_string(idx) + "]", depth + 1);
              }
            }
          };
          scan_jwts(parsed, "", 0);
          Json cand{{"format", "json"}, {"decoded", parsed}};
          if (!embedded_jwts.empty()) cand["embeddedJwts"] = embedded_jwts;
          candidates.push_back(std::move(cand));
          if (detected == "raw") {
            detected = "json";
            if (!embedded_jwts.empty()) {
              decoded = {{"json", std::move(parsed)}, {"embeddedJwts", std::move(embedded_jwts)}};
            } else {
              decoded = std::move(parsed);
            }
          }
        } catch (...) {}
      }
    } else if (name == "cbor") {
      size_t pos = 0; Json val;
      if (decode_cbor_value(bytes, n, pos, val) && pos == n && (fmt == "cbor" || val.is_object() || val.is_array())) {
        candidates.push_back({{"format", "cbor"}, {"decoded", val}});
        if (detected == "raw") { detected = "cbor"; decoded = std::move(val); }
      }
    }
  };

  if (fmt == "auto") {
    try_fmt("jwt");
    try_fmt("compressed");
    try_fmt("grpc");
    try_fmt("json");
    try_fmt("msgpack");
    try_fmt("cbor");
    try_fmt("protobuf");
  } else {
    try_fmt(fmt);
  }

  Json out{
      {"protocol", "v8trace/binary-decode/1"},
      {"source", source_label},
      {"requestedFormat", fmt},
      {"detectedFormat", detected},
      {"decodedSuccessfully", detected != "raw"},
      {"byteLength", n},
      {"sha256", sha256(raw)},
      {"hexPreview", hex_encode(std::string_view(raw).substr(0, std::min<size_t>(n, 512)))},
      {"decoded", decoded},
      {"candidates", candidates},
  };
  std::string written_path;
  write_optional_output(options, dump(out, 2) + "\n", written_path);
  if (!written_path.empty()) out["outputPath"] = written_path;
  return out;
}

Json verify_purecalc(const fs::path& capture_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto root = fs::canonical(capture_dir);
  require_arsenal(fs::is_regular_file(root / "summary.json"), "Capture directory must contain finalized summary.json");

  const std::string script_file_raw = str(options, "scriptFile");
  const std::string inline_code = str(options, "code");
  require_arsenal(!script_file_raw.empty() || !inline_code.empty(), "verify_purecalc requires scriptFile or inline code");
  fs::path script_path;
  std::string lang = lower(str(options, "language"));
  if (!script_file_raw.empty()) {
    script_path = fs::canonical(path(script_file_raw));
    require_arsenal(fs::is_regular_file(script_path), "scriptFile does not exist: " + script_file_raw);
    if (lang.empty()) {
      auto ext = lower(utf8(script_path.extension()));
      lang = (ext == ".js" || ext == ".mjs" || ext == ".cjs") ? "js" : "python";
    }
  } else {
    if (lang.empty()) lang = "python";
  }
  std::string engine = lower(str(options, "engine", "auto"));
  if (engine == "auto") engine = (lang == "js") ? "node" : "python";
  require_arsenal(engine == "python" || engine == "node" || engine == "d8", "engine must be auto, python, node, or d8");
  const std::string func_name = str(options, "functionName");
  const uint64_t timeout_ms = std::clamp<uint64_t>(field(options, "timeoutMs", 15000ULL).get<uint64_t>(), 1000ULL, 60000ULL);

  // Extract observed env profile for env-dependent purecalc scripts
  Json env_profile = Json::object();
  try {
    auto eb = export_env_bundle(root, {{"limit", 5000}}, stop);
    if (eb.contains("bundle") && eb["bundle"].is_object() && eb["bundle"].contains("profile")) {
      env_profile = eb["bundle"]["profile"];
    }
  } catch (...) {}

  // Build sample list either from explicit options["samples"] or auto-extracted from capture HTTP events
  Json samples = Json::array();
  std::string sample_source = "explicit";
  if (options.contains("samples") && options["samples"].is_array() && !options["samples"].empty()) {
    samples = options["samples"];
  } else {
    sample_source = "capture-http";
    const std::string target_url = str(options, "url");
    const std::string sink_header = lower(str(options, "sinkHeader"));
    const std::string sink_query = str(options, "sinkQueryParam");
    const std::string sink_body_field = str(options, "sinkBodyField");
    const std::string sink_cookie = str(options, "sinkCookie");
    const uint64_t max_samples = std::clamp<uint64_t>(field(options, "maxSamples", 20ULL).get<uint64_t>(), 1ULL, 200ULL);
    auto url_decode = [](std::string_view s) -> std::string {
      std::string out;
      out.reserve(s.size());
      auto hex_val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
      };
      for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+') {
          out.push_back(' ');
        } else if (s[i] == '%' && i + 2 < s.size()) {
          int h1 = hex_val(s[i + 1]), h2 = hex_val(s[i + 2]);
          if (h1 >= 0 && h2 >= 0) {
            out.push_back(static_cast<char>((h1 << 4) | h2));
            i += 2;
            continue;
          }
          out.push_back(s[i]);
        } else {
          out.push_back(s[i]);
        }
      }
      return out;
    };
    auto extract_query_param = [&](const std::string& url, const std::string& key) -> std::string {
      auto q = url.find('?');
      if (q == std::string::npos) return {};
      auto hash = url.find('#', q + 1);
      auto qs = url.substr(q + 1, hash == std::string::npos ? std::string::npos : hash - q - 1);
      for (const auto& kv : split(qs, '&')) {
        auto eq = kv.find('=');
        if (eq != std::string::npos && url_decode(kv.substr(0, eq)) == key) return url_decode(kv.substr(eq + 1));
      }
      return {};
    };
    auto extract_cookie = [](const Json& headers, const std::string& key) -> std::string {
      if (!headers.is_object() || key.empty()) return {};
      for (auto it = headers.begin(); it != headers.end(); ++it) {
        if (lower(it.key()) != "cookie") continue;
        for (const auto& part : split(text(it.value()), ';')) {
          auto eq = part.find('=');
          if (eq == std::string::npos) continue;
          if (trim(part.substr(0, eq)) == key) return trim(part.substr(eq + 1));
        }
      }
      return {};
    };
    auto extract_json_path = [](const Json& obj, const std::string& path_str) -> std::string {
      if (obj.is_null() || path_str.empty()) return {};
      if (obj.is_object() && obj.contains(path_str)) return text(obj.at(path_str));
      const Json* cur = &obj;
      for (const auto& seg : split(path_str, '.')) {
        if (cur->is_object() && cur->contains(seg)) {
          cur = &cur->at(seg);
        } else if (cur->is_array()) {
          try {
            const size_t idx = static_cast<size_t>(std::stoull(seg));
            if (idx < cur->size()) cur = &cur->at(idx);
            else return {};
          } catch (...) { return {}; }
        } else {
          return {};
        }
      }
      return cur->is_null() ? std::string{} : text(*cur);
    };
    auto extract_form_field = [&](const std::string& body, const std::string& key) -> std::string {
      for (const auto& kv : split(body, '&')) {
        auto eq = kv.find('=');
        if (eq != std::string::npos && url_decode(kv.substr(0, eq)) == key) return url_decode(kv.substr(eq + 1));
      }
      return {};
    };
    const auto layer_mode = lower(str(options, "layer", "auto"));
    require_arsenal(layer_mode == "auto" || layer_mode == "network" || layer_mode == "document" || layer_mode == "all",
                    "verify_purecalc layer must be auto, network, document, or all");
    Json sticky_prev_responses = Json::array();
    Json recent_prev_responses = Json::array();
    uint64_t seq_cursor = 0;
    auto build_merged_prev = [&]() {
      Json merged = Json::array();
      std::vector<std::pair<uint64_t, const Json*>> combined;
      std::unordered_set<uint64_t> seen_ids;
      for (const auto& sp : sticky_prev_responses) {
        const uint64_t sid = field(sp, "_seq", 0ULL).get<uint64_t>();
        if (seen_ids.insert(sid).second) combined.emplace_back(sid, &sp);
      }
      for (const auto& rp : recent_prev_responses) {
        const uint64_t sid = field(rp, "_seq", 0ULL).get<uint64_t>();
        if (seen_ids.insert(sid).second) combined.emplace_back(sid, &rp);
      }
      std::sort(combined.begin(), combined.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
      for (const auto& [sid, item] : combined) {
        (void)sid;
        Json clean = *item;
        clean.erase("_seq");
        merged.push_back(std::move(clean));
      }
      return merged;
    };
    auto scan_samples = [&](const fs::path& file) {
      std::vector<Json> file_rows;
      stream_jsonl_file(file, stop, [&](Json row) {
        file_rows.push_back(std::move(row));
        return true;
      });
      auto filtered_rows = select_http_layer_rows(file_rows, layer_mode, true);
      for (const auto& row : filtered_rows) {
        if (samples.size() >= max_samples) break;
        const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
        const auto req = field(p, "request", Json::object());
        const auto res = field(p, "response", Json::object());
        const auto url = str(req, "url");
        if (url.empty()) continue;
        const auto headers = field(req, "headers", Json::object());
        std::string resp_bytes = read_blob_or_string_safe(root, field(p, "body"), 262144);
        if (resp_bytes.empty()) resp_bytes = read_blob_or_string_safe(root, field(p, "responseBody"), 262144);
        auto record_prev_response = [&]() {
          Json pr{
              {"_seq", ++seq_cursor},
              {"url", url},
              {"status", field(res, "status", 0)},
              {"headers", field(res, "headers", Json::object())},
          };
          if (!resp_bytes.empty()) {
            pr["bodyText"] = sanitize_utf8(resp_bytes.substr(0, std::min<size_t>(resp_bytes.size(), 65536)));
            if (resp_bytes.front() == '{' || resp_bytes.front() == '[') {
              try { pr["bodyJson"] = parse(resp_bytes); } catch (...) {}
            }
          }
          if (is_sticky_prev_response(req, res, resp_bytes)) {
            if (sticky_prev_responses.size() >= 16) sticky_prev_responses.erase(sticky_prev_responses.begin());
            sticky_prev_responses.push_back(pr);
          }
          if (recent_prev_responses.size() >= 8) recent_prev_responses.erase(recent_prev_responses.begin());
          recent_prev_responses.push_back(std::move(pr));
        };
        if (!target_url.empty() && !match_pattern_or_substr(url, target_url)) {
          record_prev_response();
          continue;
        }
        std::string post_bytes;
        const auto pb = p.contains("postBody") ? p.at("postBody") : field(req, "postData", Json::object());
        if (pb.is_object() || pb.is_string()) post_bytes = read_blob_or_string(root, pb);
        Json body_json = nullptr;
        if (!post_bytes.empty() && (post_bytes.front() == '{' || post_bytes.front() == '[')) {
          try { body_json = parse(post_bytes); } catch (...) {}
        }
        std::string req_ct;
        if (headers.is_object()) {
          for (auto it = headers.begin(); it != headers.end(); ++it) {
            if (lower(it.key()) == "content-type") { req_ct = lower(text(it.value())); break; }
          }
        }
        std::string expected;
        if (!sink_header.empty() && headers.is_object()) {
          for (auto it = headers.begin(); it != headers.end(); ++it) {
            if (lower(it.key()) == sink_header) { expected = text(it.value()); break; }
          }
        } else if (!sink_cookie.empty()) {
          expected = extract_cookie(headers, sink_cookie);
        } else if (!sink_query.empty()) {
          expected = extract_query_param(url, sink_query);
        } else if (!sink_body_field.empty()) {
          if (!body_json.is_null()) expected = extract_json_path(body_json, sink_body_field);
          if (expected.empty() && !post_bytes.empty() &&
              (req_ct.find("application/x-www-form-urlencoded") != std::string::npos || post_bytes.find('=') != std::string::npos)) {
            expected = extract_form_field(post_bytes, sink_body_field);
          }
        }
        if (expected.empty()) {
          record_prev_response();
          continue;
        }
        Json inp{
            {"url", url},
            {"method", str(req, "method", "GET")},
            {"headers", headers},
            {"bodyText", post_bytes},
        };
        if (!body_json.is_null()) inp["bodyJson"] = body_json;
        auto merged_prev = build_merged_prev();
        if (!merged_prev.empty()) inp["prevResponses"] = std::move(merged_prev);
        samples.push_back({{"label", str(p, "requestId", "req#" + std::to_string(samples.size()))}, {"input", std::move(inp)}, {"expected", expected}});
        record_prev_response();
      }
      return true;
    };
    sample_source = "catalog-resources";
    scan_samples(root / "catalog/resources.jsonl");
    if (samples.empty()) {
      sample_source = "events-http";
      scan_samples(root / "events/http.jsonl");
    }
  }
  require_arsenal(!samples.empty(), "verify_purecalc found 0 samples; pass explicit samples or specify url + sinkHeader/sinkQueryParam/sinkBodyField/sinkCookie");

  const auto work_dir = fs::temp_directory_path() / ("v8trace-verify-purecalc-" + uuid());
  fs::create_directories(work_dir);
  struct Cleanup { fs::path dir; ~Cleanup() { std::error_code ec; fs::remove_all(dir, ec); } } cleanup{work_dir};

  if (script_path.empty()) {
    script_path = work_dir / (lang == "js" ? "target.js" : "target.py");
    write_file(script_path, inline_code, true);
  }
  const auto payload_file = work_dir / "samples.json";
  const auto out_file = work_dir / "results.json";
  const auto stdout_log = work_dir / "stdout.log";
  const auto stderr_log = work_dir / "stderr.log";
  write_file(payload_file, dump(Json{{"samples", samples}, {"envProfile", env_profile}, {"functionName", func_name}, {"scriptPath", utf8(script_path)}, {"outputPath", utf8(out_file)}}), true);

  std::string exe_name;
  std::vector<std::string> proc_args;
  if (engine == "python") {
    const auto runner = work_dir / "runner.py";
    write_file(runner,
        "import importlib.util, json, pathlib, sys\n"
        "cfg = json.loads(pathlib.Path(sys.argv[1]).read_text('utf-8'))\n"
        "spec = importlib.util.spec_from_file_location('v8trace_target', cfg['scriptPath'])\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "candidates = [cfg['functionName']] if cfg.get('functionName') else ['reconstruct_signature','solve','sign','generate','calc','get_sign','compute','main']\n"
        "fn = None\n"
        "for name in candidates:\n"
        "    if name and callable(getattr(mod, name, None)):\n"
        "        fn = getattr(mod, name); break\n"
        "if fn is None: raise RuntimeError('No callable entry function found in purecalc script')\n"
        "import inspect\n"
        "sig = inspect.signature(fn)\n"
        "nparams = len(sig.parameters)\n"
        "out = []\n"
        "for idx, s in enumerate(cfg['samples']):\n"
        "    try:\n"
        "        val = fn(s.get('input'), cfg.get('envProfile')) if nparams >= 2 else fn(s.get('input'))\n"
        "        out.append({'index': idx, 'actual': val if isinstance(val, str) else json.dumps(val, ensure_ascii=False, separators=(',',':'))})\n"
        "    except Exception as e:\n"
        "        out.append({'index': idx, 'actual': None, 'error': str(e)})\n"
        "pathlib.Path(cfg['outputPath']).write_text(json.dumps(out, ensure_ascii=False), encoding='utf-8')\n",
        true);
    exe_name = str(options, "enginePath", "python");
    proc_args = {"-B", utf8(runner), utf8(payload_file)};
  } else if (engine == "node") {
    const auto runner = work_dir / "runner.cjs";
    write_file(runner,
        "const fs = require('fs');\n"
        "const cfg = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));\n"
        "const mod = require(cfg.scriptPath);\n"
        "const candidates = cfg.functionName ? [cfg.functionName] : ['reconstruct_signature','solve','sign','generate','calc','get_sign','compute','main','default'];\n"
        "let fn = typeof mod === 'function' ? mod : null;\n"
        "if (!fn && mod && typeof mod === 'object') { for (const k of candidates) { if (typeof mod[k] === 'function') { fn = mod[k]; break; } } }\n"
        "if (!fn) throw new Error('No callable entry function exported by JS purecalc script');\n"
        "(async () => {\n"
        "  const out = [];\n"
        "  for (let i = 0; i < cfg.samples.length; i++) {\n"
        "    try {\n"
        "      const val = await fn(cfg.samples[i].input, cfg.envProfile);\n"
        "      out.push({ index: i, actual: typeof val === 'string' ? val : JSON.stringify(val) });\n"
        "    } catch (e) {\n"
        "      out.push({ index: i, actual: null, error: String(e && e.message ? e.message : e) });\n"
        "    }\n"
        "  }\n"
        "  fs.writeFileSync(cfg.outputPath, JSON.stringify(out), 'utf8');\n"
        "})().catch(e => { console.error(String(e)); process.exit(1); });\n",
        true);
    exe_name = str(options, "enginePath", "node");
    proc_args = {utf8(runner), utf8(payload_file)};
  } else {
    const auto runner = work_dir / "runner.d8.js";
    write_file(runner,
        "const cfg = JSON.parse(read(arguments[0]));\n"
        "load(cfg.scriptPath);\n"
        "const candidates = cfg.functionName ? [cfg.functionName] : ['reconstruct_signature','solve','sign','generate','calc','get_sign','compute','main'];\n"
        "let fn = null;\n"
        "for (const k of candidates) { if (typeof globalThis[k] === 'function') { fn = globalThis[k]; break; } }\n"
        "if (!fn) throw new Error('No global callable function found for d8');\n"
        "const out = [];\n"
        "for (let i = 0; i < cfg.samples.length; i++) {\n"
        "  try {\n"
        "    const val = fn(cfg.samples[i].input, cfg.envProfile);\n"
        "    out.push({ index: i, actual: typeof val === 'string' ? val : JSON.stringify(val) });\n"
        "  } catch (e) {\n"
        "    out.push({ index: i, actual: null, error: String(e) });\n"
        "  }\n"
        "}\n"
        "print('V8TRACE_PURECALC_OUT:' + JSON.stringify(out));\n",
        true);
    exe_name = str(options, "enginePath", "d8");
    proc_args = {utf8(runner), "--", utf8(payload_file)};
  }

  // Resolve engine executable on PATH if not absolute
  fs::path exe_path = path(exe_name);
  if (!exe_path.is_absolute()) {
#ifdef _WIN32
    char* env_buf = nullptr;
    size_t env_len = 0;
    if (_dupenv_s(&env_buf, &env_len, "PATH") == 0 && env_buf) {
      std::string env_path(env_buf);
      std::free(env_buf);
      for (const auto& dir_str : split(env_path, ';')) {
        if (dir_str.empty()) continue;
        for (const char* suf : {"", ".exe", ".cmd"}) {
          auto cand = path(dir_str) / path(exe_name + suf);
          std::error_code ec;
          if (fs::is_regular_file(cand, ec)) { exe_path = cand; break; }
        }
        if (exe_path.is_absolute()) break;
      }
    }
#endif
  }

  Process proc;
  proc.start(exe_path, proc_args, work_dir, stdout_log, stderr_log);
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  std::optional<Json> exit_info;
  while (std::chrono::steady_clock::now() < deadline) {
    check_arsenal_cancel(stop);
    exit_info = proc.poll();
    if (exit_info) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
  }
  if (!exit_info) {
    proc.kill();
    throw std::runtime_error("verify_purecalc timed out after " + std::to_string(timeout_ms) + " ms");
  }
  const std::string err_text = fs::is_regular_file(stderr_log) ? read_file(stderr_log, 65536) : "";
  const std::string out_text = fs::is_regular_file(stdout_log) ? read_file(stdout_log, 262144) : "";
  const int exit_code = exit_info->contains("code") && (*exit_info)["code"].is_number_integer() ? (*exit_info)["code"].get<int>() : -1;
  Json raw_results = Json::array();
  if (fs::is_regular_file(out_file)) {
    raw_results = parse(read_file(out_file, 4194304));
  } else if (auto pos = out_text.find("V8TRACE_PURECALC_OUT:"); pos != std::string::npos) {
    raw_results = parse(out_text.substr(pos + 21));
  }
  if (exit_code != 0 && raw_results.empty()) {
    throw std::runtime_error("verify_purecalc engine exited with code " + std::to_string(exit_code) + ": " + sanitize_utf8(err_text.empty() ? out_text : err_text));
  }

  uint64_t matched = 0, mismatched = 0;
  Json per_sample = Json::array();
  Json first_div = nullptr;
  for (size_t i = 0; i < samples.size(); ++i) {
    const std::string expected = text(field(samples[i], "expected", ""));
    const std::string label = str(samples[i], "label", "sample#" + std::to_string(i));
    std::string actual;
    std::string sample_err;
    bool has_actual = false;
    if (i < raw_results.size() && raw_results[i].is_object()) {
      if (raw_results[i].contains("actual") && !raw_results[i]["actual"].is_null()) {
        actual = text(raw_results[i]["actual"]);
        has_actual = true;
      }
      sample_err = str(raw_results[i], "error");
    }
    const bool ok = has_actual && sample_err.empty() && actual == expected;
    if (ok) ++matched;
    else ++mismatched;
    int64_t diff_off = -1;
    if (!ok && has_actual) {
      size_t k = 0;
      const size_t min_len = std::min(expected.size(), actual.size());
      while (k < min_len && expected[k] == actual[k]) ++k;
      diff_off = static_cast<int64_t>(k);
    }
    Json row{
        {"index", i},
        {"label", label},
        {"matched", ok},
        {"expectedLength", expected.size()},
        {"actualLength", actual.size()},
        {"expectedPreview", expected.substr(0, 128)},
        {"actualPreview", actual.substr(0, 128)},
    };
    if (diff_off >= 0) row["firstDiffOffset"] = diff_off;
    if (!sample_err.empty()) row["error"] = sample_err;
    if (!ok && first_div.is_null()) first_div = row;
    per_sample.push_back(std::move(row));
  }

  Json out{
      {"protocol", "v8trace/verify-purecalc/1"},
      {"captureDir", utf8(root)},
      {"engine", engine},
      {"sampleSource", sample_source},
      {"totalSamples", samples.size()},
      {"matchedSamples", matched},
      {"mismatchedSamples", mismatched},
      {"matchRate", samples.empty() ? 0.0 : double(matched) / double(samples.size())},
      {"verified", !samples.empty() && matched == samples.size()},
      {"firstDivergence", first_div},
      {"results", std::move(per_sample)},
  };
  if (!err_text.empty()) out["stderrPreview"] = sanitize_utf8(err_text.substr(0, 1024));
  std::string written_path;
  write_optional_output(options, dump(out, 2) + "\n", written_path);
  if (!written_path.empty()) out["outputPath"] = written_path;
  return out;
}

Json diff_external_har(const fs::path& capture_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto root = fs::canonical(capture_dir);
  require_arsenal(fs::is_regular_file(root / "summary.json"), "Capture directory must contain finalized summary.json");
  const auto url_filter = !str(options, "url").empty() ? str(options, "url") : str(options, "urlPattern");
  const auto layer_mode = lower(str(options, "layer", "auto"));

  Json har_doc;
  std::string har_source = "inline";
  if (options.contains("har") && options["har"].is_object()) {
    har_doc = options["har"];
  } else {
    const auto har_raw = str(options, "harPath");
    require_arsenal(!har_raw.empty(), "diff_external_har requires harPath or inline har object");
    const auto hp = fs::canonical(path(har_raw));
    require_arsenal(fs::is_regular_file(hp), "HAR file does not exist: " + har_raw);
    har_doc = load_json(hp, 67108864ULL);
    har_source = utf8(hp);
  }
  require_arsenal(har_doc.is_object() && har_doc.contains("log") && har_doc["log"].is_object() &&
                  field(har_doc["log"], "entries").is_array(), "External HAR must be valid HAR 1.2 JSON (log.entries array)");

  struct EntrySummary {
    std::string endpoint, method, url, post_sha, post_preview;
    int64_t status = -1;
    uint64_t post_bytes = 0;
    std::map<std::string, std::string> headers;
    std::set<std::string> cookies;
  };
  auto parse_cookie_names = [](const std::string& raw, std::set<std::string>& out) {
    for (const auto& part : split(raw, ';')) {
      auto eq = part.find('=');
      if (eq == std::string::npos) continue;
      auto cname = trim(part.substr(0, eq));
      if (!cname.empty()) out.insert(cname);
    }
  };

  std::vector<Json> raw_cap_rows;
  auto collect_cap = [&](const fs::path& file) {
    return stream_jsonl_file(file, stop, [&](Json row) {
      raw_cap_rows.push_back(std::move(row));
      return true;
    });
  };
  collect_cap(root / "catalog/resources.jsonl");
  if (raw_cap_rows.empty()) collect_cap(root / "events/http.jsonl");
  auto cap_rows = select_http_layer_rows(raw_cap_rows, layer_mode, true);

  std::map<std::string, EntrySummary> cap_by_ep;
  for (const auto& row : cap_rows) {
    check_arsenal_cancel(stop);
    const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
    const auto req = field(p, "request", Json::object());
    const auto res = field(p, "response", Json::object());
    const auto url = str(req, "url");
    if (url.empty() || (!url_filter.empty() && !match_pattern_or_substr(url, url_filter))) continue;
    EntrySummary es;
    es.method = str(req, "method", "GET");
    es.url = url;
    es.endpoint = es.method + " " + url_path_only(url);
    if (field(res, "status").is_number_integer()) es.status = res.at("status").get<int64_t>();
    if (field(req, "headerPairs").is_array() && !req.at("headerPairs").empty()) {
      for (const auto& pair : req.at("headerPairs")) {
        auto lk = lower(str(pair, "name"));
        if (!lk.empty()) {
          auto val = str(pair, "value");
          es.headers[lk] = val;
          if (lk == "cookie") parse_cookie_names(val, es.cookies);
        }
      }
    } else if (field(req, "headers").is_object()) {
      for (auto it = req.at("headers").begin(); it != req.at("headers").end(); ++it) {
        auto lk = lower(it.key());
        auto val = text(it.value());
        es.headers[lk] = val;
        if (lk == "cookie") parse_cookie_names(val, es.cookies);
      }
    }
    const auto post_bytes = read_blob_or_string_safe(root, field(p, "postBody"), 4194304ULL);
    if (!post_bytes.empty()) {
      es.post_bytes = post_bytes.size();
      es.post_sha = sha256(post_bytes);
      es.post_preview = sanitize_utf8(post_bytes.substr(0, std::min<size_t>(post_bytes.size(), 512)));
    }
    auto it = cap_by_ep.find(es.endpoint);
    if (it == cap_by_ep.end() || (it->second.status <= 0 && es.status > 0)) {
      cap_by_ep[es.endpoint] = std::move(es);
    }
  }

  std::map<std::string, EntrySummary> har_by_ep;
  for (const auto& ent : har_doc["log"]["entries"]) {
    check_arsenal_cancel(stop);
    const auto req = field(ent, "request", Json::object());
    const auto res = field(ent, "response", Json::object());
    const auto url = str(req, "url");
    if (url.empty() || (!url_filter.empty() && !match_pattern_or_substr(url, url_filter))) continue;
    EntrySummary es;
    es.method = str(req, "method", "GET");
    es.url = url;
    es.endpoint = es.method + " " + url_path_only(url);
    if (field(res, "status").is_number_integer()) es.status = res.at("status").get<int64_t>();
    for (const auto& h : field(req, "headers", Json::array())) {
      auto lk = lower(str(h, "name"));
      if (!lk.empty()) {
        auto val = str(h, "value");
        es.headers[lk] = val;
        if (lk == "cookie") parse_cookie_names(val, es.cookies);
      }
    }
    for (const auto& c : field(req, "cookies", Json::array())) {
      auto cn = str(c, "name");
      if (!cn.empty()) es.cookies.insert(cn);
    }
    const auto pd = field(req, "postData", Json::object());
    auto pt = str(pd, "text");
    if (!pt.empty()) {
      if (str(pd, "encoding") == "base64") {
        try { pt = unbase64(pt); } catch (...) {}
      }
      es.post_bytes = pt.size();
      es.post_sha = sha256(pt);
      es.post_preview = sanitize_utf8(pt.substr(0, std::min<size_t>(pt.size(), 512)));
    }
    auto it = har_by_ep.find(es.endpoint);
    if (it == har_by_ep.end() || (it->second.status <= 0 && es.status > 0)) {
      har_by_ep[es.endpoint] = std::move(es);
    }
  }

  Json diffs = Json::array(), capture_only = Json::array(), har_only = Json::array();
  uint64_t matched_endpoints = 0, status_mismatches = 0;
  for (const auto& [ep, cv] : cap_by_ep) {
    auto hit = har_by_ep.find(ep);
    if (hit == har_by_ep.end()) {
      capture_only.push_back({{"endpoint", ep}, {"status", cv.status}, {"url", cv.url}});
      continue;
    }
    ++matched_endpoints;
    const auto& hv = hit->second;
    if (cv.status != hv.status) ++status_mismatches;
    Json missing_in_cap = Json::array(), missing_in_har = Json::array(), changed_hdrs = Json::array();
    std::set<std::string> all_hkeys;
    for (const auto& [k, v] : cv.headers) all_hkeys.insert(k);
    for (const auto& [k, v] : hv.headers) all_hkeys.insert(k);
    for (const auto& hk : all_hkeys) {
      if (hk.starts_with(':') || hk == "content-length" || hk == "cookie") continue;
      auto ic = cv.headers.find(hk), ih = hv.headers.find(hk);
      if (ic == cv.headers.end()) missing_in_cap.push_back({{"header", hk}, {"harValue", ih->second}});
      else if (ih == hv.headers.end()) missing_in_har.push_back({{"header", hk}, {"captureValue", ic->second}});
      else if (ic->second != ih->second) changed_hdrs.push_back({{"header", hk}, {"captureValue", ic->second}, {"harValue", ih->second}});
    }
    Json missing_cookies = Json::array(), extra_cookies = Json::array();
    for (const auto& cn : hv.cookies) if (!cv.cookies.contains(cn)) missing_cookies.push_back(cn);
    for (const auto& cn : cv.cookies) if (!hv.cookies.contains(cn)) extra_cookies.push_back(cn);

    if (cv.status != hv.status || cv.post_sha != hv.post_sha || !missing_in_cap.empty() || !missing_in_har.empty() ||
        !changed_hdrs.empty() || !missing_cookies.empty() || !extra_cookies.empty()) {
      diffs.push_back({
          {"endpoint", ep},
          {"captureUrl", cv.url},
          {"harUrl", hv.url},
          {"captureStatus", cv.status},
          {"harStatus", hv.status},
          {"statusMismatch", cv.status != hv.status},
          {"postBodyChanged", cv.post_sha != hv.post_sha},
          {"capturePostBytes", cv.post_bytes},
          {"harPostBytes", hv.post_bytes},
          {"missingInCaptureHeaders", missing_in_cap},
          {"missingInHarHeaders", missing_in_har},
          {"changedHeaders", changed_hdrs},
          {"missingInCaptureCookies", missing_cookies},
          {"extraInCaptureCookies", extra_cookies},
      });
    }
  }
  for (const auto& [ep, hv] : har_by_ep) {
    if (!cap_by_ep.contains(ep)) har_only.push_back({{"endpoint", ep}, {"status", hv.status}, {"url", hv.url}});
  }

  Json out{
      {"protocol", "v8trace/external-diff/1"},
      {"sourceModified", false},
      {"capture", utf8(root)},
      {"harSource", har_source},
      {"urlFilter", url_filter},
      {"captureEndpoints", cap_by_ep.size()},
      {"harEndpoints", har_by_ep.size()},
      {"matchedEndpoints", matched_endpoints},
      {"statusMismatchCount", status_mismatches},
      {"diffCount", diffs.size()},
      {"endpointDiffs", std::move(diffs)},
      {"captureOnlyEndpoints", std::move(capture_only)},
      {"harOnlyEndpoints", std::move(har_only)},
  };
  std::string written_path;
  write_optional_output(options, dump(out, 2) + "\n", written_path);
  if (!written_path.empty()) out["outputPath"] = written_path;
  return out;
}

}  // namespace v8trace
