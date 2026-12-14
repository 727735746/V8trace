#ifndef SERVICES_NETWORK_V8TRACE_HTTP_H_
#define SERVICES_NETWORK_V8TRACE_HTTP_H_

#include <algorithm>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/base64.h"
#include "base/command_line.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/json/json_reader.h"
#include "base/memory/scoped_refptr.h"
#include "base/strings/string_util.h"
#include "base/time/time.h"
#include "base/trace_event/v8trace-browser-record.h"
#include "mojo/public/cpp/system/data_pipe.h"
#include "net/base/elements_upload_data_stream.h"
#include "net/base/upload_bytes_element_reader.h"
#include "net/http/http_raw_request_headers.h"
#include "net/http/http_request_headers.h"
#include "net/http/http_response_headers.h"
#include "net/url_request/url_request.h"
#include "net/url_request/v8trace-redirect-body.h"
#include "services/network/public/cpp/parsed_headers.h"
#include "services/network/public/cpp/resource_request_body.h"
#include "services/network/public/mojom/url_response_head.mojom.h"

namespace network::v8trace_http {

struct NetworkOverrideRule {
  std::string url_pattern;
  std::string method;
  bool strip_csp = false;
  bool mock_response = false;
  bool auto_cors = true;
  int delay_ms = 0;
  std::vector<std::string> remove_response_headers;
  std::vector<std::pair<std::string, std::string>> set_response_headers;
  std::vector<std::string> remove_request_headers;
  std::vector<std::pair<std::string, std::string>> set_request_headers;
  int override_status_code = 0;
  std::string override_content_type;
  bool has_replacement_body = false;
  std::string replacement_body;
  bool has_replacement_request_body = false;
  std::string replacement_request_body;
};

struct State { std::string id, upload; uint64_t bytes = 0, wire_headers = 0; bool finished = false; };
inline auto& States() {
  static thread_local std::unordered_map<const void*, State> states;
  return states;
}
inline bool Enabled() { return v8trace_browser::Enabled("disabled-by-default-v8.http"); }
inline const char* StatusReason(int status) {
  switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 202: return "Accepted";
    case 204: return "No Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 304: return "Not Modified";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    default: return "OK";
  }
}
inline void AppendHeaderField(base::DictValue& fields, std::string_view name, std::string_view value) {
  if (const auto* existing = fields.FindString(name)) {
    std::string combined = *existing;
    combined.push_back('\n');
    combined.append(value.data(), value.size());
    fields.Set(name, std::move(combined));
  } else {
    fields.Set(name, value);
  }
}
inline base::DictValue Headers(const net::HttpRequestHeaders& headers) {
  base::DictValue result;
  for (net::HttpRequestHeaders::Iterator it(headers); it.GetNext();) AppendHeaderField(result, it.name(), it.value());
  return result;
}
inline State& Begin(net::URLRequest* request) {
  auto& state = States()[request];
  if (!Enabled() || !request->url().SchemeIsHTTPOrHTTPS() || !state.id.empty()) return state;
  static thread_local uint64_t requests = 0;
  state.id = "network:" + v8trace_browser::Address(request) + ":" + base::NumberToString(++requests);
  net::v8trace_redirect::BindParent(request, state.id);
  base::DictValue record;
  record.Set("kind", "request"); record.Set("requestId", state.id); record.Set("layer", "network");
  record.Set("url", request->url().spec()); record.Set("method", request->method());
  record.Set("headers", Headers(request->extra_request_headers()));
  record.Set("uploadStreamId", state.upload); record.Set("requestBodyPresent", !state.upload.empty());
  base::DictValue net_log_source;
  net_log_source.Set("id", base::NumberToString(request->net_log().source().id));
  net_log_source.Set("type", static_cast<int>(request->net_log().source().type));
  record.Set("netLogSource", std::move(net_log_source));
  v8trace_browser::Http(std::move(record));
  return state;
}

struct NetworkOverrideConfig {
  bool loaded = false;
  std::vector<NetworkOverrideRule> rules;
};

inline bool NetGlobMatch(std::string_view text, std::string_view pattern) {
  size_t ti = 0, pi = 0, star_pi = std::string_view::npos, star_ti = 0;
  while (ti < text.size()) {
    if (pi < pattern.size() && pattern[pi] == '*') {
      star_pi = pi++;
      star_ti = ti;
    } else if (pi < pattern.size() &&
               (pattern[pi] == '?' || pattern[pi] == text[ti])) {
      ++ti;
      ++pi;
    } else if (star_pi != std::string_view::npos) {
      pi = star_pi + 1;
      ti = ++star_ti;
    } else {
      return false;
    }
  }
  while (pi < pattern.size() && pattern[pi] == '*') ++pi;
  return pi == pattern.size();
}

inline bool NetMatchPattern(std::string_view text, std::string_view pattern) {
  if (pattern.empty()) return false;
  if (pattern == "*") return true;
  if (text.empty()) return false;
  if (pattern.find('*') != std::string_view::npos ||
      pattern.find('?') != std::string_view::npos) {
    return NetGlobMatch(text, pattern);
  }
  return text.find(pattern) != std::string_view::npos;
}

inline const NetworkOverrideConfig& GetNetworkOverrides() {
  static const NetworkOverrideConfig* config = []() {
    auto* cfg = new NetworkOverrideConfig();
    cfg->loaded = true;
    if (!base::CommandLine::InitializedForCurrentProcess()) return cfg;
    const auto* cmd = base::CommandLine::ForCurrentProcess();
    if (!cmd || !cmd->HasSwitch("v8-trace-network-overrides")) return cfg;
    base::FilePath path = cmd->GetSwitchValuePath("v8-trace-network-overrides");
    if (path.empty()) return cfg;
    std::string raw;
    if (!base::ReadFileToStringWithMaxSize(path, &raw, 33554432)) return cfg;
    auto parsed = base::JSONReader::ReadDict(raw, base::JSON_PARSE_RFC);
    if (!parsed) return cfg;
    const std::string* proto = parsed->FindString("protocol");
    if (!proto || (*proto != "v8trace/network-override/1" &&
                   *proto != "v8trace/network-override/2" &&
                   *proto != "v8trace/network-override/3")) return cfg;
    const base::ListValue* list = parsed->FindList("rules");
    if (!list) return cfg;
    for (const auto& item : *list) {
      if (cfg->rules.size() >= 256) break;
      const base::DictValue* dict = item.GetIfDict();
      if (!dict) continue;
      if (const std::string* ws_dir = dict->FindString("wsDirection");
          ws_dir && !ws_dir->empty()) {
        continue;  // WebSocket frame rules are handled in Blink DOMWebSocket.
      }
      const std::string* up = dict->FindString("urlPattern");
      if (!up || up->empty()) continue;
      NetworkOverrideRule rule;
      rule.url_pattern = *up;
      if (const std::string* m = dict->FindString("method"); m && !m->empty()) {
        rule.method = base::ToUpperASCII(*m);
      }
      rule.strip_csp = dict->FindBool("stripCsp").value_or(false);
      rule.mock_response = dict->FindBool("mockResponse").value_or(false);
      rule.auto_cors = dict->FindBool("autoCors").value_or(true);
      if (auto dm = dict->FindInt("delayMs"); dm && *dm > 0) {
        rule.delay_ms = std::min(*dm, 60000);
      }
      if (const base::ListValue* rr = dict->FindList("removeResponseHeaders")) {
        for (const auto& v : *rr) {
          if (const std::string* s = v.GetIfString(); s && !s->empty()) {
            rule.remove_response_headers.push_back(*s);
          }
        }
      }
      if (const base::DictValue* sr = dict->FindDict("setResponseHeaders")) {
        for (const auto [k, v] : *sr) {
          if (const std::string* s = v.GetIfString()) {
            rule.set_response_headers.emplace_back(k, *s);
          }
        }
      }
      if (const base::ListValue* rq = dict->FindList("removeRequestHeaders")) {
        for (const auto& v : *rq) {
          if (const std::string* s = v.GetIfString(); s && !s->empty()) {
            rule.remove_request_headers.push_back(*s);
          }
        }
      }
      if (const base::DictValue* sq = dict->FindDict("setRequestHeaders")) {
        for (const auto [k, v] : *sq) {
          if (const std::string* s = v.GetIfString()) {
            rule.set_request_headers.emplace_back(k, *s);
          }
        }
      }
      if (auto sc = dict->FindInt("overrideStatusCode"); sc && *sc >= 100 && *sc <= 599) {
        rule.override_status_code = *sc;
      }
      if (const std::string* ct = dict->FindString("overrideContentType"); ct && !ct->empty()) {
        rule.override_content_type = *ct;
      }
      if (const std::string* b64 = dict->FindString("replacementBodyBase64"); b64 && !b64->empty()) {
        std::string decoded;
        if (base::Base64Decode(*b64, &decoded) && decoded.size() <= 16777216) {
          rule.has_replacement_body = true;
          rule.replacement_body = std::move(decoded);
        }
      } else if (const std::string* body = dict->FindString("replacementBody")) {
        if (body->size() <= 16777216) {
          rule.has_replacement_body = true;
          rule.replacement_body = *body;
        }
      }
      if (const std::string* rb64 = dict->FindString("replacementRequestBodyBase64"); rb64 && !rb64->empty()) {
        std::string decoded;
        if (base::Base64Decode(*rb64, &decoded) && decoded.size() <= 16777216) {
          rule.has_replacement_request_body = true;
          rule.replacement_request_body = std::move(decoded);
        }
      } else if (const std::string* rbody = dict->FindString("replacementRequestBody")) {
        if (rbody->size() <= 16777216) {
          rule.has_replacement_request_body = true;
          rule.replacement_request_body = *rbody;
        }
      }
      cfg->rules.push_back(std::move(rule));
    }
    return cfg;
  }();
  return *config;
}

inline std::vector<const NetworkOverrideRule*> MatchAllNetworkOverrides(const net::URLRequest* request) {
  std::vector<const NetworkOverrideRule*> matched;
  if (!request || !request->url().SchemeIsHTTPOrHTTPS()) return matched;
  const auto& cfg = GetNetworkOverrides();
  if (cfg.rules.empty()) return matched;
  const std::string& url = request->url().spec();
  const std::string method = base::ToUpperASCII(request->method());
  for (const auto& rule : cfg.rules) {
    if (!rule.method.empty() && rule.method != method) continue;
    if (NetMatchPattern(url, rule.url_pattern)) matched.push_back(&rule);
  }
  return matched;
}

inline const NetworkOverrideRule* MatchNetworkOverride(const net::URLRequest* request) {
  if (!request || !request->url().SchemeIsHTTPOrHTTPS()) return nullptr;
  const auto& cfg = GetNetworkOverrides();
  if (cfg.rules.empty()) return nullptr;
  const std::string& url = request->url().spec();
  const std::string method = base::ToUpperASCII(request->method());
  for (const auto& rule : cfg.rules) {
    if (!rule.method.empty() && rule.method != method) continue;
    if (NetMatchPattern(url, rule.url_pattern)) return &rule;
  }
  return nullptr;
}

inline const NetworkOverrideRule* MatchCorsPreflightMockRule(const net::URLRequest* request) {
  if (!request || !request->url().SchemeIsHTTPOrHTTPS()) return nullptr;
  if (base::ToUpperASCII(request->method()) != "OPTIONS") return nullptr;
  std::optional<std::string> req_method =
      request->extra_request_headers().GetHeader("Access-Control-Request-Method");
  if (!req_method || req_method->empty()) return nullptr;
  const auto& cfg = GetNetworkOverrides();
  if (cfg.rules.empty()) return nullptr;
  const std::string& url = request->url().spec();
  const std::string target_method = base::ToUpperASCII(*req_method);
  for (const auto& rule : cfg.rules) {
    if (!rule.mock_response || !rule.auto_cors) continue;
    if (!rule.method.empty() && rule.method != target_method && rule.method != "OPTIONS") continue;
    if (NetMatchPattern(url, rule.url_pattern)) return &rule;
  }
  return nullptr;
}

inline void EmitNetworkOverrideAudit(net::URLRequest* request,
                                     const NetworkOverrideRule& rule,
                                     const char* stage,
                                     bool body_replaced,
                                     size_t body_bytes,
                                     const std::string& upload_stream_id = {}) {
  if (!v8trace_browser::Enabled("disabled-by-default-v8.http")) return;
  base::DictValue record;
  record.Set("kind", "network-override-applied");
  record.Set("networkOverrideProtocol", "v8trace/network-override/3");
  record.Set("transport", "native");
  record.Set("stage", stage);
  if (request) {
    auto found = States().find(request);
    if (found != States().end() && !found->second.id.empty()) {
      record.Set("requestId", found->second.id);
    }
  }
  if (!upload_stream_id.empty()) record.Set("uploadStreamId", upload_stream_id);
  record.Set("url", request ? request->url().spec() : std::string());
  record.Set("urlPattern", rule.url_pattern);
  record.Set("stripCsp", rule.strip_csp);
  record.Set("mockResponse", rule.mock_response);
  if (rule.delay_ms > 0) record.Set("delayMs", rule.delay_ms);
  record.Set("bodyReplaced", body_replaced);
  record.Set("bodyBytes", base::NumberToString(body_bytes));
  if (rule.override_status_code > 0) record.Set("overrideStatusCode", rule.override_status_code);
  v8trace_browser::Http(std::move(record));
}

inline void ApplyRequestOverrides(net::URLRequest* request) {
  auto rules = MatchAllNetworkOverrides(request);
  if (rules.empty()) return;
  bool body_applied = false;
  for (const auto* rule : rules) {
    if (!rule->remove_request_headers.empty() || !rule->set_request_headers.empty()) {
      for (const auto& h : rule->remove_request_headers) {
        request->RemoveRequestHeaderByName(h);
      }
      for (const auto& [k, v] : rule->set_request_headers) {
        request->SetExtraRequestHeaderByName(k, v, /*overwrite=*/true);
      }
      EmitNetworkOverrideAudit(request, *rule, "request-headers", false, 0);
    }
    if (!body_applied && rule->has_replacement_request_body) {
      body_applied = true;
      auto reader = net::UploadOwnedBytesElementReader::CreateWithString(
          rule->replacement_request_body);
      auto stream = net::ElementsUploadDataStream::CreateWithReader(std::move(reader));
      const void* raw_stream = stream.get();
      request->set_upload(std::move(stream));
      request->SetExtraRequestHeaderByName(
          "Content-Length",
          base::NumberToString(rule->replacement_request_body.size()),
          /*overwrite=*/true);
      const std::string new_upload_id = v8trace_browser::Address(raw_stream);
      if (Enabled()) {
        auto& state = Begin(request);
        state.upload = new_upload_id;
        if (!state.id.empty()) {
          base::DictValue rebind;
          rebind.Set("kind", "request-upload-rebind");
          rebind.Set("requestId", state.id);
          rebind.Set("uploadStreamId", new_upload_id);
          rebind.Set("url", request->url().spec());
          rebind.Set("bodyBytes", base::NumberToString(rule->replacement_request_body.size()));
          v8trace_browser::Http(std::move(rebind));
        }
      }
      EmitNetworkOverrideAudit(request, *rule, "request-body", true,
                               rule->replacement_request_body.size(), new_upload_id);
    }
  }
}

inline int GetRequestDelayMs(net::URLRequest* request) {
  for (const auto* rule : MatchAllNetworkOverrides(request)) {
    if (rule->delay_ms > 0) return rule->delay_ms;
  }
  return 0;
}

inline void ApplyResponseHeaderOverrides(net::URLRequest* request,
                                         mojom::URLResponseHead* head) {
  auto rules = MatchAllNetworkOverrides(request);
  if (rules.empty() || !head || !head->headers) return;
  bool any_body_replacement = false;
  for (const auto* rule : rules) {
    if (rule->has_replacement_body) { any_body_replacement = true; break; }
  }
  for (const auto* rule : rules) {
    bool changed = false;
    if (rule->strip_csp) {
      head->headers->RemoveHeader("Content-Security-Policy");
      head->headers->RemoveHeader("Content-Security-Policy-Report-Only");
      head->headers->RemoveHeader("X-Content-Security-Policy");
      head->headers->RemoveHeader("X-Frame-Options");
      changed = true;
    }
    for (const auto& h : rule->remove_response_headers) {
      head->headers->RemoveHeader(h);
      changed = true;
    }
    for (const auto& [k, v] : rule->set_response_headers) {
      head->headers->SetHeader(k, v);
      changed = true;
    }
    if (rule->override_status_code > 0) {
      head->headers->ReplaceStatusLine(
          "HTTP/1.1 " + base::NumberToString(rule->override_status_code) + " " +
          StatusReason(rule->override_status_code));
      changed = true;
    }
    if (!rule->override_content_type.empty()) {
      head->headers->SetHeader("Content-Type", rule->override_content_type);
      std::string mime = rule->override_content_type;
      size_t semi = mime.find(';');
      if (semi != std::string::npos) mime.resize(semi);
      head->mime_type = base::ToLowerASCII(base::TrimWhitespaceASCII(mime, base::TRIM_ALL));
      changed = true;
    }
    if (rule->has_replacement_body) {
      head->headers->RemoveHeader("Content-Encoding");
      head->headers->SetHeader("Content-Length",
                               base::NumberToString(rule->replacement_body.size()));
      head->client_side_content_decoding_types.clear();
      changed = true;
    }
    if (changed && !any_body_replacement) {
      EmitNetworkOverrideAudit(request, *rule, "response-headers", false, 0);
    }
  }
}
inline void RequestSource(const State& state, const ResourceRequestBody* body) {
  if (!body || state.id.empty()) return;
  base::ListValue elements;
  uint64_t total = 0;
  bool all_bytes = true;
  for (const auto& element : *body->elements()) {
    base::DictValue item;
    item.Set("index", static_cast<int>(elements.size()));
    switch (element.type()) {
      case DataElement::Tag::kBytes:
        item.Set("type", "bytes");
        item.Set("bytes", base::NumberToString(element.As<DataElementBytes>().bytes().size()));
        total += element.As<DataElementBytes>().bytes().size();
        break;
      case DataElement::Tag::kFile:
        item.Set("type", "file"); all_bytes = false; break;
      case DataElement::Tag::kDataPipe:
        item.Set("type", "data-pipe"); all_bytes = false; break;
      case DataElement::Tag::kChunkedDataPipe:
        item.Set("type", "chunked-data-pipe"); all_bytes = false; break;
    }
    elements.Append(std::move(item));
  }
  base::DictValue start;
  start.Set("kind", "request-source-start"); start.Set("requestId", state.id);
  start.Set("bodyProtocol", "v8trace/request-source/1");
  start.Set("observation", "request-source-before-upload-init");
  start.Set("elements", std::move(elements)); start.Set("allBytes", all_bytes);
  if (all_bytes) start.Set("expectedBytes", base::NumberToString(total));
  else start.Set("expectedBytes", base::Value());
  v8trace_browser::Http(std::move(start));
  uint64_t offset = 0;
  if (all_bytes) for (const auto& element : *body->elements()) {
    const auto& bytes = element.As<DataElementBytes>().bytes();
    v8trace_browser::Chunk(state.id, "request-source", offset, base::span<const uint8_t>(bytes), "network-request-source");
    offset += bytes.size();
  }
  base::DictValue end;
  end.Set("kind", "request-source-end"); end.Set("requestId", state.id);
  end.Set("bodyProtocol", "v8trace/request-source/1");
  end.Set("complete", all_bytes); end.Set("bytes", base::NumberToString(offset));
  v8trace_browser::Http(std::move(end));
}
inline void Bind(net::URLRequest* request, const void* upload,
                 const ResourceRequestBody* body = nullptr) {
  if (!Enabled()) return;
  States()[request].upload = v8trace_browser::Address(upload);
  const auto& state = Begin(request);
  RequestSource(state, body);
}
inline void RequestHeaders(net::URLRequest* request, const net::HttpRequestHeaders& headers) {
  if (!Enabled()) return;
  const auto& state = Begin(request); if (state.id.empty()) return;
  base::DictValue record; record.Set("kind", "request-headers"); record.Set("requestId", state.id);
  record.Set("headers", Headers(headers)); v8trace_browser::Http(std::move(record));
}
inline std::string HeaderBytes(std::string_view bytes) {
  constexpr char digits[] = "0123456789abcdef";
  std::string encoded; encoded.reserve(bytes.size() * 2);
  for (unsigned char value : bytes) { encoded += digits[value >> 4]; encoded += digits[value & 15]; }
  return encoded;
}
inline void WireRequestHeaders(net::URLRequest* request, const net::HttpRawRequestHeaders& headers) {
  if (!Enabled()) return;
  auto& state = Begin(request); if (state.id.empty()) return;
  base::DictValue record, fields; base::ListValue pairs;
  record.Set("kind", "request-wire-headers"); record.Set("requestId", state.id);
  record.Set("wireHeadersProtocol", "v8trace/http-wire-headers/1");
  record.Set("wireAttempt", base::NumberToString(++state.wire_headers));
  record.Set("requestLine", headers.request_line()); record.Set("requestLineBytesHex", HeaderBytes(headers.request_line()));
  for (const auto& [name, value] : headers.headers()) {
    base::DictValue pair; pair.Set("name", name);
    if (base::IsStringUTF8(value)) { AppendHeaderField(fields, name, value); pair.Set("value", value); }
    else { if (!fields.Find(name)) fields.Set(name, base::Value()); pair.Set("value", base::Value()); }
    pair.Set("nameBytesHex", HeaderBytes(name)); pair.Set("valueBytesHex", HeaderBytes(value)); pairs.Append(std::move(pair));
  }
  record.Set("headers", std::move(fields)); record.Set("headerPairs", std::move(pairs));
  v8trace_browser::Http(std::move(record));
}
inline void Response(net::URLRequest* request, bool encoded) {
  if (!Enabled()) return;
  const auto& state = Begin(request); if (state.id.empty()) return;
  base::DictValue record; record.Set("kind", "response"); record.Set("requestId", state.id);
  record.Set("url", request->url().spec());
  auto* headers = request->response_headers();
  base::DictValue fields; base::ListValue pairs;
  if (headers) {
    record.Set("status", headers->response_code()); record.Set("statusText", headers->GetStatusText());
    record.Set("rawHeaders", headers->raw_headers());
    size_t iterator = 0; std::string name, value;
    while (headers->EnumerateHeaderLines(&iterator, &name, &value)) {
      AppendHeaderField(fields, name, value); base::DictValue pair; pair.Set("name", name); pair.Set("value", value); pairs.Append(std::move(pair));
    }
  }
  record.Set("headers", std::move(fields)); record.Set("headerPairs", std::move(pairs));
  record.Set("bodyRepresentation", encoded ? "encoded-network-bytes" : "decoded-browser-bytes");
  v8trace_browser::Http(std::move(record));
}
inline void Data(net::URLRequest* request, base::span<const uint8_t> bytes) {
  if (!Enabled()) return;
  auto& state = Begin(request); if (state.id.empty()) return;
  v8trace_browser::Chunk(state.id, "response", state.bytes, bytes, "network"); state.bytes += bytes.size();
}
inline void Finish(net::URLRequest* request, int error, const char* reason = "url-loader-completed") {
  if (!Enabled()) return;
  auto& state = Begin(request); if (state.id.empty() || state.finished) return;
  state.finished = true;
  base::DictValue record; record.Set("kind", "complete"); record.Set("requestId", state.id);
  record.Set("success", error == 0); record.Set("errorCode", error); record.Set("bytes", base::NumberToString(state.bytes));
  record.Set("termination", reason);
  record.Set("wireHeadersProtocol", "v8trace/http-wire-headers/1");
  record.Set("wireHeaderCount", base::NumberToString(state.wire_headers)); record.Set("wasCached", request->was_cached());
  record.Set("networkAccessed", request->response_info().network_accessed);
  v8trace_browser::Http(std::move(record));
}
inline void Redirect(net::URLRequest* request, const std::string& next, const std::string& method) {
  if (!Enabled()) return;
  const auto* body = net::v8trace_redirect::Current(request);
  Response(request, body != nullptr); const auto& state = Begin(request);
  base::DictValue record; record.Set("kind", "redirect"); record.Set("requestId", state.id); record.Set("nextUrl", next);
  if (body) { record.Set("redirectBodyId", body->id); record.Set("redirectBodyProtocol", net::v8trace_redirect::kProtocol); }
  v8trace_browser::Http(std::move(record)); Finish(request, 0);
  auto upload = (method == "GET" || method == "HEAD") ? std::string() : state.upload;
  net::v8trace_redirect::ForgetParent(request);
  States().erase(request); States()[request].upload = upload;
}
inline void Release(net::URLRequest* request) {
  auto found = States().find(request);
  if (found != States().end() && !found->second.id.empty() && !found->second.finished)
    Finish(request, net::ERR_ABORTED, "url-loader-destroyed");
  if (request) net::v8trace_redirect::ForgetParent(request);
  States().erase(request);
}

inline bool TrySendReplacementBody(
    net::URLRequest* request,
    mojom::URLResponseHead* head,
    uint32_t loader_options,
    mojo::ScopedDataPipeProducerHandle* body_stream,
    mojo::ScopedDataPipeConsumerHandle* consumer_handle,
    base::ByteSize* total_written_bytes) {
  const NetworkOverrideRule* rule = nullptr;
  for (const auto* r : MatchAllNetworkOverrides(request)) {
    if (r->has_replacement_body) { rule = r; break; }
  }
  if (!rule) return false;
  const std::string& body = rule->replacement_body;
  // Allocate and populate the Mojo DataPipe BEFORE cancelling/finishing the
  // upstream request so pipe creation failure never leaves a cancelled request.
  mojo::ScopedDataPipeProducerHandle new_producer;
  mojo::ScopedDataPipeConsumerHandle new_consumer;
  if (!(loader_options & mojom::kURLLoadOptionReadAndDiscardBody)) {
    MojoCreateDataPipeOptions opts;
    opts.struct_size = sizeof(MojoCreateDataPipeOptions);
    opts.flags = MOJO_CREATE_DATA_PIPE_FLAG_NONE;
    opts.element_num_bytes = 1;
    opts.capacity_num_bytes = std::max<uint32_t>(
        4096u, static_cast<uint32_t>(body.size() + 64u));
    if (mojo::CreateDataPipe(&opts, new_producer, new_consumer) !=
        MOJO_RESULT_OK) {
      return false;
    }
    if (!body.empty()) {
      if (new_producer->WriteAllData(base::as_byte_span(body)) !=
          MOJO_RESULT_OK) {
        return false;
      }
    }
    new_producer.reset();
  }
  if (head) {
    head->client_side_content_decoding_types.clear();
  }
  Data(request, base::as_byte_span(body));
  EmitNetworkOverrideAudit(request, *rule, "response-body", true, body.size());
  Finish(request, net::OK, "network-override-body-replaced");
  if (request) request->Cancel();
  if (!(loader_options & mojom::kURLLoadOptionReadAndDiscardBody)) {
    body_stream->reset();
    *consumer_handle = std::move(new_consumer);
    if (!body.empty() && total_written_bytes) {
      *total_written_bytes += base::ByteSize(body.size());
    }
  }
  return true;
}

inline bool TrySendPreflightMock(
    net::URLRequest* request,
    mojom::URLResponseHeadPtr* out_head,
    uint32_t loader_options,
    mojo::ScopedDataPipeProducerHandle* body_stream,
    mojo::ScopedDataPipeConsumerHandle* consumer_handle,
    base::ByteSize* total_written_bytes,
    int* out_delay_ms) {
  const NetworkOverrideRule* rule = nullptr;
  bool cors_preflight = false;
  for (const auto* r : MatchAllNetworkOverrides(request)) {
    if (r->mock_response && r->method == "OPTIONS") { rule = r; break; }
  }
  if (!rule) {
    rule = MatchCorsPreflightMockRule(request);
    cors_preflight = (rule != nullptr);
  }
  if (!rule) {
    for (const auto* r : MatchAllNetworkOverrides(request)) {
      if (r->mock_response) { rule = r; break; }
    }
  }
  if (!rule || !out_head) return false;
  if (out_delay_ms) *out_delay_ms = cors_preflight ? 0 : rule->delay_ms;
  const int status = cors_preflight ? 204 : (rule->override_status_code > 0 ? rule->override_status_code : 200);
  const std::string ctype = cors_preflight
                                ? std::string("text/plain")
                                : (rule->override_content_type.empty()
                                       ? std::string("application/json; charset=utf-8")
                                       : rule->override_content_type);
  const std::string empty_body;
  const std::string& body = cors_preflight ? empty_body : rule->replacement_body;

  // Build and populate the Mojo DataPipe BEFORE emitting trace records so a
  // pipe failure falls back cleanly without emitting a phantom mock completion.
  mojo::ScopedDataPipeProducerHandle new_producer;
  mojo::ScopedDataPipeConsumerHandle new_consumer;
  if (!(loader_options & mojom::kURLLoadOptionReadAndDiscardBody)) {
    MojoCreateDataPipeOptions opts;
    opts.struct_size = sizeof(MojoCreateDataPipeOptions);
    opts.flags = MOJO_CREATE_DATA_PIPE_FLAG_NONE;
    opts.element_num_bytes = 1;
    opts.capacity_num_bytes = std::max<uint32_t>(
        4096u, static_cast<uint32_t>(body.size() + 64u));
    if (mojo::CreateDataPipe(&opts, new_producer, new_consumer) !=
        MOJO_RESULT_OK) {
      return false;
    }
    if (!body.empty()) {
      if (new_producer->WriteAllData(base::as_byte_span(body)) !=
          MOJO_RESULT_OK) {
        return false;
      }
    }
    new_producer.reset();
  }

  auto head = mojom::URLResponseHead::New();
  const char* reason_text = StatusReason(status);
  std::string raw = "HTTP/1.1 " + base::NumberToString(status) + " " + reason_text +
                    "\r\nContent-Type: " + ctype +
                    "\r\nContent-Length: " + base::NumberToString(body.size()) +
                    "\r\n\r\n";
  head->headers = net::HttpResponseHeaders::TryToCreate(raw);
  if (!head->headers) {
    head->headers = base::MakeRefCounted<net::HttpResponseHeaders>(
        std::string("HTTP/1.1 200 OK\0Content-Type: application/json\0\0", 48));
  }
  if (!cors_preflight) {
    if (rule->strip_csp) {
      head->headers->RemoveHeader("Content-Security-Policy");
      head->headers->RemoveHeader("Content-Security-Policy-Report-Only");
      head->headers->RemoveHeader("X-Content-Security-Policy");
      head->headers->RemoveHeader("X-Frame-Options");
    }
    for (const auto& h : rule->remove_response_headers) {
      head->headers->RemoveHeader(h);
    }
    for (const auto& [k, v] : rule->set_response_headers) {
      head->headers->SetHeader(k, v);
    }
  }
  if (rule->auto_cors && request) {
    std::optional<std::string> origin =
        request->extra_request_headers().GetHeader("Origin");
    if (cors_preflight || (origin && !origin->empty())) {
      if (!head->headers->HasHeader("Access-Control-Allow-Origin")) {
        head->headers->SetHeader("Access-Control-Allow-Origin",
                                 (origin && !origin->empty()) ? *origin : "*");
      }
      if (origin && !origin->empty() &&
          !head->headers->HasHeader("Access-Control-Allow-Credentials")) {
        head->headers->SetHeader("Access-Control-Allow-Credentials", "true");
      }
      if (cors_preflight) {
        head->headers->SetHeader("Access-Control-Allow-Methods",
                                 "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS");
        std::optional<std::string> req_hdrs =
            request->extra_request_headers().GetHeader("Access-Control-Request-Headers");
        head->headers->SetHeader("Access-Control-Allow-Headers",
                                 (req_hdrs && !req_hdrs->empty()) ? *req_hdrs : "*");
        head->headers->SetHeader("Access-Control-Max-Age", "600");
      }
    }
  }
  head->headers->SetHeader("Content-Length", base::NumberToString(body.size()));
  std::string mime = ctype;
  size_t semi = mime.find(';');
  if (semi != std::string::npos) mime.resize(semi);
  head->mime_type =
      base::ToLowerASCII(base::TrimWhitespaceASCII(mime, base::TRIM_ALL));
  head->content_length = static_cast<int64_t>(body.size());
  head->network_accessed = false;
  head->was_fetched_via_spdy = false;
  const base::Time wall_now = base::Time::Now();
  const base::TimeTicks tick_now = base::TimeTicks::Now();
  head->request_time = wall_now;
  head->response_time = wall_now;
  head->original_response_time = wall_now;
  head->request_start = tick_now;
  head->response_start = tick_now;
  head->parsed_headers = PopulateParsedHeaders(head->headers.get(), request->url());

  if (Enabled()) {
    auto& state = Begin(request);
    if (!state.id.empty()) {
      base::DictValue resp;
      resp.Set("kind", "response");
      resp.Set("requestId", state.id);
      resp.Set("url", request->url().spec());
      resp.Set("status", status);
      resp.Set("statusText", reason_text);
      resp.Set("rawHeaders", head->headers->raw_headers());
      base::DictValue fields;
      base::ListValue pairs;
      size_t iterator = 0;
      std::string hname, hval;
      while (head->headers->EnumerateHeaderLines(&iterator, &hname, &hval)) {
        AppendHeaderField(fields, hname, hval);
        base::DictValue pair;
        pair.Set("name", hname);
        pair.Set("value", hval);
        pairs.Append(std::move(pair));
      }
      resp.Set("headers", std::move(fields));
      resp.Set("headerPairs", std::move(pairs));
      resp.Set("bodyRepresentation", "decoded-browser-bytes");
      v8trace_browser::Http(std::move(resp));
    }
  }
  if (!body.empty()) {
    Data(request, base::as_byte_span(body));
  }
  EmitNetworkOverrideAudit(request, *rule,
                           cors_preflight ? "preflight-mock-cors-options" : "preflight-mock",
                           !cors_preflight, body.size());
  Finish(request, net::OK, "network-override-preflight-mock");

  *out_head = std::move(head);
  if (!(loader_options & mojom::kURLLoadOptionReadAndDiscardBody)) {
    body_stream->reset();
    *consumer_handle = std::move(new_consumer);
    if (!body.empty() && total_written_bytes) {
      *total_written_bytes += base::ByteSize(body.size());
    }
  }
  return true;
}
}
#endif
