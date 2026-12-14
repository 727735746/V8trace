#ifndef THIRD_PARTY_BLINK_RENDERER_MODULES_WEBSOCKETS_V8TRACE_WS_OVERRIDE_H_
#define THIRD_PARTY_BLINK_RENDERER_MODULES_WEBSOCKETS_V8TRACE_WS_OVERRIDE_H_

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/base64.h"
#include "base/command_line.h"
#include "base/containers/span.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/json/json_reader.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/trace_event/v8trace-browser-record.h"

namespace blink::v8trace_ws_override {

struct WsOverrideRule {
  std::string url_pattern;
  std::string direction;  // "send", "receive", or "both"
  std::string match_payload;
  std::string match_payload_bytes;  // decoded from optional matchPayloadHex
  bool drop_frame = false;
  bool has_replacement = false;
  bool replacement_is_binary = false;
  std::string replacement_payload;
};

struct WsOverrideConfig {
  bool any_send = false;
  bool any_receive = false;
  std::vector<WsOverrideRule> rules;
};

inline bool GlobMatch(std::string_view text, std::string_view pattern) {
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

inline bool MatchPattern(std::string_view text, std::string_view pattern) {
  if (pattern.empty()) return false;
  if (pattern == "*") return true;
  if (text.empty()) return false;
  if (pattern.find('*') != std::string_view::npos ||
      pattern.find('?') != std::string_view::npos) {
    return GlobMatch(text, pattern);
  }
  return text.find(pattern) != std::string_view::npos;
}

inline bool DecodeHexString(std::string_view hex, std::string* out) {
  out->clear();
  if (hex.empty() || (hex.size() & 1u) != 0) return false;
  out->reserve(hex.size() / 2);
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < hex.size(); i += 2) {
    int hi = nibble(hex[i]), lo = nibble(hex[i + 1]);
    if (hi < 0 || lo < 0) return false;
    out->push_back(static_cast<char>((hi << 4) | lo));
  }
  return true;
}

inline void ParseRuleList(const base::ListValue* list, WsOverrideConfig* cfg) {
  if (!list) return;
  for (const auto& item : *list) {
    if (cfg->rules.size() >= 256) break;
    const base::DictValue* dict = item.GetIfDict();
    if (!dict) continue;
    const std::string* dir = dict->FindString("wsDirection");
    if (!dir || dir->empty()) continue;
    std::string d = base::ToLowerASCII(*dir);
    if (d != "send" && d != "receive" && d != "both") continue;
    const std::string* up = dict->FindString("urlPattern");
    if (!up || up->empty()) continue;
    WsOverrideRule rule;
    rule.url_pattern = *up;
    rule.direction = d;
    if (const std::string* mp = dict->FindString("matchPayload"); mp && !mp->empty()) {
      rule.match_payload = *mp;
    }
    if (const std::string* mph = dict->FindString("matchPayloadHex"); mph && !mph->empty()) {
      std::string decoded_hex;
      if (DecodeHexString(*mph, &decoded_hex)) {
        rule.match_payload_bytes = std::move(decoded_hex);
      }
    }
    rule.drop_frame = dict->FindBool("dropFrame").value_or(false);
    if (const std::string* b64 = dict->FindString("replacementPayloadBase64");
        b64 && !b64->empty()) {
      std::string decoded;
      if (base::Base64Decode(*b64, &decoded) && decoded.size() <= 16777216) {
        rule.has_replacement = true;
        rule.replacement_is_binary = true;
        rule.replacement_payload = std::move(decoded);
      }
    } else if (const std::string* rep = dict->FindString("replacementPayload")) {
      if (rep->size() <= 16777216) {
        rule.has_replacement = true;
        rule.replacement_is_binary = false;
        rule.replacement_payload = *rep;
      }
    }
    if (!rule.drop_frame && !rule.has_replacement) continue;
    if (d == "send" || d == "both") cfg->any_send = true;
    if (d == "receive" || d == "both") cfg->any_receive = true;
    cfg->rules.push_back(std::move(rule));
  }
}

inline const WsOverrideConfig& GetWsOverrides() {
  static const WsOverrideConfig* config = []() {
    auto* cfg = new WsOverrideConfig();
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
                   *proto != "v8trace/network-override/3")) {
      return cfg;
    }
    ParseRuleList(parsed->FindList("rules"), cfg);
    ParseRuleList(parsed->FindList("wsRules"), cfg);
    return cfg;
  }();
  return *config;
}

inline bool HasAnySendRule() { return GetWsOverrides().any_send; }
inline bool HasAnyReceiveRule() { return GetWsOverrides().any_receive; }

inline void EmitAudit(std::string_view url,
                      const WsOverrideRule& rule,
                      const char* direction,
                      const char* frame_type,
                      bool dropped,
                      size_t orig_bytes,
                      size_t new_bytes,
                      const void* socket_ptr = nullptr) {
  if (!v8trace_browser::Enabled("disabled-by-default-v8.http")) return;
  base::DictValue record;
  record.Set("kind", "ws-override-applied");
  record.Set("networkOverrideProtocol", "v8trace/network-override/3");
  record.Set("wsOverrideProtocol", "v8trace/ws-override/1");
  record.Set("transport", "native");
  if (socket_ptr) record.Set("connectionId", v8trace_browser::Address(socket_ptr));
  record.Set("url", std::string(url));
  record.Set("urlPattern", rule.url_pattern);
  record.Set("direction", direction);
  record.Set("frameType", frame_type);
  record.Set("dropped", dropped);
  record.Set("originalBytes", base::NumberToString(orig_bytes));
  record.Set("replacementBytes", base::NumberToString(new_bytes));
  v8trace_browser::Http(std::move(record));
}

// Returns true if the frame should be DROPPED; otherwise updates |payload| if rewritten.
inline bool ApplyTextRule(std::string_view url,
                          const char* direction,
                          std::string* payload,
                          const void* socket_ptr = nullptr) {
  const auto& cfg = GetWsOverrides();
  if ((direction[0] == 's' && !cfg.any_send) ||
      (direction[0] == 'r' && !cfg.any_receive)) {
    return false;
  }
  for (const auto& rule : cfg.rules) {
    if (rule.direction != "both" && rule.direction != direction) continue;
    if (!MatchPattern(url, rule.url_pattern)) continue;
    if (!rule.drop_frame && rule.has_replacement && rule.replacement_is_binary) {
      continue;  // Do not apply binary-only replacement to UTF-8 text frames.
    }
    if (!rule.match_payload_bytes.empty()) continue;
    if (!rule.match_payload.empty() &&
        !MatchPattern(*payload, rule.match_payload)) {
      continue;
    }
    const size_t orig_len = payload->size();
    if (rule.drop_frame) {
      EmitAudit(url, rule, direction, "text", true, orig_len, 0, socket_ptr);
      return true;
    }
    if (rule.has_replacement) {
      *payload = rule.replacement_payload;
      EmitAudit(url, rule, direction, "text", false, orig_len, payload->size(), socket_ptr);
    }
    return false;
  }
  return false;
}

// Returns 0 = unchanged, 1 = rewritten into |out_bytes|, 2 = drop frame.
inline int ApplyBinaryRule(std::string_view url,
                           const char* direction,
                           base::span<const uint8_t> bytes,
                           std::string* out_bytes,
                           const void* socket_ptr = nullptr) {
  const auto& cfg = GetWsOverrides();
  if ((direction[0] == 's' && !cfg.any_send) ||
      (direction[0] == 'r' && !cfg.any_receive)) {
    return 0;
  }
  std::string_view sv(reinterpret_cast<const char*>(bytes.data()), bytes.size());
  for (const auto& rule : cfg.rules) {
    if (rule.direction != "both" && rule.direction != direction) continue;
    if (!MatchPattern(url, rule.url_pattern)) continue;
    if (!rule.drop_frame && rule.has_replacement && !rule.replacement_is_binary) {
      continue;  // Do not silently inject text-only replacement into binary frames.
    }
    if (!rule.match_payload_bytes.empty() &&
        sv.find(rule.match_payload_bytes) == std::string_view::npos) {
      continue;
    }
    if (!rule.match_payload.empty() && !MatchPattern(sv, rule.match_payload)) {
      continue;
    }
    if (rule.drop_frame) {
      EmitAudit(url, rule, direction, "binary", true, bytes.size(), 0, socket_ptr);
      return 2;
    }
    if (rule.has_replacement) {
      *out_bytes = rule.replacement_payload;
      EmitAudit(url, rule, direction, "binary", false, bytes.size(), out_bytes->size(), socket_ptr);
      return 1;
    }
    return 0;
  }
  return 0;
}

// Handles URL-level drop or static binary replacement for Blob sends without sync Blob I/O.
inline int ApplyBlobSendRule(std::string_view url,
                             uint64_t blob_size,
                             std::string* out_bytes,
                             const void* socket_ptr = nullptr) {
  const auto& cfg = GetWsOverrides();
  if (!cfg.any_send) return 0;
  for (const auto& rule : cfg.rules) {
    if (rule.direction != "both" && rule.direction != "send") continue;
    if (!MatchPattern(url, rule.url_pattern)) continue;
    if (!rule.match_payload.empty() || !rule.match_payload_bytes.empty()) continue;
    if (rule.drop_frame) {
      EmitAudit(url, rule, "send", "blob", true, static_cast<size_t>(blob_size), 0, socket_ptr);
      return 2;
    }
    if (rule.has_replacement && rule.replacement_is_binary) {
      *out_bytes = rule.replacement_payload;
      EmitAudit(url, rule, "send", "blob", false, static_cast<size_t>(blob_size), out_bytes->size(), socket_ptr);
      return 1;
    }
    return 0;
  }
  return 0;
}

}  // namespace blink::v8trace_ws_override

#endif
