#pragma once
#include "v8trace/arsenal.h"
#include "v8trace/js_ast.h"
#include "v8trace/causality.h"
#include "v8trace/causal_queries.h"
#include "v8trace/edition.h"
#include "v8trace/recording.h"
#include "v8trace/studio.h"
#include "v8trace/taint.h"
#include <re2/re2.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif


namespace v8trace::arsenal_detail {

inline void require_arsenal(bool ok, const std::string& msg) {
  if (!ok) throw std::runtime_error(msg);
}

inline void check_arsenal_cancel(const std::atomic_bool* stop) {
  if (stop && stop->load(std::memory_order_relaxed)) {
    throw std::runtime_error("Arsenal operation cancelled; source capture retained");
  }
}

inline std::string hex_encode(std::string_view bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (unsigned char c : bytes) {
    out.push_back(kHex[c >> 4]);
    out.push_back(kHex[c & 15u]);
  }
  return out;
}

inline bool is_js_ident_start(unsigned char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}

inline bool is_js_ident_part(unsigned char c) noexcept {
  return is_js_ident_start(c) || (c >= '0' && c <= '9');
}

inline bool is_valid_js_identifier(std::string_view s) {
  if (s.empty() || !is_js_ident_start(static_cast<unsigned char>(s[0]))) return false;
  for (size_t i = 1; i < s.size(); ++i) {
    if (!is_js_ident_part(static_cast<unsigned char>(s[i]))) return false;
  }
  static const std::unordered_set<std::string_view> kReserved{
      "break", "case", "catch", "class", "const", "continue", "debugger", "default",
      "delete", "do", "else", "enum", "export", "extends", "false", "finally", "for",
      "function", "if", "import", "in", "instanceof", "let", "new", "null", "return",
      "super", "switch", "this", "throw", "true", "try", "typeof", "var", "void",
      "while", "with", "yield", "await", "static", "implements", "interface", "package",
      "private", "protected", "public"};
  return !kReserved.contains(s);
}

inline std::string js_quote_string(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '\\': out += "\\\\"; break;
      case '"': out += "\\\""; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      default:
        if (c < 0x20u) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", unsigned(c));
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

inline std::string py_quote_string(std::string_view s) {
  return js_quote_string(s);
}

inline void append_utf8(std::string& out, uint32_t cp) {
  if (cp <= 0x7Fu) {
    out.push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FFu) {
    out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp <= 0xFFFFu) {
    out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp <= 0x10FFFFu) {
    out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  }
}

inline int hex_digit(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// Decode printable \xNN, \uNNNN, \u{...} inside JS string literal body (excluding outer quotes).
inline std::pair<std::string, uint64_t> decode_js_string_escapes(std::string_view body, char quote) {
  std::string out;
  out.reserve(body.size());
  uint64_t decoded = 0;
  for (size_t i = 0; i < body.size(); ++i) {
    if (body[i] != '\\' || i + 1 >= body.size()) {
      out.push_back(body[i]);
      continue;
    }
    const char next = body[i + 1];
    if (next == 'x' && i + 3 < body.size()) {
      int a = hex_digit(body[i + 2]), b = hex_digit(body[i + 3]);
      if (a >= 0 && b >= 0) {
        const uint32_t cp = uint32_t((a << 4) | b);
        if (cp >= 0x20u && cp <= 0x7Eu && cp != uint32_t(quote) && cp != '\\') {
          out.push_back(static_cast<char>(cp));
          i += 3;
          ++decoded;
          continue;
        }
      }
    } else if (next == 'u' && i + 5 < body.size() && body[i + 2] != '{') {
      int a = hex_digit(body[i + 2]), b = hex_digit(body[i + 3]), c = hex_digit(body[i + 4]), d = hex_digit(body[i + 5]);
      if (a >= 0 && b >= 0 && c >= 0 && d >= 0) {
        const uint32_t cp = uint32_t((a << 12) | (b << 8) | (c << 4) | d);
        if (cp >= 0x20u && !(cp >= 0xD800u && cp <= 0xDFFFu) && cp != uint32_t(quote) && cp != '\\' && cp != 0x2028u && cp != 0x2029u) {
          append_utf8(out, cp);
          i += 5;
          ++decoded;
          continue;
        }
      }
    } else if (next == 'u' && i + 4 < body.size() && body[i + 2] == '{') {
      auto close = body.find('}', i + 3);
      if (close != std::string_view::npos && close > i + 3 && close - (i + 3) <= 6) {
        uint32_t cp = 0;
        bool ok = true;
        for (size_t k = i + 3; k < close; ++k) {
          int h = hex_digit(body[k]);
          if (h < 0) { ok = false; break; }
          cp = (cp << 4) | uint32_t(h);
        }
        if (ok && cp >= 0x20u && cp <= 0x10FFFFu && !(cp >= 0xD800u && cp <= 0xDFFFu) && cp != uint32_t(quote) && cp != '\\') {
          append_utf8(out, cp);
          i = close;
          ++decoded;
          continue;
        }
      }
    }
    out.push_back(body[i]);
    out.push_back(next);
    ++i;
  }
  return {std::move(out), decoded};
}

inline std::string unescape_js_literal_value(std::string_view lit) {
  if (lit.size() < 2) return std::string(lit);
  auto [decoded, unused] = decode_js_string_escapes(lit.substr(1, lit.size() - 2), lit[0]);
  (void)unused;
  std::string out;
  out.reserve(decoded.size());
  for (size_t i = 0; i < decoded.size(); ++i) {
    if (decoded[i] == '\\' && i + 1 < decoded.size()) {
      switch (decoded[++i]) {
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case '\\': out.push_back('\\'); break;
        case '"': out.push_back('"'); break;
        case '\'': out.push_back('\''); break;
        default: out.push_back(decoded[i]); break;
      }
    } else {
      out.push_back(decoded[i]);
    }
  }
  return out;
}

inline std::optional<std::string> normalize_scalar_arg(const Json& item) {
  if (item.is_string()) return "s:" + item.get<std::string>();
  if (item.is_number_integer()) return "n:" + std::to_string(item.get<int64_t>());
  if (item.is_number_unsigned()) return "n:" + std::to_string(item.get<uint64_t>());
  if (item.is_number_float()) {
    const double d = item.get<double>();
    if (std::isfinite(d) && std::trunc(d) == d && std::abs(d) <= 9007199254740991.0) {
      return "n:" + std::to_string(static_cast<int64_t>(d));
    }
    return "n:" + dump(item);
  }
  if (item.is_boolean()) return item.get<bool>() ? "b:true" : "b:false";
  if (item.is_null()) return "null";
  if (item.is_object()) {
    auto t = str(item, "type");
    if (t == "string" && field(item, "value").is_string()) return "s:" + str(item, "value");
    if (t == "number" && field(item, "value").is_number()) return normalize_scalar_arg(item.at("value"));
    if (t == "boolean" && field(item, "value").is_boolean()) return item.at("value").get<bool>() ? "b:true" : "b:false";
    if (t == "null") return "null";
    if (t == "undefined") return "undef";
  }
  return std::nullopt;
}

inline std::optional<std::string> extract_scalar_js_literal(const Json& item) {
  if (item.is_string()) return js_quote_string(item.get<std::string>());
  if (item.is_number_integer()) return std::to_string(item.get<int64_t>());
  if (item.is_number_unsigned()) return std::to_string(item.get<uint64_t>());
  if (item.is_number_float()) {
    const double d = item.get<double>();
    if (!std::isfinite(d)) return std::nullopt;
    if (std::trunc(d) == d && std::abs(d) <= 9007199254740991.0) return std::to_string(static_cast<int64_t>(d));
    return dump(item);
  }
  if (item.is_boolean()) return item.get<bool>() ? "true" : "false";
  if (item.is_object()) {
    auto t = str(item, "type");
    if (t == "string" && field(item, "value").is_string()) return js_quote_string(str(item, "value"));
    if (t == "number" && field(item, "value").is_number()) return extract_scalar_js_literal(item.at("value"));
    if (t == "boolean" && field(item, "value").is_boolean()) return item.at("value").get<bool>() ? "true" : "false";
  }
  return std::nullopt;
}

inline std::optional<std::string> parse_js_literal_arg_key(std::string_view raw) {
  auto trimmed = trim(std::string(raw));
  if (trimmed.empty()) return std::nullopt;
  if (trimmed.size() >= 2 && (trimmed.front() == '"' || trimmed.front() == '\'') && trimmed.back() == trimmed.front()) {
    return "s:" + unescape_js_literal_value(trimmed);
  }
  if (trimmed == "true" || trimmed == "false") return "b:" + trimmed;
  if (trimmed == "null") return "null";
  if (trimmed == "undefined") return "undef";
  // Numeric literal (decimal, 0x hex, 0o octal, 0b binary)
  bool neg = false;
  std::string_view num = trimmed;
  if (num.starts_with('-')) { neg = true; num.remove_prefix(1); }
  else if (num.starts_with('+')) { num.remove_prefix(1); }
  if (num.empty()) return std::nullopt;
  int64_t parsed = 0;
  if (num.starts_with("0x") || num.starts_with("0X")) {
    if (num.size() <= 2 || num.size() > 16) return std::nullopt;
    for (size_t i = 2; i < num.size(); ++i) {
      int h = hex_digit(num[i]);
      if (h < 0) return std::nullopt;
      parsed = (parsed << 4) | h;
    }
    return "n:" + std::to_string(neg ? -parsed : parsed);
  }
  if (num.starts_with("0o") || num.starts_with("0O")) {
    if (num.size() <= 2 || num.size() > 22) return std::nullopt;
    for (size_t i = 2; i < num.size(); ++i) {
      if (num[i] < '0' || num[i] > '7') return std::nullopt;
      parsed = (parsed << 3) | (num[i] - '0');
    }
    return "n:" + std::to_string(neg ? -parsed : parsed);
  }
  if (num.starts_with("0b") || num.starts_with("0B")) {
    if (num.size() <= 2 || num.size() > 64) return std::nullopt;
    for (size_t i = 2; i < num.size(); ++i) {
      if (num[i] != '0' && num[i] != '1') return std::nullopt;
      parsed = (parsed << 1) | (num[i] - '0');
    }
    return "n:" + std::to_string(neg ? -parsed : parsed);
  }
  bool all_digits = std::all_of(num.begin(), num.end(), [](unsigned char c) { return c >= '0' && c <= '9'; });
  if (all_digits && num.size() <= 16) {
    parsed = std::stoll(std::string(num));
    return "n:" + std::to_string(neg ? -parsed : parsed);
  }
  return std::nullopt;
}

inline std::string read_blob_or_string(const fs::path& capture_root, const Json& value, uint64_t limit = 33554432) {
  if (value.is_string()) return value.get<std::string>();
  if (value.is_object() && !str(value, "path").empty()) {
    auto target = fs::canonical(capture_root / path(str(value, "path")));
    require_arsenal(inside(capture_root, target), "Referenced blob leaves capture root");
    auto bytes = read_file(target, limit);
    if (!str(value, "sha256").empty()) {
      require_arsenal(sha256(bytes) == str(value, "sha256"), "Referenced blob SHA-256 mismatch");
    }
    return bytes;
  }
  return "";
}

inline std::string read_blob_or_string_safe(const fs::path& capture_root, const Json& value, uint64_t limit,
                                            bool* truncated_out = nullptr, uint64_t* actual_bytes_out = nullptr) {
  if (truncated_out) *truncated_out = false;
  if (actual_bytes_out) *actual_bytes_out = 0;
  if (value.is_string()) {
    const auto& s = value.get_ref<const std::string&>();
    if (actual_bytes_out) *actual_bytes_out = s.size();
    if (s.size() > limit) {
      if (truncated_out) *truncated_out = true;
      return s.substr(0, limit);
    }
    return s;
  }
  if (value.is_object() && !str(value, "path").empty()) {
    auto target = fs::canonical(capture_root / path(str(value, "path")));
    require_arsenal(inside(capture_root, target), "Referenced blob leaves capture root");
    const uint64_t fsize = fs::file_size(target);
    if (actual_bytes_out) *actual_bytes_out = fsize;
    if (fsize <= limit) {
      auto bytes = read_file(target, limit);
      if (!str(value, "sha256").empty()) {
        require_arsenal(sha256(bytes) == str(value, "sha256"), "Referenced blob SHA-256 mismatch");
      }
      return bytes;
    }
    if (truncated_out) *truncated_out = true;
    std::ifstream in(target, std::ios::binary);
    std::string prefix(static_cast<size_t>(limit), '\0');
    in.read(prefix.data(), static_cast<std::streamsize>(limit));
    prefix.resize(static_cast<size_t>(in.gcount()));
    return prefix;
  }
  return "";
}

inline void write_optional_output(const Json& options, std::string_view content, std::string& out_path) {
  const auto output = str(options, "output");
  if (output.empty()) return;
  const bool overwrite = field(options, "overwrite", false) == true;
  auto target = fs::absolute(path(output)).lexically_normal();
  if (!overwrite && fs::exists(target)) {
    throw std::runtime_error("Output already exists (pass overwrite=true to replace): " + utf8(target));
  }
  fs::create_directories(target.parent_path());
  auto temp = target.parent_path() / (utf8(target.filename()) + ".tmp-" + uuid());
  write_file(temp, content, true);
  try {
    fs::rename(temp, target);
  } catch (...) {
    std::error_code ignored;
    fs::remove(temp, ignored);
    throw;
  }
  out_path = utf8(target);
}

inline std::string pretty_format_js(std::string_view src) {
  std::string out;
  out.reserve(src.size() + src.size() / 4);
  int indent = 0;
  int paren_depth = 0;
  bool in_str = false;
  char quote = 0;
  bool in_line_comment = false;
  bool in_block_comment = false;
  auto emit_indent = [&] {
    out.push_back('\n');
    for (int i = 0; i < indent * 2; ++i) out.push_back(' ');
  };
  for (size_t i = 0; i < src.size(); ++i) {
    const char c = src[i];
    if (in_line_comment) {
      out.push_back(c);
      if (c == '\n') in_line_comment = false;
      continue;
    }
    if (in_block_comment) {
      out.push_back(c);
      if (c == '*' && i + 1 < src.size() && src[i + 1] == '/') {
        out.push_back('/');
        ++i;
        in_block_comment = false;
      }
      continue;
    }
    if (in_str) {
      out.push_back(c);
      if (c == '\\' && i + 1 < src.size()) {
        out.push_back(src[++i]);
      } else if (c == quote) {
        in_str = false;
      }
      continue;
    }
    if (c == '/' && i + 1 < src.size() && src[i + 1] == '/') {
      in_line_comment = true;
      out += "//";
      ++i;
      continue;
    }
    if (c == '/' && i + 1 < src.size() && src[i + 1] == '*') {
      in_block_comment = true;
      out += "/*";
      ++i;
      continue;
    }
    if (c == '"' || c == '\'' || c == '`') {
      in_str = true;
      quote = c;
      out.push_back(c);
      continue;
    }
    if (c == '(') { ++paren_depth; out.push_back(c); continue; }
    if (c == ')') { if (paren_depth > 0) --paren_depth; out.push_back(c); continue; }
    if (c == '{' && paren_depth == 0) {
      out.push_back('{');
      ++indent;
      if (i + 1 < src.size() && src[i + 1] != '}' && src[i + 1] != '\n') emit_indent();
      continue;
    }
    if (c == '}' && paren_depth == 0) {
      if (indent > 0) --indent;
      if (!out.empty() && out.back() != '\n' && out.back() != '{') emit_indent();
      out.push_back('}');
      if (i + 1 < src.size() && src[i + 1] != ';' && src[i + 1] != ',' && src[i + 1] != ')' && src[i + 1] != '\n') emit_indent();
      continue;
    }
    if (c == ';' && paren_depth == 0) {
      out.push_back(';');
      if (i + 1 < src.size() && src[i + 1] != '\n' && src[i + 1] != '}') emit_indent();
      continue;
    }
    out.push_back(c);
  }
  return out;
}

inline std::string url_path_only(std::string_view url) {
  auto scheme = url.find("://");
  auto start = scheme == std::string_view::npos ? 0 : scheme + 3;
  auto slash = url.find('/', start);
  auto q = url.find_first_of("?#", slash == std::string_view::npos ? start : slash);
  if (slash == std::string_view::npos) return std::string(url.substr(0, q));
  return std::string(url.substr(0, q));
}

template <class Fn>
inline uint64_t stream_jsonl_file(const fs::path& file, const std::atomic_bool* stop, Fn&& visit) {
  if (!fs::is_regular_file(file)) return 0;
  std::ifstream input(file, std::ios::binary);
  std::string line;
  uint64_t scanned = 0;
  while (std::getline(input, line)) {
    if ((scanned & 511ULL) == 0) check_arsenal_cancel(stop);
    if (line.find_first_not_of(" \r\n\t") == std::string::npos) continue;
    ++scanned;
    try {
      if (!visit(parse(line))) break;
    } catch (...) {}
  }
  return scanned;
}

inline Json read_jsonl_rows(const fs::path& file, uint64_t limit, const std::atomic_bool* stop) {
  Json rows = Json::array();
  stream_jsonl_file(file, stop, [&](Json row) {
    rows.push_back(std::move(row));
    return rows.size() < limit;
  });
  return rows;
}

struct EnvAccess {
  std::string target;
  std::string property;
  std::string operation;
  std::string value_type;
  std::string value_preview;
  std::string error_name;
  std::string script_url;
  uint64_t seq = 0;
  bool confirmed_absent = false;
  bool has_descriptor = false;
  bool configurable = true;
  bool enumerable = true;
  bool writable = true;
  bool is_accessor = false;
  bool on_prototype = false;
};

inline std::string extract_env_text(const Json& val) {
  if (val.is_string()) return val.get<std::string>();
  if (val.is_object() && str(val, "type") == "string" && field(val, "value").is_string()) {
    return val.at("value").get<std::string>();
  }
  return "";
}

inline std::string env_object_id(const Json& ref_obj) {
  return ref_obj.is_object() ? str(ref_obj, "objectId") : std::string();
}

inline std::string env_realm_oid_key(const Json& payload, const std::string& oid) {
  if (oid.empty()) return "";
  const auto rid = payload.contains("realmId") && !payload.at("realmId").is_null() ? text(payload.at("realmId")) : "";
  return rid.empty() ? oid : (rid + ":" + oid);
}

inline std::string infer_env_result_interface(const std::string& target, const std::string& prop) {
  const auto lp = lower(prop);
  const bool is_global = (target == "Window" || target == "window" || target == "globalThis" || target == "Window.prototype" || target == "heap-reference" || target.empty());
  if (is_global) {
    if (lp == "navigator") return "Navigator";
    if (lp == "document") return "Document";
    if (lp == "screen") return "Screen";
    if (lp == "performance") return "Performance";
    if (lp == "location") return "Location";
    if (lp == "history") return "History";
    if (lp == "crypto") return "Crypto";
    if (lp == "console") return "Console";
    if (lp == "localstorage" || lp == "sessionstorage") return "Storage";
    if (lp == "chrome") return "Chrome";
    if (lp == "caches") return "CacheStorage";
    if (lp == "indexeddb") return "IDBFactory";
    if (lp == "getcomputedstyle") return "CSSStyleDeclaration";
  }
  if (target == "Navigator" || target == "Navigator.prototype" || is_global) {
    if (lp == "permissions") return "Permissions";
    if (lp == "plugins") return "PluginArray";
    if (lp == "mimetypes") return "MimeTypeArray";
    if (lp == "useragentdata") return "NavigatorUAData";
    if (lp == "serviceworker") return "ServiceWorkerContainer";
    if (lp == "mediadevices") return "MediaDevices";
    if (lp == "clipboard") return "Clipboard";
    if (lp == "connection") return "NetworkInformation";
    if (lp == "storage") return "StorageManager";
    if (lp == "useractivation") return "UserActivation";
  }
  if (target == "Crypto" || is_global) {
    if (lp == "subtle") return "SubtleCrypto";
  }
  if (target == "Document" || target == "Document.prototype" || is_global) {
    if (lp == "location") return "Location";
    if (lp == "fonts") return "FontFaceSet";
    if (lp == "documentelement" || lp == "body" || lp == "head" || lp == "createelement" || lp == "getelementbyid" || lp == "queryselector") return "Element";
  }
  if (lp == "style") return "CSSStyleDeclaration";
  return "";
}

inline void propagate_env_result_oid(const std::string& target, const std::string& prop, const Json& payload,
                                     std::unordered_map<std::string, std::string>& oid_map) {
  const auto res = payload.contains("result") ? payload.at("result") : field(payload, "accumulatorAfter");
  const auto oid = env_object_id(res);
  if (oid.empty()) return;
  const auto inferred = infer_env_result_interface(target, prop);
  if (inferred.empty()) return;
  const auto rkey = env_realm_oid_key(payload, oid);
  if (!rkey.empty()) oid_map[rkey] = inferred;
  oid_map.try_emplace(oid, inferred);
}

inline std::string env_receiver_name(const Json& payload, const std::unordered_map<std::string, std::string>* oid_map = nullptr) {
  if (!str(payload, "target").empty()) return str(payload, "target");
  auto recv = field(payload, "receiver");
  if (recv.is_object()) {
    if (!str(recv, "constructorName").empty()) return str(recv, "constructorName");
    if (!str(recv, "className").empty()) return str(recv, "className");
    if (!str(recv, "name").empty()) return str(recv, "name");
    const auto oid = env_object_id(recv);
    if (oid_map && !oid.empty()) {
      const auto rkey = env_realm_oid_key(payload, oid);
      if (!rkey.empty()) {
        if (auto it = oid_map->find(rkey); it != oid_map->end()) return it->second;
      }
      if (auto it = oid_map->find(oid); it != oid_map->end()) return it->second;
    }
    const auto op = str(payload, "operation");
    const auto inst_type = field(recv, "instanceType", 0);
    if (op == "global-get" || op == "global-set" || inst_type == 298 || inst_type == 299) return "Window";
    if (!str(recv, "type").empty()) return str(recv, "type");
  } else if (recv.is_string()) {
    return recv.get<std::string>();
  }
  return "globalThis";
}

inline std::string env_property_name(const Json& payload) {
  if (!str(payload, "property").empty()) return str(payload, "property");
  auto key = field(payload, "key");
  if (key.is_string()) return key.get<std::string>();
  if (key.is_object() && field(key, "value").is_string()) return str(key, "value");
  if (!str(payload, "binding").empty()) return str(payload, "binding");
  return "";
}

inline std::pair<std::string, std::string> env_value_summary(const Json& val) {
  if (val.is_null()) return {"null", "null"};
  if (val.is_string()) return {"string", val.get<std::string>().substr(0, 256)};
  if (val.is_boolean()) return {"boolean", val.get<bool>() ? "true" : "false"};
  if (val.is_number()) return {"number", dump(val)};
  if (val.is_object()) {
    auto t = str(val, "type");
    if (!t.empty()) {
      auto inner = field(val, "value");
      std::string pv = inner.is_string() ? inner.get<std::string>().substr(0, 256)
                                         : (inner.is_null() ? str(val, "preview", t) : dump(inner).substr(0, 256));
      return {t, pv};
    }
    return {"object", dump(val).substr(0, 256)};
  }
  return {"array", dump(val).substr(0, 256)};
}

struct EnvCollectResult {
  std::vector<EnvAccess> accesses;
  uint64_t scanned_rows = 0;
  bool truncated = false;
};

struct EnvInvDesc {
  bool configurable = true, enumerable = true, writable = true, is_accessor = false, on_proto = false;
};

inline void load_env_inventory(const fs::path& capture_root,
                               std::unordered_map<std::string, EnvInvDesc>& inventory_map,
                               std::unordered_map<std::string, std::string>& object_id_map,
                               const std::atomic_bool* stop) {
  auto inv_prop_name = [](const Json& prop) -> std::string {
    auto n = str(prop, "name", str(prop, "property"));
    if (!n.empty()) return n;
    auto key = field(prop, "key");
    if (key.is_string()) return key.get<std::string>();
    if (key.is_object() && field(key, "value").is_string()) return str(key, "value");
    return "";
  };
  auto known_global_iface = [](const std::string& prop_name) -> std::string {
    if (prop_name == "navigator") return "Navigator";
    if (prop_name == "document") return "Document";
    if (prop_name == "screen") return "Screen";
    if (prop_name == "performance") return "Performance";
    if (prop_name == "location") return "Location";
    if (prop_name == "history") return "History";
    if (prop_name == "console") return "Console";
    if (prop_name == "crypto") return "Crypto";
    if (prop_name == "localStorage" || prop_name == "sessionStorage") return "Storage";
    if (prop_name == "window" || prop_name == "self" || prop_name == "top" || prop_name == "parent" ||
        prop_name == "frames" || prop_name == "globalThis") return "Window";
    return "";
  };
  auto ingest_inv_props = [&](const std::string& owner, bool is_proto, const Json& props, bool record_global_oids = false) {
    if (owner.empty() || !props.is_array()) return;
    for (const auto& prop : props) {
      const std::string pname = inv_prop_name(prop);
      if (pname.empty()) continue;
      EnvInvDesc d;
      d.configurable = field(prop, "configurable", true) == true;
      d.enumerable = field(prop, "enumerable", true) == true;
      d.writable = field(prop, "writable", true) == true;
      d.is_accessor = field(prop, "hasGetter", false) == true || field(prop, "accessor", false) == true ||
                      str(prop, "kind") == "accessor" || prop.contains("get") || prop.contains("set");
      d.on_proto = is_proto || field(prop, "onPrototype", false) == true;
      inventory_map[owner + "." + pname] = d;
      if (record_global_oids && prop.contains("storedValue") && prop.at("storedValue").is_object()) {
        const auto oid = env_object_id(prop.at("storedValue"));
        const auto iface = known_global_iface(pname);
        if (!oid.empty() && !iface.empty()) {
          const auto rkey = env_realm_oid_key(prop, oid);
          if (!rkey.empty()) object_id_map.try_emplace(rkey, iface);
          object_id_map.try_emplace(oid, iface);
        }
      }
    }
  };
  stream_jsonl_file(capture_root / "catalog/env-inventory.jsonl", stop, [&](const Json& row) {
    const auto& p0 = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
    const auto& p = p0.contains("record") && p0.at("record").is_object() ? p0.at("record") : p0;
    // Production native env-inventory format: {"record":{"interfaces":[{"name":...,"statics":{"object":...,"prototype":...,"properties":[...]},"prototype":{"object":...,"properties":[...]},...}],"global":{"object":...,"properties":[...]}}}
    if (p.contains("interfaces") && p.at("interfaces").is_array()) {
      for (const auto& iface : p.at("interfaces")) {
        if (!iface.is_object()) continue;
        std::string iname = iface.contains("name") ? extract_env_text(iface.at("name")) : std::string();
        if (iname.empty() && iface.contains("interface")) iname = extract_env_text(iface.at("interface"));
        if (iface.contains("prototypeProperties")) ingest_inv_props(iname, true, iface.at("prototypeProperties"));
        if (iface.contains("properties")) ingest_inv_props(iname, true, iface.at("properties"));
        if (iface.contains("ownProperties")) ingest_inv_props(iname, false, iface.at("ownProperties"));
        if (iface.contains("statics") && iface.at("statics").is_object()) {
          const auto& st = iface.at("statics");
          const auto oid = env_object_id(field(st, "object"));
          if (!oid.empty() && !iname.empty()) object_id_map.try_emplace(oid, iname);
          const auto poid = env_object_id(field(st, "prototype"));
          if (!poid.empty() && !iname.empty()) object_id_map.try_emplace(poid, iname + ".prototype");
          if (st.contains("properties")) ingest_inv_props(iname, false, st.at("properties"));
        }
        if (iface.contains("prototype") && iface.at("prototype").is_object()) {
          const auto& pr = iface.at("prototype");
          const auto poid = env_object_id(field(pr, "object"));
          if (!poid.empty() && !iname.empty()) object_id_map.try_emplace(poid, iname + ".prototype");
          if (pr.contains("properties")) ingest_inv_props(iname, true, pr.at("properties"));
        }
      }
    }
    if (p.contains("global") && p.at("global").is_object()) {
      const auto& g = p.at("global");
      if (g.contains("object") && g.at("object").is_object()) {
        const auto oid = str(g.at("object"), "objectId");
        if (!oid.empty()) object_id_map.try_emplace(oid, "Window");
      }
      if (g.contains("prototype") && g.at("prototype").is_object()) {
        const auto oid = str(g.at("prototype"), "objectId");
        if (!oid.empty()) object_id_map.try_emplace(oid, "Window");
      }
      if (g.contains("properties")) ingest_inv_props("Window", false, g.at("properties"), true);
      if (g.contains("ownProperties")) ingest_inv_props("Window", false, g.at("ownProperties"), true);
    }
    // Flat fixture format: {"interface":..., "properties":[...]}
    const std::string owner = str(p, "interface", str(p, "target", str(p, "owner")));
    const bool is_proto = str(p, "holderKind", str(p, "ownerKind")).find("proto") != std::string::npos;
    if (p.contains("properties") && p.at("properties").is_array()) {
      ingest_inv_props(owner, is_proto, p.at("properties"));
    }
    return inventory_map.size() < 200000;
  });
}

inline EnvCollectResult collect_env_accesses(const fs::path& capture_root, const std::string& script_filter,
                                      uint64_t limit, const std::atomic_bool* stop) {
  EnvCollectResult res_out;
  auto& out = res_out.accesses;
  std::unordered_map<std::string, size_t> pending_op;
  uint64_t seq = 0;

  std::unordered_map<std::string, EnvInvDesc> inventory_map;
  std::unordered_map<std::string, std::string> object_id_map;
  load_env_inventory(capture_root, inventory_map, object_id_map, stop);

  auto apply_descriptor = [&](EnvAccess& acc, const Json& payload) {
    if (payload.contains("descriptor") && payload.at("descriptor").is_object()) {
      const auto& d = payload.at("descriptor");
      acc.has_descriptor = true;
      acc.configurable = field(d, "configurable", true) == true;
      acc.enumerable = field(d, "enumerable", true) == true;
      acc.writable = field(d, "writable", true) == true;
      acc.is_accessor = d.contains("get") || d.contains("set") || field(d, "accessor", false) == true;
    }
    if (auto it = inventory_map.find(acc.target + "." + acc.property); it != inventory_map.end()) {
      if (!acc.has_descriptor) {
        acc.has_descriptor = true;
        acc.configurable = it->second.configurable;
        acc.enumerable = it->second.enumerable;
        acc.writable = it->second.writable;
        acc.is_accessor = it->second.is_accessor;
      }
      acc.on_prototype = it->second.on_proto;
    }
    if (field(payload, "exists") == false || field(payload, "absent") == true ||
        str(payload, "prototypeChainState") == "absent" || str(payload, "absenceStatus") == "confirmed-absent") {
      acc.confirmed_absent = true;
    }
  };

  auto ingest_env_row = [&](const Json& row) -> bool {
    const auto kind = str(row, "kind");
    const auto payload = field(row, "payload", Json::object());
    if (!payload.is_object()) return true;
    const auto source = field(payload, "source", Json::object());
    const auto script_url = !str(payload, "scriptUrl").empty() ? str(payload, "scriptUrl")
                          : (!str(source, "scriptUrl").empty() ? str(source, "scriptUrl") : str(source, "url"));
    if (!script_filter.empty() && script_url.find(script_filter) == std::string::npos) return true;

    if (kind == "native-property-entry" || kind == "native-query-entry") {
      auto prop = env_property_name(payload);
      if (prop.empty()) return true;
      if (out.size() >= limit) { res_out.truncated = true; return false; }
      EnvAccess acc;
      acc.target = env_receiver_name(payload, &object_id_map);
      acc.property = prop;
      acc.operation = str(payload, "operation", kind);
      acc.script_url = script_url;
      acc.seq = ++seq;
      apply_descriptor(acc, payload);
      const auto op_id = str(payload, "operationId");
      if (!op_id.empty()) pending_op[op_id] = out.size();
      out.push_back(std::move(acc));
    } else if (kind == "native-property-exit" || kind == "native-query-exit" || kind == "native-property-interrupted") {
      const auto op_id = str(payload, "operationId");
      auto it = pending_op.find(op_id);
      if (it != pending_op.end() && it->second < out.size()) {
        auto& acc = out[it->second];
        apply_descriptor(acc, payload);
        if (kind == "native-property-interrupted") {
          acc.error_name = str(field(payload, "exception"), "name", "Error");
        } else {
          if (kind == "native-query-exit" && str(payload, "outcome") == "absent") {
            acc.confirmed_absent = true;
          }
          if (payload.contains("result") || payload.contains("accumulatorAfter")) {
            auto res = payload.contains("result") ? payload.at("result") : field(payload, "accumulatorAfter");
            auto [vt, vp] = env_value_summary(res);
            acc.value_type = std::move(vt);
            acc.value_preview = std::move(vp);
            propagate_env_result_oid(acc.target, acc.property, payload, object_id_map);
          }
        }
        pending_op.erase(it);
      }
    } else {
      auto prop = env_property_name(payload);
      if (prop.empty()) return true;
      if (out.size() >= limit) { res_out.truncated = true; return false; }
      EnvAccess acc;
      acc.target = env_receiver_name(payload, &object_id_map);
      acc.property = prop;
      acc.operation = str(payload, "kind", kind);
      auto res = payload.contains("result") ? payload.at("result") : field(payload, "value");
      if (res.is_null() && (!str(payload, "valueType").empty() || !str(payload, "valuePreview").empty())) {
        acc.value_type = str(payload, "valueType");
        acc.value_preview = str(payload, "valuePreview");
      } else {
        auto [vt, vp] = env_value_summary(res);
        acc.value_type = std::move(vt);
        acc.value_preview = std::move(vp);
      }
      acc.error_name = str(payload, "error");
      acc.script_url = script_url;
      acc.seq = ++seq;
      apply_descriptor(acc, payload);
      out.push_back(std::move(acc));
    }
    return true;
  };
  res_out.scanned_rows = stream_jsonl_file(capture_root / "events/env.jsonl", stop, ingest_env_row);
  if (!res_out.truncated && fs::is_regular_file(capture_root / "events/env-absent.jsonl")) {
    res_out.scanned_rows += stream_jsonl_file(capture_root / "events/env-absent.jsonl", stop, ingest_env_row);
  }
  return res_out;
}

inline std::string synthesize_env_patch_js(const std::vector<EnvAccess>& accesses) {
  struct Entry {
    std::string target;
    std::string prop;
    std::string type;
    std::string preview;
    std::string error;
    uint64_t hits = 0;
    bool confirmed_absent = false;
    bool has_descriptor = false;
    bool configurable = true;
    bool enumerable = true;
    bool writable = true;
    bool is_accessor = false;
    bool on_prototype = false;
  };
  std::vector<std::string> order;
  std::map<std::string, Entry> dedup;
  for (const auto& a : accesses) {
    std::string key = a.target + "." + a.property;
    auto it = dedup.find(key);
    if (it == dedup.end()) {
      order.push_back(key);
      dedup.emplace(key, Entry{a.target, a.property, a.value_type, a.value_preview, a.error_name, 1,
                               a.confirmed_absent, a.has_descriptor, a.configurable, a.enumerable, a.writable, a.is_accessor, a.on_prototype});
    } else {
      ++it->second.hits;
      if (it->second.type.empty() && !a.value_type.empty()) {
        it->second.type = a.value_type;
        it->second.preview = a.value_preview;
      }
      if (a.has_descriptor && !it->second.has_descriptor) {
        it->second.has_descriptor = true;
        it->second.configurable = a.configurable;
        it->second.enumerable = a.enumerable;
        it->second.writable = a.writable;
        it->second.is_accessor = a.is_accessor;
      }
      if (a.on_prototype) it->second.on_prototype = true;
      if (a.confirmed_absent) it->second.confirmed_absent = true;
    }
  }
  static const std::unordered_map<std::string, std::pair<std::string, std::string>> kWebIdlInterfaces{
      {"Navigator", {"Navigator", "navigator"}},
      {"navigator", {"Navigator", "navigator"}},
      {"Screen", {"Screen", "screen"}},
      {"screen", {"Screen", "screen"}},
      {"Document", {"Document", "document"}},
      {"document", {"Document", "document"}},
      {"Location", {"Location", "location"}},
      {"location", {"Location", "location"}},
      {"History", {"History", "history"}},
      {"history", {"History", "history"}},
      {"Performance", {"Performance", "performance"}},
      {"performance", {"Performance", "performance"}},
      {"Storage", {"Storage", "localStorage"}},
      {"localStorage", {"Storage", "localStorage"}},
      {"sessionStorage", {"Storage", "sessionStorage"}},
      {"Crypto", {"Crypto", "crypto"}},
      {"crypto", {"Crypto", "crypto"}},
      {"SubtleCrypto", {"SubtleCrypto", "__subtleCrypto"}},
      {"HTMLCanvasElement", {"HTMLCanvasElement", "__canvas"}},
      {"CanvasRenderingContext2D", {"CanvasRenderingContext2D", "__ctx2d"}},
      {"WebGLRenderingContext", {"WebGLRenderingContext", "__webgl"}},
      {"WebGL2RenderingContext", {"WebGL2RenderingContext", "__webgl2"}},
      {"OffscreenCanvas", {"OffscreenCanvas", "__offscreenCanvas"}},
      {"AudioContext", {"AudioContext", "__audioCtx"}},
      {"OfflineAudioContext", {"OfflineAudioContext", "__offlineAudioCtx"}},
      {"AnalyserNode", {"AnalyserNode", "__analyserNode"}},
      {"DynamicsCompressorNode", {"DynamicsCompressorNode", "__compressorNode"}},
      {"RTCPeerConnection", {"RTCPeerConnection", "__rtcPeer"}},
      {"RTCDataChannel", {"RTCDataChannel", "__rtcChannel"}},
      {"Permissions", {"Permissions", "__permissions"}},
      {"PermissionStatus", {"PermissionStatus", "__permissionStatus"}},
      {"PluginArray", {"PluginArray", "__plugins"}},
      {"Plugin", {"Plugin", "__plugin"}},
      {"MimeTypeArray", {"MimeTypeArray", "__mimeTypes"}},
      {"MimeType", {"MimeType", "__mimeType"}},
      {"NavigatorUAData", {"NavigatorUAData", "__userAgentData"}},
      {"FontFaceSet", {"FontFaceSet", "__fonts"}},
      {"FontFace", {"FontFace", "__fontFace"}},
      {"Element", {"Element", "__element"}},
      {"HTMLElement", {"HTMLElement", "__htmlElement"}},
      {"HTMLIFrameElement", {"HTMLIFrameElement", "__iframeElement"}},
      {"Worker", {"Worker", "__worker"}},
      {"ServiceWorkerContainer", {"ServiceWorkerContainer", "__serviceWorker"}},
      {"BroadcastChannel", {"BroadcastChannel", "__broadcastChannel"}},
      {"IDBFactory", {"IDBFactory", "indexedDB"}},
      {"indexedDB", {"IDBFactory", "indexedDB"}},
      {"VisualViewport", {"VisualViewport", "visualViewport"}},
      {"visualViewport", {"VisualViewport", "visualViewport"}},
      {"MediaDevices", {"MediaDevices", "__mediaDevices"}},
      {"BatteryManager", {"BatteryManager", "__batteryManager"}},
      {"Geolocation", {"Geolocation", "__geolocation"}},
      {"Clipboard", {"Clipboard", "__clipboard"}},
      {"SpeechSynthesis", {"SpeechSynthesis", "speechSynthesis"}},
      {"Gamepad", {"Gamepad", "__gamepad"}},
      {"XMLHttpRequest", {"XMLHttpRequest", "__xhr"}},
      {"WebSocket", {"WebSocket", "__websocket"}},
  };
  std::ostringstream js;
  js << "// Auto-synthesized WebIDL browser-truth environment patch skeleton (v8trace/env-diff/2)\n"
     << "// Observed entries: " << order.size() << "\n"
     << "export function installObservedEnvPatch(root = globalThis) {\n"
     << "  const origToString = Function.prototype.toString;\n"
     << "  const nativeNames = new WeakMap();\n"
     << "  const makeNative = (fn, name) => {\n"
     << "    nativeNames.set(fn, `function ${name}() { [native code] }`);\n"
     << "    return fn;\n"
     << "  };\n"
     << "  try {\n"
     << "    Function.prototype.toString = makeNative(function toString() {\n"
     << "      return nativeNames.has(this) ? nativeNames.get(this) : origToString.call(this);\n"
     << "    }, 'toString');\n"
     << "  } catch (_) {}\n"
     << "  const ensureInterface = (ctorName, instanceName) => {\n"
     << "    let Ctor = root[ctorName];\n"
     << "    if (typeof Ctor !== 'function') {\n"
     << "      Ctor = makeNative(function() { throw new TypeError('Illegal constructor'); }, ctorName);\n"
     << "      Object.defineProperty(Ctor.prototype, Symbol.toStringTag, { value: ctorName, configurable: true });\n"
     << "      Object.defineProperty(root, ctorName, { value: Ctor, configurable: true, writable: true, enumerable: false });\n"
     << "    }\n"
     << "    if (!root[instanceName]) {\n"
     << "      const inst = Object.create(Ctor.prototype);\n"
     << "      Object.defineProperty(root, instanceName, { value: inst, configurable: true, enumerable: true, writable: false });\n"
     << "    }\n"
     << "    return { ctor: Ctor, proto: Ctor.prototype, instance: root[instanceName] };\n"
     << "  };\n"
     << "  const defineProp = (obj, prop, val, desc = {}) => {\n"
     << "    const cfg = desc.configurable !== undefined ? desc.configurable : true;\n"
     << "    const enu = desc.enumerable !== undefined ? desc.enumerable : true;\n"
     << "    try {\n"
     << "      if (desc.accessor) {\n"
     << "        const getter = makeNative(function() {\n"
     << "          if (desc.brand && !(this instanceof desc.brand)) throw new TypeError('Illegal invocation');\n"
     << "          return val;\n"
     << "        }, 'get ' + prop);\n"
     << "        Object.defineProperty(obj, prop, { get: getter, configurable: cfg, enumerable: enu });\n"
     << "      } else {\n"
     << "        const wri = desc.writable !== undefined ? desc.writable : true;\n"
     << "        Object.defineProperty(obj, prop, { value: val, configurable: cfg, enumerable: enu, writable: wri });\n"
     << "      }\n"
     << "    } catch (_) {}\n"
     << "  };\n";

  std::set<std::string> ensured_ifaces;
  std::set<std::string> ensured_plain{"globalThis", "Window", "window"};
  for (const auto& key : order) {
    const auto& e = dedup.at(key);
    if (e.confirmed_absent) {
      js << "  // [REAL ABSENT] Do NOT define " << e.target << "." << e.prop << " (probed absent in baseline, hits=" << e.hits << ")\n";
      continue;
    }
    std::string host_expr;
    std::string brand_expr;
    bool use_accessor = e.is_accessor;
    if (auto it = kWebIdlInterfaces.find(e.target); it != kWebIdlInterfaces.end()) {
      const auto& [ctor_name, inst_name] = it->second;
      const std::string var_name = "__iface_" + ctor_name;
      if (ensured_ifaces.insert(ctor_name).second) {
        js << "  const " << var_name << " = ensureInterface(" << js_quote_string(ctor_name) << ", " << js_quote_string(inst_name) << ");\n";
      }
      const bool proto_target = e.on_prototype || e.is_accessor || e.type == "function";
      host_expr = proto_target ? (var_name + ".proto") : (var_name + ".instance");
      brand_expr = var_name + ".ctor";
      if (e.type != "function") use_accessor = true;
    } else if (e.target == "Window" || e.target == "window" || e.target == "globalThis") {
      host_expr = "root";
    } else {
      host_expr = "root[" + js_quote_string(e.target) + "]";
      if (ensured_plain.insert(e.target).second) {
        js << "  if (!" << host_expr << ") " << host_expr << " = {};\n";
      }
    }

    std::string val_expr = "undefined";
    if (e.type == "string") val_expr = js_quote_string(e.preview);
    else if (e.type == "boolean") val_expr = (e.preview == "true" ? "true" : "false");
    else if (e.type == "number") val_expr = e.preview.empty() ? "0" : e.preview;
    else if (e.type == "function") {
      val_expr = "makeNative(function " + (is_valid_js_identifier(e.prop) ? e.prop : "") + "() { return undefined; }, " + js_quote_string(e.prop) + ")";
      use_accessor = false;
    }
    else if (e.type == "object") val_expr = "{}";
    else if (e.type == "array") val_expr = "[]";
    else if (e.type == "null") val_expr = "null";

    js << "  defineProp(" << host_expr << ", " << js_quote_string(e.prop) << ", " << val_expr
       << ", { configurable: " << (e.configurable ? "true" : "false")
       << ", enumerable: " << (e.enumerable ? "true" : "false")
       << ", writable: " << (e.writable ? "true" : "false")
       << ", accessor: " << (use_accessor ? "true" : "false");
    if (!brand_expr.empty() && use_accessor) js << ", brand: " << brand_expr;
    js << " }); // hits=" << e.hits;
    if (!e.error.empty()) js << " error=" << e.error;
    js << "\n";
  }
  js << "  return root;\n}\n";
  return js.str();
}

inline std::string html_escape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 32);
  for (char c : s) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&#39;"; break;
      default: out.push_back(c); break;
    }
  }
  return out;
}

inline std::string script_safe_json(const Json& j) {
  std::string s = dump(j);
  std::string out;
  out.reserve(s.size() + 16);
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '<' && i + 1 < s.size() && (s[i + 1] == '/' || s[i + 1] == '!')) {
      out += "\\u003c";
    } else {
      out.push_back(s[i]);
    }
  }
  return out;
}

}  // namespace v8trace::arsenal_detail
