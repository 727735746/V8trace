#include "v8trace/js_ast.h"
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace v8trace {
namespace {

bool is_id_start(unsigned char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}

bool is_id_part(unsigned char c) noexcept {
  return is_id_start(c) || (c >= '0' && c <= '9');
}

bool regex_can_follow(const std::vector<JsToken>& toks) {
  if (toks.empty()) return true;
  const auto& last = toks.back();
  if (last.kind == JsTokenKind::Identifier) {
    static const std::unordered_set<std::string_view> kExprPrefix{
        "return", "case", "throw", "in", "of", "typeof", "void", "delete",
        "new", "else", "do", "yield", "await", "export", "default"};
    return kExprPrefix.contains(last.text);
  }
  if (last.kind == JsTokenKind::Punctuator) {
    const auto& p = last.text;
    if (p == ")") {
      // After `if (...)`, `while (...)`, `for (...)`, `with (...)`, a `/` begins a regex literal.
      int depth = 0;
      for (size_t k = toks.size(); k-- > 0;) {
        if (toks[k].kind == JsTokenKind::Punctuator) {
          if (toks[k].text == ")") ++depth;
          else if (toks[k].text == "(" && --depth == 0) {
            if (k > 0 && toks[k - 1].kind == JsTokenKind::Identifier) {
              const auto& kw = toks[k - 1].text;
              return kw == "if" || kw == "while" || kw == "for" || kw == "with";
            }
            return false;
          }
        }
      }
      return false;
    }
    if (p == "}") return true;
    return p != "]" && p != "++" && p != "--";
  }
  return false;
}

int hex_nibble(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

void append_utf8_cp(std::string& out, uint32_t cp) {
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

std::optional<std::string> unquote_js_string(std::string_view raw) {
  if (raw.size() < 2) return std::nullopt;
  const char q = raw.front();
  if ((q != '\'' && q != '"') || raw.back() != q) return std::nullopt;
  std::string out;
  out.reserve(raw.size() - 2);
  for (size_t i = 1; i + 1 < raw.size(); ++i) {
    if (raw[i] == '\\' && i + 2 < raw.size()) {
      char n = raw[++i];
      switch (n) {
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case '\\': out.push_back('\\'); break;
        case '\'': out.push_back('\''); break;
        case '"': out.push_back('"'); break;
        case 'x':
          if (i + 2 < raw.size() - 1) {
            int h1 = hex_nibble(raw[i + 1]), h2 = hex_nibble(raw[i + 2]);
            if (h1 >= 0 && h2 >= 0) {
              append_utf8_cp(out, static_cast<uint32_t>((h1 << 4) | h2));
              i += 2;
              break;
            }
          }
          out.push_back(n);
          break;
        case 'u':
          if (i + 1 < raw.size() - 1 && raw[i + 1] == '{') {
            size_t end_b = raw.find('}', i + 2);
            if (end_b != std::string_view::npos && end_b < raw.size() - 1 && end_b > i + 2 && end_b - (i + 2) <= 6) {
              uint32_t cp = 0;
              bool ok = true;
              for (size_t k = i + 2; k < end_b; ++k) {
                int h = hex_nibble(raw[k]);
                if (h < 0) { ok = false; break; }
                cp = (cp << 4) | static_cast<uint32_t>(h);
              }
              if (ok && cp <= 0x10FFFFu) {
                append_utf8_cp(out, cp);
                i = end_b;
                break;
              }
            }
          } else if (i + 4 < raw.size() - 1) {
            int h1 = hex_nibble(raw[i + 1]), h2 = hex_nibble(raw[i + 2]);
            int h3 = hex_nibble(raw[i + 3]), h4 = hex_nibble(raw[i + 4]);
            if (h1 >= 0 && h2 >= 0 && h3 >= 0 && h4 >= 0) {
              append_utf8_cp(out, static_cast<uint32_t>((h1 << 12) | (h2 << 8) | (h3 << 4) | h4));
              i += 4;
              break;
            }
          }
          out.push_back(n);
          break;
        default: out.push_back(n); break;
      }
    } else {
      out.push_back(raw[i]);
    }
  }
  return out;
}

std::string quote_js_string(std::string_view s) {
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
      default: out.push_back(static_cast<char>(c)); break;
    }
  }
  out.push_back('"');
  return out;
}

std::optional<int64_t> parse_js_int(std::string_view tok) {
  if (tok.empty()) return std::nullopt;
  if (tok.back() == 'n') return std::nullopt;
  if (tok.find('.') != std::string_view::npos) return std::nullopt;
  std::string s;
  s.reserve(tok.size());
  for (char c : tok) if (c != '_') s.push_back(c);
  if (s.empty()) return std::nullopt;
  if ((s.find('e') != std::string::npos || s.find('E') != std::string::npos) &&
      !(s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))) {
    return std::nullopt;
  }
  try {
    size_t pos = 0;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'b' || s[1] == 'B')) {
      long long v = std::stoll(s.substr(2), &pos, 2);
      if (pos == s.size() - 2) return static_cast<int64_t>(v);
      return std::nullopt;
    }
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'o' || s[1] == 'O')) {
      long long v = std::stoll(s.substr(2), &pos, 8);
      if (pos == s.size() - 2) return static_cast<int64_t>(v);
      return std::nullopt;
    }
    long long v = std::stoll(s, &pos, 0);
    if (pos == s.size()) return static_cast<int64_t>(v);
  } catch (...) {}
  return std::nullopt;
}

// Find matching closing bracket/paren/brace index starting at open_idx.
std::optional<size_t> find_matching(const std::vector<JsToken>& toks, size_t open_idx, std::string_view open_p, std::string_view close_p) {
  if (open_idx >= toks.size() || toks[open_idx].kind != JsTokenKind::Punctuator || toks[open_idx].text != open_p) return std::nullopt;
  int depth = 0;
  for (size_t i = open_idx; i < toks.size(); ++i) {
    if (toks[i].kind == JsTokenKind::Punctuator) {
      if (toks[i].text == open_p) ++depth;
      else if (toks[i].text == close_p) {
        if (--depth == 0) return i;
      }
    }
  }
  return std::nullopt;
}

struct ReplacementSpan {
  size_t start = 0;
  size_t end = 0;
  std::string replacement;
};

std::string apply_spans(std::string_view src, std::vector<ReplacementSpan> spans) {
  if (spans.empty()) return std::string(src);
  std::sort(spans.begin(), spans.end(), [](const ReplacementSpan& a, const ReplacementSpan& b) {
    if (a.start != b.start) return a.start < b.start;
    return a.end > b.end;
  });
  std::string out;
  out.reserve(src.size());
  size_t cursor = 0;
  for (const auto& sp : spans) {
    if (sp.start < cursor || sp.end > src.size() || sp.start > sp.end) continue;
    out.append(src.data() + cursor, sp.start - cursor);
    out += sp.replacement;
    cursor = sp.end;
  }
  if (cursor < src.size()) out.append(src.data() + cursor, src.size() - cursor);
  return out;
}

// Lexical scope tree for safe identifier resolution (prevents cross-function short-name collisions).
struct ScopeInfo {
  int parent = -1;
  size_t open_tok = 0;
  size_t close_tok = 0;
  std::unordered_set<std::string> locals;
};

struct ScopeIndex {
  std::vector<ScopeInfo> scopes;
  std::vector<int> token_scope;

  static ScopeIndex build(const std::vector<JsToken>& toks) {
    ScopeIndex idx;
    idx.scopes.push_back({-1, 0, toks.size(), {}});
    idx.token_scope.assign(toks.size(), 0);
    std::vector<int> stack{0};
    auto is_decl = [](const JsToken& t) {
      return t.kind == JsTokenKind::Identifier &&
             (t.text == "var" || t.text == "let" || t.text == "const");
    };
    for (size_t i = 0; i < toks.size(); ++i) {
      const int cur = stack.back();
      idx.token_scope[i] = cur;
      // Function parameters belong to the body scope following ')'
      if (toks[i].kind == JsTokenKind::Identifier && toks[i].text == "function") {
        size_t p = i + 1;
        if (p < toks.size() && toks[p].kind == JsTokenKind::Identifier) {
          idx.scopes[cur].locals.insert(toks[p].text);
          ++p;
        }
        if (p < toks.size() && toks[p].text == "(") {
          if (auto pclose = find_matching(toks, p, "(", ")")) {
            if (*pclose + 1 < toks.size() && toks[*pclose + 1].text == "{") {
              if (auto bclose = find_matching(toks, *pclose + 1, "{", "}")) {
                // Pre-register params into the scope we'll open at *pclose + 1
                // Handled below when we encounter '{'
                (void)bclose;
              }
            }
          }
        }
      }
      if (is_decl(toks[i]) && i + 1 < toks.size()) {
        // Register single, comma-separated, and shallow destructuring declarations in current scope.
        int pd = 0, bd = 0, cd = 0;
        bool expect_binding = true;
        for (size_t dk = i + 1; dk < toks.size(); ++dk) {
          const auto& dt = toks[dk];
          if (pd == 0 && bd == 0 && cd == 0 && (dt.text == ";" || dt.text == "in" || dt.text == "of")) break;
          if (dt.text == "(") { ++pd; expect_binding = false; continue; }
          if (dt.text == ")") { if (pd > 0) --pd; continue; }
          if (dt.text == "[") { ++bd; continue; }
          if (dt.text == "]") { if (bd > 0) --bd; continue; }
          if (dt.text == "{") { ++cd; continue; }
          if (dt.text == "}") { if (cd > 0) --cd; else break; continue; }
          if (pd == 0 && bd == 0 && cd == 0) {
            if (dt.text == "=") { expect_binding = false; continue; }
            if (dt.text == ",") { expect_binding = true; continue; }
            if (expect_binding && dt.kind == JsTokenKind::Identifier) {
              idx.scopes[cur].locals.insert(dt.text);
              expect_binding = false;
            }
          } else if (pd == 0 && expect_binding && dt.kind == JsTokenKind::Identifier) {
            if (dk + 1 >= toks.size() || toks[dk + 1].text != ":") {
              idx.scopes[cur].locals.insert(dt.text);
            }
          }
        }
      }
      if (toks[i].kind == JsTokenKind::Punctuator && toks[i].text == "{") {
        auto close = find_matching(toks, i, "{", "}");
        const int next_id = static_cast<int>(idx.scopes.size());
        ScopeInfo info{cur, i, close.value_or(toks.size()), {}};
        // Register params for function (...), function* (...), catch (e), arrow (...)=> {, and x => {
        if (i >= 2 && toks[i - 1].text == "=>") {
          if (i >= 3 && toks[i - 2].kind == JsTokenKind::Identifier) {
            info.locals.insert(toks[i - 2].text);
          } else if (i >= 3 && toks[i - 2].text == ")") {
            int pd = 0;
            size_t k = i - 2;
            while (true) {
              if (toks[k].text == ")") ++pd;
              else if (toks[k].text == "(" && --pd == 0) break;
              if (k == 0) break;
              --k;
            }
            if (pd == 0) {
              for (size_t pk = k + 1; pk < i - 2; ++pk) {
                if (toks[pk].kind == JsTokenKind::Identifier &&
                    (pk == k + 1 || toks[pk - 1].text == "," || toks[pk - 1].text == "..." || toks[pk - 1].text == "{" || toks[pk - 1].text == "[")) {
                  info.locals.insert(toks[pk].text);
                }
              }
            }
          }
        } else if (i >= 2 && toks[i - 1].text == ")") {
          int pd = 0;
          size_t k = i - 1;
          while (true) {
            if (toks[k].text == ")") ++pd;
            else if (toks[k].text == "(") { if (--pd == 0) break; }
            if (k == 0) break;
            --k;
          }
          bool is_param_list = false;
          if (pd == 0 && k > 0) {
            const auto& prev = toks[k - 1].text;
            if (prev == "function" || prev == "catch") is_param_list = true;
            else if (k >= 2 && toks[k - 2].text == "function" && (toks[k - 1].kind == JsTokenKind::Identifier || prev == "*")) is_param_list = true;
            else if (k >= 3 && toks[k - 3].text == "function" && toks[k - 2].text == "*" && toks[k - 1].kind == JsTokenKind::Identifier) is_param_list = true;
          }
          if (is_param_list) {
            for (size_t pk = k + 1; pk < i - 1; ++pk) {
              if (toks[pk].kind == JsTokenKind::Identifier &&
                  (pk == k + 1 || toks[pk - 1].text == "," || toks[pk - 1].text == "...")) {
                info.locals.insert(toks[pk].text);
              }
            }
          }
        }
        idx.scopes.push_back(std::move(info));
        stack.push_back(next_id);
        idx.token_scope[i] = next_id;
      } else if (toks[i].kind == JsTokenKind::Punctuator && toks[i].text == "}") {
        if (stack.size() > 1) stack.pop_back();
      }
    }
    return idx;
  }

  // Returns true if decl_scope is visible at use_tok without being shadowed by an intermediate local/param.
  bool visible(int decl_scope, size_t use_tok, const std::string& name) const {
    if (use_tok >= token_scope.size() || decl_scope < 0 || decl_scope >= static_cast<int>(scopes.size())) return false;
    int cur = token_scope[use_tok];
    while (cur >= 0) {
      if (cur == decl_scope) return true;
      if (scopes[cur].locals.contains(name)) return false;
      cur = scopes[cur].parent;
    }
    return false;
  }
};

// Pass 1: Scope-aware obfuscator proxy objects & arithmetic wrapper functions.
// Handles:
//   const _0xObj = { 'aBc': 'literal', 'xYz': function(a, b) { return a ^ b; }, 'cAl': function(fn, a) { return fn(a); } };
//   function _0xWrap(a, b) { return _0xDec(a - 0x10, b); }
uint64_t pass_fold_proxies(std::string& code) {
  auto toks = tokenize_js(code);
  if (toks.size() < 6) return 0;
  const auto scope_idx = ScopeIndex::build(toks);

  struct ObjPropProxy {
    enum class Kind { Literal, BinOp, CallFwd } kind = Kind::Literal;
    std::string literal;
    std::string bin_op;
  };
  struct ScopedObjProxy {
    int scope_id = 0;
    size_t decl_end_tok = 0;
    std::unordered_map<std::string, ObjPropProxy> props;
  };
  // objName -> list of scoped definitions
  std::unordered_map<std::string, std::vector<ScopedObjProxy>> obj_proxies;

  struct FnWrapper {
    int scope_id = 0;
    std::string callee;
    std::vector<std::string> params;
    // Per call argument expression template: either param index + optional int delta, or raw literal
    struct ArgSpec {
      int param_index = -1;
      int64_t delta = 0;
      std::string raw;
    };
    std::vector<ArgSpec> args;
  };
  std::unordered_map<std::string, std::vector<FnWrapper>> fn_wrappers;

  auto is_decl_kw = [](const JsToken& t) {
    return t.kind == JsTokenKind::Identifier && (t.text == "var" || t.text == "let" || t.text == "const");
  };

  for (size_t i = 0; i + 5 < toks.size(); ++i) {
    // Pattern A: var/let/const OBJ = { 'k': 'v' | function(a,b){return a OP b;} | function(f,a,...){return f(a,...);} };
    if (is_decl_kw(toks[i]) && toks[i + 1].kind == JsTokenKind::Identifier &&
        toks[i + 2].kind == JsTokenKind::Punctuator && toks[i + 2].text == "=" &&
        toks[i + 3].kind == JsTokenKind::Punctuator && toks[i + 3].text == "{") {
      auto close = find_matching(toks, i + 3, "{", "}");
      if (!close) continue;
      const std::string obj_name = toks[i + 1].text;
      std::unordered_map<std::string, ObjPropProxy> props;
      size_t j = i + 4;
      while (j < *close) {
        std::string key;
        if (toks[j].kind == JsTokenKind::String) {
          auto uq = unquote_js_string(toks[j].text);
          if (uq) key = *uq;
        } else if (toks[j].kind == JsTokenKind::Identifier) {
          key = toks[j].text;
        }
        if (key.empty() || j + 2 >= *close || toks[j + 1].text != ":") { ++j; continue; }
        size_t val_idx = j + 2;
        if (toks[val_idx].kind == JsTokenKind::String || toks[val_idx].kind == JsTokenKind::Number) {
          props[key] = {ObjPropProxy::Kind::Literal, toks[val_idx].text, ""};
          j = val_idx + 1;
        } else if (toks[val_idx].kind == JsTokenKind::Identifier && toks[val_idx].text == "function" &&
                   val_idx + 1 < *close && toks[val_idx + 1].text == "(") {
          auto pclose = find_matching(toks, val_idx + 1, "(", ")");
          if (pclose && *pclose + 1 < *close && toks[*pclose + 1].text == "{") {
            auto bclose = find_matching(toks, *pclose + 1, "{", "}");
            if (bclose && *bclose < *close) {
              std::vector<std::string> ps;
              for (size_t k = val_idx + 2; k < *pclose; ++k) {
                if (toks[k].kind == JsTokenKind::Identifier) ps.push_back(toks[k].text);
              }
              // Body: return a OP b; or return f(a, ...);
              size_t bs = *pclose + 2;
              if (bs + 3 < *bclose && toks[bs].kind == JsTokenKind::Identifier && toks[bs].text == "return") {
                size_t be = *bclose;
                if (be > bs && toks[be - 1].text == ";") --be;
                if (ps.size() == 2 && be == bs + 4 &&
                    toks[bs + 1].text == ps[0] && toks[bs + 3].text == ps[1] &&
                    toks[bs + 2].kind == JsTokenKind::Punctuator) {
                  static const std::unordered_set<std::string_view> kBinOps{
                      "+", "-", "*", "/", "%", "^", "&", "|", "<<", ">>", ">>>", "===", "!==", "==", "!=", "<", "<=", ">", ">="};
                  if (kBinOps.contains(toks[bs + 2].text)) {
                    props[key] = {ObjPropProxy::Kind::BinOp, "", toks[bs + 2].text};
                  }
                } else if (ps.size() >= 1 && bs + 3 < be && toks[bs + 1].text == ps[0] && toks[bs + 2].text == "(") {
                  auto call_end = find_matching(toks, bs + 2, "(", ")");
                  if (call_end && *call_end + 1 == be) {
                    bool ok = true;
                    size_t arg_idx = 1;
                    for (size_t k = bs + 3; k < *call_end; ++k) {
                      if (toks[k].text == ",") continue;
                      if (arg_idx >= ps.size() || toks[k].text != ps[arg_idx++]) { ok = false; break; }
                    }
                    if (ok && arg_idx == ps.size()) {
                      props[key] = {ObjPropProxy::Kind::CallFwd, "", ""};
                    }
                  }
                }
              }
              j = *bclose + 1;
            } else { ++j; }
          } else { ++j; }
        } else {
          ++j;
        }
        if (j < *close && toks[j].text == ",") ++j;
      }
      if (!props.empty()) {
        obj_proxies[obj_name].push_back({scope_idx.token_scope[i], *close, std::move(props)});
      }
      continue;
    }

    // Pattern B: function WRAP(p0, p1) { return CALLEE(p0 - 0x10, p1); }
    //        or: var/let/const WRAP = function(p0, p1) { return CALLEE(p0 - 0x10, p1); }
    bool is_fn_decl = (toks[i].kind == JsTokenKind::Identifier && toks[i].text == "function" &&
                       toks[i + 1].kind == JsTokenKind::Identifier && toks[i + 2].text == "(");
    bool is_fn_expr = (is_decl_kw(toks[i]) && i + 5 < toks.size() &&
                       toks[i + 1].kind == JsTokenKind::Identifier && toks[i + 2].text == "=" &&
                       toks[i + 3].kind == JsTokenKind::Identifier && toks[i + 3].text == "function" &&
                       toks[i + 4].text == "(");
    if (is_fn_decl || is_fn_expr) {
      const size_t open_paren = is_fn_decl ? (i + 2) : (i + 4);
      auto pclose = find_matching(toks, open_paren, "(", ")");
      if (!pclose || *pclose + 1 >= toks.size() || toks[*pclose + 1].text != "{") continue;
      auto bclose = find_matching(toks, *pclose + 1, "{", "}");
      if (!bclose) continue;
      const std::string wrap_name = toks[i + 1].text;
      std::vector<std::string> params;
      bool params_ok = true;
      for (size_t k = open_paren + 1; k < *pclose; ++k) {
        if (toks[k].text == ",") continue;
        if (toks[k].kind == JsTokenKind::Identifier) params.push_back(toks[k].text);
        else { params_ok = false; break; }
      }
      if (!params_ok || params.empty()) continue;
      size_t bs = *pclose + 2;
      size_t be = *bclose;
      if (be > bs && toks[be - 1].text == ";") --be;
      if (bs + 3 < be && toks[bs].text == "return" && toks[bs + 1].kind == JsTokenKind::Identifier &&
          toks[bs + 1].text != wrap_name && toks[bs + 2].text == "(") {
        auto cclose = find_matching(toks, bs + 2, "(", ")");
        if (cclose && *cclose + 1 == be) {
          FnWrapper fw;
          fw.scope_id = scope_idx.token_scope[i];
          fw.callee = toks[bs + 1].text;
          fw.params = params;
          size_t k = bs + 3;
          bool ok = true;
          while (k < *cclose) {
            size_t aend = k;
            int depth = 0;
            while (aend < *cclose) {
              if (toks[aend].text == "(" || toks[aend].text == "[" || toks[aend].text == "{") ++depth;
              else if (toks[aend].text == ")" || toks[aend].text == "]" || toks[aend].text == "}") --depth;
              else if (depth == 0 && toks[aend].text == ",") break;
              ++aend;
            }
            FnWrapper::ArgSpec spec;
            auto find_param = [&](const std::string& nm) -> int {
              for (size_t pi = 0; pi < params.size(); ++pi) if (params[pi] == nm) return static_cast<int>(pi);
              return -1;
            };
            if (aend == k + 1 && toks[k].kind == JsTokenKind::Identifier && find_param(toks[k].text) >= 0) {
              spec.param_index = find_param(toks[k].text);
              spec.delta = 0;
            } else if (aend == k + 3 && toks[k].kind == JsTokenKind::Identifier && find_param(toks[k].text) >= 0 &&
                       (toks[k + 1].text == "+" || toks[k + 1].text == "-") && toks[k + 2].kind == JsTokenKind::Number) {
              auto iv = parse_js_int(toks[k + 2].text);
              if (!iv) { ok = false; break; }
              spec.param_index = find_param(toks[k].text);
              spec.delta = (toks[k + 1].text == "-") ? -(*iv) : (*iv);
            } else if (aend == k + 1 && (toks[k].kind == JsTokenKind::Number || toks[k].kind == JsTokenKind::String)) {
              spec.raw = toks[k].text;
            } else {
              ok = false;
              break;
            }
            fw.args.push_back(std::move(spec));
            k = (aend < *cclose) ? aend + 1 : aend;
          }
          if (ok && !fw.args.empty()) fn_wrappers[wrap_name].push_back(std::move(fw));
        }
      }
    }
  }

  if (obj_proxies.empty() && fn_wrappers.empty()) return 0;

  // Replace call / member sites with lexical scope resolution
  std::vector<ReplacementSpan> spans;
  uint64_t folded = 0;
  for (size_t i = 0; i + 2 < toks.size(); ++i) {
    // 1. OBJ['prop'] or OBJ.prop
    if (toks[i].kind == JsTokenKind::Identifier && obj_proxies.contains(toks[i].text)) {
      if (i > 0 && toks[i - 1].text == ".") continue;
      const ScopedObjProxy* matched_proxy = nullptr;
      for (const auto& cand : obj_proxies.at(toks[i].text)) {
        if (i > cand.decl_end_tok && scope_idx.visible(cand.scope_id, i, toks[i].text)) {
          matched_proxy = &cand;
        }
      }
      if (!matched_proxy) continue;
      const auto& pmap = matched_proxy->props;
      std::string prop;
      size_t prop_end_tok = 0;
      if (toks[i + 1].text == "." && i + 2 < toks.size() && toks[i + 2].kind == JsTokenKind::Identifier) {
        prop = toks[i + 2].text;
        prop_end_tok = i + 2;
      } else if (toks[i + 1].text == "[" && i + 3 < toks.size() && toks[i + 2].kind == JsTokenKind::String && toks[i + 3].text == "]") {
        auto uq = unquote_js_string(toks[i + 2].text);
        if (uq) { prop = *uq; prop_end_tok = i + 3; }
      }
      if (!prop.empty() && pmap.contains(prop)) {
        const auto& pr = pmap.at(prop);
        // Never rewrite LHS of assignment
        if (prop_end_tok + 1 < toks.size() && toks[prop_end_tok + 1].text == "=") continue;
        if (pr.kind == ObjPropProxy::Kind::Literal) {
          spans.push_back({toks[i].start, toks[prop_end_tok].end, pr.literal});
          ++folded;
          i = prop_end_tok;
          continue;
        }
        if (prop_end_tok + 1 < toks.size() && toks[prop_end_tok + 1].text == "(") {
          auto cclose = find_matching(toks, prop_end_tok + 1, "(", ")");
          if (cclose) {
            std::vector<std::string> call_args;
            size_t k = prop_end_tok + 2;
            while (k < *cclose) {
              size_t aend = k;
              int depth = 0;
              while (aend < *cclose) {
                if (toks[aend].text == "(" || toks[aend].text == "[" || toks[aend].text == "{") ++depth;
                else if (toks[aend].text == ")" || toks[aend].text == "]" || toks[aend].text == "}") --depth;
                else if (depth == 0 && toks[aend].text == ",") break;
                ++aend;
              }
              if (aend > k) {
                call_args.emplace_back(code.substr(toks[k].start, toks[aend - 1].end - toks[k].start));
              }
              k = (aend < *cclose) ? aend + 1 : aend;
            }
            if (pr.kind == ObjPropProxy::Kind::BinOp && call_args.size() == 2) {
              spans.push_back({toks[i].start, toks[*cclose].end, "(" + call_args[0] + " " + pr.bin_op + " " + call_args[1] + ")"});
              ++folded;
              i = *cclose;
              continue;
            }
            if (pr.kind == ObjPropProxy::Kind::CallFwd && !call_args.empty()) {
              std::string rep = call_args[0] + "(";
              for (size_t ai = 1; ai < call_args.size(); ++ai) {
                if (ai > 1) rep += ", ";
                rep += call_args[ai];
              }
              rep += ")";
              spans.push_back({toks[i].start, toks[*cclose].end, std::move(rep)});
              ++folded;
              i = *cclose;
              continue;
            }
          }
        }
      }
    }

    // 2. Arithmetic wrapper call: WRAP(arg0, arg1) -> CALLEE(arg0 - delta, arg1)
    if (toks[i].kind == JsTokenKind::Identifier && fn_wrappers.contains(toks[i].text) &&
        toks[i + 1].text == "(") {
      // Skip function definition itself or member call obj.WRAP(...)
      if (i > 0 && (toks[i - 1].text == "function" || toks[i - 1].text == ".")) continue;
      const FnWrapper* matched_fw = nullptr;
      for (const auto& cand : fn_wrappers.at(toks[i].text)) {
        if (scope_idx.visible(cand.scope_id, i, toks[i].text)) {
          matched_fw = &cand;
        }
      }
      if (!matched_fw) continue;
      auto cclose = find_matching(toks, i + 1, "(", ")");
      if (!cclose) continue;
      const auto& fw = *matched_fw;
      std::vector<std::string> call_args;
      size_t k = i + 2;
      while (k < *cclose) {
        size_t aend = k;
        int depth = 0;
        while (aend < *cclose) {
          if (toks[aend].text == "(" || toks[aend].text == "[" || toks[aend].text == "{") ++depth;
          else if (toks[aend].text == ")" || toks[aend].text == "]" || toks[aend].text == "}") --depth;
          else if (depth == 0 && toks[aend].text == ",") break;
          ++aend;
        }
        if (aend > k) call_args.emplace_back(code.substr(toks[k].start, toks[aend - 1].end - toks[k].start));
        k = (aend < *cclose) ? aend + 1 : aend;
      }
      if (call_args.size() < fw.params.size()) continue;
      std::string rep = fw.callee + "(";
      for (size_t ai = 0; ai < fw.args.size(); ++ai) {
        if (ai > 0) rep += ", ";
        const auto& sp = fw.args[ai];
        if (sp.param_index >= 0) {
          const std::string& actual = call_args[static_cast<size_t>(sp.param_index)];
          if (sp.delta == 0) {
            rep += actual;
          } else {
            auto parsed = parse_js_int(actual);
            if (parsed) rep += std::to_string(*parsed + sp.delta);
            else rep += "(" + actual + (sp.delta > 0 ? " + " : " - ") + std::to_string(std::llabs(sp.delta)) + ")";
          }
        } else {
          rep += sp.raw;
        }
      }
      rep += ")";
      spans.push_back({toks[i].start, toks[*cclose].end, std::move(rep)});
      ++folded;
      i = *cclose;
    }
  }
  if (!spans.empty()) code = apply_spans(code, std::move(spans));
  return folded;
}

// Pass 2: AST Constant & Boolean Expression Folding
uint64_t pass_fold_constants(std::string& code) {
  auto toks = tokenize_js(code);
  std::vector<ReplacementSpan> spans;
  uint64_t folded = 0;

  for (size_t i = 0; i < toks.size(); ++i) {
    // !![] -> true
    if (i + 3 < toks.size() && toks[i].text == "!" && toks[i + 1].text == "!" &&
        toks[i + 2].text == "[" && toks[i + 3].text == "]") {
      spans.push_back({toks[i].start, toks[i + 3].end, "true"});
      ++folded; i += 3; continue;
    }
    // ![] -> false
    if (i + 2 < toks.size() && toks[i].text == "!" && toks[i + 1].text == "[" && toks[i + 2].text == "]") {
      spans.push_back({toks[i].start, toks[i + 2].end, "false"});
      ++folded; i += 2; continue;
    }
    // !true -> false, !false -> true
    if (i + 1 < toks.size() && toks[i].text == "!" && toks[i + 1].kind == JsTokenKind::Identifier) {
      if (toks[i + 1].text == "true") { spans.push_back({toks[i].start, toks[i + 1].end, "false"}); ++folded; ++i; continue; }
      if (toks[i + 1].text == "false") { spans.push_back({toks[i].start, toks[i + 1].end, "true"}); ++folded; ++i; continue; }
    }
    // true && false / false || true / true === true / true !== false
    if (i + 2 < toks.size() && toks[i].kind == JsTokenKind::Identifier && toks[i + 2].kind == JsTokenKind::Identifier &&
        (toks[i].text == "true" || toks[i].text == "false") &&
        (toks[i + 2].text == "true" || toks[i + 2].text == "false")) {
      const bool a = (toks[i].text == "true"), b = (toks[i + 2].text == "true");
      const auto& op = toks[i + 1].text;
      std::optional<bool> bres;
      if (op == "&&") bres = (a && b);
      else if (op == "||") bres = (a || b);
      else if (op == "===" || op == "==") bres = (a == b);
      else if (op == "!==" || op == "!=") bres = (a != b);
      if (bres) {
        spans.push_back({toks[i].start, toks[i + 2].end, *bres ? "true" : "false"});
        ++folded; i += 2; continue;
      }
    }
    // ((true)) -> (true), ((false)) -> (false)
    if (i + 4 < toks.size() && toks[i].text == "(" && toks[i + 1].text == "(" &&
        (toks[i + 2].text == "true" || toks[i + 2].text == "false") &&
        toks[i + 3].text == ")" && toks[i + 4].text == ")") {
      spans.push_back({toks[i].start, toks[i + 4].end, "(" + toks[i + 2].text + ")"});
      ++folded; i += 4; continue;
    }
    // !0 -> true, !1 -> false
    if (i + 1 < toks.size() && toks[i].text == "!" && toks[i + 1].kind == JsTokenKind::Number) {
      if (toks[i + 1].text == "0") { spans.push_back({toks[i].start, toks[i + 1].end, "true"}); ++folded; ++i; continue; }
      if (toks[i + 1].text == "1") { spans.push_back({toks[i].start, toks[i + 1].end, "false"}); ++folded; ++i; continue; }
    }
    // void 0 -> undefined
    if (i + 1 < toks.size() && toks[i].kind == JsTokenKind::Identifier && toks[i].text == "void" &&
        toks[i + 1].kind == JsTokenKind::Number && toks[i + 1].text == "0") {
      spans.push_back({toks[i].start, toks[i + 1].end, "undefined"});
      ++folded; ++i; continue;
    }
    // "a" + "b" -> "ab"
    if (i + 2 < toks.size() && toks[i].kind == JsTokenKind::String && toks[i + 1].text == "+" && toks[i + 2].kind == JsTokenKind::String) {
      auto a = unquote_js_string(toks[i].text), b = unquote_js_string(toks[i + 2].text);
      if (a && b) {
        spans.push_back({toks[i].start, toks[i + 2].end, quote_js_string(*a + *b)});
        ++folded; i += 2; continue;
      }
    }
    // "a" === "b" / "a" !== "b"
    if (i + 2 < toks.size() && toks[i].kind == JsTokenKind::String &&
        (toks[i + 1].text == "===" || toks[i + 1].text == "!==" || toks[i + 1].text == "==" || toks[i + 1].text == "!=") &&
        toks[i + 2].kind == JsTokenKind::String) {
      auto a = unquote_js_string(toks[i].text), b = unquote_js_string(toks[i + 2].text);
      if (a && b) {
        bool eq = (*a == *b);
        bool res = (toks[i + 1].text[0] == '!') ? !eq : eq;
        spans.push_back({toks[i].start, toks[i + 2].end, res ? "true" : "false"});
        ++folded; i += 2; continue;
      }
    }
    // Integer binary arithmetic/bitwise/comparison inside safe precedence boundary
    if (i + 2 < toks.size() && toks[i].kind == JsTokenKind::Number && toks[i + 2].kind == JsTokenKind::Number &&
        toks[i + 1].kind == JsTokenKind::Punctuator) {
      auto is_safe_left = [&](size_t idx) {
        if (idx == 0) return true;
        const auto& t = toks[idx - 1];
        if (t.kind == JsTokenKind::Identifier && (t.text == "return" || t.text == "case" || t.text == "throw")) return true;
        static const std::unordered_set<std::string_view> kLeft{
            "(", "[", ",", "=", ":", ";", "?", "&&", "||", "??", "==", "===", "!=", "!==", "<", "<=", ">", ">=", "{", "}"};
        return kLeft.contains(t.text);
      };
      auto is_safe_right = [&](size_t idx, const std::string& op_str) {
        if (idx + 3 >= toks.size()) return true;
        const auto& t = toks[idx + 3];
        static const std::unordered_set<std::string_view> kRight{
            ")", "]", ",", ";", ":", "?", "&&", "||", "??", "==", "===", "!=", "!==", "<", "<=", ">", ">=", "}"};
        if (kRight.contains(t.text)) return true;
        if (op_str == "*" && (t.text == "+" || t.text == "-")) return true;
        return false;
      };
      const auto& op = toks[i + 1].text;
      if (!is_safe_left(i) || !is_safe_right(i, op)) continue;
      auto a = parse_js_int(toks[i].text), b = parse_js_int(toks[i + 2].text);
      if (!a || !b) continue;
      if (op == "+" || op == "-" || op == "*" || op == "^" || op == "&" || op == "|" || op == "<<" || op == ">>" || op == ">>>") {
        int64_t r = 0;
        if (op == "+") r = *a + *b;
        else if (op == "-") r = *a - *b;
        else if (op == "*") r = *a * *b;
        else if (op == "^") r = static_cast<int32_t>(static_cast<uint32_t>(*a) ^ static_cast<uint32_t>(*b));
        else if (op == "&") r = static_cast<int32_t>(static_cast<uint32_t>(*a) & static_cast<uint32_t>(*b));
        else if (op == "|") r = static_cast<int32_t>(static_cast<uint32_t>(*a) | static_cast<uint32_t>(*b));
        else if (op == "<<") r = static_cast<int32_t>(static_cast<uint32_t>(*a) << (static_cast<uint32_t>(*b) & 31u));
        else if (op == ">>") r = static_cast<int32_t>(static_cast<int32_t>(*a) >> (static_cast<uint32_t>(*b) & 31u));
        else if (op == ">>>") r = static_cast<int64_t>(static_cast<uint32_t>(*a) >> (static_cast<uint32_t>(*b) & 31u));
        spans.push_back({toks[i].start, toks[i + 2].end, std::to_string(r)});
        ++folded; i += 2; continue;
      }
      if (op == "===" || op == "!==" || op == "==" || op == "!=" || op == "<" || op == "<=" || op == ">" || op == ">=") {
        bool res = false;
        if (op == "===" || op == "==") res = (*a == *b);
        else if (op == "!==" || op == "!=") res = (*a != *b);
        else if (op == "<") res = (*a < *b);
        else if (op == "<=") res = (*a <= *b);
        else if (op == ">") res = (*a > *b);
        else if (op == ">=") res = (*a >= *b);
        spans.push_back({toks[i].start, toks[i + 2].end, res ? "true" : "false"});
        ++folded; i += 2; continue;
      }
    }
    // Single hex literal -> decimal when standalone inside parens/args (0x1a -> 26)
    if (toks[i].kind == JsTokenKind::Number && toks[i].text.size() > 2 &&
        toks[i].text[0] == '0' && (toks[i].text[1] == 'x' || toks[i].text[1] == 'X')) {
      if (auto v = parse_js_int(toks[i].text); v && *v >= 0 && *v <= 0xFFFFLL) {
        spans.push_back({toks[i].start, toks[i].end, std::to_string(*v)});
        ++folded; continue;
      }
    }
  }
  if (!spans.empty()) code = apply_spans(code, std::move(spans));
  return folded;
}

std::string trim_copy(std::string_view s) {
  size_t b = 0, e = s.size();
  while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
  while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
  return std::string(s.substr(b, e - b));
}

// Pass 3: Control-Flow Unflattening (Obfuscator.io string-split switch & linear numeric state machine)
uint64_t pass_unflatten_control_flow(std::string& code) {
  auto toks = tokenize_js(code);
  std::vector<ReplacementSpan> spans;
  uint64_t unflattened = 0;

  // Map varName -> split order vector (from: var ORD = "2|0|1".split("|");)
  struct OrderDef {
    std::vector<std::string> order;
    size_t decl_start = 0;
    size_t decl_end = 0;
  };
  std::unordered_map<std::string, OrderDef> split_orders;
  std::unordered_map<std::string, std::pair<int64_t, size_t>> init_states;

  for (size_t i = 0; i + 6 < toks.size(); ++i) {
    if (toks[i].kind == JsTokenKind::Identifier && (toks[i].text == "var" || toks[i].text == "let" || toks[i].text == "const")) {
      // Scan declarators inside this statement (supports comma-separated: var _a = "1|0".split("|"), _i = 0;)
      size_t j = i + 1;
      while (j + 2 < toks.size()) {
        if (toks[j].kind == JsTokenKind::Identifier && toks[j + 1].text == "=") {
          const std::string vname = toks[j].text;
          // Pattern: "2|0|1".split("|") or "2|0|1"["split"]("|") or [2, 0, 1] / ["2", "0", "1"]
          if (j + 7 < toks.size() && toks[j + 2].kind == JsTokenKind::String &&
              toks[j + 3].text == "." && toks[j + 4].text == "split" &&
              toks[j + 5].text == "(" && toks[j + 6].kind == JsTokenKind::String && toks[j + 7].text == ")") {
            auto seq = unquote_js_string(toks[j + 2].text);
            auto sep = unquote_js_string(toks[j + 6].text);
            if (seq && sep && !sep->empty()) {
              std::vector<std::string> parts;
              size_t pos = 0;
              while (true) {
                auto f = seq->find(*sep, pos);
                if (f == std::string::npos) { parts.push_back(seq->substr(pos)); break; }
                parts.push_back(seq->substr(pos, f - pos));
                pos = f + sep->size();
              }
              if (parts.size() >= 2) {
                split_orders[vname] = {std::move(parts), toks[i].start, toks[j + 7].end};
              }
            }
            j += 8;
          } else if (j + 8 < toks.size() && toks[j + 2].kind == JsTokenKind::String &&
                     toks[j + 3].text == "[" && toks[j + 4].kind == JsTokenKind::String && toks[j + 5].text == "]" &&
                     toks[j + 6].text == "(" && toks[j + 7].kind == JsTokenKind::String && toks[j + 8].text == ")") {
            auto meth = unquote_js_string(toks[j + 4].text);
            auto seq = unquote_js_string(toks[j + 2].text);
            auto sep = unquote_js_string(toks[j + 7].text);
            if (meth && *meth == "split" && seq && sep && !sep->empty()) {
              std::vector<std::string> parts;
              size_t pos = 0;
              while (true) {
                auto f = seq->find(*sep, pos);
                if (f == std::string::npos) { parts.push_back(seq->substr(pos)); break; }
                parts.push_back(seq->substr(pos, f - pos));
                pos = f + sep->size();
              }
              if (parts.size() >= 2) {
                split_orders[vname] = {std::move(parts), toks[i].start, toks[j + 8].end};
              }
            }
            j += 9;
          } else if (toks[j + 2].text == "[") {
            if (auto aclose = find_matching(toks, j + 2, "[", "]")) {
              std::vector<std::string> parts;
              bool ok = true;
              for (size_t k = j + 3; k < *aclose; ++k) {
                if (toks[k].text == ",") continue;
                if (toks[k].kind == JsTokenKind::Number) {
                  if (auto iv = parse_js_int(toks[k].text)) parts.push_back(std::to_string(*iv));
                  else { ok = false; break; }
                } else if (toks[k].kind == JsTokenKind::String) {
                  if (auto uq = unquote_js_string(toks[k].text)) parts.push_back(*uq);
                  else { ok = false; break; }
                } else {
                  ok = false;
                  break;
                }
              }
              if (ok && parts.size() >= 2) {
                split_orders[vname] = {std::move(parts), toks[i].start, toks[*aclose].end};
              }
              j = *aclose + 1;
            } else {
              break;
            }
          } else if (toks[j + 2].kind == JsTokenKind::Number) {
            if (auto iv = parse_js_int(toks[j + 2].text)) {
              init_states[vname] = {*iv, toks[i].start};
            }
            j += 3;
          } else {
            break;
          }
          if (j < toks.size() && toks[j].text == ",") { ++j; continue; }
          break;
        }
        break;
      }
    }
  }

  for (size_t i = 0; i + 8 < toks.size(); ++i) {
    if (toks[i].kind != JsTokenKind::Identifier || toks[i].text != "while" || toks[i + 1].text != "(") continue;
    auto cond_close = find_matching(toks, i + 1, "(", ")");
    if (!cond_close || *cond_close + 1 >= toks.size() || toks[*cond_close + 1].text != "{") continue;
    auto body_close = find_matching(toks, *cond_close + 1, "{", "}");
    if (!body_close) continue;

    // Must start with switch (...) { ... }
    size_t sw = *cond_close + 2;
    if (sw + 3 >= *body_close || toks[sw].text != "switch" || toks[sw + 1].text != "(") continue;
    auto sw_cond_close = find_matching(toks, sw + 1, "(", ")");
    if (!sw_cond_close || *sw_cond_close + 1 >= *body_close || toks[*sw_cond_close + 1].text != "{") continue;
    auto sw_body_close = find_matching(toks, *sw_cond_close + 1, "{", "}");
    if (!sw_body_close || *sw_body_close >= *body_close) continue;

    // Parse all `case <lit>:` blocks inside switch
    struct CaseBlock {
      std::string label;
      size_t body_start_tok = 0;
      size_t body_end_tok = 0;
    };
    std::vector<CaseBlock> cases;
    int nested = 0;
    for (size_t k = *sw_cond_close + 2; k < *sw_body_close; ++k) {
      if (toks[k].text == "{" || toks[k].text == "(" || toks[k].text == "[") { ++nested; continue; }
      if (toks[k].text == "}" || toks[k].text == ")" || toks[k].text == "]") { --nested; continue; }
      if (nested == 0 && toks[k].kind == JsTokenKind::Identifier && toks[k].text == "case" &&
          k + 2 < *sw_body_close && toks[k + 2].text == ":") {
        std::string lbl;
        if (toks[k + 1].kind == JsTokenKind::String) {
          auto uq = unquote_js_string(toks[k + 1].text);
          if (uq) lbl = *uq;
        } else if (toks[k + 1].kind == JsTokenKind::Number) {
          if (auto iv = parse_js_int(toks[k + 1].text)) lbl = std::to_string(*iv);
          else lbl = toks[k + 1].text;
        }
        if (!cases.empty()) cases.back().body_end_tok = k;
        cases.push_back({lbl, k + 3, *sw_body_close});
        k += 2;
      }
    }
    if (cases.size() < 2) continue;

    // Pattern A: while (true) { switch (ORD[IDX++]) { case "0": ... continue; } break; }
    const bool cond_is_true = (*cond_close == i + 3 && toks[i + 2].text == "true");
    if (cond_is_true && sw + 6 <= *sw_cond_close &&
        toks[sw + 2].kind == JsTokenKind::Identifier && split_orders.contains(toks[sw + 2].text) &&
        toks[sw + 3].text == "[" && toks[*sw_cond_close - 1].text == "]") {
      const auto& odef = split_orders.at(toks[sw + 2].text);
      std::unordered_map<std::string, std::string> case_src;
      for (const auto& cb : cases) {
        size_t end_t = cb.body_end_tok;
        // Strip trailing `continue;` or `break;`
        if (end_t > cb.body_start_tok && toks[end_t - 1].text == ";") --end_t;
        if (end_t > cb.body_start_tok && (toks[end_t - 1].text == "continue" || toks[end_t - 1].text == "break")) --end_t;
        if (end_t > cb.body_start_tok) {
          case_src[cb.label] = trim_copy(code.substr(toks[cb.body_start_tok].start, toks[end_t - 1].end - toks[cb.body_start_tok].start));
        } else {
          case_src[cb.label] = "";
        }
      }
      bool all_found = true;
      std::string linear = "/* v8trace:unflattened(" + std::to_string(odef.order.size()) + " blocks) */\n";
      for (const auto& lbl : odef.order) {
        auto it = case_src.find(lbl);
        if (it == case_src.end()) { all_found = false; break; }
        if (!it->second.empty()) {
          linear += it->second;
          if (linear.back() != ';' && linear.back() != '}') linear += ";";
          linear += "\n";
        }
      }
      if (all_found) {
        spans.push_back({toks[i].start, toks[*body_close].end, std::move(linear)});
        ++unflattened;
        i = *body_close;
        continue;
      }
    }

    // Pattern B: numeric state-machine switch (linear, XOR/add/sub, AND conditional ternary branches):
    // while (STATE !== END) { switch (STATE) { case 0: ... STATE = cond ? 1 : 2; break; case 1: STATE ^= 3; break; ... } }
    if (*cond_close == i + 5 && toks[i + 2].kind == JsTokenKind::Identifier &&
        (toks[i + 3].text == "!==" || toks[i + 3].text == "!=") && toks[i + 4].kind == JsTokenKind::Number &&
        *sw_cond_close == sw + 3 && toks[sw + 2].text == toks[i + 2].text) {
      const std::string st_var = toks[i + 2].text;
      auto end_val = parse_js_int(toks[i + 4].text);
      auto init_it = init_states.find(st_var);
      if (end_val && init_it != init_states.end()) {
        struct StateStep {
          std::string body;
          std::optional<int64_t> next_state;
          std::string cond_expr;
          std::optional<int64_t> true_state;
          std::optional<int64_t> false_state;
        };
        std::unordered_map<int64_t, StateStep> smap;
        bool valid_sm = true;
        for (const auto& cb : cases) {
          auto lbl_num = parse_js_int(cb.label);
          if (!lbl_num) { valid_sm = false; break; }
          size_t end_t = cb.body_end_tok;
          if (end_t > cb.body_start_tok && toks[end_t - 1].text == ";") --end_t;
          if (end_t > cb.body_start_tok && toks[end_t - 1].text == "break") --end_t;
          if (end_t > cb.body_start_tok && toks[end_t - 1].text == ";") --end_t;
          StateStep step;
          // 1. Direct/compound numeric assignment: STATE = N / STATE ^= N / STATE += N / STATE -= N
          if (end_t >= cb.body_start_tok + 3 &&
              toks[end_t - 3].text == st_var &&
              (toks[end_t - 2].text == "=" || toks[end_t - 2].text == "^=" ||
               toks[end_t - 2].text == "+=" || toks[end_t - 2].text == "-=") &&
              toks[end_t - 1].kind == JsTokenKind::Number) {
            if (auto rhs = parse_js_int(toks[end_t - 1].text)) {
              const auto& aop = toks[end_t - 2].text;
              if (aop == "=") step.next_state = *rhs;
              else if (aop == "^=") step.next_state = (*lbl_num) ^ (*rhs);
              else if (aop == "+=") step.next_state = (*lbl_num) + (*rhs);
              else if (aop == "-=") step.next_state = (*lbl_num) - (*rhs);
              end_t -= 3;
            }
          } else {
            // 2. Conditional ternary transition: STATE = <cond> ? A : B
            // Search backwards for `STATE =` at depth 0
            int depth = 0;
            size_t assign_pos = cb.body_start_tok;
            bool found_tern = false;
            for (size_t k = end_t; k-- > cb.body_start_tok;) {
              if (toks[k].text == ")" || toks[k].text == "]" || toks[k].text == "}") ++depth;
              else if (toks[k].text == "(" || toks[k].text == "[" || toks[k].text == "{") --depth;
              else if (depth == 0 && toks[k].text == ";" ) break;
              else if (depth == 0 && k + 6 < end_t && toks[k].text == st_var && toks[k + 1].text == "=") {
                assign_pos = k;
                // Find `?` and `:` at depth 0 inside [k+2, end_t)
                int d2 = 0;
                size_t qpos = 0, cpos = 0;
                for (size_t m = k + 2; m < end_t; ++m) {
                  if (toks[m].text == "(" || toks[m].text == "[" || toks[m].text == "{") ++d2;
                  else if (toks[m].text == ")" || toks[m].text == "]" || toks[m].text == "}") --d2;
                  else if (d2 == 0 && toks[m].text == "?" && qpos == 0) qpos = m;
                  else if (d2 == 0 && toks[m].text == ":" && qpos != 0 && cpos == 0) cpos = m;
                }
                if (qpos > k + 2 && cpos == qpos + 2 && end_t == cpos + 2 &&
                    toks[qpos + 1].kind == JsTokenKind::Number && toks[cpos + 1].kind == JsTokenKind::Number) {
                  auto tv = parse_js_int(toks[qpos + 1].text);
                  auto fv = parse_js_int(toks[cpos + 1].text);
                  if (tv && fv) {
                    step.cond_expr = trim_copy(code.substr(toks[k + 2].start, toks[qpos - 1].end - toks[k + 2].start));
                    step.true_state = *tv;
                    step.false_state = *fv;
                    found_tern = true;
                  }
                }
                break;
              }
            }
            if (found_tern) end_t = assign_pos;
          }
          step.body = (end_t > cb.body_start_tok)
              ? trim_copy(code.substr(toks[cb.body_start_tok].start, toks[end_t - 1].end - toks[cb.body_start_tok].start))
              : "";
          smap[*lbl_num] = std::move(step);
        }
        if (valid_sm) {
          std::function<bool(int64_t, std::set<int64_t>, int, std::string&, std::string)> emit_chain;
          emit_chain = [&](int64_t cur, std::set<int64_t> visited, int depth, std::string& out, std::string indent) -> bool {
            if (depth > 8) return false;
            while (cur != *end_val) {
              if (!visited.insert(cur).second) return false;
              auto it = smap.find(cur);
              if (it == smap.end()) return false;
              const auto& st = it->second;
              if (!st.body.empty()) {
                out += indent + st.body;
                if (out.back() != ';' && out.back() != '}') out += ";";
                out += "\n";
              }
              if (st.next_state) {
                cur = *st.next_state;
              } else if (st.true_state && st.false_state && !st.cond_expr.empty()) {
                std::string t_out, f_out;
                if (!emit_chain(*st.true_state, visited, depth + 1, t_out, indent + "  ")) return false;
                if (!emit_chain(*st.false_state, visited, depth + 1, f_out, indent + "  ")) return false;
                out += indent + "if (" + st.cond_expr + ") {\n" + t_out + indent + "} else {\n" + f_out + indent + "}\n";
                return true;
              } else {
                return false;
              }
            }
            return true;
          };
          std::string linear = "/* v8trace:unflattened-state-machine */\n";
          if (emit_chain(init_it->second.first, {}, 0, linear, "")) {
            spans.push_back({toks[i].start, toks[*body_close].end, std::move(linear)});
            ++unflattened;
            i = *body_close;
          }
        }
      }
    }
  }

  if (!spans.empty()) code = apply_spans(code, std::move(spans));
  return unflattened;
}

// Pass 4b: Opaque predicate & constant ternary pruning (true ? A : B -> A, (false) ? A : B -> B)
uint64_t pass_prune_opaque_predicates(std::string& code) {
  auto toks = tokenize_js(code);
  if (toks.size() < 5) return 0;
  std::vector<ReplacementSpan> spans;
  uint64_t pruned = 0;

  auto is_safe_cond_prefix = [&](size_t idx) -> bool {
    if (idx == 0) return true;
    const auto& prev = toks[idx - 1];
    if (prev.kind == JsTokenKind::Identifier) {
      return prev.text == "return" || prev.text == "throw" || prev.text == "case" ||
             prev.text == "typeof" || prev.text == "void" || prev.text == "await" || prev.text == "yield";
    }
    static const std::unordered_set<std::string_view> kPrefix{
        "=", "(", "[", "{", ",", ";", ":", "?", "=>", "&&", "||", "??", "+=", "-=", "^=", "|=", "&="};
    return kPrefix.contains(prev.text);
  };

  for (size_t i = 0; i + 4 < toks.size(); ++i) {
    size_t cond_start = i;
    size_t q_idx = 0;
    bool cond_val = false;
    bool matched = false;
    if ((toks[i].text == "true" || toks[i].text == "false") && toks[i + 1].text == "?" && is_safe_cond_prefix(i)) {
      cond_val = (toks[i].text == "true");
      q_idx = i + 1;
      matched = true;
    } else if (i + 6 < toks.size() && toks[i].text == "(" &&
               (toks[i + 1].text == "true" || toks[i + 1].text == "false") &&
               toks[i + 2].text == ")" && toks[i + 3].text == "?" && is_safe_cond_prefix(i)) {
      cond_val = (toks[i + 1].text == "true");
      q_idx = i + 3;
      matched = true;
    }
    if (!matched) continue;

    // Locate matching ':' at depth 0 (accounting for nested ternaries)
    int depth = 0, tern_depth = 0;
    size_t colon_idx = 0;
    for (size_t k = q_idx + 1; k < toks.size(); ++k) {
      const auto& t = toks[k].text;
      if (t == "(" || t == "[" || t == "{") ++depth;
      else if (t == ")" || t == "]" || t == "}") {
        if (depth == 0) break;
        --depth;
      } else if (depth == 0 && t == "?") {
        ++tern_depth;
      } else if (depth == 0 && t == ":") {
        if (tern_depth == 0) { colon_idx = k; break; }
        --tern_depth;
      } else if (depth == 0 && t == ";") {
        break;
      }
    }
    if (colon_idx <= q_idx + 1 || colon_idx + 1 >= toks.size()) continue;

    // Locate end of false branch at depth 0
    depth = 0;
    size_t b_end = colon_idx + 1;
    while (b_end < toks.size()) {
      const auto& t = toks[b_end].text;
      if (t == "(" || t == "[" || t == "{") ++depth;
      else if (t == ")" || t == "]" || t == "}") {
        if (depth == 0) break;
        --depth;
      } else if (depth == 0 && (t == "," || t == ";")) {
        break;
      }
      ++b_end;
    }
    if (b_end <= colon_idx + 1) continue;

    std::string chosen = cond_val
        ? trim_copy(code.substr(toks[q_idx + 1].start, toks[colon_idx - 1].end - toks[q_idx + 1].start))
        : trim_copy(code.substr(toks[colon_idx + 1].start, toks[b_end - 1].end - toks[colon_idx + 1].start));
    if (chosen.empty()) continue;
    spans.push_back({toks[cond_start].start, toks[b_end - 1].end, "(" + chosen + ")"});
    ++pruned;
    i = b_end - 1;
  }
  if (!spans.empty()) code = apply_spans(code, std::move(spans));
  return pruned;
}

// Pass 4: Dead-branch pruning (if(true/false){...} else {...}) & standalone debugger stripping
std::pair<uint64_t, uint64_t> pass_prune_dead_and_debugger(std::string& code, bool strip_debugger) {
  auto toks = tokenize_js(code);
  std::vector<ReplacementSpan> spans;
  uint64_t pruned = 0, stripped = 0;

  for (size_t i = 0; i < toks.size(); ++i) {
    if (strip_debugger && toks[i].kind == JsTokenKind::Identifier && toks[i].text == "debugger") {
      if (i > 0 && toks[i - 1].text == ".") continue;
      const size_t start_pos = toks[i].start;
      size_t end_pos = toks[i].end;
      if (i + 1 < toks.size() && toks[i + 1].text == ";") { end_pos = toks[i + 1].end; ++i; }
      spans.push_back({start_pos, end_pos, ""});
      ++stripped;
      continue;
    }
    // if (true) { A } [else { B }]  or  if (false) { A } [else { B }]
    if (toks[i].kind == JsTokenKind::Identifier && toks[i].text == "if" &&
        i + 4 < toks.size() && toks[i + 1].text == "(" &&
        (toks[i + 2].text == "true" || toks[i + 2].text == "false") &&
        toks[i + 3].text == ")" && toks[i + 4].text == "{") {
      auto then_close = find_matching(toks, i + 4, "{", "}");
      if (!then_close) continue;
      const bool take_then = (toks[i + 2].text == "true");
      std::string then_body = (*then_close > i + 5)
          ? trim_copy(code.substr(toks[i + 5].start, toks[*then_close - 1].end - toks[i + 5].start))
          : "";
      size_t stmt_end = toks[*then_close].end;
      std::string else_body;
      size_t next_i = *then_close;
      if (*then_close + 2 < toks.size() && toks[*then_close + 1].text == "else" && toks[*then_close + 2].text == "{") {
        auto else_close = find_matching(toks, *then_close + 2, "{", "}");
        if (else_close) {
          else_body = (*else_close > *then_close + 3)
              ? trim_copy(code.substr(toks[*then_close + 3].start, toks[*else_close - 1].end - toks[*then_close + 3].start))
              : "";
          stmt_end = toks[*else_close].end;
          next_i = *else_close;
        }
      }
      spans.push_back({toks[i].start, stmt_end, take_then ? then_body : else_body});
      ++pruned;
      i = next_i;
    }
  }
  if (!spans.empty()) code = apply_spans(code, std::move(spans));
  return {pruned, stripped};
}

// Pass 0: Normalize \xNN / \uNNNN / \u{...} string escapes into readable UTF-8 strings
uint64_t pass_normalize_unicode(std::string& code) {
  auto toks = tokenize_js(code);
  std::vector<ReplacementSpan> spans;
  uint64_t normalized = 0;
  for (const auto& t : toks) {
    if (t.kind != JsTokenKind::String) continue;
    if (t.text.find("\\x") == std::string::npos && t.text.find("\\u") == std::string::npos) continue;
    auto uq = unquote_js_string(t.text);
    if (!uq) continue;
    // Keep clean printable UTF-8 strings (avoid breaking raw binary payloads with control bytes)
    bool safe = true;
    for (unsigned char c : *uq) {
      if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') { safe = false; break; }
    }
    if (!safe) continue;
    std::string rep = quote_js_string(*uq);
    if (rep != t.text) {
      spans.push_back({t.start, t.end, std::move(rep)});
      ++normalized;
    }
  }
  if (!spans.empty()) code = apply_spans(code, std::move(spans));
  return normalized;
}

// Offline Base64 (standard & Obfuscator.io custom lowercase-first alphabet) + RC4 helpers
std::optional<std::string> decode_ob_base64(std::string_view input, bool ob_custom_alphabet) {
  static constexpr std::string_view kStd = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  static constexpr std::string_view kOb = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/";
  const std::string_view alpha = ob_custom_alphabet ? kOb : kStd;
  std::string out;
  out.reserve((input.size() * 3) / 4 + 2);
  uint32_t acc = 0;
  int bits = 0;
  for (char ch : input) {
    if (ch == '=' || std::isspace(static_cast<unsigned char>(ch))) continue;
    size_t pos = alpha.find(ch);
    if (pos == std::string_view::npos) return std::nullopt;
    acc = (acc << 6) | static_cast<uint32_t>(pos);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((acc >> bits) & 0xFFu));
    }
  }
  return out;
}

std::string decode_rc4_bytes(std::string_view cipher, std::string_view key) {
  if (key.empty()) return std::string(cipher);
  uint8_t s[256];
  for (int i = 0; i < 256; ++i) s[i] = static_cast<uint8_t>(i);
  uint8_t j = 0;
  for (int i = 0; i < 256; ++i) {
    j = static_cast<uint8_t>(j + s[i] + static_cast<uint8_t>(key[static_cast<size_t>(i) % key.size()]));
    std::swap(s[i], s[j]);
  }
  std::string out;
  out.reserve(cipher.size());
  uint8_t i_idx = 0;
  j = 0;
  for (unsigned char ch : cipher) {
    i_idx = static_cast<uint8_t>(i_idx + 1);
    j = static_cast<uint8_t>(j + s[i_idx]);
    std::swap(s[i_idx], s[j]);
    const uint8_t k = s[static_cast<uint8_t>(s[i_idx] + s[j])];
    out.push_back(static_cast<char>(ch ^ k));
  }
  return out;
}

// Pass 5: Offline OB / hex string-array rotation & static index / Base64 / RC4 decoder evaluation
// Handles:
//   const _0xArr = ['foo', 'bar', 'baz'];
//   (function(arr, n) { while (n--) arr.push(arr.shift()); })(_0xArr, 1);  // optional rotation
//   function _0xDec(i) { i = i - 0x10; return _0xArr[i]; }                 // plain index
//   function _0xDec(i) { i = i - 0x10; return atob(_0xArr[i]); }           // Base64 (std or OB custom)
//   function _0xDec(i, key) { ... RC4(b64(_0xArr[i - 0x10]), key) ... }    // RC4 + Base64
struct StringArrayDecodeStats {
  uint64_t total = 0;
  uint64_t base64 = 0;
  uint64_t rc4 = 0;
};

StringArrayDecodeStats pass_decode_string_arrays(std::string& code) {
  StringArrayDecodeStats stats;
  auto toks = tokenize_js(code);
  if (toks.size() < 8) return stats;

  std::unordered_map<std::string, std::vector<std::string>> arrays;
  auto extract_str_array = [&](size_t open_bracket, size_t close_bracket) -> std::vector<std::string> {
    std::vector<std::string> items;
    for (size_t k = open_bracket + 1; k < close_bracket; ++k) {
      if (toks[k].text == ",") continue;
      if (toks[k].kind != JsTokenKind::String) return {};
      auto uq = unquote_js_string(toks[k].text);
      if (!uq) return {};
      items.push_back(std::move(*uq));
    }
    return items;
  };

  for (size_t i = 0; i + 5 < toks.size(); ++i) {
    // Form 1: var/let/const ARR = ['a', 'b', ...];
    if (toks[i].kind == JsTokenKind::Identifier &&
        (toks[i].text == "var" || toks[i].text == "let" || toks[i].text == "const") &&
        toks[i + 1].kind == JsTokenKind::Identifier && toks[i + 2].text == "=" && toks[i + 3].text == "[") {
      auto close = find_matching(toks, i + 3, "[", "]");
      if (close && *close > i + 4) {
        auto items = extract_str_array(i + 3, *close);
        if (!items.empty()) arrays[toks[i + 1].text] = std::move(items);
      }
    }
    // Form 2: function ARR() { const _ = ['a', 'b', ...]; ARR = function() { return _; }; return ARR(); }
    if (toks[i].kind == JsTokenKind::Identifier && toks[i].text == "function" &&
        toks[i + 1].kind == JsTokenKind::Identifier && toks[i + 2].text == "(" && toks[i + 3].text == ")" &&
        i + 4 < toks.size() && toks[i + 4].text == "{") {
      auto bclose = find_matching(toks, i + 4, "{", "}");
      if (bclose) {
        for (size_t k = i + 5; k + 3 < *bclose; ++k) {
          if ((toks[k].text == "var" || toks[k].text == "let" || toks[k].text == "const") &&
              toks[k + 1].kind == JsTokenKind::Identifier && toks[k + 2].text == "=" && toks[k + 3].text == "[") {
            auto aclose = find_matching(toks, k + 3, "[", "]");
            if (aclose && *aclose < *bclose) {
              auto items = extract_str_array(k + 3, *aclose);
              if (!items.empty()) {
                arrays[toks[i + 1].text] = std::move(items);
                break;
              }
            }
          }
        }
      }
    }
  }
  if (arrays.empty()) return stats;

  // Detect rotation IIFEs in both standard and Crockford/OB styles:
  //   (function(a, b) { ... push(shift()) ... })(ARR, N)
  //   (function(a, b) { ... push(shift()) ... }(ARR, N))
  //   !function(a, b) { ... push(shift()) ... }(ARR, N)
  // Track arrays with dynamic parseInt checksum rotation so we NEVER corrupt them
  // by decoding against the unrotated array statically (leave for runtimeAssisted jscall).
  std::unordered_set<std::string> unknown_rotation_arrays;
  for (size_t i = 0; i + 8 < toks.size(); ++i) {
    if (toks[i].text == "function") {
      size_t p_open = i + 1;
      if (p_open < toks.size() && toks[p_open].kind == JsTokenKind::Identifier) ++p_open;
      if (p_open >= toks.size() || toks[p_open].text != "(") continue;
      auto p_close = find_matching(toks, p_open, "(", ")");
      if (!p_close || *p_close + 1 >= toks.size() || toks[*p_close + 1].text != "{") continue;
      auto body_close = find_matching(toks, *p_close + 1, "{", "}");
      if (!body_close) continue;
      size_t call_open = SIZE_MAX;
      if (*body_close + 1 < toks.size() && toks[*body_close + 1].text == "(") {
        call_open = *body_close + 1;
      } else if (*body_close + 2 < toks.size() && toks[*body_close + 1].text == ")" && toks[*body_close + 2].text == "(") {
        call_open = *body_close + 2;
      }
      if (call_open == SIZE_MAX || call_open + 2 >= toks.size()) continue;
      auto call_close = find_matching(toks, call_open, "(", ")");
      if (!call_close) continue;
      bool has_push = false, has_shift = false, has_parseint = false;
      for (size_t k = *p_close + 1; k < *body_close; ++k) {
        if (toks[k].text == "push") has_push = true;
        else if (toks[k].text == "shift") has_shift = true;
        else if (toks[k].text == "parseInt") has_parseint = true;
      }
      if (!has_push || !has_shift) continue;
      if (toks[call_open + 1].kind == JsTokenKind::Identifier && arrays.contains(toks[call_open + 1].text)) {
        const std::string& arr_id = toks[call_open + 1].text;
        if (has_parseint) {
          unknown_rotation_arrays.insert(arr_id);
        } else if (*call_close == call_open + 4 && toks[call_open + 2].text == "," &&
                   toks[call_open + 3].kind == JsTokenKind::Number) {
          auto it = arrays.find(arr_id);
          auto shift_n = parse_js_int(toks[call_open + 3].text);
          if (it != arrays.end() && shift_n && *shift_n > 0 && *shift_n <= 4096) {
            auto& vec = it->second;
            const size_t rot = static_cast<size_t>(*shift_n) % vec.size();
            std::rotate(vec.begin(), vec.begin() + static_cast<std::ptrdiff_t>(rot), vec.end());
          } else {
            unknown_rotation_arrays.insert(arr_id);
          }
        } else {
          unknown_rotation_arrays.insert(arr_id);
        }
      }
    }
  }
  for (const auto& unk : unknown_rotation_arrays) arrays.erase(unk);
  if (arrays.empty()) return stats;

  // Detect static index / Base64 / RC4 decoders
  enum class DecoderMode { Plain, Base64Std, Base64Ob, Rc4Std, Rc4Ob };
  struct StrDecoder {
    std::string arr_name;
    int64_t offset = 0;
    DecoderMode mode = DecoderMode::Plain;
  };
  std::unordered_map<std::string, StrDecoder> decoders;
  for (size_t i = 0; i + 8 < toks.size(); ++i) {
    if (toks[i].text == "function" && toks[i + 1].kind == JsTokenKind::Identifier && toks[i + 2].text == "(") {
      auto pclose = find_matching(toks, i + 2, "(", ")");
      if (!pclose || *pclose + 1 >= toks.size() || toks[*pclose + 1].text != "{") continue;
      auto bclose = find_matching(toks, *pclose + 1, "{", "}");
      if (!bclose || *bclose - *pclose > 320) continue;
      if (*pclose <= i + 3 || toks[i + 3].kind != JsTokenKind::Identifier) continue;
      const std::string dec_name = toks[i + 1].text;
      const std::string param0 = toks[i + 3].text;
      bool has_param1 = false;
      for (size_t pk = i + 4; pk < *pclose; ++pk) {
        if (toks[pk].kind == JsTokenKind::Identifier) { has_param1 = true; break; }
      }
      int64_t offset = 0;
      std::string arr_name;
      bool has_atob = false, has_ob_alpha = false, has_mod256 = false, has_xor = false, has_charcode = false;
      for (size_t k = *pclose + 2; k < *bclose; ++k) {
        if (toks[k].text == "atob") has_atob = true;
        if (toks[k].kind == JsTokenKind::String && toks[k].text.find("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/") != std::string::npos) {
          has_ob_alpha = true;
        }
        if (toks[k].text == "charCodeAt" || toks[k].text == "fromCharCode") has_charcode = true;
        if (toks[k].text == "^") has_xor = true;
        if (k + 1 < *bclose && toks[k].text == "%" && (toks[k + 1].text == "256" || toks[k + 1].text == "0x100")) {
          has_mod256 = true;
        }
        // param0 = param0 - OFF;  or  param0 -= OFF;
        if (k + 4 < *bclose && toks[k].text == param0 && toks[k + 1].text == "=" &&
            toks[k + 2].text == param0 && (toks[k + 3].text == "-" || toks[k + 3].text == "+") &&
            toks[k + 4].kind == JsTokenKind::Number) {
          if (auto v = parse_js_int(toks[k + 4].text)) offset += (toks[k + 3].text == "-") ? *v : -(*v);
        } else if (k + 2 < *bclose && toks[k].text == param0 &&
                   (toks[k + 1].text == "-=" || toks[k + 1].text == "+=") &&
                   toks[k + 2].kind == JsTokenKind::Number) {
          if (auto v = parse_js_int(toks[k + 2].text)) offset += (toks[k + 1].text == "-=") ? *v : -(*v);
        }
        if (toks[k].kind == JsTokenKind::Identifier && arrays.contains(toks[k].text)) {
          size_t br = k + 1;
          if (br + 1 < *bclose && toks[br].text == "(" && toks[br + 1].text == ")") br += 2;
          if (br + 2 < *bclose && toks[br].text == "[" && toks[br + 1].text == param0) {
            if (toks[br + 2].text == "]") {
              arr_name = toks[k].text;
            } else if (br + 4 < *bclose && (toks[br + 2].text == "-" || toks[br + 2].text == "+") &&
                       toks[br + 3].kind == JsTokenKind::Number && toks[br + 4].text == "]") {
              if (auto v = parse_js_int(toks[br + 3].text)) {
                offset += (toks[br + 2].text == "-") ? *v : -(*v);
                arr_name = toks[k].text;
              }
            }
          }
        }
      }
      if (!arr_name.empty()) {
        DecoderMode mode = DecoderMode::Plain;
        if (has_param1 && has_mod256 && has_xor && has_charcode) {
          mode = has_ob_alpha ? DecoderMode::Rc4Ob : DecoderMode::Rc4Std;
        } else if (has_ob_alpha) {
          mode = DecoderMode::Base64Ob;
        } else if (has_atob) {
          mode = DecoderMode::Base64Std;
        } else if (has_charcode) {
          continue;  // Unrecognized custom transform; do not guess
        }
        decoders[dec_name] = {arr_name, offset, mode};
      }
    }
  }

  auto is_printable_decoded = [](std::string_view s) {
    if (s.empty()) return true;
    for (unsigned char c : s) {
      if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') return false;
    }
    return true;
  };

  // Also propagate simple decoder aliases: const/let/var ALIAS = DEC;
  for (size_t i = 0; i + 3 < toks.size(); ++i) {
    if ((toks[i].text == "var" || toks[i].text == "let" || toks[i].text == "const") &&
        toks[i + 1].kind == JsTokenKind::Identifier && toks[i + 2].text == "=" &&
        toks[i + 3].kind == JsTokenKind::Identifier && decoders.contains(toks[i + 3].text) &&
        !decoders.contains(toks[i + 1].text)) {
      decoders[toks[i + 1].text] = decoders.at(toks[i + 3].text);
    }
  }

  std::vector<ReplacementSpan> spans;
  for (size_t i = 0; i + 3 < toks.size(); ++i) {
    if (i > 0 && (toks[i - 1].text == "function" || toks[i - 1].text == "." || toks[i - 1].text == "?.")) continue;
    // Direct ARR[CONST]
    if (toks[i].kind == JsTokenKind::Identifier && arrays.contains(toks[i].text) &&
        toks[i + 1].text == "[" && toks[i + 2].kind == JsTokenKind::Number && toks[i + 3].text == "]") {
      if (i + 4 < toks.size() && toks[i + 4].text == "=") continue;
      auto idx = parse_js_int(toks[i + 2].text);
      const auto& vec = arrays.at(toks[i].text);
      if (idx && *idx >= 0 && static_cast<size_t>(*idx) < vec.size()) {
        spans.push_back({toks[i].start, toks[i + 3].end, quote_js_string(vec[static_cast<size_t>(*idx)])});
        ++stats.total;
        i += 3;
        continue;
      }
    }
    // Decoder call DEC(CONST), DEC(-CONST), DEC('0x1a'), or DEC(ARG, 'rc4Key')
    if (toks[i].kind == JsTokenKind::Identifier && decoders.contains(toks[i].text) &&
        toks[i + 1].text == "(") {
      const auto& dec = decoders.at(toks[i].text);
      const auto& vec = arrays.at(dec.arr_name);
      std::optional<int64_t> arg;
      size_t after_arg = 0;
      if (toks[i + 2].kind == JsTokenKind::Number) {
        arg = parse_js_int(toks[i + 2].text);
        after_arg = i + 3;
      } else if (toks[i + 2].text == "-" && i + 3 < toks.size() && toks[i + 3].kind == JsTokenKind::Number) {
        if (auto v = parse_js_int(toks[i + 3].text)) arg = -(*v);
        after_arg = i + 4;
      } else if (toks[i + 2].kind == JsTokenKind::String) {
        if (auto s = unquote_js_string(toks[i + 2].text)) arg = parse_js_int(*s);
        after_arg = i + 3;
      }
      if (!arg || after_arg >= toks.size()) continue;
      const int64_t real_idx = *arg - dec.offset;
      if (real_idx < 0 || static_cast<size_t>(real_idx) >= vec.size()) continue;
      const std::string& raw_entry = vec[static_cast<size_t>(real_idx)];

      if ((dec.mode == DecoderMode::Plain || dec.mode == DecoderMode::Base64Std || dec.mode == DecoderMode::Base64Ob) &&
          toks[after_arg].text == ")") {
        if (dec.mode == DecoderMode::Plain) {
          spans.push_back({toks[i].start, toks[after_arg].end, quote_js_string(raw_entry)});
          ++stats.total;
          i = after_arg;
          continue;
        }
        auto b64 = decode_ob_base64(raw_entry, dec.mode == DecoderMode::Base64Ob);
        if (b64 && is_printable_decoded(*b64)) {
          spans.push_back({toks[i].start, toks[after_arg].end, quote_js_string(*b64)});
          ++stats.total;
          ++stats.base64;
          i = after_arg;
          continue;
        }
      } else if ((dec.mode == DecoderMode::Rc4Std || dec.mode == DecoderMode::Rc4Ob) &&
                 after_arg + 2 < toks.size() && toks[after_arg].text == "," &&
                 toks[after_arg + 1].kind == JsTokenKind::String && toks[after_arg + 2].text == ")") {
        auto key_str = unquote_js_string(toks[after_arg + 1].text);
        if (key_str && !key_str->empty()) {
          auto b64 = decode_ob_base64(raw_entry, dec.mode == DecoderMode::Rc4Ob);
          if (b64) {
            auto plain = decode_rc4_bytes(*b64, *key_str);
            if (is_printable_decoded(plain)) {
              spans.push_back({toks[i].start, toks[after_arg + 2].end, quote_js_string(plain)});
              ++stats.total;
              ++stats.rc4;
              i = after_arg + 2;
              continue;
            }
          }
        }
      }
    }
  }
  if (!spans.empty()) code = apply_spans(code, std::move(spans));
  return stats;
}

// Pass 7: Neutralize Obfuscator.io self-defending traps (catastrophic formatting regex & constructor("debugger"))
uint64_t pass_neutralize_self_defending(std::string& code) {
  auto toks = tokenize_js(code);
  std::vector<ReplacementSpan> spans;
  uint64_t neutralized = 0;

  for (size_t i = 0; i < toks.size(); ++i) {
    // 1. Catastrophic regex literal /(((.+)+)+)+$/
    if (toks[i].kind == JsTokenKind::Regex && toks[i].text.find("(((.+)+)+)+") != std::string::npos) {
      spans.push_back({toks[i].start, toks[i].end, "/^/ /* v8trace:neutralized-self-defend-regex */"});
      ++neutralized;
      continue;
    }
    // 2. String literal '(((.+)+)+)+$' passed to RegExp(...)
    if (toks[i].kind == JsTokenKind::String && toks[i].text.find("(((.+)+)+)+") != std::string::npos) {
      spans.push_back({toks[i].start, toks[i].end, "\"^\" /* v8trace:neutralized-self-defend-regex */"});
      ++neutralized;
      continue;
    }
    // 3. constructor("debugger") or Function("debugger")
    if (toks[i].kind == JsTokenKind::Identifier &&
        (toks[i].text == "constructor" || toks[i].text == "Function") &&
        i + 3 < toks.size() && toks[i + 1].text == "(" &&
        toks[i + 2].kind == JsTokenKind::String && toks[i + 3].text == ")") {
      auto arg = unquote_js_string(toks[i + 2].text);
      if (arg && arg->find("debugger") != std::string::npos) {
        size_t rep_start = toks[i].start;
        if (i >= 2 && toks[i - 1].text == "." && toks[i - 2].kind == JsTokenKind::Identifier) {
          rep_start = toks[i - 2].start;
        }
        spans.push_back({rep_start, toks[i + 3].end, "(function(){}) /* v8trace:neutralized-debugger-ctor */"});
        ++neutralized;
        i += 3;
        continue;
      }
    }
  }
  if (!spans.empty()) code = apply_spans(code, std::move(spans));
  return neutralized;
}

// Pass 6: Top-level / block comma-expression splitting & pure dead-statement pruning
std::pair<uint64_t, uint64_t> pass_split_comma_and_dead(std::string& code) {
  auto toks = tokenize_js(code);
  if (toks.size() < 3) return {0, 0};
  std::vector<ReplacementSpan> spans;
  uint64_t splits = 0, dead_pruned = 0;

  auto is_stmt_boundary = [&](size_t idx) -> bool {
    if (idx == 0) return true;
    const auto& p = toks[idx - 1];
    return p.text == ";" || p.text == "{" || p.text == "}";
  };

  for (size_t i = 0; i < toks.size(); ++i) {
    if (!is_stmt_boundary(i)) continue;
    // Never split declarations, control keywords, return/throw, or labels
    if (toks[i].kind == JsTokenKind::Identifier &&
        (toks[i].text == "var" || toks[i].text == "let" || toks[i].text == "const" ||
         toks[i].text == "function" || toks[i].text == "class" || toks[i].text == "if" ||
         toks[i].text == "else" || toks[i].text == "for" || toks[i].text == "while" ||
         toks[i].text == "do" || toks[i].text == "switch" || toks[i].text == "case" ||
         toks[i].text == "default" || toks[i].text == "try" || toks[i].text == "catch" ||
         toks[i].text == "finally" || toks[i].text == "return" || toks[i].text == "throw" ||
         toks[i].text == "export" || toks[i].text == "import")) {
      continue;
    }
    // Scan forward to statement terminating ';' at depth 0
    int depth = 0;
    std::vector<size_t> top_commas;
    size_t semi = toks.size();
    bool bad = false;
    for (size_t k = i; k < toks.size(); ++k) {
      if (toks[k].text == "(" || toks[k].text == "[" || toks[k].text == "{") ++depth;
      else if (toks[k].text == ")" || toks[k].text == "]" || toks[k].text == "}") {
        if (depth == 0) { bad = true; break; }
        --depth;
      } else if (depth == 0 && toks[k].text == ",") {
        top_commas.push_back(k);
      } else if (depth == 0 && toks[k].text == ";") {
        semi = k;
        break;
      } else if (depth == 0 && toks[k].text == ":") {
        bad = true;
        break;
      }
    }
    if (bad || semi >= toks.size() || semi == i) continue;

    // 1. Prune single pure literal dead statement: `0;`, `true;`, `false;`, `undefined;`, `null;`
    // (preserve `"use strict";`)
    if (top_commas.empty()) {
      if (semi == i + 1 &&
          (toks[i].kind == JsTokenKind::Number ||
           (toks[i].kind == JsTokenKind::Identifier &&
            (toks[i].text == "true" || toks[i].text == "false" || toks[i].text == "undefined" || toks[i].text == "null")))) {
        spans.push_back({toks[i].start, toks[semi].end, ""});
        ++dead_pruned;
        i = semi;
      }
      continue;
    }

    // 2. Split comma expression statement: `a(), b(), c();` -> `a(); b(); c();`
    std::string rebuilt;
    size_t seg_start = i;
    auto append_seg = [&](size_t s_tok, size_t e_tok) {
      if (e_tok <= s_tok) return;
      // Drop pure dead literal segments inside comma chain
      if (e_tok == s_tok + 1 &&
          (toks[s_tok].kind == JsTokenKind::Number ||
           (toks[s_tok].kind == JsTokenKind::Identifier &&
            (toks[s_tok].text == "true" || toks[s_tok].text == "false" || toks[s_tok].text == "undefined" || toks[s_tok].text == "null")))) {
        ++dead_pruned;
        return;
      }
      std::string piece = trim_copy(code.substr(toks[s_tok].start, toks[e_tok - 1].end - toks[s_tok].start));
      if (!piece.empty()) {
        if (!rebuilt.empty()) rebuilt += "\n";
        rebuilt += piece + ";";
      }
    };
    for (size_t cidx : top_commas) {
      append_seg(seg_start, cidx);
      seg_start = cidx + 1;
    }
    append_seg(seg_start, semi);
    spans.push_back({toks[i].start, toks[semi].end, std::move(rebuilt)});
    splits += top_commas.size();
    i = semi;
  }
  if (!spans.empty()) code = apply_spans(code, std::move(spans));
  return {splits, dead_pruned};
}

}  // namespace

std::vector<JsToken> tokenize_js(std::string_view source) {
  std::vector<JsToken> toks;
  toks.reserve(source.size() / 4 + 16);
  const size_t n = source.size();
  for (size_t i = 0; i < n;) {
    const unsigned char c = static_cast<unsigned char>(source[i]);
    if (std::isspace(c)) { ++i; continue; }
    // Line comment
    if (c == '/' && i + 1 < n && source[i + 1] == '/') {
      i += 2;
      while (i < n && source[i] != '\n') ++i;
      continue;
    }
    // Block comment
    if (c == '/' && i + 1 < n && source[i + 1] == '*') {
      i += 2;
      while (i + 1 < n && !(source[i] == '*' && source[i + 1] == '/')) ++i;
      if (i + 1 < n) i += 2; else i = n;
      continue;
    }
    // String literal
    if (c == '\'' || c == '"') {
      const size_t start = i++;
      while (i < n) {
        if (source[i] == '\\' && i + 1 < n) { i += 2; continue; }
        if (source[i] == static_cast<char>(c)) { ++i; break; }
        ++i;
      }
      toks.push_back({JsTokenKind::String, std::string(source.substr(start, i - start)), start, i});
      continue;
    }
    // Template literal with nested ${...} interpolation support
    if (c == '`') {
      const size_t start = i++;
      int expr_depth = 0;
      std::vector<int> nested_tpl_depths;
      while (i < n) {
        if (expr_depth == 0) {
          if (source[i] == '\\' && i + 1 < n) { i += 2; continue; }
          if (source[i] == '$' && i + 1 < n && source[i + 1] == '{') { expr_depth = 1; i += 2; continue; }
          if (source[i] == '`') { ++i; break; }
          ++i;
        } else {
          if (source[i] == '\'' || source[i] == '"') {
            char q = source[i++];
            while (i < n) { if (source[i] == '\\' && i + 1 < n) { i += 2; continue; } if (source[i] == q) { ++i; break; } ++i; }
            continue;
          }
          if (source[i] == '`') { nested_tpl_depths.push_back(expr_depth); expr_depth = 0; ++i; continue; }
          if (source[i] == '{') { ++expr_depth; ++i; continue; }
          if (source[i] == '}') {
            --expr_depth; ++i;
            if (expr_depth == 0 && !nested_tpl_depths.empty()) {
              // Wait for nested closing backtick handled when expr_depth==0
            }
            continue;
          }
          ++i;
        }
        if (expr_depth == 0 && !nested_tpl_depths.empty() && i > 0 && source[i - 1] == '`') {
          expr_depth = nested_tpl_depths.back();
          nested_tpl_depths.pop_back();
        }
      }
      toks.push_back({JsTokenKind::Template, std::string(source.substr(start, i - start)), start, i});
      continue;
    }
    // Regex literal vs division operator
    if (c == '/' && regex_can_follow(toks)) {
      const size_t start = i++;
      bool in_class = false;
      while (i < n && source[i] != '\n') {
        if (source[i] == '\\' && i + 1 < n) { i += 2; continue; }
        if (source[i] == '[') in_class = true;
        else if (source[i] == ']') in_class = false;
        else if (source[i] == '/' && !in_class) { ++i; break; }
        ++i;
      }
      while (i < n && std::isalpha(static_cast<unsigned char>(source[i]))) ++i;
      toks.push_back({JsTokenKind::Regex, std::string(source.substr(start, i - start)), start, i});
      continue;
    }
    // Class private field identifier (#foo)
    if (c == '#' && i + 1 < n && is_id_start(static_cast<unsigned char>(source[i + 1]))) {
      const size_t start = i++;
      while (i < n && is_id_part(static_cast<unsigned char>(source[i]))) ++i;
      toks.push_back({JsTokenKind::Identifier, std::string(source.substr(start, i - start)), start, i});
      continue;
    }
    // Identifier / Keyword
    if (is_id_start(c)) {
      const size_t start = i++;
      while (i < n && is_id_part(static_cast<unsigned char>(source[i]))) ++i;
      toks.push_back({JsTokenKind::Identifier, std::string(source.substr(start, i - start)), start, i});
      continue;
    }
    // Number literal (avoid swallowing `..` in `1..toString()`)
    if (std::isdigit(c)) {
      const size_t start = i++;
      if (c == '0' && i < n && (source[i] == 'x' || source[i] == 'X' || source[i] == 'b' || source[i] == 'B' || source[i] == 'o' || source[i] == 'O')) {
        ++i;
        while (i < n && (std::isxdigit(static_cast<unsigned char>(source[i])) || source[i] == '_')) ++i;
      } else {
        bool seen_dot = false;
        while (i < n) {
          if (std::isdigit(static_cast<unsigned char>(source[i])) || source[i] == '_') { ++i; continue; }
          if (source[i] == '.' && !seen_dot && (i + 1 >= n || source[i + 1] != '.')) { seen_dot = true; ++i; continue; }
          break;
        }
        if (i < n && (source[i] == 'e' || source[i] == 'E')) {
          ++i;
          if (i < n && (source[i] == '+' || source[i] == '-')) ++i;
          while (i < n && (std::isdigit(static_cast<unsigned char>(source[i])) || source[i] == '_')) ++i;
        }
      }
      if (i < n && source[i] == 'n') ++i;
      toks.push_back({JsTokenKind::Number, std::string(source.substr(start, i - start)), start, i});
      continue;
    }
    // Multi-char punctuators
    const size_t start = i;
    std::string p;
    if (i + 3 <= n) {
      auto s3 = source.substr(i, 3);
      if (s3 == "===" || s3 == "!==" || s3 == ">>>" || s3 == "..." || s3 == "**=" || s3 == "&&=" || s3 == "||=" || s3 == "??=") {
        p = std::string(s3); i += 3;
      }
    }
    if (p.empty() && i + 2 <= n) {
      auto s2 = source.substr(i, 2);
      if (s2 == "==" || s2 == "!=" || s2 == "<=" || s2 == ">=" || s2 == "<<" || s2 == ">>" || s2 == "++" || s2 == "--" ||
          s2 == "&&" || s2 == "||" || s2 == "??" || s2 == "?." || s2 == "=>" || s2 == "**" ||
          s2 == "+=" || s2 == "-=" || s2 == "*=" || s2 == "/=" || s2 == "%=" || s2 == "^=" || s2 == "&=" || s2 == "|=") {
        p = std::string(s2); i += 2;
      }
    }
    if (p.empty()) { p.push_back(source[i++]); }
    toks.push_back({JsTokenKind::Punctuator, std::move(p), start, i});
  }
  return toks;
}

JsAstDeobfResult run_js_ast_deobfuscate(std::string_view source, bool strip_debugger) {
  JsAstDeobfResult res;
  res.code = std::string(source);
  for (int iter = 0; iter < 5; ++iter) {
    const uint64_t uni = pass_normalize_unicode(res.code);
    const uint64_t p = pass_fold_proxies(res.code);
    const uint64_t c = pass_fold_constants(res.code);
    const auto sa = pass_decode_string_arrays(res.code);
    const uint64_t u = pass_unflatten_control_flow(res.code);
    const uint64_t op_pruned = pass_prune_opaque_predicates(res.code);
    const auto [d, dbg] = pass_prune_dead_and_debugger(res.code, strip_debugger && iter == 0);
    const uint64_t sd = pass_neutralize_self_defending(res.code);
    const auto [cm, dp] = pass_split_comma_and_dead(res.code);
    res.unicode_normalized += uni;
    res.proxy_functions_folded += p;
    res.ast_constant_folds += c;
    res.string_arrays_decoded += sa.total;
    res.base64_strings_decoded += sa.base64;
    res.rc4_strings_decoded += sa.rc4;
    res.control_flow_unflattened += u;
    res.opaque_predicates_pruned += op_pruned + d;
    res.dead_branches_pruned += d + dp + op_pruned;
    res.debugger_stripped += dbg;
    res.self_defend_neutralized += sd;
    res.comma_expressions_split += cm;
    if (uni == 0 && p == 0 && c == 0 && sa.total == 0 && u == 0 && op_pruned == 0 && d == 0 && dbg == 0 && sd == 0 && cm == 0 && dp == 0) break;
  }
  return res;
}

}  // namespace v8trace
