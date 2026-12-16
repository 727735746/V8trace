#include "arsenal_internal.h"

namespace v8trace {
using namespace v8trace::arsenal_detail;

Json deobfuscate_capture(const fs::path& capture_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto root = fs::canonical(capture_dir);
  require_arsenal(fs::is_regular_file(root / "summary.json"), "Capture directory must contain finalized summary.json");
  const auto script_filter = str(options, "script");
  const bool decode_escapes = field(options, "decodeEscapes", true) == true;
  const bool simplify_brackets = field(options, "simplifyBrackets", true) == true;
  const bool fold_constants = field(options, "foldConstants", true) == true;
  const bool inline_comments = field(options, "inlineComments", false) == true;
  const bool format_code = field(options, "formatCode", true) == true;
  const bool runtime_assisted = field(options, "runtimeAssisted", true) == true;

  // 1. Locate target script source from catalog/scripts.jsonl or events/script.jsonl.
  std::string chosen_url, chosen_id, source_code;
  uint64_t total_script_rows = 0, metadata_only_rows = 0;
  auto pick_script = [&](const fs::path& file) {
    auto rows = read_jsonl_rows(file, 4096, stop);
    for (const auto& row : rows) {
      ++total_script_rows;
      const auto& payload = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
      const auto url = str(payload, "url", str(payload, "scriptUrl"));
      const auto sid = text(field(payload, "scriptId", ""));
      if (!script_filter.empty() && url.find(script_filter) == std::string::npos && sid != script_filter) continue;
      auto src = read_blob_or_string(root, field(payload, "source"));
      if (src.empty()) {
        ++metadata_only_rows;
        continue;
      }
      if (src.size() > source_code.size()) {
        chosen_url = url;
        chosen_id = sid;
        source_code = std::move(src);
      }
    }
  };
  pick_script(root / "catalog/scripts.jsonl");
  if (source_code.empty()) pick_script(root / "events/script.jsonl");
  require_arsenal(!source_code.empty(),
      "No matching script source found in capture for deobfuscation (scannedRows=" +
      std::to_string(total_script_rows) + ", missingSourceBlobs=" + std::to_string(metadata_only_rows) +
      ", scriptFilter=" + (script_filter.empty() ? "<any>" : script_filter) +
      "; ensure scripts=true during capture or inspect available URLs via v8trace_list_scripts)");

  // 2. Collect verified deterministic jscall mappings (fnName + args -> invariant scalar/string return).
  struct CallEvidence {
    std::string literal;
    std::string fn_name;
    std::string args_key;
    uint64_t seq = 0;
    uint64_t count = 0;
    bool conflicting = false;
  };
  std::unordered_map<std::string, CallEvidence> call_map;
  struct PendingCall {
    std::string fn_name;
    std::string args_key;
    uint64_t seq = 0;
  };
  std::unordered_map<std::string, PendingCall> pending_calls;
  uint64_t jscalls_scanned = 0;
  bool jscalls_truncated = false;
  const uint64_t jscall_scan_limit = field(options, "maxJscallRows", 500000ULL).get<uint64_t>();
  if (runtime_assisted) stream_jsonl_file(root / "events/jscall.jsonl", stop, [&](const Json& row) {
    if (jscalls_scanned >= jscall_scan_limit) { jscalls_truncated = true; return false; }
    ++jscalls_scanned;
    const auto payload = field(row, "payload", Json::object());
    if (!payload.is_object()) return true;
    const auto url = str(payload, "scriptUrl", str(payload, "url"));
    const auto sid = text(field(payload, "scriptId", ""));
    if (!chosen_url.empty() && !url.empty() && url != chosen_url && (chosen_id.empty() || sid != chosen_id)) return true;
    const auto fn = str(payload, "functionName");
    if (fn.empty() || !is_valid_js_identifier(fn)) return true;
    const auto phase = str(payload, "phase", str(row, "kind"));
    const auto call_id = str(payload, "callId");
    const uint64_t seq = field(row, "seq", 0).is_number_unsigned() ? row.at("seq").get<uint64_t>() : jscalls_scanned;

    if (phase == "entry" || phase == "enter" || phase == "call-entry" || phase == "call-enter") {
      auto args = field(payload, "arguments", Json::array());
      if (!args.is_array() || args.empty() || args.size() > 4) return true;
      std::string akey;
      bool all_scalar = true;
      for (size_t i = 0; i < args.size(); ++i) {
        auto norm = normalize_scalar_arg(args[i]);
        if (!norm) { all_scalar = false; break; }
        if (i) akey.push_back('\x1f');
        akey += *norm;
      }
      if (all_scalar && !call_id.empty()) {
        pending_calls[call_id] = PendingCall{fn, std::move(akey), seq};
      }
    } else if (phase == "exit" || phase == "return" || phase == "call-exit" || phase == "call-return") {
      std::string akey;
      std::string fn_resolved = fn;
      uint64_t ev_seq = seq;
      if (!call_id.empty()) {
        auto it = pending_calls.find(call_id);
        if (it != pending_calls.end()) {
          fn_resolved = it->second.fn_name;
          akey = it->second.args_key;
          ev_seq = it->second.seq;
          pending_calls.erase(it);
        }
      }
      if (akey.empty() && payload.contains("arguments") && payload.at("arguments").is_array()) {
        const auto& args = payload.at("arguments");
        bool all_scalar = !args.empty() && args.size() <= 4;
        for (size_t i = 0; all_scalar && i < args.size(); ++i) {
          auto norm = normalize_scalar_arg(args[i]);
          if (!norm) { all_scalar = false; break; }
          if (i) akey.push_back('\x1f');
          akey += *norm;
        }
        if (!all_scalar) akey.clear();
      }
      const bool has_ret = payload.contains("result") || payload.contains("returnValue");
      if (akey.empty() || !has_ret) return true;
      const auto& ret_val = payload.contains("result") ? payload.at("result") : payload.at("returnValue");
      auto lit = extract_scalar_js_literal(ret_val);
      if (!lit || lit->size() > 1024) return true;
      const std::string map_key = fn_resolved + "\x1e" + akey;
      auto it = call_map.find(map_key);
      if (it == call_map.end()) {
        call_map.emplace(map_key, CallEvidence{*lit, fn_resolved, akey, ev_seq, 1, false});
      } else {
        ++it->second.count;
        if (it->second.literal != *lit) it->second.conflicting = true;
      }
    }
    return true;
  });

  // 3. Pass A: Decode string escapes inside string literals safely.
  uint64_t escape_decodes = 0, call_substitutions = 0, bracket_simplifications = 0, constant_folds = 0;
  Json substitutions = Json::array();
  std::string current = source_code;
  if (decode_escapes) {
    std::string next;
    next.reserve(current.size());
    for (size_t i = 0; i < current.size(); ++i) {
      const char c = current[i];
      if (c == '/' && i + 1 < current.size() && current[i + 1] == '/') {
        auto nl = current.find('\n', i);
        if (nl == std::string::npos) { next.append(current, i, std::string::npos); break; }
        next.append(current, i, nl - i + 1);
        i = nl;
        continue;
      }
      if (c == '/' && i + 1 < current.size() && current[i + 1] == '*') {
        auto endc = current.find("*/", i + 2);
        if (endc == std::string::npos) { next.append(current, i, std::string::npos); break; }
        next.append(current, i, endc + 2 - i);
        i = endc + 1;
        continue;
      }
      if (c == '/' && i + 1 < current.size() && current[i + 1] == '*') {
        auto end = current.find("*/", i + 2);
        if (end == std::string::npos) { next.append(current, i, std::string::npos); break; }
        next.append(current, i, end + 2 - i);
        i = end + 1;
        continue;
      }
      if (c == '"' || c == '\'') {
        size_t j = i + 1;
        while (j < current.size()) {
          if (current[j] == '\\' && j + 1 < current.size()) { j += 2; continue; }
          if (current[j] == c) break;
          ++j;
        }
        if (j < current.size() && current[j] == c) {
          auto [dec, cnt] = decode_js_string_escapes(std::string_view(current).substr(i + 1, j - i - 1), c);
          escape_decodes += cnt;
          next.push_back(c);
          next += dec;
          next.push_back(c);
          i = j;
          continue;
        }
      }
      next.push_back(c);
    }
    current = std::move(next);
  }

  // 3.5 Pre-JSCall AST pass: fold proxy wrapper functions & hex arithmetic so JSCall callsites normalize.
  uint64_t ast_proxies = 0, ast_unflattened = 0, ast_dead_pruned = 0, ast_opaque_pruned = 0, ast_const_folds = 0, ast_dbg_stripped = 0, ast_str_arrays = 0, ast_comma_splits = 0;
  uint64_t ast_b64_decoded = 0, ast_rc4_decoded = 0, ast_unicode_norm = 0, ast_self_defend = 0;
  const bool run_ast = field(options, "astPasses", true) == true;
  if (run_ast) {
    auto pre_ast = run_js_ast_deobfuscate(current, true);
    current = std::move(pre_ast.code);
    ast_proxies += pre_ast.proxy_functions_folded;
    ast_unflattened += pre_ast.control_flow_unflattened;
    ast_dead_pruned += pre_ast.dead_branches_pruned;
    ast_opaque_pruned += pre_ast.opaque_predicates_pruned;
    ast_const_folds += pre_ast.ast_constant_folds;
    ast_dbg_stripped += pre_ast.debugger_stripped;
    ast_str_arrays += pre_ast.string_arrays_decoded;
    ast_b64_decoded += pre_ast.base64_strings_decoded;
    ast_rc4_decoded += pre_ast.rc4_strings_decoded;
    ast_unicode_norm += pre_ast.unicode_normalized;
    ast_self_defend += pre_ast.self_defend_neutralized;
    ast_comma_splits += pre_ast.comma_expressions_split;
  }

  // 4. Pass B: Trace-guided call-site substitution for unambiguous recorded decryptor calls.
  if (!call_map.empty()) {
    std::unordered_set<std::string> candidate_fns;
    for (const auto& [k, ev] : call_map) {
      if (!ev.conflicting) candidate_fns.insert(ev.fn_name);
    }
    std::string next;
    next.reserve(current.size());
    for (size_t i = 0; i < current.size(); ++i) {
      const char c = current[i];
      if (c == '/' && i + 1 < current.size() && current[i + 1] == '/') {
        auto nl = current.find('\n', i);
        if (nl == std::string::npos) { next.append(current, i, std::string::npos); break; }
        next.append(current, i, nl - i + 1);
        i = nl;
        continue;
      }
      if (c == '/' && i + 1 < current.size() && current[i + 1] == '*') {
        auto endc = current.find("*/", i + 2);
        if (endc == std::string::npos) { next.append(current, i, std::string::npos); break; }
        next.append(current, i, endc + 2 - i);
        i = endc + 1;
        continue;
      }
      if (c == '"' || c == '\'' || c == '`') {
        size_t j = i + 1;
        while (j < current.size()) {
          if (current[j] == '\\' && j + 1 < current.size()) { j += 2; continue; }
          if (current[j] == c) break;
          ++j;
        }
        if (j < current.size()) { next.append(current, i, j - i + 1); i = j; continue; }
      }
      if (c == '/' && i + 1 < current.size() && current[i + 1] == '/') {
        auto nl = current.find('\n', i);
        if (nl == std::string::npos) { next.append(current, i, std::string::npos); break; }
        next.append(current, i, nl - i + 1);
        i = nl;
        continue;
      }
      if (c == '/' && i + 1 < current.size() && current[i + 1] == '*') {
        auto endc = current.find("*/", i + 2);
        if (endc == std::string::npos) { next.append(current, i, std::string::npos); break; }
        next.append(current, i, endc + 2 - i);
        i = endc + 1;
        continue;
      }
      if (is_js_ident_start(static_cast<unsigned char>(c)) &&
          (i == 0 || (!is_js_ident_part(static_cast<unsigned char>(current[i - 1])) && current[i - 1] != '.'))) {
        size_t end_id = i + 1;
        while (end_id < current.size() && is_js_ident_part(static_cast<unsigned char>(current[end_id]))) ++end_id;
        std::string ident(current.substr(i, end_id - i));
        size_t pos = end_id;
        while (pos < current.size() && (current[pos] == ' ' || current[pos] == '\t')) ++pos;
        if (candidate_fns.contains(ident) && pos < current.size() && current[pos] == '(') {
          // Ensure it's not a function declaration ("function fn(").
          std::string_view prev_ctx(next);
          while (!prev_ctx.empty() && std::isspace(static_cast<unsigned char>(prev_ctx.back()))) prev_ctx.remove_suffix(1);
          const bool is_decl = prev_ctx.ends_with("function");
          if (!is_decl) {
            size_t scan = pos + 1;
            int depth = 1;
            bool in_q = false;
            char qch = 0;
            std::vector<std::string> raw_args;
            size_t arg_start = scan;
            while (scan < current.size() && depth > 0) {
              char ch = current[scan];
              if (in_q) {
                if (ch == '\\' && scan + 1 < current.size()) { scan += 2; continue; }
                if (ch == qch) in_q = false;
              } else {
                if (ch == '"' || ch == '\'') { in_q = true; qch = ch; }
                else if (ch == '(') ++depth;
                else if (ch == ')') {
                  --depth;
                  if (depth == 0) raw_args.push_back(current.substr(arg_start, scan - arg_start));
                } else if (ch == ',' && depth == 1) {
                  raw_args.push_back(current.substr(arg_start, scan - arg_start));
                  arg_start = scan + 1;
                }
              }
              ++scan;
            }
            if (depth == 0 && !raw_args.empty() && raw_args.size() <= 4) {
              std::string akey;
              bool ok = true;
              for (size_t k = 0; k < raw_args.size(); ++k) {
                auto norm = parse_js_literal_arg_key(raw_args[k]);
                if (!norm) { ok = false; break; }
                if (k) akey.push_back('\x1f');
                akey += *norm;
              }
              if (ok) {
                auto it = call_map.find(ident + "\x1e" + akey);
                if (it != call_map.end() && !it->second.conflicting) {
                  next += it->second.literal;
                  if (inline_comments) {
                    next += " /* @v8trace fn=" + ident + " seq=" + std::to_string(it->second.seq) + " */";
                  }
                  ++call_substitutions;
                  if (substitutions.size() < 200) {
                    substitutions.push_back({
                        {"functionName", ident},
                        {"originalExpression", current.substr(i, scan - i)},
                        {"resolvedLiteral", it->second.literal},
                        {"observedCount", it->second.count},
                        {"sampleSeq", it->second.seq},
                    });
                  }
                  i = scan - 1;
                  continue;
                }
              }
            }
          }
        }
        next.append(ident);
        i = end_id - 1;
        continue;
      }
      next.push_back(c);
    }
    current = std::move(next);
  }

  // 5. Pass C: Constant folding ("a" + "b", !![] -> true, ![] -> false) and bracket simplification (obj["prop"] -> obj.prop).
  if (fold_constants) {
    std::string next;
    next.reserve(current.size());
    for (size_t i = 0; i < current.size(); ++i) {
      const char c = current[i];
      if (c == '/' && i + 1 < current.size() && current[i + 1] == '/') {
        auto nl = current.find('\n', i);
        if (nl == std::string::npos) { next.append(current, i, std::string::npos); break; }
        next.append(current, i, nl - i + 1);
        i = nl;
        continue;
      }
      if (c == '/' && i + 1 < current.size() && current[i + 1] == '*') {
        auto endc = current.find("*/", i + 2);
        if (endc == std::string::npos) { next.append(current, i, std::string::npos); break; }
        next.append(current, i, endc + 2 - i);
        i = endc + 1;
        continue;
      }
      if (c == '`') {
        size_t j = i + 1;
        while (j < current.size()) {
          if (current[j] == '\\' && j + 1 < current.size()) { j += 2; continue; }
          if (current[j] == '`') break;
          ++j;
        }
        if (j < current.size()) { next.append(current, i, j - i + 1); i = j; continue; }
      }
      if (c == '"' || c == '\'') {
        size_t j = i + 1;
        while (j < current.size()) {
          if (current[j] == '\\' && j + 1 < current.size()) { j += 2; continue; }
          if (current[j] == c) break;
          ++j;
        }
        if (j < current.size() && current[j] == c) {
          std::string acc = unescape_js_literal_value(std::string_view(current).substr(i, j - i + 1));
          size_t cursor = j + 1;
          uint64_t merged = 0;
          while (true) {
            size_t p = cursor;
            while (p < current.size() && (current[p] == ' ' || current[p] == '\t')) ++p;
            if (p >= current.size() || current[p] != '+') break;
            ++p;
            while (p < current.size() && (current[p] == ' ' || current[p] == '\t')) ++p;
            if (p >= current.size() || (current[p] != '"' && current[p] != '\'')) break;
            const char q2 = current[p];
            size_t qend = p + 1;
            while (qend < current.size()) {
              if (current[qend] == '\\' && qend + 1 < current.size()) { qend += 2; continue; }
              if (current[qend] == q2) break;
              ++qend;
            }
            if (qend >= current.size() || current[qend] != q2) break;
            acc += unescape_js_literal_value(std::string_view(current).substr(p, qend - p + 1));
            cursor = qend + 1;
            ++merged;
          }
          if (merged > 0) {
            next += js_quote_string(acc);
            constant_folds += merged;
            i = cursor - 1;
            continue;
          }
          next.append(current, i, j - i + 1);
          i = j;
          continue;
        }
      }
      if (std::string_view(current).substr(i).starts_with("!![]")) {
        next += "true";
        ++constant_folds;
        i += 3;
        continue;
      }
      if (std::string_view(current).substr(i).starts_with("![]")) {
        next += "false";
        ++constant_folds;
        i += 2;
        continue;
      }
      next.push_back(c);
    }
    current = std::move(next);
  }

  if (simplify_brackets) {
    std::string next;
    next.reserve(current.size());
    for (size_t i = 0; i < current.size(); ++i) {
      const char c = current[i];
      if (c == '/' && i + 1 < current.size() && current[i + 1] == '/') {
        auto nl = current.find('\n', i);
        if (nl == std::string::npos) { next.append(current, i, std::string::npos); break; }
        next.append(current, i, nl - i + 1);
        i = nl;
        continue;
      }
      if (c == '/' && i + 1 < current.size() && current[i + 1] == '*') {
        auto endc = current.find("*/", i + 2);
        if (endc == std::string::npos) { next.append(current, i, std::string::npos); break; }
        next.append(current, i, endc + 2 - i);
        i = endc + 1;
        continue;
      }
      if (c == '"' || c == '\'' || c == '`') {
        size_t j = i + 1;
        while (j < current.size()) {
          if (current[j] == '\\' && j + 1 < current.size()) { j += 2; continue; }
          if (current[j] == c) break;
          ++j;
        }
        if (j < current.size()) { next.append(current, i, j - i + 1); i = j; continue; }
      }
      if (c == '[' && !next.empty() && (is_js_ident_part(static_cast<unsigned char>(next.back())) || next.back() == ')' || next.back() == ']')) {
        size_t p = i + 1;
        while (p < current.size() && current[p] == ' ') ++p;
        if (p < current.size() && (current[p] == '"' || current[p] == '\'')) {
          char q = current[p];
          size_t end_q = p + 1;
          while (end_q < current.size() && current[end_q] != q) {
            if (current[end_q] == '\\') { end_q = current.size(); break; }
            ++end_q;
          }
          if (end_q < current.size() && current[end_q] == q) {
            size_t close = end_q + 1;
            std::string trailing_comment;
            while (close < current.size()) {
              if (current[close] == ' ') { ++close; continue; }
              if (close + 1 < current.size() && current[close] == '/' && current[close + 1] == '*') {
                size_t cend = current.find("*/", close + 2);
                if (cend == std::string::npos) break;
                trailing_comment += " ";
                trailing_comment.append(current, close, cend + 2 - close);
                close = cend + 2;
                continue;
              }
              break;
            }
            if (close < current.size() && current[close] == ']') {
              std::string_view prop(current.data() + p + 1, end_q - (p + 1));
              if (is_valid_js_identifier(prop)) {
                next.push_back('.');
                next.append(prop);
                if (!trailing_comment.empty()) next.append(trailing_comment);
                ++bracket_simplifications;
                i = close;
                continue;
              }
            }
          }
        }
      }
      next.push_back(c);
    }
    current = std::move(next);
  }

  // 6.5 Post-JSCall AST pass: unflatten control flow & prune dead branches exposed by JSCall string decryption.
  if (run_ast) {
    auto post_ast = run_js_ast_deobfuscate(current, true);
    current = std::move(post_ast.code);
    ast_proxies += post_ast.proxy_functions_folded;
    ast_unflattened += post_ast.control_flow_unflattened;
    ast_dead_pruned += post_ast.dead_branches_pruned;
    ast_opaque_pruned += post_ast.opaque_predicates_pruned;
    ast_const_folds += post_ast.ast_constant_folds;
    ast_dbg_stripped += post_ast.debugger_stripped;
    ast_str_arrays += post_ast.string_arrays_decoded;
    ast_b64_decoded += post_ast.base64_strings_decoded;
    ast_rc4_decoded += post_ast.rc4_strings_decoded;
    ast_unicode_norm += post_ast.unicode_normalized;
    ast_self_defend += post_ast.self_defend_neutralized;
    ast_comma_splits += post_ast.comma_expressions_split;
  }

  if (format_code) current = pretty_format_js(current);

  std::string written_path;
  write_optional_output(options, current, written_path);

  const bool truncated = current.size() > 65536;
  return {
      {"protocol", "v8trace/deobfuscate/1"},
      {"sourceModified", false},
      {"capture", utf8(root)},
      {"scriptUrl", chosen_url},
      {"scriptId", chosen_id},
      {"originalBytes", source_code.size()},
      {"outputBytes", current.size()},
      {"originalSha256", sha256(source_code)},
      {"outputSha256", sha256(current)},
      {"runtimeAssisted", runtime_assisted},
      {"jscallRowsScanned", jscalls_scanned},
      {"jscallTruncated", jscalls_truncated},
      {"deterministicCallRules", call_map.size()},
      {"escapeDecodes", escape_decodes},
      {"callSubstitutions", call_substitutions},
      {"runtimeSubstitutions", call_substitutions},
      {"constantFolds", constant_folds + ast_const_folds},
      {"astConstantFolds", ast_const_folds},
      {"proxyFunctionsFolded", ast_proxies},
      {"controlFlowUnflattened", ast_unflattened},
      {"deadBranchesPruned", ast_dead_pruned},
      {"opaquePredicatesPruned", ast_opaque_pruned},
      {"debuggerStripped", ast_dbg_stripped},
      {"stringArraysDecoded", ast_str_arrays},
      {"base64StringsDecoded", ast_b64_decoded},
      {"rc4StringsDecoded", ast_rc4_decoded},
      {"unicodeNormalized", ast_unicode_norm},
      {"selfDefendNeutralized", ast_self_defend},
      {"commaExpressionsSplit", ast_comma_splits},
      {"bracketSimplifications", bracket_simplifications},
      {"substitutions", substitutions},
      {"outputPath", written_path.empty() ? Json(nullptr) : Json(written_path)},
      {"originalPreview", source_code.size() > 32768 ? source_code.substr(0, 32768) : source_code},
      {"previewTruncated", truncated},
      {"preview", truncated ? current.substr(0, 65536) : current},
  };
}

Json diff_environment(const fs::path& baseline_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto base_root = fs::canonical(baseline_dir);
  require_arsenal(fs::is_regular_file(base_root / "summary.json"), "Baseline capture must contain finalized summary.json");
  const auto script_filter = str(options, "script");
  const uint64_t limit = field(options, "limit", 100000ULL).get<uint64_t>();
  auto base_res = collect_env_accesses(base_root, script_filter, limit, stop);
  const auto& base_accesses = base_res.accesses;

  Json confirmed_absent_base = Json::array();
  {
    std::set<std::string> seen_absent;
    for (const auto& b : base_accesses) {
      if (!b.confirmed_absent) continue;
      const std::string k = b.target + "." + b.property;
      if (seen_absent.insert(k).second) {
        confirmed_absent_base.push_back({{"target", b.target}, {"property", b.property}});
      }
    }
  }

  Json result{
      {"protocol", "v8trace/env-diff/2"},
      {"sourceModified", false},
      {"baselineCapture", utf8(base_root)},
      {"baselineAccessCount", base_accesses.size()},
      {"confirmedAbsentCount", confirmed_absent_base.size()},
      {"confirmedAbsentInBaseline", confirmed_absent_base},
      {"scannedRows", base_res.scanned_rows},
      {"limit", limit},
      {"truncated", base_res.truncated},
  };

  const auto target_opt = str(options, "targetCapture");
  if (!target_opt.empty()) {
    const auto target_root = fs::canonical(path(target_opt));
    require_arsenal(fs::is_regular_file(target_root / "summary.json"), "Target capture must contain finalized summary.json");
    auto target_res = collect_env_accesses(target_root, script_filter, limit, stop);
    const auto& target_accesses = target_res.accesses;
    if (target_res.truncated) result["truncated"] = true;

    std::map<std::string, EnvAccess> target_first;
    for (const auto& a : target_accesses) {
      std::string k = a.target + "." + a.property;
      target_first.try_emplace(k, a);
    }

    Json first_div = nullptr;
    Json missing_in_target = Json::array();
    Json type_mismatches = Json::array();
    Json value_mismatches = Json::array();
    Json error_mismatches = Json::array();
    std::set<std::string> seen;

    for (size_t i = 0; i < base_accesses.size(); ++i) {
      const auto& b = base_accesses[i];
      const std::string k = b.target + "." + b.property;
      if (!seen.insert(k).second) continue;
      auto it = target_first.find(k);
      if (it == target_first.end()) {
        Json item{{"key", k}, {"target", b.target}, {"property", b.property}, {"baselineType", b.value_type}, {"baselineValue", b.value_preview}, {"baselineSeq", b.seq}, {"scriptUrl", b.script_url}};
        if (first_div.is_null()) first_div = Json{{"kind", "missing-in-target"}, {"index", i}, {"detail", item}};
        if (missing_in_target.size() < 200) missing_in_target.push_back(std::move(item));
      } else {
        const auto& t = it->second;
        if (b.error_name != t.error_name) {
          Json item{{"key", k}, {"baselineError", b.error_name}, {"targetError", t.error_name}, {"baselineSeq", b.seq}, {"targetSeq", t.seq}};
          if (first_div.is_null()) first_div = Json{{"kind", "error-mismatch"}, {"index", i}, {"detail", item}};
          if (error_mismatches.size() < 200) error_mismatches.push_back(std::move(item));
        } else if (!b.value_type.empty() && !t.value_type.empty() && b.value_type != t.value_type) {
          Json item{{"key", k}, {"baselineType", b.value_type}, {"targetType", t.value_type}, {"baselineValue", b.value_preview}, {"targetValue", t.value_preview}};
          if (first_div.is_null()) first_div = Json{{"kind", "type-mismatch"}, {"index", i}, {"detail", item}};
          if (type_mismatches.size() < 200) type_mismatches.push_back(std::move(item));
        } else if (!b.value_preview.empty() && !t.value_preview.empty() && b.value_preview != t.value_preview) {
          Json item{{"key", k}, {"type", b.value_type}, {"baselineValue", b.value_preview}, {"targetValue", t.value_preview}};
          if (first_div.is_null()) first_div = Json{{"kind", "value-mismatch"}, {"index", i}, {"detail", item}};
          if (value_mismatches.size() < 200) value_mismatches.push_back(std::move(item));
        }
      }
    }
    result["mode"] = "two-capture-diff";
    result["targetCapture"] = utf8(target_root);
    result["targetAccessCount"] = target_accesses.size();
    result["firstDivergence"] = first_div;
    result["missingInTarget"] = missing_in_target;
    result["typeMismatches"] = type_mismatches;
    result["valueMismatches"] = value_mismatches;
    result["errorMismatches"] = error_mismatches;
  } else {
    result["mode"] = "single-capture-patch-synthesis";
  }

  auto patch_js = synthesize_env_patch_js(base_accesses);
  std::string written_path;
  write_optional_output(options, patch_js, written_path);
  result["patchBytes"] = patch_js.size();
  result["patchSha256"] = sha256(patch_js);
  result["outputPath"] = written_path.empty() ? Json(nullptr) : Json(written_path);
  result["patchSkeleton"] = patch_js.size() > 65536 ? patch_js.substr(0, 65536) : patch_js;
  result["patchTruncated"] = patch_js.size() > 65536;
  return result;
}

Json diff_captures(const fs::path& left_dir, const fs::path& right_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto left = fs::canonical(left_dir);
  const auto right = fs::canonical(right_dir);
  require_arsenal(fs::is_regular_file(left / "summary.json") && fs::is_regular_file(right / "summary.json"),
                  "Both captures must contain finalized summary.json");
  const auto url_filter = str(options, "url");

  auto load_http = [&](const fs::path& root) {
    struct ReqInfo {
      std::string method, url, path_key;
      int64_t status = -1;
      Json req_headers = Json::object();
      Json res_headers = Json::object();
      std::string post_sha;
      uint64_t post_bytes = 0;
    };
    std::map<std::string, ReqInfo> by_key;
    auto scan_http = [&](const fs::path& file) {
      return stream_jsonl_file(file, stop, [&](const Json& row) {
        const auto& payload = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
        const auto req = field(payload, "request", Json::object());
        const auto res = field(payload, "response", Json::object());
        const auto url = str(req, "url");
        if (url.empty() || (!url_filter.empty() && url.find(url_filter) == std::string::npos)) return true;
        ReqInfo info;
        info.method = str(req, "method", "GET");
        info.url = url;
        info.path_key = info.method + " " + url_path_only(url);
        if (field(res, "status").is_number_integer()) info.status = res.at("status").get<int64_t>();
        info.req_headers = field(req, "headers", Json::object());
        info.res_headers = field(res, "headers", Json::object());
        auto pb = field(payload, "postBody");
        if (pb.is_object()) {
          info.post_sha = str(pb, "sha256");
          info.post_bytes = field(pb, "bytes", 0).is_number_unsigned() ? pb.at("bytes").get<uint64_t>() : 0;
        }
        by_key[info.path_key] = std::move(info);
        return true;
      });
    };
    scan_http(root / "catalog/resources.jsonl");
    if (by_key.empty()) scan_http(root / "events/http.jsonl");
    return by_key;
  };

  auto lh = load_http(left);
  auto rh = load_http(right);
  Json http_diffs = Json::array();
  Json left_only = Json::array();
  Json right_only = Json::array();

  for (const auto& [k, lv] : lh) {
    auto it = rh.find(k);
    if (it == rh.end()) {
      left_only.push_back({{"endpoint", k}, {"status", lv.status}, {"url", lv.url}});
      continue;
    }
    const auto& rv = it->second;
    Json header_diffs = Json::array();
    std::set<std::string> hkeys;
    if (lv.req_headers.is_object()) for (auto it_h = lv.req_headers.begin(); it_h != lv.req_headers.end(); ++it_h) hkeys.insert(lower(it_h.key()));
    if (rv.req_headers.is_object()) for (auto it_h = rv.req_headers.begin(); it_h != rv.req_headers.end(); ++it_h) hkeys.insert(lower(it_h.key()));
    auto find_h = [](const Json& obj, const std::string& target) -> std::string {
      if (!obj.is_object()) return "";
      for (auto& [hk, hv] : obj.items()) if (lower(hk) == target) return text(hv);
      return "";
    };
    for (const auto& hk : hkeys) {
      auto lv_h = find_h(lv.req_headers, hk);
      auto rv_h = find_h(rv.req_headers, hk);
      if (lv_h != rv_h) {
        header_diffs.push_back({{"header", hk}, {"left", lv_h}, {"right", rv_h}});
      }
    }
    if (lv.status != rv.status || lv.post_sha != rv.post_sha || !header_diffs.empty()) {
      http_diffs.push_back({
          {"endpoint", k},
          {"leftStatus", lv.status},
          {"rightStatus", rv.status},
          {"postBodyChanged", lv.post_sha != rv.post_sha},
          {"leftPostBytes", lv.post_bytes},
          {"rightPostBytes", rv.post_bytes},
          {"requestHeaderDiffs", header_diffs},
      });
    }
  }
  for (const auto& [k, rv] : rh) {
    if (!lh.contains(k)) right_only.push_back({{"endpoint", k}, {"status", rv.status}, {"url", rv.url}});
  }

  auto count_errors = [&](const fs::path& root) {
    Json errs = Json::array();
    for (const auto& row : read_jsonl_rows(root / "events/exception.jsonl", 200, stop)) {
      errs.push_back(str(field(row, "payload", Json::object()), "text", dump(row).substr(0, 200)));
    }
    return errs;
  };
  auto env_diff = diff_environment(left, {{"targetCapture", utf8(right)}, {"limit", 50000ULL}}, stop);

  Json report{
      {"protocol", "v8trace/capture-diff/1"},
      {"sourceModified", false},
      {"leftCapture", utf8(left)},
      {"rightCapture", utf8(right)},
      {"leftHttpEndpoints", lh.size()},
      {"rightHttpEndpoints", rh.size()},
      {"httpDiffs", http_diffs},
      {"leftOnlyEndpoints", left_only},
      {"rightOnlyEndpoints", right_only},
      {"leftExceptions", count_errors(left)},
      {"rightExceptions", count_errors(right)},
      {"envFirstDivergence", field(env_diff, "firstDivergence")},
      {"envMissingCount", field(env_diff, "missingInTarget", Json::array()).size()},
      {"envTypeMismatchCount", field(env_diff, "typeMismatches", Json::array()).size()},
      {"envValueMismatchCount", field(env_diff, "valueMismatches", Json::array()).size()},
  };
  std::string written_path;
  write_optional_output(options, dump(report, 2) + "\n", written_path);
  if (!written_path.empty()) report["outputPath"] = written_path;
  return report;
}

Json export_env_bundle(const fs::path& capture_dir, const Json& options, const std::atomic_bool* stop) {
  check_arsenal_cancel(stop);
  const auto root = fs::canonical(capture_dir);
  require_arsenal(fs::is_regular_file(root / "summary.json"), "Capture directory must contain finalized summary.json");
  const auto summary = load_json(root / "summary.json", 16777216);
  const auto script_filter = str(options, "script");
  const uint64_t limit = std::clamp<uint64_t>(field(options, "limit", 100000ULL).get<uint64_t>(), 100ULL, 1000000ULL);

  struct TruthProp {
    std::string target, prop, value_type, preview;
    bool absent = false;
    bool configurable = true, enumerable = true, writable = false, is_accessor = false;
    bool on_prototype = false;
    uint64_t hits = 0;
  };
  std::map<std::string, TruthProp> truth_map;
  auto collected_env = collect_env_accesses(root, script_filter, limit, stop);
  for (const auto& acc : collected_env.accesses) {
    if (acc.property.empty()) continue;
    const std::string key = acc.target + "." + acc.property;
    auto& slot = truth_map[key];
    slot.target = acc.target;
    slot.prop = acc.property;
    ++slot.hits;
    if (acc.confirmed_absent || acc.operation == "absent") {
      slot.absent = true;
    } else {
      if (!acc.value_type.empty()) slot.value_type = acc.value_type;
      if (!acc.value_preview.empty()) slot.preview = acc.value_preview;
    }
    if (acc.has_descriptor) {
      slot.configurable = acc.configurable;
      slot.enumerable = acc.enumerable;
      slot.writable = acc.writable;
      slot.is_accessor = acc.is_accessor;
    }
    if (acc.on_prototype) slot.on_prototype = true;
  }

  Json observed_headers = Json::object();
  auto scan_hdrs = [&](const fs::path& file) {
    return stream_jsonl_file(file, stop, [&](const Json& row) {
      const auto& p = row.contains("payload") && row.at("payload").is_object() ? row.at("payload") : row;
      const auto hdrs = field(field(p, "request", Json::object()), "headers", Json::object());
      if (!hdrs.is_object()) return true;
      for (const auto& [hk, hv] : hdrs.items()) {
        const auto lk = lower(hk);
        if (lk == "user-agent" || lk == "accept-language" || lk.starts_with("sec-ch-ua")) {
          if (!observed_headers.contains(lk)) observed_headers[lk] = text(hv);
        }
      }
      return observed_headers.size() < 12;
    });
  };
  scan_hdrs(root / "catalog/resources.jsonl");
  if (observed_headers.empty()) scan_hdrs(root / "events/http.jsonl");

  Json contexts = Json::array();
  Json contexts_by_realm = {
      {"window", Json::array()},
      {"iframe", Json::array()},
      {"worker", Json::array()},
      {"serviceWorker", Json::array()},
      {"worklet", Json::array()},
      {"extension", Json::array()},
  };
  auto classify_ctx = [&](const Json& c) {
    const auto rk = lower(str(c, "realmKind", str(c, "kind")));
    const auto url = lower(str(c, "url"));
    const bool main_frame = field(c, "isMainFrame", true) == true;
    if (url.starts_with("chrome-extension://")) contexts_by_realm["extension"].push_back(c);
    else if (rk.find("service") != std::string::npos) contexts_by_realm["serviceWorker"].push_back(c);
    else if (rk.find("worklet") != std::string::npos) contexts_by_realm["worklet"].push_back(c);
    else if (rk.find("worker") != std::string::npos) contexts_by_realm["worker"].push_back(c);
    else if (!main_frame) contexts_by_realm["iframe"].push_back(c);
    else contexts_by_realm["window"].push_back(c);
  };
  stream_jsonl_file(root / "catalog/contexts.jsonl", stop, [&](const Json& row) {
    if (contexts.size() >= 64) return false;
    auto c = field(row, "context", row);
    classify_ctx(c);
    contexts.push_back(std::move(c));
    return true;
  });

  Json interfaces = Json::object();
  Json profile = {
      {"navigator", Json::object()},
      {"screen", Json::object()},
      {"window", Json::object()},
      {"document", Json::object()},
      {"canvas", Json::object()},
      {"webgl", Json::object()},
      {"audio", Json::object()},
      {"timing", Json::object()},
      {"other", Json::object()},
  };
  auto profile_bucket = [](const std::string& target) -> std::string {
    const auto lt = lower(target);
    if (lt.find("navigator") != std::string::npos) return "navigator";
    if (lt.find("screen") != std::string::npos) return "screen";
    if (lt.find("document") != std::string::npos) return "document";
    if (lt.find("canvas") != std::string::npos) return "canvas";
    if (lt.find("webgl") != std::string::npos) return "webgl";
    if (lt.find("audio") != std::string::npos) return "audio";
    if (lt.find("performance") != std::string::npos || lt.find("date") != std::string::npos) return "timing";
    if (lt == "window" || lt == "globalthis" || lt.empty()) return "window";
    return "other";
  };
  Json absent_list = Json::array();
  uint64_t present_count = 0;
  for (const auto& [k, tp] : truth_map) {
    if (tp.absent) {
      absent_list.push_back({{"target", tp.target}, {"property", tp.prop}, {"hits", tp.hits}});
      continue;
    }
    ++present_count;
    if (!interfaces.contains(tp.target)) interfaces[tp.target] = Json::object();
    Json entry{
        {"type", tp.value_type.empty() ? "unknown" : tp.value_type},
        {"value", tp.preview},
        {"hits", tp.hits},
        {"descriptor", {{"configurable", tp.configurable}, {"enumerable", tp.enumerable}, {"writable", tp.writable}, {"accessor", tp.is_accessor}}},
    };
    const auto bucket = profile_bucket(tp.target);
    if (bucket == "other") {
      if (!profile["other"].contains(tp.target)) profile["other"][tp.target] = Json::object();
      profile["other"][tp.target][tp.prop] = tp.preview;
    } else {
      profile[bucket][tp.prop] = tp.preview;
    }
    interfaces[tp.target][tp.prop] = std::move(entry);
  }

  Json bundle{
      {"schemaVersion", 1},
      {"protocol", "v8trace/env-bundle/1"},
      {"runtimeVersion", V8TRACE_VERSION},
      {"capture", utf8(root)},
      {"url", field(summary, "url")},
      {"observedHeaders", observed_headers},
      {"contexts", contexts},
      {"contextsByRealm", contexts_by_realm},
      {"profile", profile},
      {"observedPropertyCount", present_count},
      {"absentPropertyCount", absent_list.size()},
      {"interfaces", interfaces},
      {"absentProperties", absent_list},
  };

  std::ostringstream js;
  js << "// Auto-generated by V8 Trace v" << V8TRACE_VERSION << " (v8trace/env-bundle/1)\n"
     << "// Run inside d8, chrome-v8-env, or Node after loading your local environment runtime.\n"
     << "const ENV_TRUTH_BUNDLE = " << dump(bundle, 2) << ";\n\n"
     << "function applyEnvProfile(root = globalThis) {\n"
     << "  const applied = [];\n"
     << "  const resolveTarget = (name) => {\n"
     << "    if (!name || name === 'Window' || name === 'window' || name === 'globalThis') return root;\n"
     << "    if (name === 'SubtleCrypto') return root.crypto && root.crypto.subtle ? root.crypto.subtle : null;\n"
     << "    if (name === 'Permissions') return root.navigator && root.navigator.permissions ? root.navigator.permissions : null;\n"
     << "    if (name === 'NavigatorUAData') return root.navigator && root.navigator.userAgentData ? root.navigator.userAgentData : null;\n"
     << "    if (name === 'PluginArray') return root.navigator && root.navigator.plugins ? root.navigator.plugins : null;\n"
     << "    if (name === 'MimeTypeArray') return root.navigator && root.navigator.mimeTypes ? root.navigator.mimeTypes : null;\n"
     << "    if (name === 'ServiceWorkerContainer') return root.navigator && root.navigator.serviceWorker ? root.navigator.serviceWorker : null;\n"
     << "    if (name === 'FontFaceSet') return root.document && root.document.fonts ? root.document.fonts : null;\n"
     << "    const key = name.charAt(0).toLowerCase() + name.slice(1);\n"
     << "    return root[key] ?? root[name] ?? null;\n"
     << "  };\n"
     << "  const coerceSpecValue = (spec) => {\n"
     << "    if (spec.type === 'string') return spec.value;\n"
     << "    if (spec.type === 'boolean') return spec.value === 'true';\n"
     << "    if (spec.type === 'number') { const n = Number(spec.value); return Number.isFinite(n) ? n : 0; }\n"
     << "    if (spec.type === 'null') return null;\n"
     << "    if (spec.type === 'heap-reference') return {};\n"
     << "    return undefined;\n"
     << "  };\n"
     << "  for (const [iface, props] of Object.entries(ENV_TRUTH_BUNDLE.interfaces || {})) {\n"
     << "    const key = (iface === 'Window' || iface === 'window' || iface === 'globalThis') ? null : iface.charAt(0).toLowerCase() + iface.slice(1);\n"
     << "    let host = resolveTarget(iface);\n"
     << "    if (!host && key) { host = {}; root[key] = host; }\n"
     << "    for (const [prop, spec] of Object.entries(props)) {\n"
     << "      if (prop in host) continue;\n"
     << "      const val = coerceSpecValue(spec);\n"
     << "      if (val === undefined && spec.type !== 'undefined') continue;\n"
     << "      const d = spec.descriptor || {};\n"
     << "      const desc = d.accessor\n"
     << "        ? { get: function() { return val; }, configurable: d.configurable !== false, enumerable: d.enumerable !== false }\n"
     << "        : { value: val, configurable: d.configurable !== false, enumerable: d.enumerable !== false, writable: d.writable === true };\n"
     << "      try { Object.defineProperty(host, prop, desc); applied.push(iface + '.' + prop); } catch (_) {}\n"
     << "    }\n"
     << "  }\n"
     << "  return { appliedCount: applied.length, applied };\n"
     << "}\n\n"
     << "function verifyEnvBundle(root = globalThis) {\n"
     << "  const checks = [], mismatches = [];\n"
     << "  const resolveTarget = (name) => {\n"
     << "    if (!name || name === 'Window' || name === 'window' || name === 'globalThis') return root;\n"
     << "    if (name === 'SubtleCrypto') return root.crypto && root.crypto.subtle ? root.crypto.subtle : null;\n"
     << "    if (name === 'Permissions') return root.navigator && root.navigator.permissions ? root.navigator.permissions : null;\n"
     << "    if (name === 'NavigatorUAData') return root.navigator && root.navigator.userAgentData ? root.navigator.userAgentData : null;\n"
     << "    if (name === 'PluginArray') return root.navigator && root.navigator.plugins ? root.navigator.plugins : null;\n"
     << "    if (name === 'MimeTypeArray') return root.navigator && root.navigator.mimeTypes ? root.navigator.mimeTypes : null;\n"
     << "    if (name === 'ServiceWorkerContainer') return root.navigator && root.navigator.serviceWorker ? root.navigator.serviceWorker : null;\n"
     << "    if (name === 'FontFaceSet') return root.document && root.document.fonts ? root.document.fonts : null;\n"
     << "    const key = name.charAt(0).toLowerCase() + name.slice(1);\n"
     << "    return root[key] ?? root[name] ?? null;\n"
     << "  };\n"
     << "  for (const [iface, props] of Object.entries(ENV_TRUTH_BUNDLE.interfaces || {})) {\n"
     << "    const host = resolveTarget(iface);\n"
     << "    for (const [prop, spec] of Object.entries(props)) {\n"
     << "      if (!host) { checks.push({ target: iface, property: prop, ok: false, expectedType: spec.type, actualType: 'missing-host' }); mismatches.push({ target: iface, property: prop, reason: 'missing-host' }); continue; }\n"
     << "      let actual; let threw = false;\n"
     << "      try { actual = host[prop]; } catch (e) { threw = true; actual = String(e); }\n"
     << "      const actualType = actual === null ? 'null' : (Array.isArray(actual) ? 'array' : typeof actual);\n"
     << "      const valueOk = (spec.type === 'string' || spec.type === 'boolean' || spec.type === 'number')\n"
     << "        ? (!spec.value || String(actual) === spec.value) : true;\n"
     << "      const typeMatch = (spec.type === 'unknown' || actualType === spec.type || (spec.type === 'heap-reference' && (actualType === 'object' || actualType === 'function')));\n"
     << "      const ok = !threw && typeMatch && valueOk;\n"
     << "      checks.push({ target: iface, property: prop, ok, expectedType: spec.type, actualType });\n"
     << "      if (!ok) mismatches.push({ target: iface, property: prop, expected: spec, actualType, actual: String(actual).slice(0, 120) });\n"
     << "    }\n"
     << "  }\n"
     << "  for (const ab of (ENV_TRUTH_BUNDLE.absentProperties || [])) {\n"
     << "    const host = resolveTarget(ab.target);\n"
     << "    const exists = !!(host && (ab.property in host));\n"
     << "    checks.push({ target: ab.target, property: ab.property, absentExpected: true, ok: !exists });\n"
     << "    if (exists) mismatches.push({ target: ab.target, property: ab.property, reason: 'should-be-absent-in-real-chrome' });\n"
     << "  }\n"
     << "  return { protocol: 'v8trace/env-bundle-verify/1', totalChecks: checks.length, passed: checks.length - mismatches.length, mismatchCount: mismatches.length, mismatches };\n"
     << "}\n"
     << "if (typeof module !== 'undefined') module.exports = { ENV_TRUTH_BUNDLE, applyEnvProfile, verifyEnvBundle };\n"
     << "if (typeof print === 'function' && typeof module === 'undefined') print(JSON.stringify(verifyEnvBundle(), null, 2));\n";
  const std::string verify_script = js.str();

  std::string written_bundle_path, written_verify_path;
  if (!str(options, "output").empty()) {
    write_optional_output(options, dump(bundle, 2) + "\n", written_bundle_path);
    const auto out_p = path(written_bundle_path);
    auto vp = out_p.parent_path() / "verify-env-bundle.js";
    if (!fs::exists(vp) && !fs::is_symlink(vp)) {
      write_file(vp, verify_script);
      written_verify_path = utf8(vp);
    } else {
      auto alt_vp = out_p.parent_path() / (out_p.stem().string() + ".verify.js");
      if (!fs::exists(alt_vp) && !fs::is_symlink(alt_vp)) {
        write_file(alt_vp, verify_script);
        written_verify_path = utf8(alt_vp);
      }
    }
  }

  return {
      {"protocol", "v8trace/env-bundle/1"},
      {"sourceModified", false},
      {"capture", utf8(root)},
      {"scannedEnvRows", collected_env.scanned_rows},
      {"observedPropertyCount", present_count},
      {"absentPropertyCount", absent_list.size()},
      {"interfaceCount", interfaces.size()},
      {"bundle", bundle},
      {"verifyScript", verify_script},
      {"outputPath", written_bundle_path.empty() ? Json(nullptr) : Json(written_bundle_path)},
      {"verifyScriptPath", written_verify_path.empty() ? Json(nullptr) : Json(written_verify_path)},
  };
}

}  // namespace v8trace
