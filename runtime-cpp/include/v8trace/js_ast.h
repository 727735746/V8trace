#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace v8trace {

enum class JsTokenKind : uint8_t {
  Identifier,
  Number,
  String,
  Template,
  Regex,
  Punctuator,
  Eof,
};

struct JsToken {
  JsTokenKind kind = JsTokenKind::Eof;
  std::string text;
  size_t start = 0;
  size_t end = 0;
};

struct JsAstDeobfResult {
  std::string code;
  uint64_t proxy_functions_folded = 0;
  uint64_t control_flow_unflattened = 0;
  uint64_t dead_branches_pruned = 0;
  uint64_t opaque_predicates_pruned = 0;
  uint64_t ast_constant_folds = 0;
  uint64_t debugger_stripped = 0;
  uint64_t string_arrays_decoded = 0;
  uint64_t base64_strings_decoded = 0;
  uint64_t rc4_strings_decoded = 0;
  uint64_t unicode_normalized = 0;
  uint64_t self_defend_neutralized = 0;
  uint64_t comma_expressions_split = 0;
};

// Context-aware JS lexer (distinguishes regex literals vs division, preserves exact source byte offsets).
std::vector<JsToken> tokenize_js(std::string_view source);

// Multi-pass lexical/AST deobfuscation:
// 1. Scope-aware proxy object literals & arithmetic wrapper function folding (no cross-scope collisions)
// 2. Boolean/void/hex/arithmetic/comparison constant folding & pure expression evaluation
// 3. Offline OB/hex string-array rotation & static decoder evaluation
// 4. Control-flow unflattening (Obfuscator.io split dispatcher, linear/XOR/add/conditional numeric state-machine switch)
// 5. Comma-expression splitting, dead-branch/statement pruning & standalone debugger stripping
JsAstDeobfResult run_js_ast_deobfuscate(std::string_view source, bool strip_debugger = true);

}  // namespace v8trace
