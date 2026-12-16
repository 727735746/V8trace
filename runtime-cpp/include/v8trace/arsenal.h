#pragma once
#include "v8trace/core.h"

namespace v8trace {
// 1. Trace-guided lexical/AST deobfuscator backed by real V8 jscall runtime values.
Json deobfuscate_capture(const fs::path& capture_dir, const Json& options = Json::object(),
                         const std::atomic_bool* stop = nullptr);

// 2. Browser vs target environment diff compiler & JS patch skeleton synthesizer.
Json diff_environment(const fs::path& baseline_dir, const Json& options = Json::object(),
                      const std::atomic_bool* stop = nullptr);

// 3. Cross-capture diff (e.g. 200 OK vs 403 Blocked) over HTTP, env, console/exception & jscall.
Json diff_captures(const fs::path& left_dir, const fs::path& right_dir,
                   const Json& options = Json::object(),
                   const std::atomic_bool* stop = nullptr);

// 4. HTTP replay exporter: HAR 1.2 JSON + runnable Python (chrome_tls / curl_cffi / requests) script.
Json export_http_replay(const fs::path& capture_dir, const Json& options = Json::object(),
                        const std::atomic_bool* stop = nullptr);

// 5. Pure-calc root slicer: extracts minimal call path, referenced scripts, HTTP target & WebCrypto vectors.
Json slice_http_root(const fs::path& capture_dir, const Json& options = Json::object(),
                     const std::atomic_bool* stop = nullptr);

// 6. Anti-bot Fingerprint Radar: categorizes probed browser APIs across 12 dimensions and scores commercial WAF/bot-manager signatures.
Json fingerprint_radar(const fs::path& capture_dir, const Json& options = Json::object(),
                       const std::atomic_bool* stop = nullptr);

// 7. Zero-CDN self-contained interactive HTML Arsenal report (Fingerprint Radar, 200 vs 403 Diff, Deobf, SVG Dataflow DAG, Reconstructed Code, WebIDL EnvDiff).
Json export_html_report(const fs::path& capture_dir, const Json& options = Json::object(),
                        const std::atomic_bool* stop = nullptr);

// 8. Cross-script full-text / RE2 regex search across all captured scripts (deduplicated by SHA-256).
Json search_capture_scripts(const fs::path& capture_dir, const Json& options = Json::object(),
                            const std::atomic_bool* stop = nullptr);

// 9. Cryptographic vector extractor aggregating WebCrypto checkpoints, JSCall/Native crypto APIs & magic constants.
Json extract_crypto_vectors(const fs::path& capture_dir, const Json& options = Json::object(),
                            const std::atomic_bool* stop = nullptr);

// 10. One-shot reverse-engineering triage report combining integrity, anti-bot radar, suspicious endpoints, obfuscated scripts & next actions.
Json triage_capture(const fs::path& capture_dir, const Json& options = Json::object(),
                    const std::atomic_bool* stop = nullptr);

// 11. Offline loopback anti-detection & native capability self-check suite (v8trace/stealth-selfcheck/1).
Json run_stealth_selfcheck(const Json& options, const fs::path& assets,
                           const std::atomic_bool* stop = nullptr);

// 12. Zero-schema binary protocol decoder (Protobuf / gRPC-Web / MessagePack / CBOR) (v8trace/binary-decode/1).
Json decode_binary_payload(const Json& options, const std::atomic_bool* stop = nullptr);

// 13. Standardized observed browser environment truth bundle & verify-env-bundle.js exporter (v8trace/env-bundle/1).
Json export_env_bundle(const fs::path& capture_dir, const Json& options = Json::object(),
                       const std::atomic_bool* stop = nullptr);

// 14. Automated pure-calc / env-repro equivalence verifier against multi-sample capture truth (v8trace/verify-purecalc/1).
Json verify_purecalc(const fs::path& capture_dir, const Json& options = Json::object(),
                     const std::atomic_bool* stop = nullptr);

// 15. Compare a capture against an external HAR 1.2 file/object (e.g. Chrome DevTools / js-reverse-mcp export).
Json diff_external_har(const fs::path& capture_dir, const Json& options = Json::object(),
                       const std::atomic_bool* stop = nullptr);
}
