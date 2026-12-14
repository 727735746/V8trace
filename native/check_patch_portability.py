"""Chromium / V8 Patch Portability & Upgrade Risk Auditor (v8trace/patch-portability/1).

Audits unified .patch files under native/ and editions/community/native/ to classify
touched Chromium/V8/Blink subsystems, quantify version-drift risk for major Chromium
upgrades, and optionally verify anchor/apply compatibility against a target Chromium
source checkout without modifying any repository files.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


SUBSYSTEM_RULES = [
    ('v8-interpreter-ignition', ('v8/src/interpreter/', 'src/interpreter/'), 'high'),
    ('v8-wasm-drumbrake', ('v8/src/wasm/', 'src/wasm/'), 'high'),
    ('v8-runtime-builtins', ('v8/src/runtime/', 'v8/src/builtins/', 'v8/src/execution/', 'v8/src/objects/', 'src/runtime/', 'src/builtins/', 'src/execution/', 'src/objects/'), 'high'),
    ('v8-codegen-ic', ('v8/src/ic/', 'v8/src/compiler/', 'v8/src/maglev/', 'src/ic/', 'src/compiler/'), 'high'),
    ('blink-dom-webidl', ('third_party/blink/renderer/core/', 'third_party/blink/renderer/bindings/'), 'medium'),
    ('blink-platform-loader', ('third_party/blink/renderer/platform/',), 'medium'),
    ('blink-crypto-modules', ('third_party/blink/renderer/modules/crypto/', 'third_party/blink/renderer/modules/'), 'medium'),
    ('net-http-tee', ('net/', 'services/network/'), 'medium'),
    ('content-recording-control', ('content/browser/', 'content/renderer/', 'content/common/'), 'medium'),
    ('chrome-startup-switches', ('chrome/app/', 'chrome/browser/', 'chrome/common/'), 'low'),
    ('services-tracing', ('services/tracing/', 'base/trace_event/'), 'low'),
]

HIGH_CHURN_HINTS = (
    'BYTECODE_LIST',
    'TORQUE',
    'Ignition',
    'InterpreterGenerator',
    'Builtin::',
    'Runtime::k',
    'DirectHandle<',
    'Tagged<',
    'v8::internal::Isolate',
    'ScriptState',
    'ExecutionContext',
)


def sha256_file(file_path: Path) -> str:
    return hashlib.sha256(file_path.read_bytes()).hexdigest()


def normalize_patch_path(raw: str) -> str:
    raw = raw.strip().split('\t')[0].strip()
    if raw.startswith('a/') or raw.startswith('b/'):
        raw = raw[2:]
    return raw.replace('\\', '/')


def classify_subsystem(rel_path: str):
    low = rel_path.lower()
    for name, prefixes, base_risk in SUBSYSTEM_RULES:
        for prefix in prefixes:
            if low.startswith(prefix) or ('/' + prefix) in low:
                return name, base_risk
    return 'other', 'low'


def parse_patch(patch_path: Path):
    text = patch_path.read_text('utf-8', errors='replace')
    lines = text.splitlines()
    files = []
    current = None
    hunk_context_samples = []
    in_hunk = False

    def flush_current():
        nonlocal current, hunk_context_samples
        if current is None:
            return
        subsystem, base_risk = classify_subsystem(current['path'])
        churn_hits = sorted({hint for hint in HIGH_CHURN_HINTS if hint in current['_blob']})
        risk = base_risk
        if len(churn_hits) >= 2 or current['hunks'] >= 10:
            risk = 'high'
        elif churn_hits and risk == 'low':
            risk = 'medium'
        files.append({
            'path': current['path'],
            'subsystem': subsystem,
            'risk': risk,
            'hunks': current['hunks'],
            'addedLines': current['added'],
            'deletedLines': current['deleted'],
            'highChurnSymbols': churn_hits,
            'contextAnchors': hunk_context_samples[:8],
        })
        current = None
        hunk_context_samples = []

    for idx, line in enumerate(lines):
        if line.startswith('diff --git '):
            flush_current()
            parts = line.split()
            target = normalize_patch_path(parts[3] if len(parts) >= 4 else parts[-1])
            current = {'path': target, 'hunks': 0, 'added': 0, 'deleted': 0, '_blob': ''}
            in_hunk = False
            continue
        if line.startswith('--- ') and idx + 1 < len(lines) and lines[idx + 1].startswith('+++ '):
            if current is not None and (current['hunks'] > 0 or current['added'] > 0 or current['deleted'] > 0):
                flush_current()
            in_hunk = False
            continue
        if line.startswith('+++ '):
            candidate = normalize_patch_path(line[4:])
            if candidate != '/dev/null':
                if current is None:
                    current = {'path': candidate, 'hunks': 0, 'added': 0, 'deleted': 0, '_blob': ''}
                else:
                    current['path'] = candidate
            continue
        if current is None:
            continue
        if line.startswith('@@ '):
            current['hunks'] += 1
            in_hunk = True
            m = re.search(r'@@[^@]+@@\s*(.*)$', line)
            if m and m.group(1).strip():
                hunk_context_samples.append(m.group(1).strip()[:120])
            continue
        if not in_hunk:
            continue
        if line.startswith('+') and not line.startswith('+++'):
            current['added'] += 1
            current['_blob'] += line[1:] + '\n'
        elif line.startswith('-') and not line.startswith('---'):
            current['deleted'] += 1
            current['_blob'] += line[1:] + '\n'
        elif line.startswith(' '):
            stripped = line[1:].strip()
            if len(stripped) >= 16 and len(hunk_context_samples) < 8:
                hunk_context_samples.append(stripped[:120])

    flush_current()
    subsystem_counts = {}
    risk_counts = {'high': 0, 'medium': 0, 'low': 0}
    total_hunks = 0
    total_added = 0
    total_deleted = 0
    for item in files:
        subsystem_counts[item['subsystem']] = subsystem_counts.get(item['subsystem'], 0) + 1
        risk_counts[item['risk']] = risk_counts.get(item['risk'], 0) + 1
        total_hunks += item['hunks']
        total_added += item['addedLines']
        total_deleted += item['deletedLines']

    return {
        'patch': patch_path.as_posix(),
        'bytes': patch_path.stat().st_size,
        'sha256': sha256_file(patch_path),
        'fileCount': len(files),
        'hunkCount': total_hunks,
        'addedLines': total_added,
        'deletedLines': total_deleted,
        'subsystemCounts': subsystem_counts,
        'riskCounts': risk_counts,
        'files': files,
    }


def check_against_chromium(patch_report: dict, patch_path: Path, chromium_src: Path):
    file_checks = []
    missing_files = 0
    anchor_matches = 0
    anchor_total = 0
    for item in patch_report['files']:
        rel = item['path']
        candidates = [chromium_src / rel]
        if not rel.startswith('v8/'):
            candidates.append(chromium_src / 'v8' / rel)
        target_file = next((c for c in candidates if c.is_file()), None)
        if target_file is None:
            missing_files += 1
            file_checks.append({'path': rel, 'status': 'missing-file'})
            continue
        content = target_file.read_text('utf-8', errors='replace')
        anchors = item.get('contextAnchors', [])
        matched = sum(1 for a in anchors if a in content)
        anchor_matches += matched
        anchor_total += len(anchors)
        status = 'clean-anchors' if (not anchors or matched == len(anchors)) else ('partial-drift' if matched > 0 else 'context-drift')
        file_checks.append({
            'path': rel,
            'resolved': str(target_file.relative_to(chromium_src).as_posix()),
            'status': status,
            'matchedAnchors': matched,
            'totalAnchors': len(anchors),
        })

    git_apply_ok = None
    git_apply_stderr = ''
    try:
        proc = subprocess.run(
            ['git', 'apply', '--check', str(patch_path)],
            cwd=str(chromium_src),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
        git_apply_ok = proc.returncode == 0
        git_apply_stderr = (proc.stderr or '').strip()[:2000]
    except Exception as exc:
        git_apply_ok = None
        git_apply_stderr = str(exc)

    return {
        'chromiumSrc': str(chromium_src),
        'missingFiles': missing_files,
        'anchorMatches': anchor_matches,
        'anchorTotal': anchor_total,
        'anchorCoverage': round(anchor_matches / anchor_total, 4) if anchor_total else 1.0,
        'gitApplyCheckPassed': git_apply_ok,
        'gitApplyDiagnostic': git_apply_stderr,
        'fileChecks': file_checks,
    }


def main():
    parser = argparse.ArgumentParser(description='Audit V8 Trace Chromium/V8 patch portability and rebase risk.')
    parser.add_argument('--patch', action='append', type=Path, default=[], help='Specific .patch file(s) to audit')
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1], help='v8-trace repository root')
    parser.add_argument('--chromium-src', type=Path, default=None, help='Optional target Chromium src/ tree for dry-run check')
    parser.add_argument('--output', type=Path, default=None, help='Optional new JSON output path')
    args = parser.parse_args()

    patches = []
    if args.patch:
        patches = [p.resolve() for p in args.patch]
    else:
        for folder in (args.root / 'native', args.root / 'editions' / 'community' / 'native'):
            if folder.is_dir():
                patches.extend(sorted(folder.glob('*.patch')))

    if not patches:
        raise SystemExit('No .patch files found to audit')

    patch_reports = []
    aggregate_subsystems = {}
    aggregate_risk = {'high': 0, 'medium': 0, 'low': 0}
    total_files = 0
    total_hunks = 0
    total_added = 0
    total_deleted = 0

    for patch_path in patches:
        if not patch_path.is_file():
            raise SystemExit(f'Patch file not found: {patch_path}')
        rep = parse_patch(patch_path)
        try:
            rep['patch'] = patch_path.resolve().relative_to(args.root.resolve()).as_posix()
        except ValueError:
            pass
        if args.chromium_src is not None:
            if not args.chromium_src.is_dir():
                raise SystemExit(f'Chromium src directory not found: {args.chromium_src}')
            rep['targetCheckoutCheck'] = check_against_chromium(rep, patch_path, args.chromium_src.resolve())
        patch_reports.append(rep)
        total_files += rep['fileCount']
        total_hunks += rep['hunkCount']
        total_added += rep['addedLines']
        total_deleted += rep['deletedLines']
        for sub, cnt in rep['subsystemCounts'].items():
            aggregate_subsystems[sub] = aggregate_subsystems.get(sub, 0) + cnt
        for rk, cnt in rep['riskCounts'].items():
            aggregate_risk[rk] = aggregate_risk.get(rk, 0) + cnt

    result = {
        'protocol': 'v8trace/patch-portability/1',
        'patchCount': len(patch_reports),
        'totalTouchedFiles': total_files,
        'totalHunks': total_hunks,
        'totalAddedLines': total_added,
        'totalDeletedLines': total_deleted,
        'subsystemCounts': aggregate_subsystems,
        'riskCounts': aggregate_risk,
        'chromiumSrcChecked': str(args.chromium_src.resolve()) if args.chromium_src else None,
        'patches': patch_reports,
    }

    encoded = json.dumps(result, ensure_ascii=False, indent=2) + '\n'
    if args.output is not None:
        if args.output.exists():
            raise SystemExit(f'Output file already exists: {args.output}')
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding='utf-8', newline='\n')
    sys.stdout.write(encoded)


if __name__ == '__main__':
    main()
