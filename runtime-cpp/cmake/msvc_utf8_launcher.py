import os
from pathlib import Path
import subprocess
import sys

# Prefixes that are always accepted, regardless of how the console codepage
# mangled what CMake recorded in the prefix file.
BUILTIN_PREFIXES = (
    'Note: including file: ',
)

REPAIR_ENCODINGS = ('mbcs', 'cp936', 'cp1252', 'latin-1')
READ_ENCODINGS = ('utf-8-sig', 'utf-8', 'mbcs', 'cp936')


def _usable(encoding):
    return encoding not in ('mbcs', 'cp936') or os.name == 'nt'


def normalize_line(line, prefixes, legacy_encoding=None):
    try:
        decoded = line.decode('utf-8')
    except UnicodeDecodeError:
        decoded = line.decode(legacy_encoding or ('mbcs' if os.name == 'nt' else 'utf-8'), errors='replace')
    for prefix in prefixes:
        if prefix and decoded.startswith(prefix):
            return ('V8TRACE_INCLUDE: ' + decoded[len(prefix):]).encode('utf-8')
    for prefix in sorted((item for item in prefixes if item), key=len, reverse=True):
        core = prefix.rstrip()
        if core and decoded.startswith(core):
            return ('V8TRACE_INCLUDE: ' + decoded[len(core):].lstrip(' ')).encode('utf-8')
    return decoded.encode('utf-8')


def _repaired(text):
    values = []
    for encoding in REPAIR_ENCODINGS:
        if not _usable(encoding):
            continue
        try:
            raw = text.encode(encoding)
        except (LookupError, UnicodeEncodeError):
            continue
        try:
            values.append(raw.decode('utf-8'))
        except UnicodeDecodeError:
            continue
    return values


def load_prefixes(path):
    raw = Path(path).read_bytes()
    texts = []
    for encoding in READ_ENCODINGS:
        if not _usable(encoding):
            continue
        try:
            texts.append(raw.decode(encoding))
        except (LookupError, UnicodeDecodeError):
            continue
    prefixes = []

    def add(value):
        value = value.replace('\r', '')
        if value.strip() and value not in prefixes:
            prefixes.append(value)

    for text in texts:
        for line in text.splitlines():
            if not line.strip():
                continue
            add(line)
            for repaired in _repaired(line):
                add(repaired)
    for fallback in BUILTIN_PREFIXES:
        add(fallback)
    return prefixes


def main():
    arguments = sys.argv[1:]
    prefixes = []
    if len(arguments) >= 2 and arguments[0] == '--include-prefix-file':
        prefixes = load_prefixes(arguments[1])
        arguments = arguments[2:]
    process = subprocess.Popen(arguments, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for line in process.stdout:
            sys.stdout.buffer.write(normalize_line(line, prefixes))
        sys.stdout.buffer.flush()
        return process.wait()
    except KeyboardInterrupt:
        if process.poll() is None:
            process.terminate()
        process.wait()
        return 130
    finally:
        process.stdout.close()


if __name__ == '__main__':
    raise SystemExit(main())