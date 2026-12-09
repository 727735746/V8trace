import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.request
import uuid


def digest(file):
    value = hashlib.sha256()
    with file.open('rb') as stream:
        for chunk in iter(lambda:stream.read(1048576),b''):
            value.update(chunk)
    return value.hexdigest()


def prepare(destination, cache, receipt):
    if sys.platform!='win32':
        raise RuntimeError('This pinned converter component targets Windows x64')
    source = Path(__file__).with_name('perfetto-converter.json')
    pin = json.loads(source.read_text(encoding='utf-8'))
    if not (pin.get('protocol')=='v8trace/perfetto-converter/1' and pin.get('platform')=='windows-amd64' and pin.get('fileName')=='trace_processor_shell.exe'):
        raise RuntimeError('Invalid Perfetto converter pin protocol, platform, or fileName')
    if not (isinstance(pin.get('url'),str) and pin['url'].startswith('https://commondatastorage.googleapis.com/perfetto-luci-artifacts/') and pin['url'].endswith('/windows-amd64/trace_processor_shell.exe')):
        raise RuntimeError('Invalid Perfetto converter pin URL')
    if not (isinstance(pin.get('sha256'),str) and len(pin['sha256'])==64 and all(value in '0123456789abcdef' for value in pin['sha256']) and isinstance(pin.get('bytes'),int) and 0<pin['bytes']<=67108864):
        raise RuntimeError('Invalid Perfetto converter pin SHA-256 or byte budget')
    destination.mkdir(parents=True,exist_ok=True)
    cache.mkdir(parents=True,exist_ok=True)
    binary = cache/(pin['sha256']+'.exe')
    shared = os.environ.get('V8TRACE_PERFETTO_CACHE')
    if not binary.exists() and shared:
        candidate = Path(shared)/(pin['sha256']+'.exe')
        if candidate.is_file() and candidate.stat().st_size==pin['bytes'] and digest(candidate)==pin['sha256']:
            shutil.copy2(candidate,binary)
    if not binary.exists():
        temporary = cache/(str(uuid.uuid4())+'.download')
        value,size = hashlib.sha256(),0
        with urllib.request.urlopen(pin['url'],timeout=90) as response,temporary.open('xb') as stream:
            while True:
                chunk = response.read(1048576)
                if not chunk:
                    break
                size += len(chunk)
                if size>pin['bytes']:
                    raise RuntimeError('Converter download exceeds the exact pinned length; partial evidence retained')
                value.update(chunk)
                stream.write(chunk)
        if size!=pin['bytes'] or value.hexdigest()!=pin['sha256']:
            raise RuntimeError('Converter download length or SHA-256 differs from its source pin; partial evidence retained')
        temporary.rename(binary)
    if binary.is_symlink() or not binary.is_file() or binary.stat().st_size!=pin['bytes'] or digest(binary)!=pin['sha256']:
        raise RuntimeError('Converter cache differs from the exact source pin')
    executable = destination/pin['fileName']
    if executable.exists() and (executable.is_symlink() or not executable.is_file() or digest(executable)!=pin['sha256']):
        raise RuntimeError('Existing destination converter differs; choose a fresh owned build directory')
    if not executable.exists():
        shutil.copy2(binary,executable)
    installed_pin = destination/'trace-converter.json'
    if installed_pin.exists() and installed_pin.read_bytes()!=source.read_bytes():
        raise RuntimeError('Existing destination converter pin differs')
    if not installed_pin.exists():
        installed_pin.write_bytes(source.read_bytes())
    version = subprocess.run([str(executable),'--version'],capture_output=True,check=True,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
    banner = version.stdout.decode('utf-8','strict').strip()
    actual = banner.splitlines()[0] if banner else ''
    if actual!=pin['version']:
        raise RuntimeError('Converter version differs from the exact source pin')
    result = dict(protocol='v8trace/perfetto-converter-build-acceptance/1',status='pinned-component-verified',
        sourcePin=dict(path=str(source),sha256=digest(source)),binary=dict(path=str(executable),bytes=pin['bytes'],sha256=digest(executable)),
        installedPin=dict(path=str(installed_pin),sha256=digest(installed_pin)),version=actual,versionOutput=banner,
        browserSandboxModified=False,conversionRuntimeValidated=False)
    with receipt.open('x',encoding='utf-8') as stream:
        json.dump(result,stream,indent=2)
    print(json.dumps(dict(status=result['status'],sha256=pin['sha256'],version=actual)))


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--destination',type=Path,required=True)
    parser.add_argument('--cache',type=Path,required=True)
    parser.add_argument('--receipt',type=Path,required=True)
    arguments = parser.parse_args()
    prepare(arguments.destination.resolve(),arguments.cache.resolve(),arguments.receipt.resolve())
