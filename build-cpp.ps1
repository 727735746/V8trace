[CmdletBinding()]
param(
    [string]$OutputPath,
    [string]$BuildRoot,
    [string]$NativeChromePath,
    [string]$PackageBatchId,
    [string]$WorkspacePlan,
    [ValidateSet('community','professional')][string]$Edition,
    [ValidateRange(1, 4)][int]$Jobs = 1,
    [int64]$RequiredMemoryBytes = 0,
    [int64]$RequiredCommitBytes = 0,
    [switch]$Sign
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'editions\runtime-identity.ps1')
. (Join-Path $PSScriptRoot 'editions\artifact-tools.ps1')
if (-not $Edition) { $Edition = if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'professional\runtime\sources.cmake')) { 'professional' } else { 'community' } }
$Edition = $Edition.ToLowerInvariant()
if (-not $OutputPath) { $OutputPath = Join-Path $PSScriptRoot ('dist\V8Trace-' + $Edition) }
if (-not $BuildRoot) { $BuildRoot = Join-Path $PSScriptRoot ('.cache\cpp-' + $Edition) }
$output = [System.IO.Path]::GetFullPath($OutputPath)
$build = [System.IO.Path]::GetFullPath($BuildRoot)
if (Test-Path -LiteralPath $output) { throw "输出目录已存在，请选择新目录：$output" }
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $compiler)) { throw 'Windows UI 需要 .NET Framework C# 编译器；采集内核为独立 C++ 程序。' }
$compilerShaBefore=(Get-FileHash -LiteralPath $compiler).Hash.ToLowerInvariant()
$bindingPath=$output+'.binding.json'
if(Test-Path -LiteralPath $bindingPath){throw 'Choose a fresh package and binding path.'}
if(-not $PackageBatchId){$PackageBatchId=$Edition+'-'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmss')+'-'+[guid]::NewGuid().ToString('N')}
if($WorkspacePlan){Invoke-V8TraceBuildTool -Tool workspace_plan -Arguments @('check-consumer','--plan',$WorkspacePlan,'--root',$build,'--source',$PSScriptRoot,'--edition',$Edition)}
else {
    $initArguments=@('init-host','--root',$build,'--source',$PSScriptRoot,'--edition',$Edition,'--jobs',[string]$Jobs)
    if ($RequiredMemoryBytes -gt 0) { $initArguments += @('--required-memory-bytes',[string]$RequiredMemoryBytes) }
    if ($RequiredCommitBytes -gt 0) { $initArguments += @('--required-commit-bytes',[string]$RequiredCommitBytes) }
    Invoke-V8TraceBuildTool -Tool workspace_plan -Arguments $initArguments
}
$lease=Open-V8TraceHostLease -Root $build
try {
$attempt=Join-Path $build ('package-binding-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $attempt | Out-Null
$inputs=Join-Path $attempt 'source-inputs.json'
Invoke-V8TraceBuildTool -Tool artifact_binding -Arguments @('snapshot','--source',$PSScriptRoot,'--edition',$Edition,'--output',$inputs)
& python -B (Join-Path $PSScriptRoot 'runtime-cpp\cmake\prepare_perfetto_converter.py') --destination $build --cache (Join-Path $build 'perfetto-converter-cache') --receipt (Join-Path $attempt 'perfetto-converter-acceptance.json')
if($LASTEXITCODE -ne 0){throw 'Pinned Perfetto converter preparation failed'}
$nativeInputs=$null;$requiredPackageBytes=[int64]134217728
if($NativeChromePath){
    $nativeInputs=Join-Path $attempt 'native-inputs.json'
    $nativeSourceRoot=Split-Path -Parent ([IO.Path]::GetFullPath($NativeChromePath))
    Invoke-V8TraceBuildTool -Tool artifact_binding -Arguments @('native-inputs','--source',$nativeSourceRoot,'--edition',$Edition,'--output',$nativeInputs)
    $nativeObserved=Get-Content -LiteralPath $nativeInputs -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach($row in $nativeObserved.files){
        $requiredPackageBytes+=[int64]$row.bytes
        $targetPath=[IO.Path]::GetFullPath((Join-Path (Join-Path $output 'chromium') $row.path))
        if($targetPath.Length -ge 260 -or (Split-Path -Parent $targetPath).Length -ge 248){throw 'Native runtime paths exceed the verified legacy file path budget; select a shorter independent package root.'}
    }
}
Invoke-V8TraceBuildTool -Tool workspace_plan -Arguments @('check-output','--root',$output,'--source',$PSScriptRoot,'--required-bytes',[string]$requiredPackageBytes)
$priorDependencies=$null
if(Test-Path -LiteralPath (Join-Path $build 'CMakeCache.txt')){
    $priorDependencies=Join-Path $attempt 'dependencies-before-configure.json'
    Invoke-V8TraceBuildTool -Tool artifact_binding -Arguments @('dependencies','--build',$build,'--output',$priorDependencies)
}
& cmake -S (Join-Path $PSScriptRoot 'runtime-cpp') -B $build -G Ninja -DCMAKE_BUILD_TYPE=Release ('-DV8TRACE_EDITION=' + $Edition)
if ($LASTEXITCODE -ne 0) { throw "CMake 配置失败：$LASTEXITCODE" }
$dependencies=Join-Path $attempt 'dependency-inputs.json'
if($priorDependencies){Invoke-V8TraceBuildTool -Tool artifact_binding -Arguments @('dependencies','--build',$build,'--prior',$priorDependencies,'--output',$dependencies)}
else{Invoke-V8TraceBuildTool -Tool artifact_binding -Arguments @('dependencies','--build',$build,'--output',$dependencies)}
Invoke-V8TraceBuildTool -Tool artifact_binding -Arguments @('check-source','--snapshot',$inputs,'--scope','runtime')
& cmake --build $build --parallel $Jobs
if ($LASTEXITCODE -ne 0) { throw "C++ 编译失败：$LASTEXITCODE" }
$signCert = $null
if ($Sign) {
    $signTool = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
    if (-not (Test-Path -LiteralPath $signTool -PathType Leaf)) { throw 'Windows SDK 10.0.26100.0 x64 SignTool is required for -Sign' }
    $now = Get-Date
    $friendlyName = 'V8 Trace Studio - Alcohol local code signing'
    $signCert = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
        $_.Subject -eq 'CN=Alcohol' -and $_.Issuer -eq 'CN=Alcohol' -and $_.FriendlyName -eq $friendlyName -and $_.HasPrivateKey -and $_.NotBefore -le $now -and $_.NotAfter -gt $now.AddDays(30) -and $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.3'
    } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $signCert) {
        $signCert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Alcohol' -FriendlyName $friendlyName -CertStoreLocation 'Cert:\CurrentUser\My' -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyUsage DigitalSignature -KeyExportPolicy NonExportable -NotAfter $now.AddYears(2)
    }
    $rtExe = Join-Path $build 'v8trace-runtime.exe'
    $rtSig = Get-AuthenticodeSignature -LiteralPath $rtExe
    if ($rtSig.Status -eq 'NotSigned') {
        $rtSignEv = Join-Path $attempt 'runtime-signing'
        New-Item -ItemType Directory -Path $rtSignEv -Force | Out-Null
        & $signTool sign /v /s My /sha1 $signCert.Thumbprint /fd SHA256 /d 'V8 Trace Runtime - 作者 Alcohol' $rtExe 1> (Join-Path $rtSignEv 'signtool-sign.log') 2> (Join-Path $rtSignEv 'signtool-sign.err.log')
        if ($LASTEXITCODE -ne 0) { throw ('SignTool runtime signing failed: ' + $LASTEXITCODE) }
        $rtSig = Get-AuthenticodeSignature -LiteralPath $rtExe
    }
    if (-not $rtSig.SignerCertificate -or $rtSig.SignerCertificate.Thumbprint -ne $signCert.Thumbprint -or $rtSig.SignatureType -ne 'Authenticode' -or $rtSig.Status -in @('NotSigned','HashMismatch')) {
        throw ('Invalid signed runtime image: ' + $rtSig.Status)
    }
}
$testReport=Join-Path $attempt 'ctest.xml'
& ctest --test-dir $build --output-on-failure --output-junit $testReport
if ($LASTEXITCODE -ne 0) { throw "C++ 测试失败：$LASTEXITCODE" }
Invoke-V8TraceBuildTool -Tool artifact_binding -Arguments @('check-source','--snapshot',$inputs)
$runtimeAccepted=Join-Path $attempt 'runtime-acceptance.json'
Invoke-V8TraceBuildTool -Tool artifact_binding -Arguments @('runtime-receipt','--snapshot',$inputs,'--dependencies',$dependencies,'--runtime',(Join-Path $build 'v8trace-runtime.exe'),'--junit',$testReport,'--output',$runtimeAccepted)
$runtime = Join-Path $output 'runtime'
$assets = Join-Path $output 'app\v8-trace'
New-Item -ItemType Directory -Path $runtime,$assets -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $build 'v8trace-runtime.exe') -Destination $runtime
foreach($name in @('trace_processor_shell.exe','trace-converter.json')){Copy-Item -LiteralPath (Join-Path $build $name) -Destination $runtime}
$identity = Get-V8TraceRuntimeIdentity -Runtime (Join-Path $runtime 'v8trace-runtime.exe')
if ($identity.edition.protocol -ne 'v8trace/edition/1' -or $identity.edition.id -ne $Edition -or -not $identity.edition.buildTimeIdentity) { throw '构建内核版本与打包请求不一致' }
foreach ($name in @('scenario_presets.json','case_prompt_templates.json')) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $assets }
Copy-Item -LiteralPath (Join-Path $build 'diagnostic-hooks.js') -Destination $assets
$encoding = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllText((Join-Path $runtime 'runtime.json'), '{"engine":"cpp","automaticFallback":false}', $encoding)
[System.IO.File]::WriteAllText((Join-Path $runtime 'edition.json'), ($identity.edition | ConvertTo-Json -Depth 6), $encoding)
$arguments = @('/nologo','/target:winexe','/platform:x64','/optimize+','/codepage:65001',('/out:' + (Join-Path $output 'V8Trace.exe')),('/win32manifest:' + (Join-Path $PSScriptRoot 'ui\V8Trace.exe.manifest')),'/reference:System.dll','/reference:System.Core.dll','/reference:System.Drawing.dll','/reference:System.Windows.Forms.dll','/reference:System.Web.Extensions.dll')
$arguments += '/win32icon:' + (Join-Path $PSScriptRoot 'ui\assets\alcohol-v8trace.ico')
foreach ($name in @('TraceWindow.cs','TraceWindow.Studio.cs','TraceWindow.Arsenal.cs','TraceWindow.Causality.cs','TraceWindow.Edition.cs','TraceWindow.Mcp.cs','TraceWindow.Cyber.cs','TraceWindow.Logs.cs','LogStorage.cs','ThemePreferences.cs','McpService.cs','WorkerClient.cs','AssemblyInfo.cs')) { $arguments += Join-Path $PSScriptRoot ('ui\' + $name) }
& $compiler @arguments
if ($LASTEXITCODE -ne 0) { throw "UI 编译失败：$LASTEXITCODE" }
if ($Sign) {
    & (Join-Path $PSScriptRoot 'sign.ps1') -ExePath (Join-Path $output 'V8Trace.exe') -EvidencePath (Join-Path $attempt 'ui-signing')
    if ($LASTEXITCODE -ne 0) { throw "UI Authenticode 签名失败：$LASTEXITCODE" }
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'ui\V8Trace.exe.config') -Destination $output
foreach ($name in @('README.md','README-cheatsheet.md','操作手册.md','逆向武器库与反向污点使用说明.md','UI主题与日志管理说明.md','编译指令.txt')) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $output $name) }
foreach ($name in @('MCP搜索分析说明.md','mcp-client.example.json')) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot ('runtime-cpp\'+$name)) -Destination (Join-Path $output $name) }
$docsOut = Join-Path $output 'docs'
New-Item -ItemType Directory -Path $docsOut -Force | Out-Null
foreach ($name in @('高级采集通道与过滤指南.md','HTTP因果根链与完整性边界.md','配置索引与分享副本.md','构建绑定与发行规范.md')) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot ('docs\'+$name)) -Destination (Join-Path $docsOut $name) }
$licenses = Join-Path $output 'licenses'
New-Item -ItemType Directory -Path $licenses -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'editions\community\LICENSE') -Destination (Join-Path $licenses 'v8trace-community-Apache-2.0.txt')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'editions\community\NOTICE') -Destination (Join-Path $licenses 'v8trace-community-NOTICE.txt')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'editions\版本拆分说明.md') -Destination (Join-Path $output '版本拆分说明.md')
if ($Edition -eq 'community') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'editions\community\LICENSE') -Destination (Join-Path $output 'LICENSE')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'editions\community\NOTICE') -Destination (Join-Path $output 'NOTICE')
} else {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'professional\NOTICE') -Destination (Join-Path $output 'EDITION-NOTICE.txt')
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'runtime-cpp\licenses\sqlite.txt') -Destination (Join-Path $licenses 'sqlite.txt')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'runtime-cpp\licenses\perfetto.txt') -Destination (Join-Path $licenses 'perfetto.txt')
& cmake --install $build --prefix $output --component Runtime --config Release
if ($LASTEXITCODE -ne 0) { throw 'CMake Runtime 安装或实际依赖许可证复制失败' }
$readmePath=Join-Path $output 'README.md'
$readme=[IO.File]::ReadAllText($readmePath,$encoding).Replace('(editions/版本拆分说明.md)','(版本拆分说明.md)').Replace('(runtime-cpp/MCP搜索分析说明.md)','(MCP搜索分析说明.md)')
$editionDocPath=Join-Path $output '版本拆分说明.md'
[IO.File]::WriteAllText($editionDocPath,[IO.File]::ReadAllText($editionDocPath,$encoding).Replace('(../编译指令.txt)','(编译指令.txt)').Replace('(../docs/构建绑定与发行规范.md)','(docs/构建绑定与发行规范.md)'),$encoding)
$editionNotice=if($Edition -eq 'community'){'Community 社区版（Apache-2.0）：完整保留补环境取证、定向 JSCall/Native 原值、HTTP 正文、认证代理本地桥接、原生无 CDP 触发/动作剧本与持久化 Profile/脚本与 WASM 热替换/网络层 v3 自动 CORS Mock 与 POST/WS 帧覆写/选择性 JIT/统一确定性时钟/UA 与 ICU 时区语言一致性/上下文生命周期、全套社区逆向武器库（含已有 jit-trace.v8jt 离线反汇编值打印、一键分诊、全文检索、高阶加密常量、二进制协议解码、补环境真值包、纯算自动验真、动静结合 CFF 反混淆、交互式 HTML v2 报告）、16 项隐身自检与 41 工具 C++ MCP；标注专业版的采集/高级分析不在此内核中。'}else{'Professional 专业版：完整保留全部采集、零分配二进制 JIT 逐指令与寄存器/内存具体值追踪（--trace-jit，Wasm Liftoff/Turboshaft 与 JS Sparkplug/Maglev/TurboFan + Deopt ModeSwitch，尾部 Guard Page 无锁 VEH + Zstd 自动压缩）、HTTP 因果根链、认证代理本地桥接、原生无 CDP 动作剧本与持久化 Profile/脚本与 WASM 热替换/网络层 v3 自动 CORS Mock 与 POST/WS 帧覆写/选择性 JIT/统一确定性时钟/UA 与 ICU 时区语言一致性/双门控触发/上下文生命周期、全套逆向武器库与 16 项隐身自检（含 1,438 条全指令集可靠位级正向污点 taint-forward、Forward ∩ Backward 双向交集核心算法提取 taint-intersect 与多写区间分裂合并、JSVMP v4 结构化反编译、跨帧/async-await/i64/BigInt/DataView/ContextSlot 反向污点、二进制协议解码、补环境真值包、纯算自动验真、动静结合 CFF 反混淆与交互式 HTML v2 报告）及 50 工具 C++ MCP；专业独有实现闭源，共享与第三方许可见 licenses。'}
$browserNotice=if($NativeChromePath){'随包包含配套定制浏览器；打包身份校验不等于原生运行验收，状态以配套验收回执为准。'}else{'本包为 host-only 开发候选，不包含配套定制 Chromium，不是已完成原生验收的整包。'}
[IO.File]::WriteAllText($readmePath,('# 版本与产物状态'+"`n`n"+$editionNotice+"`n`n"+$browserNotice+"`n`n版本边界详见 [版本拆分说明.md](版本拆分说明.md)。`n`n"+$readme),$encoding)
if ($NativeChromePath) {
    $source = (Resolve-Path -LiteralPath $NativeChromePath).Path
    $config = Join-Path $build ('package-verification-'+[guid]::NewGuid().ToString('N')+'.json')
    [System.IO.File]::WriteAllText($config,(@{ transport='native'; chromePath=$source; url='https://example.test/'; output=(Join-Path $build ('verify-' + [guid]::NewGuid())); scripts=$true } | ConvertTo-Json),$encoding)
    try {
        & (Join-Path $runtime 'v8trace-runtime.exe') plan --config $config --assets $assets
        if ($LASTEXITCODE -ne 0) { throw '定制 Chromium 身份校验失败' }
    } finally {
        $resolved = [IO.Path]::GetFullPath($config)
        if (-not $resolved.StartsWith($build.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notmatch '^package-verification-[a-f0-9]{32}\.json$') { throw '打包校验临时路径越出构建目录。' }
        Remove-Item -LiteralPath $resolved -Force
    }
    $destination = Join-Path $output 'chromium'
    $browserRoot = Split-Path -Parent $source
    $inventoryFile = Join-Path $browserRoot 'v8trace-runtime-files.json'
    if (Test-Path -LiteralPath $inventoryFile -PathType Leaf) {
        $inventory = Get-Content -LiteralPath $inventoryFile -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($inventory.schemaVersion -ne 1 -or $inventory.protocol -ne 'v8trace/runtime-files/1' -or @($inventory.files).Count -gt 100000 -or @($inventory.files).Count -lt 3 -or $inventory.descriptorSha256 -ne (Get-FileHash -LiteralPath (Join-Path $browserRoot 'v8trace-opcode.json')).Hash.ToLowerInvariant()) { throw '浏览器运行文件清单与身份描述不一致，请重新执行 Chromium Package。' }
        $files = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $verifiedParents = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $verifiedParents.Add($browserRoot) | Out-Null
        foreach ($relative in $inventory.files) {
            if ($relative -isnot [string] -or [IO.Path]::IsPathRooted($relative) -or -not $files.Add($relative)) { throw '浏览器运行文件清单包含无效或重复路径。' }
            $origin = [IO.Path]::GetFullPath((Join-Path $browserRoot $relative))
            $target = [IO.Path]::GetFullPath((Join-Path $destination $relative))
            if (-not $origin.StartsWith($browserRoot+'\',[StringComparison]::OrdinalIgnoreCase) -or -not $target.StartsWith($destination+'\',[StringComparison]::OrdinalIgnoreCase) -or -not [IO.File]::Exists($origin)) { throw ('浏览器运行文件缺失或越出目录：'+$relative) }
            if (([IO.File]::GetAttributes($origin) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw ('浏览器运行文件经过重解析路径：'+$relative) }
            $parentDir = [IO.Path]::GetDirectoryName($origin)
            while ($parentDir -and -not $verifiedParents.Contains($parentDir)) {
                if (([IO.File]::GetAttributes($parentDir) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw ('浏览器运行文件经过重解析路径：'+$relative) }
                $verifiedParents.Add($parentDir) | Out-Null
                $parentDir = [IO.Path]::GetDirectoryName($parentDir)
            }
        }
        foreach ($name in @('chrome.exe','chrome.dll','v8trace-opcode.json')) { if (-not $files.Contains($name)) { throw ('浏览器清单缺少核心文件：'+$name) } }
        $createdDirs = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($relative in $files) {
            $target = Join-Path $destination $relative
            $targetDir = [IO.Path]::GetDirectoryName($target)
            if ($createdDirs.Add($targetDir)) { [IO.Directory]::CreateDirectory($targetDir) | Out-Null }
            [IO.File]::Copy((Join-Path $browserRoot $relative), $target, $false)
        }
    } else { throw 'Native browser packaging requires its exact runtime inventory.' }
    $copiedInventory=Join-Path $destination 'v8trace-runtime-files.json'
    if(-not [IO.File]::Exists($copiedInventory)){[IO.File]::Copy($inventoryFile, $copiedInventory, $false)}
    & icacls.exe $destination /grant '*S-1-15-2-2:(OI)(CI)(RX)'
    if ($LASTEXITCODE -ne 0) { throw 'Chromium LPAC 权限初始化失败' }
}
$sha256Alg = [System.Security.Cryptography.SHA256]::Create()
try {
    $prefixLen = $output.TrimEnd('\').Length + 1
    $files = @([IO.DirectoryInfo]::new($output).EnumerateFiles('*', [IO.SearchOption]::AllDirectories) | Sort-Object FullName | ForEach-Object {
        $stream = [IO.File]::OpenRead($_.FullName)
        try { $digest = [BitConverter]::ToString($sha256Alg.ComputeHash($stream)).Replace('-', '').ToLowerInvariant() }
        finally { $stream.Dispose() }
        [ordered]@{ path=$_.FullName.Substring($prefixLen); bytes=$_.Length; sha256=$digest }
    })
} finally { $sha256Alg.Dispose() }
$manifest = [ordered]@{ schemaVersion=1; product='V8 Trace Studio'; author='Alcohol'; runtime='cpp'; runtimeVersion=$identity.version; target='Windows x64'; frontend='WinForms'; nodeRequired=$false; automaticRuntimeFallback=$false; builtAt=[DateTimeOffset]::UtcNow.ToString('o'); codeSigned=[bool]$Sign; files=$files }
if ($Sign -and $signCert) {
    $manifest.codeSigning = [ordered]@{ type='Authenticode'; subject=$signCert.Subject; issuer=$signCert.Issuer; thumbprint=$signCert.Thumbprint; selfSigned=$true; publicCA=$false; digest='SHA256'; publicCertificate='Alcohol.cer'; signedExecutables=@('V8Trace.exe', 'runtime\v8trace-runtime.exe') }
}
$inputDocument=Get-Content -LiteralPath $inputs -Raw -Encoding UTF8 | ConvertFrom-Json
$manifest.packageBatchId=$PackageBatchId
$manifest.uiVersion=(Get-Item -LiteralPath (Join-Path $output 'V8Trace.exe')).VersionInfo.FileVersion
$manifest.uiCompilerSha256=$compilerShaBefore
if((Get-FileHash -LiteralPath $compiler).Hash.ToLowerInvariant() -ne $compilerShaBefore){throw 'UI compiler changed during this package attempt.'}
$manifest.sourceInputsSha256=(Get-FileHash -LiteralPath $inputs).Hash.ToLowerInvariant()
$manifest.sourceDigest=$inputDocument.sourceDigest
$manifest.uiInputDigest=$inputDocument.uiInputDigest
$manifest.runtimeInputDigest=$inputDocument.runtimeInputDigest
$manifest.runtimeAcceptanceSha256=(Get-FileHash -LiteralPath $runtimeAccepted).Hash.ToLowerInvariant()
$manifest.artifactBindingProtocol='v8trace/product-binding/1'
$manifest.artifactBindingFileName=[IO.Path]::GetFileName($bindingPath)
$manifest.browserIncluded=[bool]$NativeChromePath
$manifest.edition=$Edition
$manifest.editionProtocol='v8trace/edition/1'
$manifest.sourceLicense=$identity.edition.sourceLicense
$manifest.releaseState=if($NativeChromePath){'browser-bundled-unverified'}else{'host-only-browser-pending'}
$manifest.expectedLayeredCallProtocol='v8trace/call/2'
$manifest.jsvmpDiscovery=if($Edition -eq 'professional'){'offline-indexed-read-candidates'}else{'professional-only'}
$manifest.mcp=[ordered]@{runtime='cpp';tools=50;transports=@('stdio','streamable-http');protocolVersions=@('2026-07-28','2025-11-25','2025-06-18','2025-03-26');defaultBind='127.0.0.1';defaultPort=17881;globalConfigurationModified=$false;referenceCommit='fd8f5c781c69b10fad463d094b727c79c0d24364'}
$manifest.mcp.tools=if($Edition -eq 'professional'){50}else{41}
[System.IO.File]::WriteAllText((Join-Path $output 'package-manifest.json'),($manifest | ConvertTo-Json -Depth 8),$encoding)
Invoke-V8TraceBuildTool -Tool artifact_binding -Arguments @('check-source','--snapshot',$inputs)
$sealArgs=@('seal','--package',$output,'--snapshot',$inputs,'--runtime-acceptance',$runtimeAccepted,'--batch',$PackageBatchId,'--compiler',$compiler,'--output',$bindingPath)
if($nativeInputs){$sealArgs+=@('--native-inputs',$nativeInputs)}
Invoke-V8TraceBuildTool -Tool artifact_binding -Arguments $sealArgs
Invoke-V8TraceBuildTool -Tool artifact_binding -Arguments @('check','--binding',$bindingPath,'--source',$PSScriptRoot)
[pscustomobject]@{output=$output;runtime=(Join-Path $runtime 'v8trace-runtime.exe');nodeRequired=$false;files=$files.Count} | ConvertTo-Json

} finally { $lease.Dispose() }
