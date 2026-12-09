[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Runtime,[string]$ChromePath,[string]$EvidencePath)
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -eq 'Desktop') {
    $env:PSModulePath=(Join-Path $PSHOME 'Modules')+[IO.Path]::PathSeparator+$env:PSModulePath
    Import-Module -Name (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Utility/Microsoft.PowerShell.Utility.psd1') -ErrorAction Stop
}
$runtimePath=(Resolve-Path -LiteralPath $Runtime).Path
$previousConsoleEncoding=[Console]::OutputEncoding
try { [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false) } catch { }
if(-not $ChromePath) { $candidate=Join-Path $PSScriptRoot '..\..\chromium\chrome.exe'; if(Test-Path -LiteralPath $candidate) { $ChromePath=$candidate } }
$root=Join-Path ([IO.Path]::GetTempPath()) ('v8trace-import-spool-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$checks=0;$skips=@()
function Check([bool]$Value,[string]$Label) { if(-not $Value) { throw ('check failed: '+$Label) }; $script:checks++ }
function Run-Runtime([string[]]$Arguments) {
    $old=$ErrorActionPreference
    try { $ErrorActionPreference='Continue'; $lines=& $runtimePath @Arguments 2>&1; $code=$LASTEXITCODE }
    finally { $ErrorActionPreference=$old }
    [pscustomobject]@{exitCode=$code;output=($lines | Out-String)}
}
function Last-Json([string]$Output) {
    $line=@($Output -split "`r?`n" | Where-Object { $_ -match '^\s*\{' } | Select-Object -Last 1)
    if($line.Count -ne 1) { throw ('no JSON line in output: '+$Output) }
    $line[0] | ConvertFrom-Json
}
try {
    $trace=Join-Path $root 'trace.json'
    [IO.File]::WriteAllText($trace,'{"traceEvents":[]}',[Text.UTF8Encoding]::new($false))
    $output=Join-Path $root 'imported'
    $spool=$output+'.stream'
    $config=Join-Path $root 'config.json'
    $options=[ordered]@{url='https://example.test/';output=$output;scripts=$true;chunkSpool=$true;streamSpoolPath=$spool;durationSeconds=30;maxEvents=1000;maxBytes=67108864}
    if($ChromePath) { $options.chromePath=(Resolve-Path -LiteralPath $ChromePath).Path }
    $document=@{protocol='v8trace/config/1';schemaVersion=1;pathBase='application-working-directory';options=$options} | ConvertTo-Json -Depth 6
    [IO.File]::WriteAllText($config,$document,[Text.UTF8Encoding]::new($false))
    if($ChromePath) {
        $plan=Run-Runtime @('plan','--config',$config)
        Check ($plan.exitCode -eq 0) ('plan exit 0: '+$plan.output)
        Check ($plan.output -match '"chunkSpool"\s*:\s*true') 'plan keeps capture chunkSpool true'
        $spoolMatch=[regex]::Match($plan.output,'"streamSpoolPath"\s*:\s*"((?:[^"\\]|\\.)*)"')
        Check $spoolMatch.Success ('plan keeps streamSpoolPath: '+$plan.output)
        $spoolReported=$spoolMatch.Groups[1].Value.Replace('\\','\')
        Check ([IO.Path]::GetFullPath($spoolReported) -eq [IO.Path]::GetFullPath($spool)) 'plan streamSpoolPath matches configured spool'
    } else { $skips+='plan-smoke: chrome executable not found' }
    New-Item -ItemType Directory -Path $spool | Out-Null
    Check (Test-Path -LiteralPath $spool) 'capture spool already exists before import'
    $run=Run-Runtime @('import','--config',$config,'--trace',$trace,'--output',$output)
    Check ($run.exitCode -eq 0) ('import exit 0: '+$run.output)
    Check ($run.output -notmatch 'Chunk spool must be a new separate directory') 'import does not reject capture chunk spool'
    $capture=[IO.File]::ReadAllText((Join-Path $output 'capture-options.json'),[Text.UTF8Encoding]::new($false)) | ConvertFrom-Json
    Check ($capture.importSpoolIgnored -eq $true) 'capture-options importSpoolIgnored true'
    Check ($capture.options.chunkSpool -eq $false) 'capture-options chunkSpool false'
    Check (-not ($capture.options.PSObject.Properties.Name -contains 'streamSpoolPath')) 'capture-options streamSpoolPath erased'
    Check ($capture.importSpoolPolicy -match 'never duplicates') 'capture-options importSpoolPolicy recorded'
    $summary=[IO.File]::ReadAllText((Join-Path $output 'summary.json'),[Text.UTF8Encoding]::new($false)) | ConvertFrom-Json
    Check ($summary.importSpoolIgnored -eq $true) 'summary importSpoolIgnored true'
    Check (@('imported','partial') -contains $summary.captureConclusion) ('summary captureConclusion recorded: '+$summary.captureConclusion)
    $secondOutput=Join-Path $root 'imported-plain'
    $plainConfig=Join-Path $root 'config-plain.json'
    $plainOptions=[ordered]@{url='https://example.test/';output=$secondOutput;scripts=$true;durationSeconds=30;maxEvents=1000;maxBytes=67108864}
    if($ChromePath) { $plainOptions.chromePath=$options.chromePath }
    $plainDocument=@{protocol='v8trace/config/1';schemaVersion=1;pathBase='application-working-directory';options=$plainOptions} | ConvertTo-Json -Depth 6
    [IO.File]::WriteAllText($plainConfig,$plainDocument,[Text.UTF8Encoding]::new($false))
    $plainRun=Run-Runtime @('import','--config',$plainConfig,'--trace',$trace,'--output',$secondOutput)
    Check ($plainRun.exitCode -eq 0) ('plain import exit 0: '+$plainRun.output)
    $plainCapture=[IO.File]::ReadAllText((Join-Path $secondOutput 'capture-options.json'),[Text.UTF8Encoding]::new($false)) | ConvertFrom-Json
    Check ($plainCapture.importSpoolIgnored -eq $false) 'plain import keeps importSpoolIgnored false'
    Check ($plainCapture.options.chunkSpool -eq $false) 'plain import keeps chunkSpool false'
    $result=[ordered]@{protocol='v8trace/import-spool-regression/1';status='passed';checks=$checks;skips=$skips;runtimeSha256=(Get-FileHash -LiteralPath $runtimePath).Hash.ToLowerInvariant();importSpoolIgnored=$capture.importSpoolIgnored;chunkSpool=$capture.options.chunkSpool}
    if($EvidencePath) {
        $evidence=[IO.Path]::GetFullPath($EvidencePath)
        if(Test-Path -LiteralPath $evidence) { throw 'Fresh evidence directory required' }
        New-Item -ItemType Directory -Path $evidence | Out-Null
        [IO.File]::WriteAllText((Join-Path $evidence 'result.json'),($result | ConvertTo-Json -Depth 6),[Text.UTF8Encoding]::new($false))
    }
    $result | ConvertTo-Json -Depth 6 -Compress
} finally {
    try { [Console]::OutputEncoding=$previousConsoleEncoding } catch { }
    $resolved=[IO.Path]::GetFullPath($root)
    $parent=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
    if((Split-Path -Parent $resolved) -ne $parent -or (Split-Path -Leaf $resolved) -notmatch '^v8trace-import-spool-[a-f0-9]{32}$') { throw 'Owned import spool fixture cleanup boundary mismatch' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}