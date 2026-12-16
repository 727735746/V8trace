[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ExePath,
    [Parameter(Mandatory=$true)][string]$EvidencePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ExePath=(Resolve-Path -LiteralPath $ExePath).Path
$EvidencePath=[IO.Path]::GetFullPath($EvidencePath)
if([IO.Path]::GetExtension($ExePath) -ne '.exe'){throw 'Expected an EXE file'}
$initial=Get-AuthenticodeSignature -LiteralPath $ExePath
if($initial.Status -ne 'NotSigned'){throw 'EXE already has a signature or is not an unsigned signable image'}
$version=[Diagnostics.FileVersionInfo]::GetVersionInfo($ExePath)
if($version.CompanyName -ne 'Alcohol'){throw 'Compile the Alcohol author metadata before signing'}
$signTool=Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
if(-not(Test-Path -LiteralPath $signTool -PathType Leaf)){throw 'Windows SDK 10.0.26100.0 x64 SignTool is required'}
$receiptPath=Join-Path $EvidencePath 'signing-receipt.json'
if(Test-Path -LiteralPath $receiptPath){throw 'Signing receipt already exists; use a new evidence directory'}
New-Item -ItemType Directory -Path $EvidencePath -Force | Out-Null
$before=(Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
$now=Get-Date
$friendlyName='V8 Trace Studio - Alcohol local code signing'
$cert=Get-ChildItem Cert:\CurrentUser\My | Where-Object {
    $_.Subject -eq 'CN=Alcohol' -and $_.Issuer -eq 'CN=Alcohol' -and $_.FriendlyName -eq $friendlyName -and $_.HasPrivateKey -and $_.NotBefore -le $now -and $_.NotAfter -gt $now.AddDays(30) -and $_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.3'
} | Sort-Object NotAfter -Descending | Select-Object -First 1
$created=$false
if(-not $cert){
    $cert=New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Alcohol' -FriendlyName $friendlyName -CertStoreLocation 'Cert:\CurrentUser\My' -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyUsage DigitalSignature -KeyExportPolicy NonExportable -NotAfter $now.AddYears(2)
    $created=$true
}
$publicCertificate=Join-Path (Split-Path -Parent $ExePath) 'Alcohol.cer'
if(Test-Path -LiteralPath $publicCertificate){throw 'Public certificate output already exists'}
Export-Certificate -Cert $cert -FilePath $publicCertificate -Type CERT | Out-Null
$arguments=@('sign','/v','/s','My','/sha1',$cert.Thumbprint,'/fd','SHA256','/d','V8 Trace Studio - 作者 Alcohol',$ExePath)
& $signTool @arguments 1> (Join-Path $EvidencePath 'signtool-sign.log') 2> (Join-Path $EvidencePath 'signtool-sign.err.log')
if($LASTEXITCODE -ne 0){throw ('SignTool signing failed: '+$LASTEXITCODE)}
$signature=Get-AuthenticodeSignature -LiteralPath $ExePath
if(-not $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ne $cert.Thumbprint -or $signature.SignatureType -ne 'Authenticode'){throw 'Embedded Authenticode signer does not match Alcohol certificate'}
if($signature.Status -in @('NotSigned','HashMismatch')){throw ('Invalid signed image: '+$signature.Status)}
$receipt=[ordered]@{
    schemaVersion=1;status='signed-pending-independent-verification';author='Alcohol';executable=$ExePath
    beforeSha256=$before;afterSha256=(Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
    certificate=[ordered]@{subject=$cert.Subject;issuer=$cert.Issuer;thumbprint=$cert.Thumbprint;notBefore=$cert.NotBefore.ToUniversalTime().ToString('o');notAfter=$cert.NotAfter.ToUniversalTime().ToString('o');store='CurrentUser\My';selfSigned=$true;created=$created;keyAlgorithm='RSA';keyBits=3072;digest='SHA256';privateKeyExported=$false;publicFile=$publicCertificate;publicSha256=(Get-FileHash -LiteralPath $publicCertificate -Algorithm SHA256).Hash.ToLowerInvariant()}
    signature=[ordered]@{type=[string]$signature.SignatureType;windowsStatus=[string]$signature.Status;windowsMessage=$signature.StatusMessage;timestamped=($null -ne $signature.TimeStamperCertificate);trustStoresModified=$false;publicCA=$false}
    signedAt=[DateTimeOffset]::Now.ToString('o');tool=$signTool
}
$receipt | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $receiptPath -Encoding utf8NoBOM
Write-Output ('Signed Alcohol EXE; independent verification pending: '+$receiptPath)
