$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
if ([System.IO.Path]::GetPathRoot($PSScriptRoot) -ne 'E:\') {
    throw 'This project keeps runtime downloads and extraction on E:.'
}
$toolDirectory = Join-Path $PSScriptRoot 'runtime\tools\suricata'
$tempDirectory = Join-Path $PSScriptRoot 'runtime\tmp'
New-Item -ItemType Directory -Force -Path $toolDirectory, $tempDirectory | Out-Null
$package = Join-Path $toolDirectory 'Suricata-8.0.8-1-64bit.msi'
if (-not (Test-Path -LiteralPath $package)) {
    Invoke-WebRequest -Uri 'https://www.openinfosecfoundation.org/download/windows/Suricata-8.0.8-1-64bit.msi' -OutFile $package
}
$expectedHash = '7C6B302E51A166C5B87B383FF2550406BC72FABA9D690BD3A0532869A95DD084'
if ((Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash -ne $expectedHash) {
    throw 'Pinned package SHA-256 mismatch. Do not replace the frozen experiment runtime.'
}
$signature = Get-AuthenticodeSignature -LiteralPath $package
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notlike '*Open Information Security Foundation*') {
    throw 'Official publisher signature was not verified.'
}
$image = Join-Path $toolDirectory 'image'
$extractLog = Join-Path $toolDirectory 'extract.log'
$priorTemp = $env:TEMP
$priorTmp = $env:TMP
try {
    $env:TEMP = $tempDirectory
    $env:TMP = $tempDirectory
    # /a creates an administrative file image, not a service installation.
    $arguments = '/a "{0}" /qn TARGETDIR="{1}" /l*v "{2}"' -f $package, $image, $extractLog
    $process = Start-Process -FilePath msiexec.exe -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        throw "Extraction failed with code $($process.ExitCode). See $extractLog."
    }
} finally {
    $env:TEMP = $priorTemp
    $env:TMP = $priorTmp
}
$executable = Join-Path $image 'PFiles\Suricata\suricata.exe'
$priorPath = $env:PATH
try {
    $env:PATH = 'C:\Windows\System32\Npcap;' + $env:PATH
    & $executable -V
    if ($LASTEXITCODE -ne 0) { throw "Suricata did not start: $LASTEXITCODE" }
} finally {
    $env:PATH = $priorPath
}
Write-Output "Offline runtime ready: $executable"
