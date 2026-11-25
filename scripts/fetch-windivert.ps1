param(
    [switch]$DownloadOnly,
    [switch]$ExtractOnly
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
Add-Type -AssemblyName System.IO.Compression.FileSystem

$RootDir = Split-Path -Parent $PSScriptRoot
$RuntimeDir = Join-Path $RootDir "runtime\windivert"
$ZipPath = Join-Path $RuntimeDir "WinDivert-2.2.2-A.zip"
$Url = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip"

New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null

if (-not $ExtractOnly) {
    if (-not (Test-Path $ZipPath)) {
        Write-Host "Downloading WinDivert 2.2.2-A..."
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $Url -OutFile $ZipPath -UseBasicParsing
    } else {
        Write-Host "WinDivert archive already exists at $ZipPath"
    }
}

if ($DownloadOnly) {
    exit 0
}

if (-not (Test-Path $ZipPath)) {
    throw "Archive not found at $ZipPath"
}

$ExtractTemp = Join-Path $RuntimeDir "_extract"
if (Test-Path $ExtractTemp) {
    Remove-Item -Recurse -Force $ExtractTemp
}

[System.IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $ExtractTemp)

$InnerRoot = Get-ChildItem -Path $ExtractTemp -Directory | Select-Object -First 1
if (-not $InnerRoot) {
    throw "Unexpected WinDivert archive structure"
}

$TargetX64 = Join-Path $RuntimeDir "x64"
$TargetInc = Join-Path $RuntimeDir "include"
New-Item -ItemType Directory -Force -Path $TargetX64, $TargetInc | Out-Null

Copy-Item (Join-Path $InnerRoot.FullName "x64\WinDivert.dll") -Destination $TargetX64 -Force
Copy-Item (Join-Path $InnerRoot.FullName "x64\WinDivert64.sys") -Destination $TargetX64 -Force
Copy-Item (Join-Path $InnerRoot.FullName "include\windivert.h") -Destination $TargetInc -Force

Remove-Item -Recurse -Force $ExtractTemp
Write-Host "WinDivert 2.2.2 extracted to $RuntimeDir"
