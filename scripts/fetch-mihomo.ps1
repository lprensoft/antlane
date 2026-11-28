param(
    [switch]$DownloadOnly,
    [switch]$ExtractOnly
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
Add-Type -AssemblyName System.IO.Compression.FileSystem

$RootDir = Split-Path -Parent $PSScriptRoot
$RuntimeDir = Join-Path $RootDir "runtime\mihomo"
$TargetX64 = Join-Path $RuntimeDir "x64"

$MihomoVersion = "v1.19.34"
$MihomoZipName = "mihomo-windows-amd64-compatible-$MihomoVersion.zip"
$MihomoZipPath = Join-Path $RuntimeDir $MihomoZipName
$MihomoUrl = "https://github.com/MetaCubeX/mihomo/releases/download/$MihomoVersion/$MihomoZipName"
$ExpectedMihomoZipSha256 = "CD6738D4648CC1A5F48049A1343B697AB510889D648F045C5C780FC1AB443A79"

$GeoIpStagePath = Join-Path $RuntimeDir "geoip.metadb"
$GeoIpSumStagePath = Join-Path $RuntimeDir "geoip.metadb.sha256sum"
$GeoIpUrl = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb"
$GeoIpSumUrl = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb.sha256sum"

New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null

if (-not $ExtractOnly) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    if (-not (Test-Path $MihomoZipPath)) {
        Write-Host "Downloading mihomo $MihomoVersion ($MihomoZipName)..."
        Invoke-WebRequest -Uri $MihomoUrl -OutFile $MihomoZipPath -UseBasicParsing
    } else {
        Write-Host "mihomo archive already exists at $MihomoZipPath"
    }

    if (-not (Test-Path $GeoIpStagePath) -or -not (Test-Path $GeoIpSumStagePath)) {
        Write-Host "Downloading geoip.metadb and SHA-256 checksum..."
        Invoke-WebRequest -Uri $GeoIpUrl -OutFile $GeoIpStagePath -UseBasicParsing
        Invoke-WebRequest -Uri $GeoIpSumUrl -OutFile $GeoIpSumStagePath -UseBasicParsing
    } else {
        Write-Host "geoip.metadb already exists at $GeoIpStagePath"
    }
}

if ($DownloadOnly) {
    exit 0
}

if (-not (Test-Path $MihomoZipPath)) {
    throw "Archive not found at $MihomoZipPath"
}
if (-not (Test-Path $GeoIpStagePath)) {
    throw "geoip.metadb not found at $GeoIpStagePath"
}

$actualMihomoHash = (Get-FileHash -Path $MihomoZipPath -Algorithm SHA256).Hash.ToUpperInvariant()
if ($actualMihomoHash -ne $ExpectedMihomoZipSha256) {
    throw "mihomo archive SHA-256 mismatch! Expected $ExpectedMihomoZipSha256, got $actualMihomoHash"
}

if (-not (Test-Path $GeoIpSumStagePath)) {
    throw "geoip.metadb.sha256sum not found at $GeoIpSumStagePath; cannot verify integrity"
}

$sumText = (Get-Content -Path $GeoIpSumStagePath -Raw).Trim()
if ($sumText -match '([A-Fa-f0-9]{64})') {
    $expectedGeoHash = $Matches[1].ToUpperInvariant()
    $actualGeoHash = (Get-FileHash -Path $GeoIpStagePath -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actualGeoHash -ne $expectedGeoHash) {
        throw "geoip.metadb SHA-256 mismatch! Expected $expectedGeoHash, got $actualGeoHash"
    }
} else {
    throw "Failed parsing geoip.metadb.sha256sum content: $sumText"
}

$ExtractTemp = Join-Path $RuntimeDir "_extract"
if (Test-Path $ExtractTemp) {
    Remove-Item -Recurse -Force $ExtractTemp
}

[System.IO.Compression.ZipFile]::ExtractToDirectory($MihomoZipPath, $ExtractTemp)

$ExeEntry = Get-ChildItem -Path $ExtractTemp -Recurse -Filter "*.exe" | Select-Object -First 1
if (-not $ExeEntry) {
    throw "Unexpected mihomo archive structure: no .exe found"
}

New-Item -ItemType Directory -Force -Path $TargetX64 | Out-Null
Copy-Item $ExeEntry.FullName -Destination (Join-Path $TargetX64 "mihomo.exe") -Force
Copy-Item $GeoIpStagePath -Destination (Join-Path $TargetX64 "geoip.metadb") -Force

Remove-Item -Recurse -Force $ExtractTemp
Write-Host "mihomo $MihomoVersion and geoip.metadb extracted to $TargetX64"
