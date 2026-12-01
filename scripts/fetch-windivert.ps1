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

function Invoke-DownloadWithRetry {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [int]$MaxAttempts = 4
    )

    $tmpFile = "$OutFile.download"
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            if (Test-Path -LiteralPath $tmpFile) {
                Remove-Item -LiteralPath $tmpFile -Force -ErrorAction SilentlyContinue
            }
            Invoke-WebRequest -Uri $Uri -OutFile $tmpFile -UseBasicParsing -Headers @{ "Cache-Control" = "no-cache" }
            Move-Item -LiteralPath $tmpFile -Destination $OutFile -Force
            return
        } catch {
            if (Test-Path -LiteralPath $tmpFile) {
                Remove-Item -LiteralPath $tmpFile -Force -ErrorAction SilentlyContinue
            }
            if ($attempt -ge $MaxAttempts) {
                throw
            }
            $delay = [Math]::Min(2 * $attempt, 10)
            Write-Warning "Download attempt $attempt/$MaxAttempts failed for ${Uri}: $($_.Exception.Message). Retrying in ${delay}s..."
            Start-Sleep -Seconds $delay
        }
    }
}

if (-not $ExtractOnly) {
    if (-not (Test-Path $ZipPath)) {
        Write-Host "Downloading WinDivert 2.2.2-A..."
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-DownloadWithRetry -Uri $Url -OutFile $ZipPath
    } else {
        Write-Host "WinDivert archive already exists at $ZipPath"
    }
}

if ($DownloadOnly) {
    exit 0
}

$ExpectedZipSha256 = "63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15"

if (-not (Test-Path $ZipPath)) {
    throw "Archive not found at $ZipPath"
}

$actualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToUpperInvariant()
if ($actualHash -ne $ExpectedZipSha256) {
    throw "WinDivert archive SHA-256 mismatch! Expected $ExpectedZipSha256, got $actualHash"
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
