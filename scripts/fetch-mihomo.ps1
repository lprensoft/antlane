param(
    [switch]$DownloadOnly,
    [switch]$ExtractOnly,
    [switch]$GeoOnly
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
Add-Type -AssemblyName System.IO.Compression.FileSystem

$RootDir = Split-Path -Parent $PSScriptRoot
$RuntimeDir = Join-Path $RootDir "runtime\mihomo"
$TargetX64 = Join-Path $RuntimeDir "x64"

$MihomoVersion = "v1.19.36"
$MihomoZipName = "mihomo-windows-amd64-compatible-$MihomoVersion.zip"
$MihomoZipPath = Join-Path $RuntimeDir $MihomoZipName
$MihomoUrl = "https://github.com/MetaCubeX/mihomo/releases/download/$MihomoVersion/$MihomoZipName"
$ExpectedMihomoZipSha256 = "DB4F54DE11EBC2E8DCFEB1FE5BEE722A4CDCAFE66C5F79FC652A55AD98911609"

$GeoBaseUrl = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest"
$GeoAssets = @("geoip.metadb", "geoip.dat", "geosite.dat")

New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null

function Get-ExpectedSha256FromSumFile {
    param([Parameter(Mandatory = $true)][string]$SumPath)

    if (-not (Test-Path -LiteralPath $SumPath)) {
        throw "Checksum file not found at $SumPath; cannot verify integrity"
    }
    $sumText = (Get-Content -LiteralPath $SumPath -Raw).Trim()
    if ($sumText -match '([A-Fa-f0-9]{64})') {
        return $Matches[1].ToUpperInvariant()
    }
    throw "Failed parsing SHA-256 checksum content from ${SumPath}: $sumText"
}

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
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    if (-not $GeoOnly) {
        if (-not (Test-Path $MihomoZipPath)) {
            Write-Host "Downloading mihomo $MihomoVersion ($MihomoZipName)..."
            Invoke-DownloadWithRetry -Uri $MihomoUrl -OutFile $MihomoZipPath
        } else {
            Write-Host "mihomo archive already exists at $MihomoZipPath"
        }
    }

    foreach ($geoName in $GeoAssets) {
        $geoStagePath = Join-Path $RuntimeDir $geoName
        $geoSumPath = Join-Path $RuntimeDir "$geoName.sha256sum"
        $geoUrl = "$GeoBaseUrl/$geoName"
        $geoSumUrl = "$GeoBaseUrl/$geoName.sha256sum"

        Write-Host "Checking latest SHA-256 for $geoName..."
        Invoke-DownloadWithRetry -Uri $geoSumUrl -OutFile $geoSumPath
        $expectedGeoHash = Get-ExpectedSha256FromSumFile -SumPath $geoSumPath

        $needsDownload = $true
        if (Test-Path -LiteralPath $geoStagePath) {
            $localGeoHash = (Get-FileHash -Path $geoStagePath -Algorithm SHA256).Hash.ToUpperInvariant()
            if ($localGeoHash -eq $expectedGeoHash) {
                $needsDownload = $false
                Write-Host "$geoName is already up to date ($expectedGeoHash)"
            }
        }

        if ($needsDownload) {
            Write-Host "Downloading latest $geoName..."
            Invoke-DownloadWithRetry -Uri $geoUrl -OutFile $geoStagePath
        }
    }
}

if ($DownloadOnly) {
    exit 0
}

New-Item -ItemType Directory -Force -Path $TargetX64 | Out-Null

if (-not $GeoOnly) {
    if (-not (Test-Path $MihomoZipPath)) {
        throw "Archive not found at $MihomoZipPath"
    }

    $actualMihomoHash = (Get-FileHash -Path $MihomoZipPath -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actualMihomoHash -ne $ExpectedMihomoZipSha256) {
        throw "mihomo archive SHA-256 mismatch! Expected $ExpectedMihomoZipSha256, got $actualMihomoHash"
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

    Copy-Item $ExeEntry.FullName -Destination (Join-Path $TargetX64 "mihomo.exe") -Force
    Remove-Item -Recurse -Force $ExtractTemp
}

foreach ($geoName in $GeoAssets) {
    $geoStagePath = Join-Path $RuntimeDir $geoName
    $geoSumPath = Join-Path $RuntimeDir "$geoName.sha256sum"
    if (-not (Test-Path -LiteralPath $geoStagePath)) {
        throw "$geoName not found at $geoStagePath"
    }

    $expectedGeoHash = Get-ExpectedSha256FromSumFile -SumPath $geoSumPath
    $actualGeoHash = (Get-FileHash -Path $geoStagePath -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actualGeoHash -ne $expectedGeoHash) {
        throw "$geoName SHA-256 mismatch! Expected $expectedGeoHash, got $actualGeoHash"
    }

    $dstPath = Join-Path $TargetX64 $geoName
    $needsCopy = $true
    if (Test-Path -LiteralPath $dstPath) {
        $dstHash = (Get-FileHash -Path $dstPath -Algorithm SHA256).Hash.ToUpperInvariant()
        if ($dstHash -eq $expectedGeoHash) {
            $needsCopy = $false
        }
    }
    if ($needsCopy) {
        Copy-Item $geoStagePath -Destination $dstPath -Force
    }
}

if ($GeoOnly) {
    Write-Host "Geo databases ($($GeoAssets -join ', ')) verified and ready in $TargetX64"
} else {
    Write-Host "mihomo $MihomoVersion and geo databases ($($GeoAssets -join ', ')) extracted to $TargetX64"
}
