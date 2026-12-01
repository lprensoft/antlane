param(
    [string]$Tag,
    [switch]$SkipInstaller,
    [switch]$RequireInstaller
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$RootDir = Split-Path -Parent $PSScriptRoot
Push-Location $RootDir
try {
    if ($SkipInstaller -and $RequireInstaller) {
        throw "-SkipInstaller and -RequireInstaller cannot be used together."
    }

    if ([string]::IsNullOrWhiteSpace($Tag)) {
        $cargoToml = Get-Content (Join-Path $RootDir "Cargo.toml") -Raw
        if ($cargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
            $Tag = "v$($Matches[1])"
        } else {
            throw "Failed to resolve version from Cargo.toml"
        }
    } else {
        $Tag = $Tag.Trim()
    }

    if ($Tag -notmatch '^v(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?$') {
        throw "Invalid release tag format '$Tag'. Expected v<semver> (e.g. v0.2.0)."
    }

    $ViVersion = "$($Matches[1]).$($Matches[2]).$($Matches[3]).0"
    $Version = $Tag -replace '^v', ''

    $bundleName = "Antlane-$Tag-windows-x64"
    $distDir = Join-Path $RootDir "dist"
    $stageDir = Join-Path $distDir $bundleName
    $zipPath = Join-Path $distDir "$bundleName.zip"
    $setupPath = Join-Path $distDir "$bundleName-setup.exe"
    $sumsPath = Join-Path $distDir "SHA256SUMS.txt"

    if (Test-Path $distDir) {
        Remove-Item -Recurse -Force $distDir
    }
    New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

    $stageSources = @(
        "target\release\antlane.exe",
        "target\release\antlane-service.exe",
        "runtime\windivert\x64\WinDivert.dll",
        "runtime\windivert\x64\WinDivert64.sys",
        "runtime\mihomo\x64\mihomo.exe",
        "runtime\mihomo\x64\geoip.metadb",
        "LICENSE",
        "README.md",
        "README.zh-TW.md",
        "README.en.md"
    )
    foreach ($relPath in $stageSources) {
        $src = Join-Path $RootDir $relPath
        if (-not (Test-Path $src)) {
            throw "Required release input missing: $src"
        }
        Copy-Item $src $stageDir -Force
    }

    Write-Host "Creating portable ZIP archive: $zipPath"
    Compress-Archive -Path "$stageDir\*" -DestinationPath $zipPath -CompressionLevel Optimal

    $builtInstaller = $false
    if (-not $SkipInstaller) {
        $makensis = $null
        $cmd = Get-Command makensis -ErrorAction SilentlyContinue
        if ($cmd) {
            $makensis = $cmd.Source
        } else {
            foreach ($candidate in @(
                "${env:ProgramFiles(x86)}\NSIS\makensis.exe",
                "${env:ProgramFiles}\NSIS\makensis.exe"
            )) {
                if ($candidate -and (Test-Path $candidate)) {
                    $makensis = $candidate
                    break
                }
            }
        }

        if (-not $makensis) {
            $msg = "NSIS (makensis.exe) was not found. Install it with 'winget install NSIS.NSIS' to build the Windows setup executable."
            if ($RequireInstaller) {
                throw $msg
            }
            Write-Warning "$msg Skipping NSIS installer build; only portable ZIP was generated."
        } else {
            $nsiPath = Join-Path $RootDir "installer\antlane.nsi"
            $iconPath = Join-Path $RootDir "src-tauri\icons\icon.ico"
            $licensePath = Join-Path $RootDir "LICENSE"
            foreach ($req in @($nsiPath, $iconPath, $licensePath)) {
                if (-not (Test-Path $req)) {
                    throw "Required installer asset missing: $req"
                }
            }

            Write-Host "Building NSIS installer using $makensis..."
            & $makensis `
                "/INPUTCHARSET" "UTF8" `
                "/OUTPUTCHARSET" "UTF8" `
                "/V3" `
                "/DPRODUCT_VERSION=$Version" `
                "/DVI_PRODUCT_VERSION=$ViVersion" `
                "/DSTAGE_DIR=$stageDir" `
                "/DOUTPUT_FILE=$setupPath" `
                "/DICON_FILE=$iconPath" `
                "/DLICENSE_FILE=$licensePath" `
                "$nsiPath"
            if ($LASTEXITCODE -ne 0) {
                throw "makensis failed with exit code $LASTEXITCODE"
            }
            if (-not (Test-Path $setupPath)) {
                throw "Expected NSIS installer was not created: $setupPath"
            }
            $builtInstaller = $true
        }
    }

    $hashTargets = New-Object System.Collections.Generic.List[string]
    if ($builtInstaller) {
        $hashTargets.Add($setupPath)
    }
    $hashTargets.Add($zipPath)
    foreach ($relBin in @(
        "target\release\antlane.exe",
        "target\release\antlane-service.exe",
        "runtime\windivert\x64\WinDivert.dll",
        "runtime\windivert\x64\WinDivert64.sys",
        "runtime\mihomo\x64\mihomo.exe",
        "runtime\mihomo\x64\geoip.metadb"
    )) {
        $hashTargets.Add((Join-Path $RootDir $relBin))
    }

    $lines = foreach ($file in $hashTargets) {
        $h = (Get-FileHash -Path $file -Algorithm SHA256).Hash.ToLowerInvariant()
        $name = Split-Path -Leaf $file
        "$h  $name"
    }
    $lines | Set-Content -Path $sumsPath -Encoding ascii

    Write-Host "Generated checksums ($sumsPath):"
    Get-Content $sumsPath
}
finally {
    Pop-Location
}
