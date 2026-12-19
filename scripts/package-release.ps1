param(
    [string]$Tag,
    [switch]$SkipInstaller,
    [switch]$RequireInstaller,
    [switch]$SkipGeoUpdate
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

function Invoke-ScCommand {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)

    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & sc.exe @Arguments 2>&1
        $code = $LASTEXITCODE
        return [pscustomobject]@{
            ExitCode = $code
            Output   = (($out | Out-String).Trim())
        }
    } finally {
        $ErrorActionPreference = $prevPref
    }
}

function Normalize-WindowsPath {
    param([string]$RawPath)

    if ([string]::IsNullOrWhiteSpace($RawPath)) {
        return ""
    }
    $p = $RawPath.Trim().Trim('"')
    if ($p.StartsWith("\??\", [System.StringComparison]::OrdinalIgnoreCase) -or
        $p.StartsWith("\\?\", [System.StringComparison]::OrdinalIgnoreCase)) {
        $p = $p.Substring(4)
        if ($p.StartsWith("UNC\", [System.StringComparison]::OrdinalIgnoreCase)) {
            $p = "\\" + $p.Substring(4)
        }
    }
    $p = $p.Replace('/', '\').TrimEnd('\')
    try {
        return [System.IO.Path]::GetFullPath($p).TrimEnd('\')
    } catch {
        return $p
    }
}

function Test-PathUnderDirectory {
    param(
        [string]$CandidatePath,
        [string]$DirectoryPath
    )

    $cand = Normalize-WindowsPath $CandidatePath
    $dir = Normalize-WindowsPath $DirectoryPath
    if ([string]::IsNullOrWhiteSpace($cand) -or [string]::IsNullOrWhiteSpace($dir)) {
        return $false
    }
    if ($cand.Equals($dir, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }
    return $cand.StartsWith("$dir\", [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-WinDivertDriverLockInfo {
    param([Parameter(Mandatory = $true)][string]$DistDir)

    $query = Invoke-ScCommand @("query", "WinDivert")
    if ($query.ExitCode -ne 0) {
        return $null
    }

    $stateCode = $null
    if ($query.Output -match 'STATE\s*:\s*(\d+)') {
        $stateCode = [int]$Matches[1]
    }
    $isActive = if ($null -ne $stateCode) {
        $stateCode -in @(2, 3, 4)
    } else {
        $query.Output -match '\b(RUNNING|START_PENDING|STOP_PENDING)\b'
    }

    $rawImage = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\WinDivert' -ErrorAction SilentlyContinue).ImagePath
    if ([string]::IsNullOrWhiteSpace($rawImage)) {
        $qc = Invoke-ScCommand @("qc", "WinDivert")
        if ($qc.ExitCode -eq 0 -and $qc.Output -match '(?m)^\s*BINARY_PATH_NAME\s*:\s*(.+)$') {
            $rawImage = $Matches[1].Trim()
        }
    }

    $normalizedImage = Normalize-WindowsPath $rawImage
    $pointsIntoDist = Test-PathUnderDirectory -CandidatePath $normalizedImage -DirectoryPath $DistDir

    return [pscustomobject]@{
        IsActive       = [bool]$isActive
        StateCode      = $stateCode
        ImagePath      = $normalizedImage
        PointsIntoDist = [bool]$pointsIntoDist
    }
}

function Clear-DistDirectory {
    param([Parameter(Mandatory = $true)][string]$DistDir)

    if (-not (Test-Path -LiteralPath $DistDir)) {
        return
    }

    $runningInDist = @()
    foreach ($proc in (Get-Process -Name "antlane", "antlane-service", "mihomo" -ErrorAction SilentlyContinue)) {
        $procPath = $null
        try {
            $procPath = $proc.Path
        } catch {
            $procPath = $null
        }
        if ($procPath -and (Test-PathUnderDirectory -CandidatePath $procPath -DirectoryPath $DistDir)) {
            $runningInDist += "$($proc.ProcessName) (PID $($proc.Id)): $procPath"
        }
    }
    if ($runningInDist.Count -gt 0) {
        $procList = $runningInDist -join [Environment]::NewLine
        throw "Cannot clean '$DistDir' because processes running from this directory are still active:`n$procList`nClose Antlane or stop those processes, then re-run scripts\package-release.ps1."
    }

    $wd = Get-WinDivertDriverLockInfo -DistDir $DistDir
    if ($wd -and $wd.IsActive -and $wd.PointsIntoDist) {
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator
        )
        if ($isAdmin) {
            Write-Host "WinDivert kernel driver is currently loaded from '$($wd.ImagePath)'; stopping driver service before cleaning $DistDir..."
            $null = Invoke-ScCommand @("stop", "WinDivert")
            $stopped = $false
            for ($i = 0; $i -lt 20; $i++) {
                $cur = Invoke-ScCommand @("query", "WinDivert")
                if ($cur.ExitCode -ne 0) {
                    $stopped = $true
                    break
                }
                if ($cur.Output -match 'STATE\s*:\s*(\d+)' -and [int]$Matches[1] -eq 1) {
                    $stopped = $true
                    break
                }
                Start-Sleep -Milliseconds 250
            }
            if (-not $stopped) {
                throw "Failed stopping WinDivert kernel driver locking '$($wd.ImagePath)' within timeout. Ensure Antlane / AntlaneService is stopped (or reboot Windows), then re-run scripts\package-release.ps1."
            }
            $null = Invoke-ScCommand @("delete", "WinDivert")
        } else {
            throw @"
Cannot clean '$DistDir': the WinDivert kernel driver service is currently RUNNING and locks '$($wd.ImagePath)'.
Close Antlane, then run the following commands in an Administrator PowerShell before re-running scripts\package-release.ps1:
  sc.exe stop WinDivert
  sc.exe delete WinDivert
"@
        }
    }

    try {
        Remove-Item -LiteralPath $DistDir -Recurse -Force
    } catch {
        $errMsg = $_.Exception.Message
        throw @"
Failed cleaning '$DistDir': $errMsg
Make sure no Antlane process, terminal, or Explorer window is using files in '$DistDir'.
If WinDivert64.sys is locked by the kernel driver, run these commands in an Administrator PowerShell first:
  sc.exe stop WinDivert
  sc.exe delete WinDivert
"@
    }
}

function Get-PeImportedDlls {
    param([Parameter(Mandatory = $true)][string]$Path)

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "Invalid PE header (missing MZ signature): $Path"
    }
    $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOffset -lt 0 -or ($peOffset + 24) -gt $bytes.Length) {
        throw "Invalid PE offset in: $Path"
    }
    if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
        throw "Invalid PE signature in: $Path"
    }

    $numSections = [BitConverter]::ToUInt16($bytes, $peOffset + 6)
    $optHeaderSize = [BitConverter]::ToUInt16($bytes, $peOffset + 20)
    $optHeaderOffset = $peOffset + 24
    $magic = [BitConverter]::ToUInt16($bytes, $optHeaderOffset)
    if ($magic -eq 0x20B) {
        $numRvaAndSizes = [BitConverter]::ToUInt32($bytes, $optHeaderOffset + 108)
        $dataDirOffset = $optHeaderOffset + 112
    } elseif ($magic -eq 0x10B) {
        $numRvaAndSizes = [BitConverter]::ToUInt32($bytes, $optHeaderOffset + 92)
        $dataDirOffset = $optHeaderOffset + 96
    } else {
        throw ("Unsupported PE optional header magic 0x{0:X} in: {1}" -f $magic, $Path)
    }

    $sectionsOffset = $optHeaderOffset + $optHeaderSize
    $sections = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $numSections; $i++) {
        $s = $sectionsOffset + ($i * 40)
        $vaddr = [BitConverter]::ToUInt32($bytes, $s + 12)
        $rsize = [BitConverter]::ToUInt32($bytes, $s + 16)
        $rptr = [BitConverter]::ToUInt32($bytes, $s + 20)
        $sections.Add([pscustomobject]@{
            VirtualAddress = [int64]$vaddr
            RawSize        = [int64]$rsize
            RawPointer     = [int64]$rptr
        })
    }

    $rvaToOffset = {
        param([int64]$Rva)
        foreach ($sec in $sections) {
            if ($sec.RawSize -gt 0 -and $Rva -ge $sec.VirtualAddress -and $Rva -lt ($sec.VirtualAddress + $sec.RawSize)) {
                $off = $sec.RawPointer + ($Rva - $sec.VirtualAddress)
                if ($off -ge 0 -and $off -lt $bytes.Length) {
                    return [int]$off
                }
            }
        }
        return -1
    }

    $readAsciiZ = {
        param([int]$Offset)
        if ($Offset -lt 0 -or $Offset -ge $bytes.Length) {
            return ""
        }
        $end = $Offset
        while ($end -lt $bytes.Length -and $bytes[$end] -ne 0) {
            $end++
        }
        return [System.Text.Encoding]::ASCII.GetString($bytes, $Offset, $end - $Offset)
    }

    $dlls = New-Object System.Collections.Generic.List[string]

    # Standard Import Directory (DataDirectory[1])
    if ($numRvaAndSizes -gt 1) {
        $impRva = [int64]([BitConverter]::ToUInt32($bytes, $dataDirOffset + 8))
        if ($impRva -ne 0) {
            $off = & $rvaToOffset $impRva
            while ($off -ge 0 -and ($off + 20) -le $bytes.Length) {
                $ilt = [BitConverter]::ToUInt32($bytes, $off)
                $ts = [BitConverter]::ToUInt32($bytes, $off + 4)
                $fc = [BitConverter]::ToUInt32($bytes, $off + 8)
                $nameRva = [int64]([BitConverter]::ToUInt32($bytes, $off + 12))
                $iat = [BitConverter]::ToUInt32($bytes, $off + 16)
                if ($ilt -eq 0 -and $ts -eq 0 -and $fc -eq 0 -and $nameRva -eq 0 -and $iat -eq 0) {
                    break
                }
                $nameOff = & $rvaToOffset $nameRva
                $name = & $readAsciiZ $nameOff
                if ($name) {
                    $dlls.Add($name)
                }
                $off += 20
            }
        }
    }

    # Delay-Load Import Directory (DataDirectory[13])
    if ($numRvaAndSizes -gt 13) {
        $delayRva = [int64]([BitConverter]::ToUInt32($bytes, $dataDirOffset + (13 * 8)))
        if ($delayRva -ne 0) {
            $off = & $rvaToOffset $delayRva
            while ($off -ge 0 -and ($off + 32) -le $bytes.Length) {
                $attrs = [BitConverter]::ToUInt32($bytes, $off)
                $nameRva = [int64]([BitConverter]::ToUInt32($bytes, $off + 4))
                if ($nameRva -eq 0) {
                    break
                }
                if (($attrs -band 1) -ne 0) {
                    $nameOff = & $rvaToOffset $nameRva
                    $name = & $readAsciiZ $nameOff
                    if ($name) {
                        $dlls.Add($name)
                    }
                }
                $off += 32
            }
        }
    }

    return @($dlls | Select-Object -Unique)
}

function Assert-NoForbiddenRuntimeDllImports {
    param([Parameter(Mandatory = $true)][string[]]$BinaryPaths)

    # Reject non-OS MSVC / WebView2 loader DLLs that cause 0xC0000135 (STATUS_DLL_NOT_FOUND)
    # on clean Windows 10/11 machines without Visual C++ Redistributable installed.
    $forbiddenPattern = '^(vcruntime\d*.*|msvcp\d+.*|msvcr\d+.*|concrt\d+.*|vccorlib\d+.*|ucrtbased|webview2loader)\.dll$'

    foreach ($binPath in $BinaryPaths) {
        $imports = Get-PeImportedDlls -Path $binPath
        $bad = @($imports | Where-Object { $_ -imatch $forbiddenPattern })
        if ($bad.Count -gt 0) {
            $leaf = Split-Path -Leaf $binPath
            throw "Release binary '$leaf' dynamically imports non-OS runtime DLL(s) [$($bad -join ', ')], which will fail with 0xC0000135 on clean Windows machines without VC++ Redistributable. Ensure static_vcruntime is enabled for this binary."
        }
    }
}

function New-UtcZipArchiveFromDirectory {
    param(
        [Parameter(Mandatory = $true)][string]$SourceDir,
        [Parameter(Mandatory = $true)][string]$DestinationPath
    )

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem

    if (Test-Path -LiteralPath $DestinationPath) {
        Remove-Item -LiteralPath $DestinationPath -Force
    }

    $zip = [System.IO.Compression.ZipFile]::Open(
        $DestinationPath,
        [System.IO.Compression.ZipArchiveMode]::Create
    )
    try {
        $files = Get-ChildItem -LiteralPath $SourceDir -File | Sort-Object Name
        foreach ($file in $files) {
            $entry = $zip.CreateEntry(
                $file.Name,
                [System.IO.Compression.CompressionLevel]::Optimal
            )
            # ZIP DOS timestamps carry no timezone offset; record UTC explicitly
            # so src-tauri/src/updater.rs restores exact UTC mtimes on extraction.
            $entry.LastWriteTime = New-Object System.DateTimeOffset(
                $file.LastWriteTimeUtc,
                [TimeSpan]::Zero
            )
            $inStream = [System.IO.File]::OpenRead($file.FullName)
            try {
                $outStream = $entry.Open()
                try {
                    $inStream.CopyTo($outStream)
                } finally {
                    $outStream.Dispose()
                }
            } finally {
                $inStream.Dispose()
            }
        }
    } finally {
        $zip.Dispose()
    }
}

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

    if (-not $SkipGeoUpdate) {
        $fetchMihomoScript = Join-Path $PSScriptRoot "fetch-mihomo.ps1"
        if (Test-Path -LiteralPath $fetchMihomoScript) {
            Write-Host "Checking and updating latest Geo rule databases..."
            & $fetchMihomoScript -GeoOnly
        }
    }

    Clear-DistDirectory -DistDir $distDir
    New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

    $stageSources = @(
        "target\release\antlane.exe",
        "target\release\antlane-service.exe",
        "runtime\windivert\x64\WinDivert.dll",
        "runtime\windivert\x64\WinDivert64.sys",
        "runtime\mihomo\x64\mihomo.exe",
        "runtime\mihomo\x64\geoip.metadb",
        "runtime\mihomo\x64\geoip.dat",
        "runtime\mihomo\x64\geosite.dat",
        "LICENSE",
        "README.md",
        "README.zh-TW.md",
        "README.en.md",
        "README.ru.md"
    )
    foreach ($relPath in $stageSources) {
        $src = Join-Path $RootDir $relPath
        if (-not (Test-Path $src)) {
            throw "Required release input missing: $src"
        }
        Copy-Item $src $stageDir -Force
    }

    $cliSrc = Join-Path $RootDir "target\release\antlane-cli.exe"
    if (-not (Test-Path $cliSrc)) {
        throw "Required release input missing: $cliSrc"
    }
    Copy-Item $cliSrc (Join-Path $stageDir "antlane.com") -Force

    Write-Host "Verifying PE DLL imports for clean-Windows portability..."
    Assert-NoForbiddenRuntimeDllImports -BinaryPaths @(
        (Join-Path $stageDir "antlane.exe"),
        (Join-Path $stageDir "antlane.com"),
        (Join-Path $stageDir "antlane-service.exe"),
        (Join-Path $stageDir "WinDivert.dll"),
        (Join-Path $stageDir "mihomo.exe")
    )

    Write-Host "Creating portable ZIP archive (UTC timestamps): $zipPath"
    New-UtcZipArchiveFromDirectory -SourceDir $stageDir -DestinationPath $zipPath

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
    $hashTargets.Add((Join-Path $stageDir "antlane.com"))
    foreach ($relBin in @(
        "target\release\antlane.exe",
        "target\release\antlane-service.exe",
        "runtime\windivert\x64\WinDivert.dll",
        "runtime\windivert\x64\WinDivert64.sys",
        "runtime\mihomo\x64\mihomo.exe",
        "runtime\mihomo\x64\geoip.metadb",
        "runtime\mihomo\x64\geoip.dat",
        "runtime\mihomo\x64\geosite.dat"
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
