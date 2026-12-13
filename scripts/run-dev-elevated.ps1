param(
    [switch]$InstallService,
    [switch]$DebugBuild
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot

$TargetDir = if (-not $DebugBuild -and (Test-Path (Join-Path $RootDir "target\release\antlane-service.exe"))) {
    Join-Path $RootDir "target\release"
} else {
    Join-Path $RootDir "target\debug"
}

$ServiceExe = Join-Path $TargetDir "antlane-service.exe"
$GuiExe = Join-Path $TargetDir "antlane.exe"

if (-not (Test-Path $ServiceExe)) {
    throw "Build workspace first: cargo build --workspace --release"
}

# Attempt graceful IPC stop if an updated daemon is already running
try {
    & $ServiceExe stop *> $null
    Start-Sleep -Milliseconds 300
} catch {
}

$WdSrc = Join-Path $RootDir "runtime\windivert\x64"
Copy-Item (Join-Path $WdSrc "WinDivert.dll") -Destination $TargetDir -Force
Copy-Item (Join-Path $WdSrc "WinDivert64.sys") -Destination $TargetDir -Force

$MihomoSrc = Join-Path $RootDir "runtime\mihomo\x64"
if (Test-Path (Join-Path $MihomoSrc "mihomo.exe")) {
    Copy-Item (Join-Path $MihomoSrc "mihomo.exe") -Destination $TargetDir -Force
}
if (Test-Path (Join-Path $MihomoSrc "geoip.metadb")) {
    Copy-Item (Join-Path $MihomoSrc "geoip.metadb") -Destination $TargetDir -Force
}

$CliExe = Join-Path $TargetDir "antlane-cli.exe"
if (Test-Path $CliExe) {
    Copy-Item $CliExe -Destination (Join-Path $TargetDir "antlane.com") -Force
}

$Arg = if ($InstallService) { "install-service" } else { "daemon" }
Start-Process -FilePath $ServiceExe -ArgumentList $Arg -Verb RunAs -WorkingDirectory $TargetDir

if (Test-Path $GuiExe) {
    Start-Process -FilePath $GuiExe -WorkingDirectory $TargetDir
}
