param(
    [Parameter(Mandatory = $true)][string]$Tag,
    [Parameter(Mandatory = $true)][string]$ZipPath,
    [Parameter(Mandatory = $true)][string]$SumsPath,
    [string]$NotesPath,
    [string]$OutputPath = "dist\releases-manifest.json",
    [string]$Owner = "lprensoft",
    [string]$Repo = "antlane",
    [string]$PreviousReleasesJsonPath,
    [switch]$SkipGitHubFetch
)

$ErrorActionPreference = "Stop"

$Tag = $Tag.Trim()
if ($Tag -notmatch '^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') {
    throw "Invalid release tag format '$Tag'. Expected v<semver> (e.g. v1.6.2)."
}

if (-not (Test-Path -LiteralPath $ZipPath -PathType Leaf)) {
    throw "Release ZIP archive not found: $ZipPath"
}
if (-not (Test-Path -LiteralPath $SumsPath -PathType Leaf)) {
    throw "Checksums file not found: $SumsPath"
}

$zipItem = Get-Item -LiteralPath $ZipPath
$sumsItem = Get-Item -LiteralPath $SumsPath

$notesBody = ""
if (-not [string]::IsNullOrWhiteSpace($NotesPath) -and (Test-Path -LiteralPath $NotesPath -PathType Leaf)) {
    $notesBody = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $NotesPath).Path, [System.Text.Encoding]::UTF8).Trim()
}

$nowIso = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)

function Format-Iso8601Utc {
    param([object]$Value)

    if ($null -eq $Value) {
        return $null
    }
    if ($Value -is [System.DateTimeOffset]) {
        return $Value.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [System.DateTime]) {
        $dt = if ($Value.Kind -eq [System.DateTimeKind]::Unspecified) {
            [System.DateTime]::SpecifyKind($Value, [System.DateTimeKind]::Utc)
        } else {
            $Value.ToUniversalTime()
        }
        return $dt.ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
    }
    $str = [string]$Value
    if ([string]::IsNullOrWhiteSpace($str)) {
        return $null
    }
    $parsedDto = [System.DateTimeOffset]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if ([System.DateTimeOffset]::TryParse($str, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsedDto)) {
        return $parsedDto.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
    }
    return $str.Trim()
}

function New-ManifestAssetObject {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][int64]$Size,
        [Parameter(Mandatory = $true)][string]$DownloadUrl
    )
    return [ordered]@{
        name                 = $Name
        size                 = $Size
        browser_download_url = $DownloadUrl
    }
}

$currentAssets = New-Object System.Collections.ArrayList
$null = $currentAssets.Add((New-ManifestAssetObject `
    -Name $zipItem.Name `
    -Size ([int64]$zipItem.Length) `
    -DownloadUrl "https://github.com/$Owner/$Repo/releases/download/$Tag/$($zipItem.Name)"))
$null = $currentAssets.Add((New-ManifestAssetObject `
    -Name $sumsItem.Name `
    -Size ([int64]$sumsItem.Length) `
    -DownloadUrl "https://github.com/$Owner/$Repo/releases/download/$Tag/$($sumsItem.Name)"))

$currentRelease = [ordered]@{
    tag_name     = $Tag
    name         = "Antlane $Tag"
    body         = $notesBody
    draft        = $false
    prerelease   = [bool]($Tag -match "-")
    published_at = $nowIso
    html_url     = "https://github.com/$Owner/$Repo/releases/tag/$Tag"
    assets       = @($currentAssets.ToArray())
}

$allReleases = New-Object System.Collections.ArrayList
$null = $allReleases.Add($currentRelease)

$rawPreviousJson = $null
if (-not [string]::IsNullOrWhiteSpace($PreviousReleasesJsonPath)) {
    if (-not (Test-Path -LiteralPath $PreviousReleasesJsonPath -PathType Leaf)) {
        throw "PreviousReleasesJsonPath not found: $PreviousReleasesJsonPath"
    }
    $rawPreviousJson = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $PreviousReleasesJsonPath).Path, [System.Text.Encoding]::UTF8)
} elseif (-not $SkipGitHubFetch) {
    try {
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $ghOut = & gh api "repos/$Owner/$Repo/releases?per_page=100" 2>&1
            $ghExit = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevPref
        }
        if ($ghExit -eq 0) {
            $rawPreviousJson = ($ghOut | Out-String)
        } else {
            Write-Warning "Failed fetching previous releases via gh api (exit $ghExit); generating manifest with current release only."
            $global:LASTEXITCODE = 0
        }
    } catch {
        Write-Warning "Unable to run gh api to merge previous releases: $($_.Exception.Message). Generating manifest with current release only."
        $global:LASTEXITCODE = 0
    }
}

if (-not [string]::IsNullOrWhiteSpace($rawPreviousJson)) {
    $parsedPrev = $rawPreviousJson | ConvertFrom-Json
    # Support raw GitHub API arrays (including PS 5.1/7+ unwrapped single-element arrays)
    # as well as an existing manifest object `{ releases: [...] }`.
    $prevItems = if ($parsedPrev -is [System.Array]) {
        $parsedPrev
    } elseif ($null -ne $parsedPrev -and $null -ne $parsedPrev.PSObject.Properties["releases"]) {
        @($parsedPrev.releases)
    } elseif ($null -ne $parsedPrev -and $null -ne $parsedPrev.PSObject.Properties["tag_name"]) {
        @($parsedPrev)
    } else {
        @()
    }

    foreach ($rel in $prevItems) {
        if ($allReleases.Count -ge 100) {
            break
        }
        if ($null -eq $rel) {
            continue
        }
        if ($rel.draft -eq $true) {
            continue
        }
        $relTag = [string]$rel.tag_name
        if ([string]::IsNullOrWhiteSpace($relTag) -or $relTag -eq $Tag) {
            continue
        }

        $filteredAssets = New-Object System.Collections.ArrayList
        if ($null -ne $rel.assets) {
            foreach ($asset in @($rel.assets)) {
                if ($null -eq $asset) {
                    continue
                }
                $aName = [string]$asset.name
                $aLower = $aName.ToLowerInvariant()
                $isZip = $aLower.Contains("windows-x64") -and $aLower.EndsWith(".zip")
                $isSums = $aLower -eq "sha256sums.txt"
                if (-not ($isZip -or $isSums)) {
                    continue
                }
                $aUrl = [string]$asset.browser_download_url
                if ([string]::IsNullOrWhiteSpace($aUrl)) {
                    continue
                }
                $aSize = [int64]0
                if ($null -ne $asset.size) {
                    $aSize = [int64]$asset.size
                }
                $null = $filteredAssets.Add((New-ManifestAssetObject -Name $aName -Size $aSize -DownloadUrl $aUrl))
            }
        }

        $relName = if ([string]::IsNullOrWhiteSpace([string]$rel.name)) { "Antlane $relTag" } else { [string]$rel.name }
        $relBody = if ($null -eq $rel.body) { "" } else { [string]$rel.body }
        $relHtml = if ([string]::IsNullOrWhiteSpace([string]$rel.html_url)) {
            "https://github.com/$Owner/$Repo/releases/tag/$relTag"
        } else {
            [string]$rel.html_url
        }
        $relPub = Format-Iso8601Utc $rel.published_at

        $null = $allReleases.Add([ordered]@{
            tag_name     = $relTag
            name         = $relName
            body         = $relBody
            draft        = $false
            prerelease   = [bool]$rel.prerelease
            published_at = $relPub
            html_url     = $relHtml
            assets       = @($filteredAssets.ToArray())
        })
    }
}

$manifest = [ordered]@{
    schema_version = 1
    generated_at   = $nowIso
    releases       = @($allReleases.ToArray())
}

# Ensure single-element `releases` and `assets` are always serialized as JSON arrays in PS 5.1/7+.
$json = $manifest | ConvertTo-Json -Depth 10
if (-not ($json -match '"releases"\s*:\s*\[')) {
    throw "Internal error: generated manifest did not serialize 'releases' as a JSON array."
}

$resolvedOut = if ([System.IO.Path]::IsPathRooted($OutputPath)) {
    $OutputPath
} else {
    Join-Path (Get-Location).Path $OutputPath
}
$outDir = Split-Path -Parent $resolvedOut
if (-not [string]::IsNullOrWhiteSpace($outDir) -and -not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($resolvedOut, $json + "`n", $utf8NoBom)
Write-Host "Generated release manifest ($($allReleases.Count) releases): $resolvedOut"
