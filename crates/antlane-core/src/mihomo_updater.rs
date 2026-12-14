use crate::engine::{harden_program_data_dir, harden_program_data_path};
use crate::mihomo::{
    ensure_regular_non_reparse_file, replace_file_atomic_win, validate_path_no_reparse_ancestors,
    verify_mihomo_binary_version,
};
use crate::mihomo_profiles::{format_reqwest_error_sanitized, now_unix_ms};
use antlane_common::{MihomoCoreChannel, MihomoManagedCoreInfo};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

const MIHOMO_RELEASES_API_URL: &str =
    "https://api.github.com/repos/MetaCubeX/mihomo/releases?per_page=10";
const MIHOMO_ALPHA_RELEASE_API_URL: &str =
    "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/Prerelease-Alpha";
const MAX_MIHOMO_ZIP_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MIHOMO_EXE_BYTES: u64 = 128 * 1024 * 1024;

pub const MANAGED_CORE_DIR_NAME: &str = "core";
pub const MANAGED_CORE_BINARY_NAME: &str = "mihomo-managed.exe";
pub const MANAGED_CORE_MANIFEST_NAME: &str = "core-manifest.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedCoreManifest {
    pub schema_version: u32,
    pub version: String,
    pub channel: MihomoCoreChannel,
    pub asset_name: String,
    pub sha256: String,
    pub updated_at_ms: u64,
}

impl ManagedCoreManifest {
    pub fn to_info(&self) -> MihomoManagedCoreInfo {
        MihomoManagedCoreInfo {
            version: self.version.clone(),
            channel: self.channel,
            asset_name: self.asset_name.clone(),
            sha256: self.sha256.clone(),
            updated_at_ms: self.updated_at_ms,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct GitHubRelease {
    pub tag_name: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub assets: Vec<GitHubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GitHubAsset {
    pub name: String,
    #[serde(default)]
    pub size: u64,
    pub browser_download_url: String,
    #[serde(default)]
    pub digest: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FetchedMihomoRelease {
    pub channel: MihomoCoreChannel,
    pub latest_version: String,
    pub latest_tag: String,
    pub published_at: Option<String>,
    pub release_notes: String,
    pub html_url: String,
    pub asset_name: String,
    pub asset_url: String,
    pub asset_size: u64,
    pub asset_sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StagedMihomoCore {
    pub staged_exe_path: PathBuf,
    pub manifest: ManagedCoreManifest,
}

pub fn managed_core_dir(home_dir: &Path) -> PathBuf {
    home_dir.join(MANAGED_CORE_DIR_NAME)
}

pub fn managed_core_binary_path(home_dir: &Path) -> PathBuf {
    managed_core_dir(home_dir).join(MANAGED_CORE_BINARY_NAME)
}

pub fn managed_core_manifest_path(home_dir: &Path) -> PathBuf {
    managed_core_dir(home_dir).join(MANAGED_CORE_MANIFEST_NAME)
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Loads and validates `core-manifest.json` from `<home_dir>\core`.
pub fn load_managed_core_manifest(home_dir: &Path) -> Option<ManagedCoreManifest> {
    let core_dir = managed_core_dir(home_dir);
    let manifest_path = managed_core_manifest_path(home_dir);
    if validate_path_no_reparse_ancestors(&core_dir).is_err() {
        return None;
    }
    if ensure_regular_non_reparse_file(&manifest_path).is_err() {
        return None;
    }
    let text = fs::read_to_string(&manifest_path).ok()?;
    let manifest: ManagedCoreManifest = serde_json::from_str(&text).ok()?;
    if manifest.schema_version != 1
        || manifest.version.trim().is_empty()
        || manifest.asset_name.trim().is_empty()
        || !is_valid_sha256_hex(&manifest.sha256)
    {
        return None;
    }
    Some(manifest)
}

/// Loads the managed core binary path and manifest only when both exist as regular
/// non-reparse files under clean ancestor directories and the manifest is valid.
pub fn load_valid_managed_core(home_dir: &Path) -> Option<(PathBuf, ManagedCoreManifest)> {
    let manifest = load_managed_core_manifest(home_dir)?;
    let bin_path = managed_core_binary_path(home_dir);
    if validate_path_no_reparse_ancestors(&bin_path).is_err() {
        return None;
    }
    if ensure_regular_non_reparse_file(&bin_path).is_err() {
        return None;
    }
    Some((bin_path, manifest))
}

/// Atomically persists `core-manifest.json` under `<home_dir>\core` with hardened ACLs.
pub fn save_managed_core_manifest(home_dir: &Path, manifest: &ManagedCoreManifest) -> Result<()> {
    let core_dir = managed_core_dir(home_dir);
    validate_path_no_reparse_ancestors(home_dir)?;
    fs::create_dir_all(&core_dir)
        .with_context(|| format!("创建托管内核目录失败: {}", core_dir.display()))?;
    validate_path_no_reparse_ancestors(&core_dir)?;
    harden_program_data_dir(&core_dir);

    let manifest_path = managed_core_manifest_path(home_dir);
    if fs::symlink_metadata(&manifest_path).is_ok() {
        ensure_regular_non_reparse_file(&manifest_path)?;
    }
    let tmp_path = core_dir.join(format!("core-manifest.{}.json.tmp", Uuid::new_v4().simple()));
    let json = serde_json::to_string_pretty(manifest).context("序列化托管内核清单失败")?;
    fs::write(&tmp_path, json).with_context(|| {
        format!("写入托管内核清单临时文件失败: {}", tmp_path.display())
    })?;
    harden_program_data_path(&tmp_path);
    if let Err(e) = replace_file_atomic_win(&tmp_path, &manifest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(anyhow!(
            "原子替换托管内核清单 {} 失败: {e}",
            manifest_path.display()
        ));
    }
    harden_program_data_path(&manifest_path);
    Ok(())
}

/// Validates that a URL belongs strictly to official MetaCubeX/mihomo GitHub release origins.
pub fn is_allowed_mihomo_github_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw.trim()) else {
        return false;
    };
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    if url.port().is_some_and(|p| p != 443) {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let lower_host = host.to_ascii_lowercase();
    let path_lower = url.path().to_ascii_lowercase();
    if path_lower.contains("%2f") || path_lower.contains("%5c") {
        return false;
    }

    match lower_host.as_str() {
        "api.github.com" => {
            path_lower == "/repos/metacubex/mihomo/releases"
                || path_lower.starts_with("/repos/metacubex/mihomo/releases/")
        }
        "github.com" => path_lower.starts_with("/metacubex/mihomo/releases/"),
        "objects.githubusercontent.com" | "release-assets.githubusercontent.com" => true,
        _ => false,
    }
}

fn build_github_http_client(proxy_url: Option<&str>, timeout: Duration) -> Result<reqwest::Client> {
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 6 {
            return attempt.error(std::io::Error::other("too many redirects"));
        }
        if !is_allowed_mihomo_github_url(attempt.url().as_str()) {
            return attempt.error(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "redirected to disallowed host or path",
            ));
        }
        attempt.follow()
    });

    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(12))
        .timeout(timeout)
        .redirect(redirect_policy);
    if let Some(p_url) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let proxy = reqwest::Proxy::all(p_url)
            .map_err(|e| anyhow!("构建 Mihomo 内核更新代理失败: {}", e.without_url()))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }
    builder.build().context("创建 Mihomo 内核更新 HTTP 客户端失败")
}

/// Selects the safest Windows x64 `.zip` asset (`compatible` preferred over `v1`/`v2`/`v3`).
pub fn select_windows_x64_asset(assets: &[GitHubAsset]) -> Option<&GitHubAsset> {
    let mut best: Option<(u8, &GitHubAsset)> = None;
    for asset in assets {
        let lower = asset.name.trim().to_ascii_lowercase();
        if !lower.ends_with(".zip")
            || !lower.contains("mihomo-windows-amd64")
            || lower.contains("arm64")
            || lower.contains("386")
            || lower.contains("armv7")
            || lower.contains(".sha256")
            || lower.contains(".sig")
        {
            continue;
        }
        let has_go_variant = lower.contains("-go1") || lower.contains("-cgo");
        let tier = if lower.contains("mihomo-windows-amd64-compatible-") && !has_go_variant {
            0
        } else if lower.contains("mihomo-windows-amd64-compatible-") {
            1
        } else if lower.contains("mihomo-windows-amd64-v1-") && !has_go_variant {
            2
        } else if lower.starts_with("mihomo-windows-amd64-")
            && !lower.contains("-v2")
            && !lower.contains("-v3")
            && !has_go_variant
        {
            3
        } else {
            continue;
        };

        if best.is_none_or(|(best_tier, _)| tier < best_tier) {
            best = Some((tier, asset));
        }
    }
    best.map(|(_, asset)| asset)
}

/// Parses GitHub API's optional `assets[].digest` (`"sha256:<64-hex>"`).
pub fn parse_asset_sha256(asset: &GitHubAsset) -> Option<String> {
    let raw = asset.digest.as_deref()?.trim();
    let hex = raw
        .strip_prefix("sha256:")
        .or_else(|| raw.strip_prefix("SHA256:"))?
        .trim()
        .to_ascii_lowercase();
    if is_valid_sha256_hex(&hex) {
        Some(hex)
    } else {
        None
    }
}

/// Extracts the normalized version token (e.g. `v1.19.34` or `alpha-a1b2c3d4`) from `mihomo -v`.
pub fn parse_mihomo_version_token(banner: &str) -> Option<String> {
    for line in banner.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        for token in trimmed.split_whitespace() {
            let clean = token.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
            if clean.is_empty() {
                continue;
            }
            let lower = clean.to_ascii_lowercase();
            if let Some(rest) = lower.strip_prefix("alpha-") {
                if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    return Some(lower);
                }
            }
            if let Some(rest) = lower.strip_prefix('v') {
                if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) && rest.contains('.') {
                    return Some(format!("v{rest}"));
                }
            }
        }
    }
    None
}

/// Extracts `alpha-<hash>` from an Alpha asset filename like
/// `mihomo-windows-amd64-compatible-alpha-a1b2c3d4.zip`.
pub fn extract_alpha_version_from_asset(asset_name: &str) -> Option<String> {
    let lower = asset_name.trim().to_ascii_lowercase();
    let stem = lower.strip_suffix(".zip").unwrap_or(&lower);
    let idx = stem.find("alpha-")?;
    let candidate = &stem[idx..];
    let after_prefix = candidate.strip_prefix("alpha-")?;
    if after_prefix.is_empty()
        || !after_prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return None;
    }
    Some(candidate.to_string())
}

pub fn normalize_mihomo_version_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(token) = parse_mihomo_version_token(trimmed) {
        return token;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('v') || lower.starts_with("alpha-") {
        lower
    } else if lower.chars().next().is_some_and(|c| c.is_ascii_digit()) && lower.contains('.') {
        format!("v{lower}")
    } else {
        lower
    }
}

pub fn parse_mihomo_semver(raw: &str) -> Option<semver::Version> {
    let norm = normalize_mihomo_version_label(raw);
    let stripped = norm.strip_prefix('v').unwrap_or(&norm);
    semver::Version::parse(stripped).ok()
}

pub fn compute_has_update(
    channel: MihomoCoreChannel,
    current_version: Option<&str>,
    latest_version: &str,
) -> bool {
    let latest_norm = normalize_mihomo_version_label(latest_version);
    if latest_norm.is_empty() {
        return false;
    }
    let Some(curr_raw) = current_version.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let curr_norm = normalize_mihomo_version_label(curr_raw);
    if curr_norm.is_empty() {
        return true;
    }
    match channel {
        MihomoCoreChannel::Stable => {
            if let Some(latest_sv) = parse_mihomo_semver(&latest_norm) {
                match parse_mihomo_semver(&curr_norm) {
                    Some(curr_sv) => latest_sv > curr_sv,
                    None => true,
                }
            } else {
                curr_norm != latest_norm
            }
        }
        MihomoCoreChannel::Alpha => curr_norm != latest_norm,
    }
}

fn resolve_release_version(channel: MihomoCoreChannel, rel: &GitHubRelease, asset_name: &str) -> String {
    match channel {
        MihomoCoreChannel::Stable => {
            let norm = normalize_mihomo_version_label(&rel.tag_name);
            if norm.is_empty() {
                rel.tag_name.trim().to_string()
            } else {
                norm
            }
        }
        MihomoCoreChannel::Alpha => extract_alpha_version_from_asset(asset_name)
            .or_else(|| {
                rel.name
                    .as_deref()
                    .and_then(parse_mihomo_version_token)
            })
            .unwrap_or_else(|| rel.tag_name.trim().to_string()),
    }
}

pub async fn check_mihomo_release(
    channel: MihomoCoreChannel,
    proxy_url: Option<&str>,
) -> Result<FetchedMihomoRelease> {
    let client = build_github_http_client(proxy_url, Duration::from_secs(20))?;
    let api_url = match channel {
        MihomoCoreChannel::Stable => MIHOMO_RELEASES_API_URL,
        MihomoCoreChannel::Alpha => MIHOMO_ALPHA_RELEASE_API_URL,
    };
    if !is_allowed_mihomo_github_url(api_url) {
        bail!("非法的 GitHub API 地址");
    }

    let resp = client
        .get(api_url)
        .header(reqwest::header::USER_AGENT, "Antlane-Mihomo-Updater/1.0")
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format_reqwest_error_sanitized("查询 Mihomo 版本失败", api_url, e))?;

    if !resp.status().is_success() {
        let status = resp.status();
        if status.as_u16() == 403 || status.as_u16() == 429 {
            bail!(
                "GitHub API 请求受限 (HTTP {})，请稍后再试或切换代理开关",
                status.as_u16()
            );
        }
        bail!("查询 Mihomo 版本返回异常状态 HTTP {}", status.as_u16());
    }

    let selected: (GitHubRelease, GitHubAsset) = match channel {
        MihomoCoreChannel::Stable => {
            let releases: Vec<GitHubRelease> = resp
                .json()
                .await
                .context("解析 Mihomo Releases 列表 JSON 失败")?;
            releases
                .into_iter()
                .filter(|r| !r.draft && !r.prerelease)
                .find_map(|r| {
                    let asset = select_windows_x64_asset(&r.assets)?.clone();
                    Some((r, asset))
                })
                .ok_or_else(|| anyhow!("未找到可用的 Mihomo Stable (windows-amd64-compatible) 发布包"))?
        }
        MihomoCoreChannel::Alpha => {
            let rel: GitHubRelease = resp
                .json()
                .await
                .context("解析 Mihomo Alpha Release JSON 失败")?;
            if rel.draft {
                bail!("Mihomo Alpha 发布目前处于草稿状态");
            }
            let asset = select_windows_x64_asset(&rel.assets)
                .cloned()
                .ok_or_else(|| anyhow!("未找到可用的 Mihomo Alpha (windows-amd64-compatible) 发布包"))?;
            (rel, asset)
        }
    };

    let (rel, asset) = selected;
    if !is_allowed_mihomo_github_url(&asset.browser_download_url) {
        bail!("发布的资产下载地址不在允许的 GitHub 域名范围内");
    }
    if asset.size > MAX_MIHOMO_ZIP_BYTES {
        bail!("Mihomo 压缩包体积超出 64 MiB 安全上限");
    }

    let latest_version = resolve_release_version(channel, &rel, &asset.name);
    let asset_sha256 = parse_asset_sha256(&asset);
    let html_url = if is_allowed_mihomo_github_url(&rel.html_url) {
        rel.html_url
    } else {
        "https://github.com/MetaCubeX/mihomo/releases".to_string()
    };

    Ok(FetchedMihomoRelease {
        channel,
        latest_version,
        latest_tag: rel.tag_name,
        published_at: rel.published_at,
        release_notes: rel.body.unwrap_or_default(),
        html_url,
        asset_name: asset.name,
        asset_url: asset.browser_download_url,
        asset_size: asset.size,
        asset_sha256,
    })
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn extract_single_exe_from_zip(zip_path: &Path, dest_exe: &Path) -> Result<String> {
    let zip_file = File::open(zip_path)
        .with_context(|| format!("打开下载的压缩包失败: {}", zip_path.display()))?;
    let mut archive = zip::ZipArchive::new(zip_file).context("解析 Mihomo zip 压缩包失败")?;

    let mut exe_index: Option<usize> = None;
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .with_context(|| format!("读取 zip 条目 #{i} 失败"))?;
        let Some(enclosed) = entry.enclosed_name() else {
            bail!("压缩包包含不安全的路径穿越条目");
        };
        if entry.is_dir() {
            continue;
        }
        let is_exe = enclosed
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
        if is_exe {
            if exe_index.is_some() {
                bail!("压缩包中包含多个 .exe 文件，已拒绝安装");
            }
            exe_index = Some(i);
        }
    }

    let idx = exe_index.ok_or_else(|| anyhow!("压缩包中未找到 .exe 内核文件"))?;
    let mut entry = archive.by_index(idx).context("提取内核条目失败")?;
    if entry.size() > MAX_MIHOMO_EXE_BYTES {
        bail!("解压后的 mihomo.exe 体积超出 128 MiB 安全上限");
    }

    let mut out = File::create(dest_exe)
        .with_context(|| format!("创建临时内核文件失败: {}", dest_exe.display()))?;
    let mut limited = (&mut entry).take(MAX_MIHOMO_EXE_BYTES + 1);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total: u64 = 0;
    loop {
        let n = limited.read(&mut buf).context("读取压缩包中的内核数据失败")?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_MIHOMO_EXE_BYTES {
            drop(out);
            let _ = fs::remove_file(dest_exe);
            bail!("解压后的 mihomo.exe 体积超出 128 MiB 安全上限");
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n]).context("写入临时内核文件失败")?;
    }
    out.flush().context("刷新临时内核文件失败")?;
    Ok(bytes_to_hex(&hasher.finalize()))
}

pub async fn download_and_stage_mihomo_binary<F>(
    home_dir: &Path,
    release: &FetchedMihomoRelease,
    proxy_url: Option<&str>,
    mut on_download_progress: F,
) -> Result<StagedMihomoCore>
where
    F: FnMut(u64, Option<u64>),
{
    if !is_allowed_mihomo_github_url(&release.asset_url) {
        bail!("下载链接不在允许的 GitHub 域名范围内");
    }

    let core_dir = managed_core_dir(home_dir);
    validate_path_no_reparse_ancestors(home_dir)?;
    fs::create_dir_all(&core_dir)
        .with_context(|| format!("创建托管内核目录失败: {}", core_dir.display()))?;
    validate_path_no_reparse_ancestors(&core_dir)?;
    harden_program_data_dir(&core_dir);

    let zip_tmp_path = core_dir.join(format!("download.{}.zip.tmp", Uuid::new_v4().simple()));
    let exe_tmp_path = core_dir.join(format!("mihomo-stage.{}.exe.tmp", Uuid::new_v4().simple()));

    let cleanup_tmps = |zip_p: &Path, exe_p: &Path| {
        let _ = fs::remove_file(zip_p);
        let _ = fs::remove_file(exe_p);
    };

    let client = build_github_http_client(proxy_url, Duration::from_secs(180))?;
    let mut resp = client
        .get(&release.asset_url)
        .header(reqwest::header::USER_AGENT, "Antlane-Mihomo-Updater/1.0")
        .send()
        .await
        .map_err(|e| {
            format_reqwest_error_sanitized("下载 Mihomo 内核失败", &release.asset_url, e)
        })?;

    if !resp.status().is_success() {
        bail!("下载 Mihomo 内核返回异常状态 HTTP {}", resp.status().as_u16());
    }

    let total_bytes = resp.content_length().or(if release.asset_size > 0 {
        Some(release.asset_size)
    } else {
        None
    });
    if let Some(cl) = total_bytes {
        if cl > MAX_MIHOMO_ZIP_BYTES {
            bail!("Mihomo 压缩包体积超出 64 MiB 安全上限");
        }
    }

    let download_res: Result<String> = async {
        let mut file = File::create(&zip_tmp_path)
            .with_context(|| format!("创建临时压缩包失败: {}", zip_tmp_path.display()))?;
        let mut hasher = Sha256::new();
        let mut downloaded: u64 = 0;
        let mut last_reported: u64 = 0;
        on_download_progress(0, total_bytes);
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            format_reqwest_error_sanitized("读取 Mihomo 下载流失败", &release.asset_url, e)
        })? {
            downloaded = downloaded.saturating_add(chunk.len() as u64);
            if downloaded > MAX_MIHOMO_ZIP_BYTES {
                bail!("Mihomo 压缩包体积超出 64 MiB 安全上限");
            }
            hasher.update(&chunk);
            file.write_all(&chunk).context("写入临时压缩包失败")?;
            if downloaded.saturating_sub(last_reported) >= 65536
                || total_bytes.is_some_and(|t| downloaded >= t)
            {
                last_reported = downloaded;
                on_download_progress(downloaded, total_bytes);
            }
        }
        file.flush().context("刷新临时压缩包失败")?;
        on_download_progress(downloaded, total_bytes);
        Ok(bytes_to_hex(&hasher.finalize()))
    }
    .await;

    let actual_zip_sha256 = match download_res {
        Ok(hash) => hash,
        Err(e) => {
            cleanup_tmps(&zip_tmp_path, &exe_tmp_path);
            return Err(e);
        }
    };

    if let Some(expected) = release.asset_sha256.as_deref() {
        if !actual_zip_sha256.eq_ignore_ascii_case(expected) {
            cleanup_tmps(&zip_tmp_path, &exe_tmp_path);
            bail!(
                "Mihomo 压缩包 SHA-256 校验失败（期望 {}，实际 {}）",
                expected,
                actual_zip_sha256
            );
        }
    }

    let zip_for_extract = zip_tmp_path.clone();
    let exe_for_extract = exe_tmp_path.clone();
    let extract_res = tokio::task::spawn_blocking(move || {
        extract_single_exe_from_zip(&zip_for_extract, &exe_for_extract)
    })
    .await
    .map_err(|e| anyhow!("解压任务异常中止: {e}"))?;

    let _ = fs::remove_file(&zip_tmp_path);
    let exe_sha256 = match extract_res {
        Ok(hash) => hash,
        Err(e) => {
            let _ = fs::remove_file(&exe_tmp_path);
            return Err(e);
        }
    };
    harden_program_data_path(&exe_tmp_path);

    let banner = match verify_mihomo_binary_version(&exe_tmp_path).await {
        Ok(b) => b,
        Err(e) => {
            let _ = fs::remove_file(&exe_tmp_path);
            return Err(e);
        }
    };

    let verified_version = parse_mihomo_version_token(&banner)
        .unwrap_or_else(|| normalize_mihomo_version_label(&release.latest_version));

    Ok(StagedMihomoCore {
        staged_exe_path: exe_tmp_path,
        manifest: ManagedCoreManifest {
            schema_version: 1,
            version: verified_version,
            channel: release.channel,
            asset_name: release.asset_name.clone(),
            sha256: exe_sha256,
            updated_at_ms: now_unix_ms(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_asset(name: &str) -> GitHubAsset {
        GitHubAsset {
            name: name.to_string(),
            size: 12 * 1024 * 1024,
            browser_download_url: format!(
                "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/{name}"
            ),
            digest: None,
        }
    }

    #[test]
    fn allowed_mihomo_github_urls_enforced_strictly() {
        assert!(is_allowed_mihomo_github_url(
            "https://api.github.com/repos/MetaCubeX/mihomo/releases?per_page=10"
        ));
        assert!(is_allowed_mihomo_github_url(
            "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/Prerelease-Alpha"
        ));
        assert!(is_allowed_mihomo_github_url(
            "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo.zip"
        ));
        assert!(is_allowed_mihomo_github_url(
            "https://objects.githubusercontent.com/github-production-release-asset-2e65be/abc"
        ));
        assert!(is_allowed_mihomo_github_url(
            "https://release-assets.githubusercontent.com/github-production-release-asset/abc"
        ));

        // Reject HTTP, credentials, non-443 ports, encoded slashes, and other repos/hosts
        assert!(!is_allowed_mihomo_github_url(
            "http://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/a.zip"
        ));
        assert!(!is_allowed_mihomo_github_url(
            "https://user:pass@github.com/MetaCubeX/mihomo/releases/download/v1/a.zip"
        ));
        assert!(!is_allowed_mihomo_github_url(
            "https://github.com:8443/MetaCubeX/mihomo/releases/download/v1/a.zip"
        ));
        assert!(!is_allowed_mihomo_github_url(
            "https://github.com/MetaCubeX/mihomo/releases%2fdownload/v1/a.zip"
        ));
        assert!(!is_allowed_mihomo_github_url(
            "https://github.com/other/repo/releases/download/v1/a.zip"
        ));
        assert!(!is_allowed_mihomo_github_url(
            "https://api.github.com/repos/other/repo/releases"
        ));
        assert!(!is_allowed_mihomo_github_url("https://evil.example.com/a.zip"));
    }

    #[test]
    fn select_windows_x64_asset_prefers_compatible_without_go_variants() {
        let assets = vec![
            make_asset("mihomo-linux-amd64-v1.19.34.gz"),
            make_asset("mihomo-windows-arm64-v1.19.34.zip"),
            make_asset("mihomo-windows-amd64-v3-v1.19.34.zip"),
            make_asset("mihomo-windows-amd64-v1-v1.19.34.zip"),
            make_asset("mihomo-windows-amd64-compatible-go120-v1.19.34.zip"),
            make_asset("mihomo-windows-amd64-compatible-v1.19.34.zip"),
            make_asset("mihomo-windows-amd64-compatible-v1.19.34.zip.sha256"),
        ];
        let picked = select_windows_x64_asset(&assets).unwrap();
        assert_eq!(picked.name, "mihomo-windows-amd64-compatible-v1.19.34.zip");

        let fallback_v1 = vec![
            make_asset("mihomo-windows-amd64-v2-v1.19.34.zip"),
            make_asset("mihomo-windows-amd64-v1-v1.19.34.zip"),
        ];
        assert_eq!(
            select_windows_x64_asset(&fallback_v1).unwrap().name,
            "mihomo-windows-amd64-v1-v1.19.34.zip"
        );

        let only_v3 = vec![make_asset("mihomo-windows-amd64-v3-v1.19.34.zip")];
        assert!(select_windows_x64_asset(&only_v3).is_none());
    }

    #[test]
    fn version_parsing_and_update_comparison_cover_stable_and_alpha() {
        assert_eq!(
            parse_mihomo_version_token("Mihomo Meta v1.19.34 windows amd64 with go1.24"),
            Some("v1.19.34".to_string())
        );
        assert_eq!(
            parse_mihomo_version_token("Mihomo Meta alpha-9f8e7d6c windows amd64"),
            Some("alpha-9f8e7d6c".to_string())
        );
        assert_eq!(
            extract_alpha_version_from_asset("mihomo-windows-amd64-compatible-alpha-9f8e7d6c.zip"),
            Some("alpha-9f8e7d6c".to_string())
        );

        // Stable SemVer checks
        assert!(compute_has_update(
            MihomoCoreChannel::Stable,
            Some("v1.19.34"),
            "v1.19.35"
        ));
        assert!(!compute_has_update(
            MihomoCoreChannel::Stable,
            Some("v1.19.35"),
            "v1.19.35"
        ));
        assert!(!compute_has_update(
            MihomoCoreChannel::Stable,
            Some("v1.20.0"),
            "v1.19.35"
        ));
        // Alpha -> Stable cross-channel should offer update
        assert!(compute_has_update(
            MihomoCoreChannel::Stable,
            Some("alpha-9f8e7d6c"),
            "v1.19.35"
        ));

        // Alpha checks compare full normalized token
        assert!(compute_has_update(
            MihomoCoreChannel::Alpha,
            Some("v1.19.34"),
            "alpha-9f8e7d6c"
        ));
        assert!(compute_has_update(
            MihomoCoreChannel::Alpha,
            Some("alpha-11111111"),
            "alpha-9f8e7d6c"
        ));
        assert!(!compute_has_update(
            MihomoCoreChannel::Alpha,
            Some("alpha-9f8e7d6c"),
            "alpha-9f8e7d6c"
        ));
    }

    #[test]
    fn extract_single_exe_from_zip_validates_entries_and_sha256() {
        let dir = TestDir::new("antlane-mihomo-zip");
        let zip_path = dir.path().join("ok.zip");
        let dest_exe = dir.path().join("mihomo.exe");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("mihomo-windows-amd64-compatible.exe", opts)
                .unwrap();
            zw.write_all(b"MZ-fake-mihomo-binary").unwrap();
            zw.finish().unwrap();
        }
        let hash = extract_single_exe_from_zip(&zip_path, &dest_exe).unwrap();
        assert_eq!(fs::read(&dest_exe).unwrap(), b"MZ-fake-mihomo-binary");
        assert!(is_valid_sha256_hex(&hash));

        // Reject zip with no .exe
        let no_exe_zip = dir.path().join("no_exe.zip");
        {
            let f = File::create(&no_exe_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("README.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"hi").unwrap();
            zw.finish().unwrap();
        }
        assert!(extract_single_exe_from_zip(&no_exe_zip, &dir.path().join("out1.exe")).is_err());

        // Reject zip with multiple .exe files
        let multi_exe_zip = dir.path().join("multi.zip");
        {
            let f = File::create(&multi_exe_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("a.exe", opts).unwrap();
            zw.write_all(b"a").unwrap();
            zw.start_file("b.exe", opts).unwrap();
            zw.write_all(b"b").unwrap();
            zw.finish().unwrap();
        }
        assert!(
            extract_single_exe_from_zip(&multi_exe_zip, &dir.path().join("out2.exe")).is_err()
        );

        // Reject zip slip path traversal
        let slip_zip = dir.path().join("slip.zip");
        {
            let f = File::create(&slip_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("../evil.exe", zip::write::SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"evil").unwrap();
            zw.finish().unwrap();
        }
        assert!(extract_single_exe_from_zip(&slip_zip, &dir.path().join("out3.exe")).is_err());
    }
}
