use crate::engine::{harden_program_data_dir, harden_program_data_path};
use crate::mihomo::{
    ensure_regular_non_reparse_file, is_transient_win_fs_error, remove_file_if_present_async,
    remove_file_if_present_sync, replace_file_atomic_win, replace_file_atomic_win_async,
    validate_path_no_reparse_ancestors, verify_mihomo_binary_version, TempFileCleanupGuard,
    WINDOWS_TRANSIENT_READ_RETRY_DELAYS_MS,
};
use crate::mihomo_profiles::{format_reqwest_error_sanitized, now_unix_ms};
use antlane_common::{
    extract_release_tag_from_url, is_github_rate_limit_status, parse_github_expanded_assets_html,
    parse_github_releases_atom, parse_ratelimit_reset_minutes, MihomoCoreChannel,
    MihomoCoreUpdateTarget, MihomoManagedCoreInfo,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use tracing::warn;
use uuid::Uuid;

const MIHOMO_GITHUB_OWNER: &str = "MetaCubeX";
const MIHOMO_GITHUB_REPO: &str = "mihomo";
const MIHOMO_RELEASES_API_URL: &str =
    "https://api.github.com/repos/MetaCubeX/mihomo/releases?per_page=10";
const MIHOMO_ALPHA_RELEASE_API_URL: &str =
    "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/Prerelease-Alpha";
const MIHOMO_RELEASES_LATEST_URL: &str = "https://github.com/MetaCubeX/mihomo/releases/latest";
const MIHOMO_LATEST_VERSION_TXT_URL: &str =
    "https://github.com/MetaCubeX/mihomo/releases/latest/download/version.txt";
const MIHOMO_ALPHA_VERSION_TXT_URL: &str =
    "https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/version.txt";
const MIHOMO_RELEASES_ATOM_URL: &str = "https://github.com/MetaCubeX/mihomo/releases.atom";
const MAX_MIHOMO_ZIP_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MIHOMO_EXE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_CHECKSUM_FILE_BYTES: usize = 1024 * 1024;
const MAX_MIHOMO_METADATA_BYTES: usize = 4 * 1024 * 1024;
const MAX_VERSION_TXT_BYTES: usize = 256;
const MIHOMO_CHECK_TOTAL_BUDGET: Duration = Duration::from_secs(24);
const MIHOMO_WEB_PHASE_BUDGET: Duration = Duration::from_secs(14);
const MIHOMO_META_CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const MIHOMO_HEAD_STEP_CAP: Duration = Duration::from_secs(5);
const MIHOMO_VERSION_TXT_STEP_CAP: Duration = Duration::from_secs(4);
const MIHOMO_EXPANDED_ASSETS_STEP_CAP: Duration = Duration::from_secs(7);
const MIHOMO_CHECKSUM_STEP_CAP: Duration = Duration::from_secs(4);
const MIHOMO_ATOM_NOTES_STEP_CAP: Duration = Duration::from_secs(3);
const MIHOMO_ATOM_NOTES_MIN_REMAINING: Duration = Duration::from_secs(2);
const MIHOMO_API_STEP_CAP: Duration = Duration::from_secs(10);

fn remaining_step_timeout(deadline: Instant, cap: Duration) -> Option<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    Some(deadline.saturating_duration_since(now).min(cap))
}

#[derive(Debug, Clone)]
struct CachedMihomoApiRelease {
    etag: String,
    release: FetchedMihomoRelease,
}

fn mihomo_api_etag_cache() -> &'static Mutex<HashMap<String, CachedMihomoApiRelease>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedMihomoApiRelease>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn should_cache_mihomo_api_release(release: &FetchedMihomoRelease) -> bool {
    release
        .asset_sha256
        .as_deref()
        .is_some_and(is_valid_sha256_hex)
}

fn load_cached_mihomo_api_release(api_url: &str) -> Option<CachedMihomoApiRelease> {
    let guard = mihomo_api_etag_cache().lock().ok()?;
    let entry = guard.get(api_url)?;
    if should_cache_mihomo_api_release(&entry.release) {
        Some(entry.clone())
    } else {
        None
    }
}

fn store_cached_mihomo_api_release(
    api_url: &str,
    etag: String,
    release: FetchedMihomoRelease,
) {
    if let Ok(mut guard) = mihomo_api_etag_cache().lock() {
        if !should_cache_mihomo_api_release(&release) {
            guard.remove(api_url);
            return;
        }
        if guard.len() >= 4 && !guard.contains_key(api_url) {
            guard.clear();
        }
        guard.insert(api_url.to_string(), CachedMihomoApiRelease { etag, release });
    }
}

pub const MANAGED_CORE_DIR_NAME: &str = "core";
pub const MANAGED_CORE_BINARY_NAME: &str = "mihomo-managed.exe";
pub const MANAGED_CORE_MANIFEST_NAME: &str = "core-manifest.json";
pub const MANAGED_CORE_TX_PENDING_NAME: &str = "core-tx-pending.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedCorePendingTx {
    pub schema_version: u32,
    pub op: String,
    pub bak_exe: Option<String>,
    pub bak_manifest: Option<String>,
    pub bak_alias: Option<String>,
    pub alias_name: Option<String>,
    pub created_at_ms: u64,
}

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

pub fn managed_core_tx_pending_path(home_dir: &Path) -> PathBuf {
    managed_core_dir(home_dir).join(MANAGED_CORE_TX_PENDING_NAME)
}

pub fn has_pending_managed_core_tx(home_dir: &Path) -> bool {
    fs::symlink_metadata(managed_core_tx_pending_path(home_dir)).is_ok()
}

fn is_safe_single_filename(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed == name
        && trimmed != "."
        && trimmed != ".."
        && !trimmed.contains(['/', '\\', ':', '\0'])
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug, Clone)]
struct CachedManagedCoreVerification {
    len: u64,
    modified: Option<SystemTime>,
    expected_sha256: String,
    verified_ok: bool,
}

static MANAGED_CORE_VERIFY_CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedManagedCoreVerification>>> =
    OnceLock::new();

fn managed_core_verify_cache() -> &'static Mutex<HashMap<PathBuf, CachedManagedCoreVerification>> {
    MANAGED_CORE_VERIFY_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn invalidate_managed_core_verification_cache(home_dir: &Path) {
    let bin_path = managed_core_binary_path(home_dir);
    if let Ok(mut guard) = managed_core_verify_cache().lock() {
        guard.remove(&bin_path);
    }
}

pub fn sha256_file_hex(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).with_context(|| format!("打开文件计算 SHA-256 失败: {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("读取文件计算 SHA-256 失败: {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(bytes_to_hex(&hasher.finalize()))
}

fn verify_managed_core_integrity(
    bin_path: &Path,
    manifest: &ManagedCoreManifest,
    use_cache: bool,
) -> bool {
    let Ok(meta) = fs::symlink_metadata(bin_path) else {
        return false;
    };
    let len = meta.len();
    let modified = meta.modified().ok();
    let expected_lower = manifest.sha256.trim().to_ascii_lowercase();

    if use_cache {
        if let Ok(guard) = managed_core_verify_cache().lock() {
            if let Some(cached) = guard.get(bin_path) {
                if cached.len == len
                    && cached.modified == modified
                    && cached.expected_sha256 == expected_lower
                {
                    return cached.verified_ok;
                }
            }
        }
    }

    match sha256_file_hex(bin_path) {
        Ok(actual) => {
            let matches = actual.eq_ignore_ascii_case(&expected_lower);
            if !matches {
                warn!(
                    "Managed core SHA-256 mismatch for {} (manifest={}, actual={})",
                    bin_path.display(),
                    expected_lower,
                    actual
                );
            }
            if let Ok(mut guard) = managed_core_verify_cache().lock() {
                guard.insert(
                    bin_path.to_path_buf(),
                    CachedManagedCoreVerification {
                        len,
                        modified,
                        expected_sha256: expected_lower,
                        verified_ok: matches,
                    },
                );
            }
            matches
        }
        Err(e) => {
            warn!(
                "Failed computing SHA-256 for managed core {} (transient I/O error not cached): {}",
                bin_path.display(),
                e
            );
            if let Ok(mut guard) = managed_core_verify_cache().lock() {
                guard.remove(bin_path);
            }
            false
        }
    }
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
/// non-reparse files under clean ancestor directories, the manifest is valid, and
/// the binary matches the manifest's SHA-256 digest (using metadata-keyed cache).
pub fn load_valid_managed_core(home_dir: &Path) -> Option<(PathBuf, ManagedCoreManifest)> {
    let manifest = load_managed_core_manifest(home_dir)?;
    let bin_path = managed_core_binary_path(home_dir);
    if validate_path_no_reparse_ancestors(&bin_path).is_err() {
        return None;
    }
    if ensure_regular_non_reparse_file(&bin_path).is_err() {
        return None;
    }
    if !verify_managed_core_integrity(&bin_path, &manifest, true) {
        return None;
    }
    Some((bin_path, manifest))
}

/// Strictly verifies managed core integrity directly from disk without trusting the metadata cache.
pub fn load_verified_managed_core_strict(home_dir: &Path) -> Option<(PathBuf, ManagedCoreManifest)> {
    let manifest = load_managed_core_manifest(home_dir)?;
    let bin_path = managed_core_binary_path(home_dir);
    if validate_path_no_reparse_ancestors(&bin_path).is_err() {
        return None;
    }
    if ensure_regular_non_reparse_file(&bin_path).is_err() {
        return None;
    }
    if !verify_managed_core_integrity(&bin_path, &manifest, false) {
        return None;
    }
    Some((bin_path, manifest))
}

fn prepare_managed_core_manifest_tmp(
    home_dir: &Path,
    manifest: &ManagedCoreManifest,
) -> Result<(PathBuf, PathBuf)> {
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
    Ok((tmp_path, manifest_path))
}

/// Atomically persists `core-manifest.json` under `<home_dir>\core` with hardened ACLs.
pub fn save_managed_core_manifest(home_dir: &Path, manifest: &ManagedCoreManifest) -> Result<()> {
    let (tmp_path, manifest_path) = prepare_managed_core_manifest_tmp(home_dir, manifest)?;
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

/// Atomically persists `core-manifest.json` under `<home_dir>\core` without blocking Tokio workers on retry.
pub async fn save_managed_core_manifest_async(
    home_dir: &Path,
    manifest: &ManagedCoreManifest,
) -> Result<()> {
    let (tmp_path, manifest_path) = prepare_managed_core_manifest_tmp(home_dir, manifest)?;
    let mut tmp_guard = TempFileCleanupGuard::new(tmp_path.clone());
    if let Err(e) = replace_file_atomic_win_async(&tmp_path, &manifest_path).await {
        return Err(anyhow!(
            "原子替换托管内核清单 {} 失败: {e}",
            manifest_path.display()
        ));
    }
    tmp_guard.disarm();
    harden_program_data_path(&manifest_path);
    Ok(())
}

fn prepare_pending_managed_core_tx_tmp(
    home_dir: &Path,
    tx: &ManagedCorePendingTx,
) -> Result<(PathBuf, PathBuf)> {
    for fname in [
        tx.bak_exe.as_deref(),
        tx.bak_manifest.as_deref(),
        tx.bak_alias.as_deref(),
        tx.alias_name.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if !is_safe_single_filename(fname) {
            bail!("非法的托管内核事务文件名: {fname}");
        }
    }
    let core_dir = managed_core_dir(home_dir);
    validate_path_no_reparse_ancestors(home_dir)?;
    fs::create_dir_all(&core_dir)
        .with_context(|| format!("创建托管内核目录失败: {}", core_dir.display()))?;
    validate_path_no_reparse_ancestors(&core_dir)?;
    harden_program_data_dir(&core_dir);

    let pending_path = managed_core_tx_pending_path(home_dir);
    if fs::symlink_metadata(&pending_path).is_ok() {
        ensure_regular_non_reparse_file(&pending_path)?;
    }
    let tmp_path = core_dir.join(format!("core-tx-pending.{}.json.tmp", Uuid::new_v4().simple()));
    let json = serde_json::to_string_pretty(tx).context("序列化托管内核事务标记失败")?;
    fs::write(&tmp_path, json).with_context(|| {
        format!("写入托管内核事务标记临时文件失败: {}", tmp_path.display())
    })?;
    harden_program_data_path(&tmp_path);
    Ok((tmp_path, pending_path))
}

/// Atomically persists `core-tx-pending.json` before mutating managed core files.
pub fn save_pending_managed_core_tx(home_dir: &Path, tx: &ManagedCorePendingTx) -> Result<()> {
    let (tmp_path, pending_path) = prepare_pending_managed_core_tx_tmp(home_dir, tx)?;
    if let Err(e) = replace_file_atomic_win(&tmp_path, &pending_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(anyhow!(
            "原子写入托管内核事务标记 {} 失败: {e}",
            pending_path.display()
        ));
    }
    harden_program_data_path(&pending_path);
    Ok(())
}

/// Atomically persists `core-tx-pending.json` without blocking Tokio workers on retry.
pub async fn save_pending_managed_core_tx_async(
    home_dir: &Path,
    tx: &ManagedCorePendingTx,
) -> Result<()> {
    let (tmp_path, pending_path) = prepare_pending_managed_core_tx_tmp(home_dir, tx)?;
    let mut tmp_guard = TempFileCleanupGuard::new(tmp_path.clone());
    if let Err(e) = replace_file_atomic_win_async(&tmp_path, &pending_path).await {
        return Err(anyhow!(
            "原子写入托管内核事务标记 {} 失败: {e}",
            pending_path.display()
        ));
    }
    tmp_guard.disarm();
    harden_program_data_path(&pending_path);
    Ok(())
}

fn prepare_pending_managed_core_tx_read(home_dir: &Path) -> Result<Option<PathBuf>> {
    let pending_path = managed_core_tx_pending_path(home_dir);
    match fs::symlink_metadata(&pending_path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(anyhow!(
                "检查托管内核未完成事务标记失败 ({}): {e}",
                pending_path.display()
            ))
        }
    }
    let core_dir = managed_core_dir(home_dir);
    validate_path_no_reparse_ancestors(&core_dir)?;
    ensure_regular_non_reparse_file(&pending_path)?;
    Ok(Some(pending_path))
}

fn parse_pending_managed_core_tx(pending_path: &Path, text: &str) -> Result<ManagedCorePendingTx> {
    let tx: ManagedCorePendingTx = serde_json::from_str(text).with_context(|| {
        format!("解析托管内核未完成事务标记失败: {}", pending_path.display())
    })?;
    if tx.schema_version != 1 {
        bail!(
            "不支持的托管内核未完成事务标记版本 ({}): {}",
            tx.schema_version,
            pending_path.display()
        );
    }
    for fname in [
        tx.bak_exe.as_deref(),
        tx.bak_manifest.as_deref(),
        tx.bak_alias.as_deref(),
        tx.alias_name.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if !is_safe_single_filename(fname) {
            bail!("托管内核事务标记包含非法文件名: {fname}");
        }
    }
    Ok(tx)
}

/// Loads `core-tx-pending.json` if present, propagating read/parse/security errors.
pub fn load_pending_managed_core_tx(home_dir: &Path) -> Result<Option<ManagedCorePendingTx>> {
    let Some(pending_path) = prepare_pending_managed_core_tx_read(home_dir)? else {
        return Ok(None);
    };
    let mut read_attempt = 0usize;
    let text = loop {
        match fs::read_to_string(&pending_path) {
            Ok(text) => break text,
            Err(e)
                if is_transient_win_fs_error(&e)
                    && read_attempt < WINDOWS_TRANSIENT_READ_RETRY_DELAYS_MS.len() =>
            {
                std::thread::sleep(Duration::from_millis(
                    WINDOWS_TRANSIENT_READ_RETRY_DELAYS_MS[read_attempt],
                ));
                read_attempt += 1;
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("读取托管内核未完成事务标记失败: {}", pending_path.display())
                });
            }
        }
    };
    Ok(Some(parse_pending_managed_core_tx(&pending_path, &text)?))
}

/// Loads `core-tx-pending.json` if present without blocking Tokio workers on transient lock retries.
pub async fn load_pending_managed_core_tx_async(
    home_dir: &Path,
) -> Result<Option<ManagedCorePendingTx>> {
    let Some(pending_path) = prepare_pending_managed_core_tx_read(home_dir)? else {
        return Ok(None);
    };
    let mut read_attempt = 0usize;
    let text = loop {
        match fs::read_to_string(&pending_path) {
            Ok(text) => break text,
            Err(e)
                if is_transient_win_fs_error(&e)
                    && read_attempt < WINDOWS_TRANSIENT_READ_RETRY_DELAYS_MS.len() =>
            {
                tokio::time::sleep(Duration::from_millis(
                    WINDOWS_TRANSIENT_READ_RETRY_DELAYS_MS[read_attempt],
                ))
                .await;
                read_attempt += 1;
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("读取托管内核未完成事务标记失败: {}", pending_path.display())
                });
            }
        }
    };
    Ok(Some(parse_pending_managed_core_tx(&pending_path, &text)?))
}

/// Removes `core-tx-pending.json` if present, retrying transient Windows file locks.
pub fn clear_pending_managed_core_tx(home_dir: &Path) -> Result<()> {
    let pending_path = managed_core_tx_pending_path(home_dir);
    remove_file_if_present_sync(&pending_path).map_err(|e| {
        anyhow!(
            "清理托管内核事务标记失败 ({}): {e}",
            pending_path.display()
        )
    })
}

/// Removes `core-tx-pending.json` if present without blocking Tokio workers on retry.
pub async fn clear_pending_managed_core_tx_async(home_dir: &Path) -> Result<()> {
    let pending_path = managed_core_tx_pending_path(home_dir);
    remove_file_if_present_async(&pending_path)
        .await
        .map_err(|e| {
            anyhow!(
                "清理托管内核事务标记失败 ({}): {e}",
                pending_path.display()
            )
        })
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
    if path_lower.contains("%2f")
        || path_lower.contains("%5c")
        || path_lower.split('/').any(|seg| seg == "..")
    {
        return false;
    }

    match lower_host.as_str() {
        "api.github.com" => {
            path_lower == "/repos/metacubex/mihomo/releases"
                || path_lower.starts_with("/repos/metacubex/mihomo/releases/")
        }
        "github.com" => {
            path_lower == "/metacubex/mihomo/releases"
                || path_lower == "/metacubex/mihomo/releases.atom"
                || path_lower.starts_with("/metacubex/mihomo/releases/")
        }
        "objects.githubusercontent.com" | "release-assets.githubusercontent.com" => true,
        _ => false,
    }
}

fn build_github_http_client(proxy_url: Option<&str>, timeout: Duration) -> Result<reqwest::Client> {
    build_github_http_client_with_connect_timeout(proxy_url, Duration::from_secs(12), timeout)
}

fn build_github_http_client_with_connect_timeout(
    proxy_url: Option<&str>,
    connect_timeout: Duration,
    timeout: Duration,
) -> Result<reqwest::Client> {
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
        .connect_timeout(connect_timeout)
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

/// Selects the safest Windows x64 `.zip` asset (`compatible` preferred over `v1`/generic),
/// matching architecture and variant strictly by prefix rather than substring search across hashes.
pub fn select_windows_x64_asset(assets: &[GitHubAsset]) -> Option<&GitHubAsset> {
    let is_version_suffix = |s: &str| {
        s.starts_with("alpha-")
            || s.split('-').next().is_some_and(|head| {
                head.starts_with('v')
                    && head.as_bytes().get(1).is_some_and(u8::is_ascii_digit)
                    && head.contains('.')
            })
    };
    let mut best: Option<(u8, &GitHubAsset)> = None;
    for asset in assets {
        let lower = asset.name.trim().to_ascii_lowercase();
        let Some(stem) = lower.strip_suffix(".zip") else {
            continue;
        };
        let Some(rest) = stem.strip_prefix("mihomo-windows-amd64-") else {
            continue;
        };
        let tier = if rest.strip_prefix("compatible-").is_some_and(is_version_suffix) {
            0
        } else if rest.starts_with("compatible-go1") {
            1
        } else if rest.strip_prefix("v1-").is_some_and(is_version_suffix) {
            2
        } else if is_version_suffix(rest) {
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

/// Finds an official companion checksum asset (`<asset>.sha256*` or `sha256sums*`) in the release.
/// Returns `(asset, is_asset_specific)`.
pub fn find_checksum_asset_for<'a>(
    assets: &'a [GitHubAsset],
    target_asset_name: &str,
) -> Option<(&'a GitHubAsset, bool)> {
    let target_lower = target_asset_name.trim().to_ascii_lowercase();
    let exact_names = [
        format!("{target_lower}.sha256"),
        format!("{target_lower}.sha256sum"),
    ];
    for asset in assets {
        let lower = asset.name.trim().to_ascii_lowercase();
        if exact_names.iter().any(|n| n == &lower)
            && asset.size <= MAX_CHECKSUM_FILE_BYTES as u64
            && is_allowed_mihomo_github_url(&asset.browser_download_url)
        {
            return Some((asset, true));
        }
    }
    const SUMMARY_NAMES: &[&str] = &[
        "sha256sums",
        "sha256sums.txt",
        "sha256sum.txt",
        "checksums.txt",
        "checksum.txt",
    ];
    for asset in assets {
        let lower = asset.name.trim().to_ascii_lowercase();
        if SUMMARY_NAMES.contains(&lower.as_str())
            && asset.size <= MAX_CHECKSUM_FILE_BYTES as u64
            && is_allowed_mihomo_github_url(&asset.browser_download_url)
        {
            return Some((asset, false));
        }
    }
    None
}

/// Extracts the SHA-256 hex digest for `target_asset_name` from an official checksum file body.
pub fn parse_sha256_from_checksum_text(
    text: &str,
    target_asset_name: &str,
    allow_bare_single_hash: bool,
) -> Option<String> {
    let target_lower = target_asset_name.trim().to_ascii_lowercase();
    let mut non_empty_lines = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        non_empty_lines.push(line);
        let mut parts = line.split_whitespace();
        let Some(hash_tok) = parts.next() else {
            continue;
        };
        if !is_valid_sha256_hex(hash_tok) {
            continue;
        }
        if let Some(file_tok) = parts.next() {
            let cleaned_file = file_tok
                .trim_start_matches('*')
                .trim_start_matches("./")
                .trim_start_matches(".\\")
                .to_ascii_lowercase();
            if cleaned_file == target_lower {
                return Some(hash_tok.to_ascii_lowercase());
            }
        }
    }
    if allow_bare_single_hash && non_empty_lines.len() == 1 {
        let only = non_empty_lines[0];
        if is_valid_sha256_hex(only) {
            return Some(only.to_ascii_lowercase());
        }
    }
    None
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
        MihomoCoreChannel::Alpha => {
            !verified_version_matches_target(MihomoCoreChannel::Alpha, &curr_norm, &latest_norm)
        }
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

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_mihomo_rate_limit_error(
    status_code: u16,
    reset_minutes: Option<u64>,
    using_proxy: bool,
) -> String {
    let wait = reset_minutes
        .map(|m| format!("约 {m} 分钟后重置"))
        .unwrap_or_else(|| "请稍后再试".to_string());
    if using_proxy {
        format!(
            "GitHub API 请求频率受限（HTTP {status_code}，{wait}）。当前出口代理节点可能被多人共用，建议切换代理节点或关闭代理开关重试"
        )
    } else {
        format!(
            "GitHub API 请求频率受限（HTTP {status_code}，{wait}）。请稍后再试或开启代理开关切换出口 IP 重试"
        )
    }
}

async fn read_response_bytes_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            bail!("远端响应体积超出安全上限 ({max_bytes} 字节)");
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("读取远端响应数据失败")? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!("远端响应体积超出安全上限 ({max_bytes} 字节)");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn is_safe_release_tag_token(tag: &str) -> bool {
    let trimmed = tag.trim();
    !trimmed.is_empty()
        && !trimmed.contains("..")
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

async fn fetch_checksum_sha256_from_assets(
    client: &reqwest::Client,
    assets: &[GitHubAsset],
    target_asset_name: &str,
    deadline: Instant,
) -> Option<String> {
    let step_timeout = remaining_step_timeout(deadline, MIHOMO_CHECKSUM_STEP_CAP)?;
    let (sum_asset, is_specific) = find_checksum_asset_for(assets, target_asset_name)?;
    let sum_url = sum_asset.browser_download_url.clone();
    let req = client
        .get(&sum_url)
        .header(reqwest::header::USER_AGENT, "Antlane-Mihomo-Updater/1.0")
        .timeout(step_timeout);
    let bytes = tokio::time::timeout(step_timeout, async move {
        let sum_resp = req.send().await.ok()?;
        if !sum_resp.status().is_success() {
            return None;
        }
        read_response_bytes_bounded(sum_resp, MAX_CHECKSUM_FILE_BYTES)
            .await
            .ok()
    })
    .await
    .ok()??;
    let text = String::from_utf8_lossy(&bytes);
    parse_sha256_from_checksum_text(&text, target_asset_name, is_specific)
}

fn build_mihomo_release_from_expanded_assets(
    channel: MihomoCoreChannel,
    tag: &str,
    assets: &[GitHubAsset],
    asset_updated_at: Option<String>,
    atom_notes: Option<(Option<String>, String)>,
    alpha_version_fallback: Option<&str>,
    checksum_fallback_sha256: Option<String>,
) -> Result<FetchedMihomoRelease> {
    let asset = select_windows_x64_asset(assets).ok_or_else(|| {
        anyhow!("未在 {tag} 的 GitHub 页面中找到可用的 windows-amd64-compatible 发布包")
    })?;
    if !is_allowed_mihomo_github_url(&asset.browser_download_url) {
        bail!("发布的资产下载地址不在允许的 GitHub 域名范围内");
    }
    if asset.size > MAX_MIHOMO_ZIP_BYTES {
        bail!("Mihomo 压缩包体积超出 64 MiB 安全上限");
    }

    let asset_sha256 = parse_asset_sha256(asset)
        .or(checksum_fallback_sha256)
        .filter(|h| is_valid_sha256_hex(h))
        .ok_or_else(|| anyhow!("GitHub 页面未提供 {tag} 的可信 SHA-256 摘要，准备回退到 API"))?;

    let latest_version = match channel {
        MihomoCoreChannel::Stable => {
            let norm = normalize_mihomo_version_label(tag);
            if norm.is_empty() {
                tag.trim().to_string()
            } else {
                norm
            }
        }
        MihomoCoreChannel::Alpha => extract_alpha_version_from_asset(&asset.name)
            .or_else(|| alpha_version_fallback.and_then(parse_mihomo_version_token))
            .unwrap_or_else(|| tag.trim().to_string()),
    };

    let (published_at, release_notes) = match atom_notes {
        Some((pub_at, notes)) => (pub_at.or(asset_updated_at), notes),
        None => (asset_updated_at, String::new()),
    };

    let html_url = format!(
        "https://github.com/{MIHOMO_GITHUB_OWNER}/{MIHOMO_GITHUB_REPO}/releases/tag/{tag}"
    );
    let html_url = if is_allowed_mihomo_github_url(&html_url) {
        html_url
    } else {
        "https://github.com/MetaCubeX/mihomo/releases".to_string()
    };

    Ok(FetchedMihomoRelease {
        channel,
        latest_version,
        latest_tag: tag.to_string(),
        published_at,
        release_notes,
        html_url,
        asset_name: asset.name.clone(),
        asset_url: asset.browser_download_url.clone(),
        asset_size: asset.size,
        asset_sha256: Some(asset_sha256),
    })
}

async fn resolve_stable_tag_via_web(
    client: &reqwest::Client,
    web_deadline: Instant,
) -> Result<String> {
    if is_allowed_mihomo_github_url(MIHOMO_RELEASES_LATEST_URL) {
        if let Some(step_timeout) = remaining_step_timeout(web_deadline, MIHOMO_HEAD_STEP_CAP) {
            let head_req = client
                .head(MIHOMO_RELEASES_LATEST_URL)
                .header(reqwest::header::USER_AGENT, "Antlane-Mihomo-Updater/1.0")
                .timeout(step_timeout);
            match tokio::time::timeout(step_timeout, head_req.send()).await {
                Ok(Ok(resp)) if resp.status().is_success() => {
                    if let Some(tag) = extract_release_tag_from_url(
                        resp.url().as_str(),
                        MIHOMO_GITHUB_OWNER,
                        MIHOMO_GITHUB_REPO,
                    ) {
                        if is_safe_release_tag_token(&tag) {
                            return Ok(tag);
                        }
                    }
                }
                Ok(Ok(resp)) => {
                    warn!(
                        "Mihomo releases/latest HEAD returned HTTP {}; trying version.txt",
                        resp.status().as_u16()
                    );
                }
                Ok(Err(e)) => {
                    warn!(
                        "Mihomo releases/latest HEAD failed ({}); trying version.txt",
                        e.without_url()
                    );
                }
                Err(_) => {
                    warn!("Mihomo releases/latest HEAD timed out; trying version.txt");
                }
            }
        }
    }

    let step_timeout = remaining_step_timeout(web_deadline, MIHOMO_VERSION_TXT_STEP_CAP)
        .ok_or_else(|| anyhow!("查询 Mihomo 网页通道时间预算已耗尽"))?;
    let ver_req = client
        .get(MIHOMO_LATEST_VERSION_TXT_URL)
        .header(reqwest::header::USER_AGENT, "Antlane-Mihomo-Updater/1.0")
        .timeout(step_timeout);
    let bytes = tokio::time::timeout(step_timeout, async move {
        let ver_resp = ver_req.send().await.map_err(|e| {
            format_reqwest_error_sanitized(
                "查询 Mihomo version.txt 失败",
                MIHOMO_LATEST_VERSION_TXT_URL,
                e,
            )
        })?;
        if !ver_resp.status().is_success() {
            bail!(
                "查询 Mihomo version.txt 返回 HTTP {}",
                ver_resp.status().as_u16()
            );
        }
        read_response_bytes_bounded(ver_resp, MAX_VERSION_TXT_BYTES).await
    })
    .await
    .map_err(|_| anyhow!("查询 Mihomo version.txt 超时"))??;
    let raw = String::from_utf8_lossy(&bytes).trim().to_string();
    let tag = parse_mihomo_version_token(&raw).unwrap_or(raw);
    if !is_safe_release_tag_token(&tag) {
        bail!("Mihomo version.txt 返回非法版本号格式");
    }
    Ok(tag)
}

async fn fetch_atom_notes_for_tag(
    client: &reqwest::Client,
    tag: &str,
    web_deadline: Instant,
) -> Option<(Option<String>, String)> {
    if !is_allowed_mihomo_github_url(MIHOMO_RELEASES_ATOM_URL) {
        return None;
    }
    let step_timeout = remaining_step_timeout(web_deadline, MIHOMO_ATOM_NOTES_STEP_CAP)?;
    if step_timeout < MIHOMO_ATOM_NOTES_MIN_REMAINING {
        return None;
    }
    let req = client
        .get(MIHOMO_RELEASES_ATOM_URL)
        .header(reqwest::header::USER_AGENT, "Antlane-Mihomo-Updater/1.0")
        .header(
            reqwest::header::ACCEPT,
            "application/atom+xml, application/xml, text/xml",
        )
        .timeout(step_timeout);
    let bytes = tokio::time::timeout(step_timeout, async move {
        let resp = req.send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        read_response_bytes_bounded(resp, MAX_MIHOMO_METADATA_BYTES)
            .await
            .ok()
    })
    .await
    .ok()??;
    let xml = String::from_utf8_lossy(&bytes);
    let entry = parse_github_releases_atom(&xml, MIHOMO_GITHUB_OWNER, MIHOMO_GITHUB_REPO)
        .into_iter()
        .find(|e| e.tag_name.eq_ignore_ascii_case(tag))?;
    Some((entry.published_at, entry.body_markdown))
}

async fn check_mihomo_release_via_web(
    channel: MihomoCoreChannel,
    proxy_url: Option<&str>,
    web_deadline: Instant,
) -> Result<FetchedMihomoRelease> {
    let client_timeout = remaining_step_timeout(web_deadline, MIHOMO_WEB_PHASE_BUDGET)
        .ok_or_else(|| anyhow!("查询 Mihomo 网页通道时间预算已耗尽"))?;
    let client = build_github_http_client_with_connect_timeout(
        proxy_url,
        MIHOMO_META_CONNECT_TIMEOUT,
        client_timeout,
    )?;
    let tag = match channel {
        MihomoCoreChannel::Stable => resolve_stable_tag_via_web(&client, web_deadline).await?,
        MihomoCoreChannel::Alpha => "Prerelease-Alpha".to_string(),
    };

    let expanded_url = format!(
        "https://github.com/{MIHOMO_GITHUB_OWNER}/{MIHOMO_GITHUB_REPO}/releases/expanded_assets/{tag}"
    );
    if !is_allowed_mihomo_github_url(&expanded_url) {
        bail!("非法的 GitHub expanded_assets 地址");
    }

    let step_timeout = remaining_step_timeout(web_deadline, MIHOMO_EXPANDED_ASSETS_STEP_CAP)
        .ok_or_else(|| anyhow!("查询 Mihomo 资产页面时间预算已耗尽"))?;
    let expanded_req = client
        .get(&expanded_url)
        .header(reqwest::header::USER_AGENT, "Antlane-Mihomo-Updater/1.0")
        .header(reqwest::header::ACCEPT, "text/html")
        .timeout(step_timeout);
    let html_bytes = tokio::time::timeout(step_timeout, async move {
        let resp = expanded_req.send().await.map_err(|e| {
            format_reqwest_error_sanitized("查询 Mihomo 资产页面失败", &expanded_url, e)
        })?;
        if !resp.status().is_success() {
            bail!("查询 Mihomo 资产页面返回 HTTP {}", resp.status().as_u16());
        }
        read_response_bytes_bounded(resp, MAX_MIHOMO_METADATA_BYTES).await
    })
    .await
    .map_err(|_| anyhow!("查询 Mihomo 资产页面超时"))??;
    let html = String::from_utf8_lossy(&html_bytes);
    let parsed = parse_github_expanded_assets_html(&html, MIHOMO_GITHUB_OWNER, MIHOMO_GITHUB_REPO);
    if parsed.is_empty() {
        bail!("未从 Mihomo {tag} 资产页面解析到任何文件");
    }

    let mut updated_at_by_name: HashMap<String, Option<String>> = HashMap::new();
    let assets: Vec<GitHubAsset> = parsed
        .into_iter()
        .map(|a| {
            updated_at_by_name.insert(a.name.to_ascii_lowercase(), a.updated_at);
            GitHubAsset {
                name: a.name,
                size: a.size,
                browser_download_url: a.download_url,
                digest: a.digest,
            }
        })
        .collect();

    let picked = select_windows_x64_asset(&assets).ok_or_else(|| {
        anyhow!("未在 {tag} 的 GitHub 页面中找到可用的 windows-amd64-compatible 发布包")
    })?;
    let asset_updated_at = updated_at_by_name
        .get(&picked.name.to_ascii_lowercase())
        .cloned()
        .flatten();

    let checksum_fallback = if parse_asset_sha256(picked).is_none() {
        fetch_checksum_sha256_from_assets(&client, &assets, &picked.name, web_deadline).await
    } else {
        None
    };

    let alpha_version_fallback = if channel == MihomoCoreChannel::Alpha
        && extract_alpha_version_from_asset(&picked.name).is_none()
    {
        if let Some(ver_timeout) =
            remaining_step_timeout(web_deadline, MIHOMO_VERSION_TXT_STEP_CAP)
        {
            let ver_req = client
                .get(MIHOMO_ALPHA_VERSION_TXT_URL)
                .header(reqwest::header::USER_AGENT, "Antlane-Mihomo-Updater/1.0")
                .timeout(ver_timeout);
            tokio::time::timeout(ver_timeout, async move {
                let r = ver_req.send().await.ok()?;
                if !r.status().is_success() {
                    return None;
                }
                read_response_bytes_bounded(r, MAX_VERSION_TXT_BYTES)
                    .await
                    .ok()
                    .map(|b| String::from_utf8_lossy(&b).trim().to_string())
            })
            .await
            .ok()
            .flatten()
        } else {
            None
        }
    } else {
        None
    };

    let atom_notes = fetch_atom_notes_for_tag(&client, &tag, web_deadline).await;

    build_mihomo_release_from_expanded_assets(
        channel,
        &tag,
        &assets,
        asset_updated_at,
        atom_notes,
        alpha_version_fallback.as_deref(),
        checksum_fallback,
    )
}

async fn check_mihomo_release_via_api(
    channel: MihomoCoreChannel,
    proxy_url: Option<&str>,
    total_deadline: Instant,
) -> Result<FetchedMihomoRelease> {
    let api_timeout = remaining_step_timeout(total_deadline, MIHOMO_API_STEP_CAP)
        .ok_or_else(|| anyhow!("查询 Mihomo 版本时间预算已耗尽"))?;
    let client = build_github_http_client_with_connect_timeout(
        proxy_url,
        MIHOMO_META_CONNECT_TIMEOUT,
        api_timeout,
    )?;
    let using_proxy = proxy_url.is_some_and(|s| !s.trim().is_empty());
    let api_url = match channel {
        MihomoCoreChannel::Stable => MIHOMO_RELEASES_API_URL,
        MihomoCoreChannel::Alpha => MIHOMO_ALPHA_RELEASE_API_URL,
    };
    if !is_allowed_mihomo_github_url(api_url) {
        bail!("非法的 GitHub API 地址");
    }

    let cached = load_cached_mihomo_api_release(api_url);

    let mut req = client
        .get(api_url)
        .header(reqwest::header::USER_AGENT, "Antlane-Mihomo-Updater/1.0")
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .timeout(api_timeout);
    if let Some(ref entry) = cached {
        req = req.header(reqwest::header::IF_NONE_MATCH, entry.etag.as_str());
    }

    enum ApiFetchOutcome {
        NotModified,
        Success {
            etag: Option<String>,
            bytes: Vec<u8>,
        },
        RateLimited {
            code: u16,
            reset_minutes: Option<u64>,
        },
        HttpStatus(u16),
    }

    let outcome = tokio::time::timeout(api_timeout, async move {
        let resp = req
            .send()
            .await
            .map_err(|e| format_reqwest_error_sanitized("查询 Mihomo 版本失败", api_url, e))?;

        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok::<_, anyhow::Error>(ApiFetchOutcome::NotModified);
        }

        if !resp.status().is_success() {
            let status = resp.status();
            let code = status.as_u16();
            let remaining = resp
                .headers()
                .get("x-ratelimit-remaining")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let reset_header = resp
                .headers()
                .get("x-ratelimit-reset")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body_snippet = if code == 403 || code == 429 {
                read_response_bytes_bounded(resp, 4096)
                    .await
                    .ok()
                    .map(|b| String::from_utf8_lossy(&b).to_string())
            } else {
                None
            };
            if is_github_rate_limit_status(code, remaining.as_deref(), body_snippet.as_deref()) {
                let reset_minutes =
                    parse_ratelimit_reset_minutes(reset_header.as_deref(), now_unix_secs());
                return Ok(ApiFetchOutcome::RateLimited {
                    code,
                    reset_minutes,
                });
            }
            return Ok(ApiFetchOutcome::HttpStatus(code));
        }

        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let bytes = read_response_bytes_bounded(resp, MAX_MIHOMO_METADATA_BYTES).await?;
        Ok(ApiFetchOutcome::Success { etag, bytes })
    })
    .await
    .map_err(|_| anyhow!("查询 Mihomo GitHub API 超时"))??;

    let (new_etag, raw_bytes) = match outcome {
        ApiFetchOutcome::NotModified => {
            if let Some(entry) = cached {
                return Ok(entry.release);
            }
            bail!("GitHub API 返回 HTTP 304，但本地无完整缓存记录");
        }
        ApiFetchOutcome::RateLimited {
            code,
            reset_minutes,
        } => {
            bail!(
                "{}",
                format_mihomo_rate_limit_error(code, reset_minutes, using_proxy)
            );
        }
        ApiFetchOutcome::HttpStatus(code) => {
            bail!("查询 Mihomo 版本返回异常状态 HTTP {code}");
        }
        ApiFetchOutcome::Success { etag, bytes } => (etag, bytes),
    };

    let selected: (GitHubRelease, GitHubAsset) = match channel {
        MihomoCoreChannel::Stable => {
            let releases: Vec<GitHubRelease> = serde_json::from_slice(&raw_bytes)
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
            let rel: GitHubRelease = serde_json::from_slice(&raw_bytes)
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
    let mut asset_sha256 = parse_asset_sha256(&asset);
    if asset_sha256.is_none() {
        asset_sha256 =
            fetch_checksum_sha256_from_assets(&client, &rel.assets, &asset.name, total_deadline)
                .await;
    }
    let html_url = if is_allowed_mihomo_github_url(&rel.html_url) {
        rel.html_url
    } else {
        "https://github.com/MetaCubeX/mihomo/releases".to_string()
    };

    let fetched = FetchedMihomoRelease {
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
    };

    if let Some(etag) = new_etag {
        store_cached_mihomo_api_release(api_url, etag, fetched.clone());
    }

    Ok(fetched)
}

pub async fn check_mihomo_release(
    channel: MihomoCoreChannel,
    proxy_url: Option<&str>,
) -> Result<FetchedMihomoRelease> {
    let start = Instant::now();
    let total_deadline = start + MIHOMO_CHECK_TOTAL_BUDGET;
    let web_deadline = start + MIHOMO_WEB_PHASE_BUDGET;
    match check_mihomo_release_via_web(channel, proxy_url, web_deadline).await {
        Ok(release) => Ok(release),
        Err(web_err) => {
            warn!(
                "Mihomo release web check failed ({channel:?}): {web_err}; falling back to GitHub API"
            );
            check_mihomo_release_via_api(channel, proxy_url, total_deadline).await
        }
    }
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

pub fn validate_release_matches_target(
    release: &FetchedMihomoRelease,
    expected: &MihomoCoreUpdateTarget,
) -> Result<()> {
    let exp_tag = expected.tag.trim();
    if !exp_tag.is_empty() && release.latest_tag != exp_tag {
        bail!(
            "远端发布标签已变化（期望 {exp_tag}，当前为 {}），请刷新版本后再试",
            release.latest_tag
        );
    }
    let exp_ver = normalize_mihomo_version_label(&expected.version);
    let got_ver = normalize_mihomo_version_label(&release.latest_version);
    if exp_ver.is_empty() || got_ver != exp_ver {
        bail!(
            "远端版本已变化（期望 {}，当前为 {}），请刷新版本后再试",
            expected.version,
            release.latest_version
        );
    }
    if release.asset_name != expected.asset_name {
        bail!(
            "远端安装包已变化（期望 {}，当前为 {}），请刷新版本后再试",
            expected.asset_name,
            release.asset_name
        );
    }
    let Some(got_sha) = release
        .asset_sha256
        .as_deref()
        .filter(|h| is_valid_sha256_hex(h))
    else {
        bail!("远端发布缺少可信的 SHA-256 摘要，已拒绝安装");
    };
    if !got_sha.eq_ignore_ascii_case(expected.sha256.trim()) {
        bail!("远端安装包 SHA-256 摘要已变化，请刷新版本后再试");
    }
    Ok(())
}

pub fn verified_version_matches_target(
    channel: MihomoCoreChannel,
    verified: &str,
    expected: &str,
) -> bool {
    let v_norm = normalize_mihomo_version_label(verified);
    let e_norm = normalize_mihomo_version_label(expected);
    if v_norm.is_empty() || e_norm.is_empty() {
        return false;
    }
    match channel {
        MihomoCoreChannel::Stable => {
            if let (Some(v_sv), Some(e_sv)) =
                (parse_mihomo_semver(&v_norm), parse_mihomo_semver(&e_norm))
            {
                v_sv == e_sv
            } else {
                v_norm == e_norm
            }
        }
        MihomoCoreChannel::Alpha => {
            if v_norm == e_norm {
                return true;
            }
            if let (Some(v_hex), Some(e_hex)) = (
                v_norm.strip_prefix("alpha-"),
                e_norm.strip_prefix("alpha-"),
            ) {
                let valid_hex = |s: &str| s.len() >= 7 && s.bytes().all(|b| b.is_ascii_hexdigit());
                if valid_hex(v_hex) && valid_hex(e_hex) {
                    return v_hex.starts_with(e_hex) || e_hex.starts_with(v_hex);
                }
            }
            false
        }
    }
}

pub async fn download_and_stage_mihomo_binary<F, V>(
    home_dir: &Path,
    release: &FetchedMihomoRelease,
    proxy_url: Option<&str>,
    mut on_download_progress: F,
    on_verifying: V,
) -> Result<StagedMihomoCore>
where
    F: FnMut(u64, Option<u64>),
    V: FnOnce(),
{
    if !is_allowed_mihomo_github_url(&release.asset_url) {
        bail!("下载链接不在允许的 GitHub 域名范围内");
    }
    let expected_zip_sha256 = release
        .asset_sha256
        .as_deref()
        .map(str::trim)
        .filter(|h| is_valid_sha256_hex(h))
        .ok_or_else(|| {
            anyhow!("远端发布未提供可信的 SHA-256 校验摘要，为确保安全已拒绝安装")
        })?;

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

    on_verifying();

    if !actual_zip_sha256.eq_ignore_ascii_case(expected_zip_sha256) {
        cleanup_tmps(&zip_tmp_path, &exe_tmp_path);
        bail!(
            "Mihomo 压缩包 SHA-256 校验失败（期望 {}，实际 {}）",
            expected_zip_sha256,
            actual_zip_sha256
        );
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

    let Some(verified_version) = parse_mihomo_version_token(&banner) else {
        let _ = fs::remove_file(&exe_tmp_path);
        bail!("无法从新内核 -v 输出中解析有效版本号，已拒绝安装");
    };
    if !verified_version_matches_target(release.channel, &verified_version, &release.latest_version) {
        let _ = fs::remove_file(&exe_tmp_path);
        bail!(
            "新内核实际版本 ({}) 与目标版本 ({}) 不一致，已拒绝安装",
            verified_version,
            release.latest_version
        );
    }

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
            "https://github.com/MetaCubeX/mihomo/releases"
        ));
        assert!(is_allowed_mihomo_github_url(
            "https://github.com/MetaCubeX/mihomo/releases.atom"
        ));
        assert!(is_allowed_mihomo_github_url(
            "https://github.com/MetaCubeX/mihomo/releases/latest"
        ));
        assert!(is_allowed_mihomo_github_url(
            "https://github.com/MetaCubeX/mihomo/releases/expanded_assets/v1.19.36"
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

        // Reject HTTP, credentials, non-443 ports, encoded slashes, traversal, and other repos/hosts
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
            "https://github.com/MetaCubeX/mihomo/releases/../issues"
        ));
        assert!(!is_allowed_mihomo_github_url(
            "https://github.com/other/repo/releases/download/v1/a.zip"
        ));
        assert!(!is_allowed_mihomo_github_url(
            "https://github.com/other/repo/releases.atom"
        ));
        assert!(!is_allowed_mihomo_github_url(
            "https://api.github.com/repos/other/repo/releases"
        ));
        assert!(!is_allowed_mihomo_github_url("https://evil.example.com/a.zip"));
    }

    #[test]
    fn build_mihomo_release_from_expanded_assets_covers_stable_alpha_and_fail_closed() {
        let stable_sha = "db4f54de11ebc2e8dcfeb1fe5bee722a4cdcafe66c5f79fc652a55ad98911609";
        let stable_assets = vec![make_github_asset(
            "mihomo-windows-amd64-compatible-v1.19.36.zip",
            "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-windows-amd64-compatible-v1.19.36.zip",
            24_858_510,
            Some(&format!("sha256:{stable_sha}")),
        )];
        let stable = build_mihomo_release_from_expanded_assets(
            MihomoCoreChannel::Stable,
            "v1.19.36",
            &stable_assets,
            Some("2026-12-24T13:45:29Z".to_string()),
            Some((
                Some("2026-12-24T13:46:01Z".to_string()),
                "### Fixes\n- Example".to_string(),
            )),
            None,
            None,
        )
        .unwrap();
        assert_eq!(stable.latest_version, "v1.19.36");
        assert_eq!(stable.asset_sha256.as_deref(), Some(stable_sha));
        assert_eq!(stable.published_at.as_deref(), Some("2026-12-24T13:46:01Z"));
        assert_eq!(stable.release_notes, "### Fixes\n- Example");

        let alpha_sha = "b9913c4d78b53dd419962dc120ba9d4ee2c0bf60d746ea2a575369e25cc4e0e3";
        let alpha_assets = vec![make_github_asset(
            "mihomo-windows-amd64-compatible-alpha-a7491bf.zip",
            "https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/mihomo-windows-amd64-compatible-alpha-a7491bf.zip",
            24_967_452,
            Some(&format!("sha256:{alpha_sha}")),
        )];
        let alpha = build_mihomo_release_from_expanded_assets(
            MihomoCoreChannel::Alpha,
            "Prerelease-Alpha",
            &alpha_assets,
            Some("2026-12-25T08:00:00Z".to_string()),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(alpha.latest_version, "alpha-a7491bf");
        assert_eq!(alpha.latest_tag, "Prerelease-Alpha");
        assert_eq!(alpha.asset_sha256.as_deref(), Some(alpha_sha));
        assert_eq!(alpha.published_at.as_deref(), Some("2026-12-25T08:00:00Z"));

        // Fail closed if neither inline digest nor checksum fallback provides a SHA-256.
        let no_digest_assets = vec![make_github_asset(
            "mihomo-windows-amd64-compatible-v1.19.36.zip",
            "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-windows-amd64-compatible-v1.19.36.zip",
            24_858_510,
            None,
        )];
        assert!(build_mihomo_release_from_expanded_assets(
            MihomoCoreChannel::Stable,
            "v1.19.36",
            &no_digest_assets,
            None,
            None,
            None,
            None,
        )
        .is_err());

        // Checksum fallback satisfies requirement when inline digest is absent.
        let with_fallback = build_mihomo_release_from_expanded_assets(
            MihomoCoreChannel::Stable,
            "v1.19.36",
            &no_digest_assets,
            None,
            None,
            None,
            Some(stable_sha.to_string()),
        )
        .unwrap();
        assert_eq!(with_fallback.asset_sha256.as_deref(), Some(stable_sha));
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
        // Long/short commit hex hashes for the same Alpha build must not report spurious update
        assert!(!compute_has_update(
            MihomoCoreChannel::Alpha,
            Some("alpha-123456789abc"),
            "alpha-12345678"
        ));
        assert!(!compute_has_update(
            MihomoCoreChannel::Alpha,
            Some("alpha-12345678"),
            "alpha-123456789abc"
        ));
        assert!(compute_has_update(
            MihomoCoreChannel::Alpha,
            Some("alpha-123456"),
            "alpha-12345678"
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

    fn make_github_asset(name: &str, url: &str, size: u64, digest: Option<&str>) -> GitHubAsset {
        GitHubAsset {
            name: name.to_string(),
            size,
            browser_download_url: url.to_string(),
            digest: digest.map(|s| s.to_string()),
        }
    }

    #[test]
    fn select_windows_x64_asset_ignores_arch_tokens_inside_alpha_hash() {
        let assets = vec![
            make_github_asset(
                "mihomo-windows-386-alpha-11111111.zip",
                "https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/mihomo-windows-386-alpha-11111111.zip",
                1024,
                None,
            ),
            make_github_asset(
                "mihomo-windows-arm64-alpha-11111111.zip",
                "https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/mihomo-windows-arm64-alpha-11111111.zip",
                1024,
                None,
            ),
            make_github_asset(
                "mihomo-windows-amd64-v2-alpha-22222222.zip",
                "https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/mihomo-windows-amd64-v2-alpha-22222222.zip",
                1024,
                None,
            ),
            make_github_asset(
                "mihomo-windows-amd64-v3-alpha-33333333.zip",
                "https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/mihomo-windows-amd64-v3-alpha-33333333.zip",
                1024,
                None,
            ),
            make_github_asset(
                "mihomo-windows-amd64-compatible-alpha-ab386v3.zip",
                "https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/mihomo-windows-amd64-compatible-alpha-ab386v3.zip",
                1024,
                None,
            ),
        ];
        let picked = select_windows_x64_asset(&assets).unwrap();
        assert_eq!(picked.name, "mihomo-windows-amd64-compatible-alpha-ab386v3.zip");

        let arm64_hash_assets = vec![
            make_github_asset(
                "mihomo-windows-arm64-v1.19.35.zip",
                "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-arm64-v1.19.35.zip",
                1024,
                None,
            ),
            make_github_asset(
                "mihomo-windows-amd64-compatible-alpha-arm64ef.zip",
                "https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/mihomo-windows-amd64-compatible-alpha-arm64ef.zip",
                1024,
                None,
            ),
        ];
        let picked_arm64_hash = select_windows_x64_asset(&arm64_hash_assets).unwrap();
        assert_eq!(
            picked_arm64_hash.name,
            "mihomo-windows-amd64-compatible-alpha-arm64ef.zip"
        );

        let unsupported_only = vec![
            make_github_asset(
                "mihomo-windows-386-v1.19.35.zip",
                "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-386-v1.19.35.zip",
                1024,
                None,
            ),
            make_github_asset(
                "mihomo-windows-amd64-v3-v1.19.35.zip",
                "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-v3-v1.19.35.zip",
                1024,
                None,
            ),
        ];
        assert!(select_windows_x64_asset(&unsupported_only).is_none());
    }

    #[test]
    fn checksum_asset_discovery_and_parsing_enforces_strict_matching() {
        let target = "mihomo-windows-amd64-compatible-v1.19.35.zip";
        let good_sha = "a".repeat(64);
        let other_sha = "b".repeat(64);

        let assets_with_specific = vec![
            make_github_asset(
                "sha256sums.txt",
                "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/sha256sums.txt",
                256,
                None,
            ),
            make_github_asset(
                "mihomo-windows-amd64-compatible-v1.19.35.zip.sha256",
                "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-compatible-v1.19.35.zip.sha256",
                128,
                None,
            ),
        ];
        let (specific, is_specific) = find_checksum_asset_for(&assets_with_specific, target).unwrap();
        assert!(is_specific);
        assert!(specific.name.ends_with(".sha256"));

        let assets_summary_only = vec![
            make_github_asset(
                "sha256sums.txt",
                "https://evil.example.com/sha256sums.txt",
                256,
                None,
            ),
            make_github_asset(
                "sha256sums.txt",
                "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/sha256sums.txt",
                (MAX_CHECKSUM_FILE_BYTES as u64) + 1,
                None,
            ),
            make_github_asset(
                "checksums.txt",
                "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/checksums.txt",
                512,
                None,
            ),
        ];
        let (summary, is_specific_sum) =
            find_checksum_asset_for(&assets_summary_only, target).unwrap();
        assert!(!is_specific_sum);
        assert_eq!(summary.name, "checksums.txt");

        let body = format!(
            "# comment\n{other_sha}  other.zip\n{good_sha} *./{target}\n"
        );
        assert_eq!(
            parse_sha256_from_checksum_text(&body, target, false).as_deref(),
            Some(good_sha.as_str())
        );
        assert_eq!(
            parse_sha256_from_checksum_text(&format!("{good_sha}  other.zip\n"), target, false),
            None
        );
        assert_eq!(
            parse_sha256_from_checksum_text(&good_sha, target, true).as_deref(),
            Some(good_sha.as_str())
        );
        assert_eq!(
            parse_sha256_from_checksum_text(&good_sha, target, false),
            None
        );
        assert_eq!(
            parse_sha256_from_checksum_text("not-a-hash", target, true),
            None
        );
    }

    #[test]
    fn release_target_pinning_and_verified_version_matching() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let release = FetchedMihomoRelease {
            channel: MihomoCoreChannel::Alpha,
            latest_version: "alpha-12345678".to_string(),
            latest_tag: "Prerelease-Alpha".to_string(),
            published_at: None,
            release_notes: String::new(),
            html_url: "https://github.com/MetaCubeX/mihomo/releases/tag/Prerelease-Alpha".to_string(),
            asset_name: "mihomo-windows-amd64-compatible-alpha-12345678.zip".to_string(),
            asset_url: "https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/mihomo-windows-amd64-compatible-alpha-12345678.zip".to_string(),
            asset_size: 1234,
            asset_sha256: Some(sha_a.clone()),
        };

        let matching_target = MihomoCoreUpdateTarget {
            tag: "Prerelease-Alpha".to_string(),
            version: "alpha-12345678".to_string(),
            asset_name: "mihomo-windows-amd64-compatible-alpha-12345678.zip".to_string(),
            sha256: sha_a.to_ascii_uppercase(),
        };
        assert!(validate_release_matches_target(&release, &matching_target).is_ok());

        // Same tag ("Prerelease-Alpha"), different Alpha build hash/asset/sha256 -> reject
        let mut moved_release = release.clone();
        moved_release.asset_sha256 = Some(sha_b);
        assert!(validate_release_matches_target(&moved_release, &matching_target).is_err());

        let mut moved_ver = release.clone();
        moved_ver.latest_version = "alpha-deadbeef".to_string();
        assert!(validate_release_matches_target(&moved_ver, &matching_target).is_err());

        let mut missing_sha = release.clone();
        missing_sha.asset_sha256 = None;
        assert!(validate_release_matches_target(&missing_sha, &matching_target).is_err());

        assert!(verified_version_matches_target(
            MihomoCoreChannel::Stable,
            "v1.19.35",
            "1.19.35"
        ));
        assert!(!verified_version_matches_target(
            MihomoCoreChannel::Stable,
            "v1.19.36",
            "v1.19.35"
        ));
        assert!(verified_version_matches_target(
            MihomoCoreChannel::Alpha,
            "alpha-123456789abc",
            "alpha-12345678"
        ));
        assert!(!verified_version_matches_target(
            MihomoCoreChannel::Alpha,
            "alpha-123456",
            "alpha-12345678"
        ));
        assert!(!verified_version_matches_target(
            MihomoCoreChannel::Alpha,
            "alpha-deadbeef",
            "alpha-12345678"
        ));
    }

    #[test]
    fn managed_core_loaders_verify_sha256_against_disk_and_reject_tampering() {
        let dir = TestDir::new("antlane-mihomo-hash-verify");
        let home_dir = dir.path().join("mihomo");
        let core_dir = managed_core_dir(&home_dir);
        fs::create_dir_all(&core_dir).unwrap();

        let bin_path = managed_core_binary_path(&home_dir);
        fs::write(&bin_path, b"genuine-mihomo-binary-payload-01").unwrap();
        let actual_sha = sha256_file_hex(&bin_path).unwrap();

        let manifest = ManagedCoreManifest {
            schema_version: 1,
            version: "v1.19.35".to_string(),
            channel: MihomoCoreChannel::Stable,
            asset_name: "mihomo-windows-amd64-compatible-v1.19.35.zip".to_string(),
            sha256: actual_sha,
            updated_at_ms: 1000,
        };
        save_managed_core_manifest(&home_dir, &manifest).unwrap();
        invalidate_managed_core_verification_cache(&home_dir);

        assert!(load_valid_managed_core(&home_dir).is_some());
        assert!(load_verified_managed_core_strict(&home_dir).is_some());

        // Tamper binary bytes without changing manifest
        fs::write(&bin_path, b"tampered-mihomo-binary-payload-X").unwrap();
        invalidate_managed_core_verification_cache(&home_dir);
        assert!(load_valid_managed_core(&home_dir).is_none());
        assert!(load_verified_managed_core_strict(&home_dir).is_none());
    }

    #[tokio::test]
    async fn download_and_stage_fails_closed_when_digest_missing_or_invalid() {
        let dir = TestDir::new("antlane-mihomo-missing-digest");
        let mut release = FetchedMihomoRelease {
            channel: MihomoCoreChannel::Stable,
            latest_version: "v1.19.35".to_string(),
            latest_tag: "v1.19.35".to_string(),
            published_at: None,
            release_notes: String::new(),
            html_url: "https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35".to_string(),
            asset_name: "mihomo-windows-amd64-compatible-v1.19.35.zip".to_string(),
            asset_url: "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-compatible-v1.19.35.zip".to_string(),
            asset_size: 1024,
            asset_sha256: None,
        };

        let res_none = download_and_stage_mihomo_binary(
            dir.path(),
            &release,
            None,
            |_, _| {},
            || {},
        )
        .await;
        assert!(res_none.is_err());

        release.asset_sha256 = Some("not-a-valid-sha256".to_string());
        let res_bad = download_and_stage_mihomo_binary(
            dir.path(),
            &release,
            None,
            |_, _| {},
            || {},
        )
        .await;
        assert!(res_bad.is_err());
    }

    #[test]
    fn verify_managed_core_integrity_does_not_cache_transient_io_errors() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = TestDir::new("antlane-mihomo-transient-lock");
        let home_dir = dir.path().join("mihomo");
        let core_dir = managed_core_dir(&home_dir);
        fs::create_dir_all(&core_dir).unwrap();

        let bin_path = managed_core_binary_path(&home_dir);
        fs::write(&bin_path, b"genuine-managed-core-for-lock-test").unwrap();
        let actual_sha = sha256_file_hex(&bin_path).unwrap();
        let manifest = ManagedCoreManifest {
            schema_version: 1,
            version: "v1.19.35".to_string(),
            channel: MihomoCoreChannel::Stable,
            asset_name: "mihomo-windows-amd64-compatible-v1.19.35.zip".to_string(),
            sha256: actual_sha,
            updated_at_ms: 1000,
        };
        save_managed_core_manifest(&home_dir, &manifest).unwrap();
        invalidate_managed_core_verification_cache(&home_dir);

        // Lock binary exclusively so sha256_file_hex hits transient sharing violation
        let exclusive_lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&bin_path)
            .unwrap();
        assert!(load_valid_managed_core(&home_dir).is_none());

        // Release lock: cached lookup MUST recover immediately without sticking at `false`
        drop(exclusive_lock);
        assert!(load_valid_managed_core(&home_dir).is_some());
        assert!(load_verified_managed_core_strict(&home_dir).is_some());
    }

    #[test]
    fn remaining_step_timeout_enforces_cap_and_expiration() {
        let now = Instant::now();
        assert!(remaining_step_timeout(now - Duration::from_secs(1), Duration::from_secs(5)).is_none());

        let capped = remaining_step_timeout(now + Duration::from_secs(20), Duration::from_secs(5)).unwrap();
        assert_eq!(capped, Duration::from_secs(5));

        let tight = remaining_step_timeout(now + Duration::from_millis(800), Duration::from_secs(5)).unwrap();
        assert!(tight <= Duration::from_millis(800) && tight > Duration::from_millis(400));
    }

    #[test]
    fn mihomo_api_etag_cache_rejects_incomplete_release_without_sha256() {
        let key = format!("https://api.github.com/repos/MetaCubeX/mihomo/releases?test={}", Uuid::new_v4());
        let valid_sha = "a".repeat(64);
        let complete = FetchedMihomoRelease {
            channel: MihomoCoreChannel::Stable,
            latest_version: "v1.19.36".to_string(),
            latest_tag: "v1.19.36".to_string(),
            published_at: None,
            release_notes: String::new(),
            html_url: "https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36".to_string(),
            asset_name: "mihomo-windows-amd64-compatible-v1.19.36.zip".to_string(),
            asset_url: "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-windows-amd64-compatible-v1.19.36.zip".to_string(),
            asset_size: 1024,
            asset_sha256: Some(valid_sha.clone()),
        };

        // Complete release caches and loads cleanly.
        store_cached_mihomo_api_release(&key, "\"etag-1\"".to_string(), complete.clone());
        let loaded = load_cached_mihomo_api_release(&key).unwrap();
        assert_eq!(loaded.etag, "\"etag-1\"");
        assert_eq!(loaded.release.asset_sha256.as_deref(), Some(valid_sha.as_str()));

        // Storing an incomplete release (missing SHA-256) clears stale entry and is not cached.
        let mut incomplete = complete.clone();
        incomplete.asset_sha256 = None;
        store_cached_mihomo_api_release(&key, "\"etag-2\"".to_string(), incomplete);
        assert!(load_cached_mihomo_api_release(&key).is_none());

        // Invalid hex digest is also rejected.
        let mut bad_hex = complete;
        bad_hex.asset_sha256 = Some("not-a-sha256".to_string());
        store_cached_mihomo_api_release(&key, "\"etag-3\"".to_string(), bad_hex);
        assert!(load_cached_mihomo_api_release(&key).is_none());

        // Clean up key from process-global cache.
        if let Ok(mut guard) = mihomo_api_etag_cache().lock() {
            guard.remove(&key);
        }
    }
}
