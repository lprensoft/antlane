use crate::ipc_client;
use antlane_common::{
    extract_release_tag_from_url, is_github_rate_limit_status, parse_github_expanded_assets_html,
    parse_github_releases_atom, parse_ratelimit_reset_minutes, IpcRequest, IpcResponse,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

const GITHUB_OWNER: &str = "lprensoft";
const GITHUB_REPO: &str = "antlane";
const LATEST_MANIFEST_URL: &str =
    "https://github.com/lprensoft/antlane/releases/latest/download/releases-manifest.json";
const RELEASES_ATOM_URL: &str = "https://github.com/lprensoft/antlane/releases.atom";
const RELEASES_LATEST_PAGE_URL: &str = "https://github.com/lprensoft/antlane/releases/latest";
const RELEASES_API_URL: &str =
    "https://api.github.com/repos/lprensoft/antlane/releases?per_page=100";
const MAX_CHECKSUMS_BYTES: usize = 1024 * 1024;
const MAX_METADATA_BYTES: usize = 4 * 1024 * 1024;
const MAX_ETAG_CACHE_ENTRIES: usize = 8;
const MAX_WEB_ASSET_PROBES: usize = 3;
const MAX_ZIP_BYTES: u64 = 256 * 1024 * 1024;
const MAX_UNCOMPRESSED_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_UNCOMPRESSED_TOTAL_BYTES: u64 = 384 * 1024 * 1024;
const LAST_ERROR_FILENAME: &str = "last-update-error.txt";
const AUTO_CHECK_CACHE_TTL: Duration = Duration::from_secs(6 * 3600);

const ALLOWED_STAGE_FILES: &[&str] = &[
    "antlane.exe",
    "antlane.com",
    "antlane-service.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "mihomo.exe",
    "geoip.metadb",
    "geoip.dat",
    "geosite.dat",
    "country.mmdb",
    "LICENSE",
    "README.md",
    "README.zh-TW.md",
    "README.en.md",
    "README.ru.md",
];

const MANDATORY_HASH_BINARIES: &[&str] = &[
    "antlane.exe",
    "antlane.com",
    "antlane-service.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "mihomo.exe",
    "geoip.metadb",
    "geoip.dat",
    "geosite.dat",
    "country.mmdb",
];

const REQUIRED_MIHOMO_REPAIR_FILES: &[&str] = &["mihomo.exe", "geoip.metadb"];
const REQUIRED_CLI_REPAIR_FILES: &[&str] = &["antlane.com"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepairRequirement {
    None,
    BundledMihomo,
    CliLauncher,
}

#[derive(Debug, Clone, Serialize)]
pub struct CliEntrypointStatus {
    pub cli_exists: bool,
    pub install_dir: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseNoteEntry {
    pub version: String,
    pub tag: String,
    pub name: String,
    pub published_at: Option<String>,
    pub prerelease: bool,
    pub html_url: String,
    pub notes_zh: Option<String>,
    pub notes_en: Option<String>,
    pub notes_raw: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub has_update: bool,
    pub latest_version: Option<String>,
    pub latest_tag: Option<String>,
    pub latest_html_url: Option<String>,
    pub asset_name: Option<String>,
    pub asset_size: Option<u64>,
    pub releases: Vec<ReleaseNoteEntry>,
    pub used_proxy_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateProgressEvent {
    pub phase: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: Option<f64>,
}

#[derive(Debug, Clone)]
struct CachedUpdateTarget {
    tag: String,
    asset_name: String,
    asset_url: String,
    checksums_url: String,
}

#[derive(Debug, Clone)]
struct CachedCheckResult {
    include_prerelease: bool,
    use_proxy: bool,
    checked_at: Instant,
    result: UpdateCheckResult,
}

#[derive(Debug, Clone)]
struct CachedHttpReleases {
    etag: String,
    releases: Vec<GitHubRelease>,
}

pub struct UpdaterState {
    in_progress: AtomicBool,
    latest_target: Mutex<Option<CachedUpdateTarget>>,
    cached_check: Mutex<Option<CachedCheckResult>>,
    etag_cache: Mutex<HashMap<String, CachedHttpReleases>>,
}

impl UpdaterState {
    pub fn new() -> Self {
        Self {
            in_progress: AtomicBool::new(false),
            latest_target: Mutex::new(None),
            cached_check: Mutex::new(None),
            etag_cache: Mutex::new(HashMap::new()),
        }
    }

    fn get_cached_etag(&self, url: &str) -> Option<(String, Vec<GitHubRelease>)> {
        let guard = self.etag_cache.lock().ok()?;
        let entry = guard.get(url)?;
        Some((entry.etag.clone(), entry.releases.clone()))
    }

    fn store_cached_etag(&self, url: &str, etag: String, releases: Vec<GitHubRelease>) {
        if let Ok(mut guard) = self.etag_cache.lock() {
            if guard.len() >= MAX_ETAG_CACHE_ENTRIES && !guard.contains_key(url) {
                guard.clear();
            }
            guard.insert(url.to_string(), CachedHttpReleases { etag, releases });
        }
    }
}

pub fn is_in_progress(app: &AppHandle) -> bool {
    app.state::<UpdaterState>()
        .in_progress
        .load(Ordering::SeqCst)
}

fn try_get_cached_check(
    state: &UpdaterState,
    include_prerelease: bool,
    use_proxy: bool,
    ttl: Duration,
) -> Option<UpdateCheckResult> {
    let guard = state.cached_check.lock().ok()?;
    let cached = guard.as_ref()?;
    if cached.include_prerelease == include_prerelease
        && cached.use_proxy == use_proxy
        && cached.checked_at.elapsed() < ttl
    {
        Some(cached.result.clone())
    } else {
        None
    }
}

struct InProgressGuard<'a>(&'a AtomicBool);

impl Drop for InProgressGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

struct WorkDirGuard {
    path: PathBuf,
    keep: bool,
}

impl WorkDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, keep: false }
    }

    fn disarm(&mut self) {
        self.keep = true;
    }
}

impl Drop for WorkDirGuard {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct ReleasesManifest {
    schema_version: u32,
    #[serde(default)]
    releases: Vec<GitHubRelease>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubAsset {
    name: String,
    #[serde(default)]
    size: u64,
    browser_download_url: String,
}

pub fn is_allowed_github_url(raw: &str) -> bool {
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

    let owner = GITHUB_OWNER.to_ascii_lowercase();
    let repo = GITHUB_REPO.to_ascii_lowercase();
    match lower_host.as_str() {
        "api.github.com" => {
            let prefix = format!("/repos/{owner}/{repo}/releases");
            path_lower == prefix || path_lower.starts_with(&format!("{prefix}/"))
        }
        "github.com" => {
            let releases_base = format!("/{owner}/{repo}/releases");
            path_lower == releases_base
                || path_lower == format!("{releases_base}.atom")
                || path_lower.starts_with(&format!("{releases_base}/"))
        }
        "objects.githubusercontent.com" | "release-assets.githubusercontent.com" => true,
        _ => false,
    }
}

fn validate_release_tag_inner(
    tag: &str,
    current_ver: &semver::Version,
    allow_same_version: bool,
) -> Result<semver::Version, String> {
    if tag.is_empty()
        || tag.contains("..")
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err("Invalid release tag format".to_string());
    }
    let ver = parse_release_semver(tag)
        .ok_or_else(|| format!("Release tag '{tag}' is not valid SemVer"))?;
    if allow_same_version {
        if ver != *current_ver {
            return Err(format!(
                "Core repair requires matching release tag v{current_ver}, got v{ver}"
            ));
        }
    } else if ver <= *current_ver {
        return Err(format!(
            "Refusing update to v{ver} (not newer than current v{current_ver})"
        ));
    }
    Ok(ver)
}

pub fn validate_release_tag(
    tag: &str,
    current_ver: &semver::Version,
) -> Result<semver::Version, String> {
    validate_release_tag_inner(tag, current_ver, false)
}

#[derive(Debug, Clone)]
struct UpdateProxySpec {
    proxy_url: String,
    auth: (String, String),
    proxy_name: String,
}

fn build_http_client(proxy: Option<&UpdateProxySpec>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent(format!("Antlane/{}", env!("CARGO_PKG_VERSION")))
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 6 {
                return attempt.error("Too many HTTP redirects");
            }
            if is_allowed_github_url(attempt.url().as_str()) {
                attempt.follow()
            } else {
                let blocked_url = attempt.url().to_string();
                attempt.error(format!("Blocked redirect to untrusted host: {blocked_url}"))
            }
        }));

    if let Some(spec) = proxy {
        let mut req_proxy = reqwest::Proxy::all(&spec.proxy_url)
            .map_err(|e| format!("Invalid proxy configuration ({}): {e}", spec.proxy_url))?;
        req_proxy = req_proxy.basic_auth(&spec.auth.0, &spec.auth.1);
        builder = builder.proxy(req_proxy);
    } else {
        // Explicit direct mode must never inherit stale system proxy settings or loop into Antlane listeners.
        builder = builder.no_proxy();
    }

    builder
        .build()
        .map_err(|e| format!("Failed building HTTP client: {e}"))
}

fn proxy_service_offline_error(locale: crate::tray::AppLocale) -> String {
    match locale {
        crate::tray::AppLocale::ZhCn => {
            "已开启使用代理更新，但后台服务未运行或暂时不可达。请先启动服务与代理，或关闭「使用代理更新」。"
                .to_string()
        }
        crate::tray::AppLocale::ZhTw => {
            "已開啟使用代理更新，但背景服務未運作或暫時無法連線。請先啟動服務與代理，或關閉「使用代理更新」。"
                .to_string()
        }
        crate::tray::AppLocale::En => {
            "Update via Proxy is enabled, but the Antlane background service is offline or unreachable. Start the service and proxy, or disable \"Update via Proxy\"."
                .to_string()
        }
        crate::tray::AppLocale::Ru => {
            "Включено обновление через прокси, но фоновая служба Antlane не запущена или недоступна. Запустите службу и прокси либо отключите «Обновлять через прокси»."
                .to_string()
        }
    }
}

fn no_available_proxy_error(locale: crate::tray::AppLocale) -> String {
    match locale {
        crate::tray::AppLocale::ZhCn => {
            "已开启使用代理更新，但当前无可用代理（内置代理内核未运行且未配置外部代理）。请先启动代理，或关闭「使用代理更新」。"
                .to_string()
        }
        crate::tray::AppLocale::ZhTw => {
            "已開啟使用代理更新，但目前沒有可用代理（內建代理核心未運作且未設定外部代理）。請先啟動代理，或關閉「使用代理更新」。"
                .to_string()
        }
        crate::tray::AppLocale::En => {
            "Update via Proxy is enabled, but no proxy is available (the built-in proxy core is not running and no external proxy is configured). Start a proxy or disable \"Update via Proxy\"."
                .to_string()
        }
        crate::tray::AppLocale::Ru => {
            "Включено обновление через прокси, но доступный прокси не найден (встроенное прокси-ядро не запущено и внешний прокси не настроен). Запустите прокси или отключите «Обновлять через прокси»."
                .to_string()
        }
    }
}

fn classify_update_proxy_ipc_error(raw: &str, locale: crate::tray::AppLocale) -> String {
    if raw.contains("Service offline")
        || raw.contains("pipe unavailable")
        || raw.contains("timed out")
    {
        proxy_service_offline_error(locale)
    } else {
        raw.to_string()
    }
}

fn current_app_locale(app: &AppHandle) -> crate::tray::AppLocale {
    app.try_state::<crate::tray::AppLifecycleState>()
        .map(|s| s.locale())
        .unwrap_or(crate::tray::AppLocale::En)
}

async fn resolve_update_proxy(
    app: &AppHandle,
    use_proxy: bool,
) -> Result<Option<UpdateProxySpec>, String> {
    if !use_proxy {
        return Ok(None);
    }
    let locale = current_app_locale(app);
    match ipc_client::request_with_timeout(
        IpcRequest::OpenUpdateGitHubProxyBridge,
        Duration::from_secs(3),
    )
    .await
    {
        Ok(IpcResponse::UpdateGitHubProxyBridge {
            port,
            token,
            proxy_name,
        }) => Ok(Some(UpdateProxySpec {
            proxy_url: format!("http://127.0.0.1:{port}"),
            auth: ("antlane".to_string(), token),
            proxy_name,
        })),
        Ok(IpcResponse::UpdateGitHubProxyUnavailable) => Err(no_available_proxy_error(locale)),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("Unexpected IPC response when opening update proxy bridge".to_string()),
        Err(e) => Err(classify_update_proxy_ipc_error(&e.to_string(), locale)),
    }
}

#[derive(Debug, Clone)]
struct GithubHttpError {
    is_rate_limit: bool,
    reset_minutes: Option<u64>,
    message: String,
}

impl GithubHttpError {
    fn other(message: impl Into<String>) -> Self {
        Self {
            is_rate_limit: false,
            reset_minutes: None,
            message: message.into(),
        }
    }

    fn format_for_user(&self, locale: crate::tray::AppLocale, use_proxy: bool) -> String {
        if self.is_rate_limit {
            format_rate_limit_error(locale, use_proxy, self.reset_minutes)
        } else {
            self.message.clone()
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_rate_limit_error(
    locale: crate::tray::AppLocale,
    use_proxy: bool,
    reset_minutes: Option<u64>,
) -> String {
    match locale {
        crate::tray::AppLocale::ZhCn => {
            let wait = reset_minutes
                .map(|m| format!("约 {m} 分钟后重置"))
                .unwrap_or_else(|| "请稍后再试".to_string());
            if use_proxy {
                format!(
                    "GitHub API 请求频率受限（HTTP 403/429，{wait}）。当前出口代理节点可能被多人共用，请尝试切换其他代理节点，或关闭「使用代理更新」直连重试。"
                )
            } else {
                format!(
                    "GitHub API 请求频率受限（HTTP 403/429，{wait}）。请稍后再试，或开启「使用代理更新」切换出口 IP 重试。"
                )
            }
        }
        crate::tray::AppLocale::ZhTw => {
            let wait = reset_minutes
                .map(|m| format!("約 {m} 分鐘後重置"))
                .unwrap_or_else(|| "請稍後再試".to_string());
            if use_proxy {
                format!(
                    "GitHub API 請求頻率受限（HTTP 403/429，{wait}）。目前出口代理節點可能被多人共用，請嘗試切換其他代理節點，或關閉「使用代理更新」直連重試。"
                )
            } else {
                format!(
                    "GitHub API 請求頻率受限（HTTP 403/429，{wait}）。請稍後再試，或開啟「使用代理更新」切換出口 IP 重試。"
                )
            }
        }
        crate::tray::AppLocale::En => {
            let wait = reset_minutes
                .map(|m| format!("resets in ~{m} min"))
                .unwrap_or_else(|| "please retry later".to_string());
            if use_proxy {
                format!(
                    "GitHub API rate limit exceeded (HTTP 403/429, {wait}). Your current proxy exit node may be shared; try switching proxy nodes or disabling \"Update via Proxy\" to retry directly."
                )
            } else {
                format!(
                    "GitHub API rate limit exceeded (HTTP 403/429, {wait}). Please retry later or enable \"Update via Proxy\" to use a different exit IP."
                )
            }
        }
        crate::tray::AppLocale::Ru => {
            let wait = reset_minutes
                .map(|m| format!("сброс примерно через {m} мин"))
                .unwrap_or_else(|| "повторите попытку позже".to_string());
            if use_proxy {
                format!(
                    "Превышен лимит запросов GitHub API (HTTP 403/429, {wait}). Текущий узел прокси может использоваться совместно; попробуйте сменить узел или отключить «Обновлять через прокси»."
                )
            } else {
                format!(
                    "Превышен лимит запросов GitHub API (HTTP 403/429, {wait}). Повторите позже или включите «Обновлять через прокси», чтобы использовать другой выходной IP."
                )
            }
        }
    }
}

async fn read_response_bytes_bounded(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "Response exceeded safety limit ({} bytes)",
                max_bytes
            ));
        }
    }
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| format!("Failed reading response body: {e}"))?;
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "Response exceeded safety limit ({} bytes)",
                max_bytes
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn classify_http_error(resp: reqwest::Response) -> GithubHttpError {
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

    let snippet = if code == 403 || code == 429 {
        read_response_bytes_bounded(resp, 4096)
            .await
            .ok()
            .map(|b| String::from_utf8_lossy(&b).to_string())
    } else {
        None
    };

    if is_github_rate_limit_status(code, remaining.as_deref(), snippet.as_deref()) {
        let reset_minutes =
            parse_ratelimit_reset_minutes(reset_header.as_deref(), now_unix_secs());
        let msg = format_rate_limit_error(crate::tray::AppLocale::En, false, reset_minutes);
        return GithubHttpError {
            is_rate_limit: true,
            reset_minutes,
            message: msg,
        };
    }

    GithubHttpError::other(format!("GitHub returned HTTP {status}"))
}

fn format_http_error(resp: &reqwest::Response) -> String {
    let status = resp.status();
    let code = status.as_u16();
    let remaining = resp
        .headers()
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok());
    if is_github_rate_limit_status(code, remaining, None) {
        let reset_minutes = parse_ratelimit_reset_minutes(
            resp.headers()
                .get("x-ratelimit-reset")
                .and_then(|v| v.to_str().ok()),
            now_unix_secs(),
        );
        return format_rate_limit_error(crate::tray::AppLocale::En, false, reset_minutes);
    }
    format!("GitHub returned HTTP {status}")
}

fn parse_releases_manifest_json(bytes: &[u8]) -> Result<Vec<GitHubRelease>, String> {
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let manifest: ReleasesManifest = serde_json::from_slice(stripped)
        .map_err(|e| format!("Failed parsing releases manifest JSON: {e}"))?;
    if manifest.schema_version != 1 {
        return Err(format!(
            "Unsupported releases manifest schema_version: {}",
            manifest.schema_version
        ));
    }
    Ok(manifest.releases)
}

async fn get_github_with_etag(
    url: &str,
    accept: &str,
    proxy: Option<&UpdateProxySpec>,
    request_timeout: Option<Duration>,
    if_none_match: Option<&str>,
) -> Result<(Option<String>, Option<reqwest::Response>), GithubHttpError> {
    if !is_allowed_github_url(url) {
        return Err(GithubHttpError::other(format!(
            "Blocked non-GitHub URL: {url}"
        )));
    }

    let client = build_http_client(proxy).map_err(GithubHttpError::other)?;
    let mut req = client.get(url).header("Accept", accept);
    if let Some(etag) = if_none_match.filter(|e| !e.trim().is_empty()) {
        req = req.header("If-None-Match", etag.trim());
    }
    if let Some(t) = request_timeout {
        req = req.timeout(t);
    }

    match req.send().await {
        Ok(resp) if resp.status() == reqwest::StatusCode::NOT_MODIFIED => {
            Ok((if_none_match.map(str::to_string), None))
        }
        Ok(resp) if resp.status().is_success() => {
            let etag = resp
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            Ok((etag, Some(resp)))
        }
        Ok(resp) => Err(classify_http_error(resp).await),
        Err(e) => Err(GithubHttpError::other(format!(
            "Network request failed: {e}"
        ))),
    }
}

async fn fetch_manifest_releases(
    state: &UpdaterState,
    url: &str,
    proxy: Option<&UpdateProxySpec>,
) -> Result<Vec<GitHubRelease>, GithubHttpError> {
    let cached = state.get_cached_etag(url);
    let if_none_match = cached.as_ref().map(|(e, _)| e.as_str());
    let (new_etag, maybe_resp) = get_github_with_etag(
        url,
        "application/json",
        proxy,
        Some(Duration::from_secs(10)),
        if_none_match,
    )
    .await?;

    let Some(resp) = maybe_resp else {
        if let Some((_, releases)) = cached {
            return Ok(releases);
        }
        return Err(GithubHttpError::other(
            "Received HTTP 304 without cached manifest",
        ));
    };

    let bytes = read_response_bytes_bounded(resp, MAX_METADATA_BYTES)
        .await
        .map_err(GithubHttpError::other)?;
    let releases = parse_releases_manifest_json(&bytes).map_err(GithubHttpError::other)?;
    if let Some(etag) = new_etag {
        state.store_cached_etag(url, etag, releases.clone());
    }
    Ok(releases)
}

async fn fetch_api_releases(
    state: &UpdaterState,
    proxy: Option<&UpdateProxySpec>,
) -> Result<Vec<GitHubRelease>, GithubHttpError> {
    let cached = state.get_cached_etag(RELEASES_API_URL);
    let if_none_match = cached.as_ref().map(|(e, _)| e.as_str());
    let (new_etag, maybe_resp) = get_github_with_etag(
        RELEASES_API_URL,
        "application/vnd.github+json",
        proxy,
        Some(Duration::from_secs(20)),
        if_none_match,
    )
    .await?;

    let Some(resp) = maybe_resp else {
        if let Some((_, releases)) = cached {
            return Ok(releases);
        }
        return Err(GithubHttpError::other(
            "Received HTTP 304 without cached API releases",
        ));
    };

    let bytes = read_response_bytes_bounded(resp, MAX_METADATA_BYTES)
        .await
        .map_err(GithubHttpError::other)?;
    let releases: Vec<GitHubRelease> = serde_json::from_slice(&bytes)
        .map_err(|e| GithubHttpError::other(format!("Failed parsing GitHub releases response: {e}")))?;
    if let Some(etag) = new_etag {
        state.store_cached_etag(RELEASES_API_URL, etag, releases.clone());
    }
    Ok(releases)
}

async fn fetch_expanded_assets(
    tag: &str,
    proxy: Option<&UpdateProxySpec>,
) -> Result<Vec<GitHubAsset>, GithubHttpError> {
    let url = format!(
        "https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/expanded_assets/{tag}"
    );
    let (_, maybe_resp) = get_github_with_etag(
        &url,
        "text/html",
        proxy,
        Some(Duration::from_secs(10)),
        None,
    )
    .await?;
    let resp = maybe_resp
        .ok_or_else(|| GithubHttpError::other("Unexpected HTTP 304 for expanded assets"))?;
    let bytes = read_response_bytes_bounded(resp, MAX_METADATA_BYTES)
        .await
        .map_err(GithubHttpError::other)?;
    let html = String::from_utf8_lossy(&bytes);
    let parsed = parse_github_expanded_assets_html(&html, GITHUB_OWNER, GITHUB_REPO);
    Ok(parsed
        .into_iter()
        .map(|a| GitHubAsset {
            name: a.name,
            size: a.size,
            browser_download_url: a.download_url,
        })
        .collect())
}

async fn fetch_atom_releases(
    proxy: Option<&UpdateProxySpec>,
) -> Result<Vec<GitHubRelease>, GithubHttpError> {
    let (_, maybe_resp) = get_github_with_etag(
        RELEASES_ATOM_URL,
        "application/atom+xml, application/xml, text/xml",
        proxy,
        Some(Duration::from_secs(10)),
        None,
    )
    .await?;
    let resp =
        maybe_resp.ok_or_else(|| GithubHttpError::other("Unexpected HTTP 304 for Atom feed"))?;
    let bytes = read_response_bytes_bounded(resp, MAX_METADATA_BYTES)
        .await
        .map_err(GithubHttpError::other)?;
    let xml = String::from_utf8_lossy(&bytes);
    let entries = parse_github_releases_atom(&xml, GITHUB_OWNER, GITHUB_REPO);
    Ok(entries
        .into_iter()
        .map(|e| {
            let prerelease = parse_release_semver(&e.tag_name)
                .is_some_and(|v| !v.pre.is_empty());
            GitHubRelease {
                tag_name: e.tag_name,
                name: Some(e.title),
                body: Some(e.body_markdown),
                draft: false,
                prerelease,
                published_at: e.published_at,
                html_url: e.html_url,
                assets: Vec::new(),
            }
        })
        .collect())
}

fn has_installable_assets(release: &GitHubRelease) -> bool {
    pick_windows_zip_asset(&release.tag_name, &release.assets)
        .is_some_and(|a| is_allowed_github_url(&a.browser_download_url))
        && pick_checksums_asset(&release.assets)
            .is_some_and(|a| is_allowed_github_url(&a.browser_download_url))
}

#[derive(Debug)]
enum WebAssetResolution {
    NoNewerCandidates,
    InstallableFound,
    Failed(GithubHttpError),
}

async fn populate_web_assets_for_candidates_with<F, Fut>(
    current_ver: &semver::Version,
    releases: &mut [GitHubRelease],
    include_prerelease: bool,
    mut fetch_assets: F,
) -> WebAssetResolution
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<GitHubAsset>, GithubHttpError>>,
{
    let mut indices: Vec<(semver::Version, usize)> = releases
        .iter()
        .enumerate()
        .filter(|(_, r)| !r.draft)
        .filter_map(|(idx, r)| {
            let ver = validate_release_tag(&r.tag_name, current_ver).ok()?;
            let is_pre = r.prerelease || !ver.pre.is_empty();
            if !include_prerelease && is_pre {
                return None;
            }
            Some((ver, idx))
        })
        .collect();
    if indices.is_empty() {
        return WebAssetResolution::NoNewerCandidates;
    }
    indices.sort_by(|a, b| b.0.cmp(&a.0));

    let mut first_err: Option<GithubHttpError> = None;
    let mut rate_limit_err: Option<GithubHttpError> = None;
    let mut record = |err: GithubHttpError| {
        if err.is_rate_limit && rate_limit_err.is_none() {
            rate_limit_err = Some(err.clone());
        }
        if first_err.is_none() {
            first_err = Some(err);
        }
    };

    for (_, idx) in indices.into_iter().take(MAX_WEB_ASSET_PROBES) {
        let tag = releases[idx].tag_name.clone();
        match fetch_assets(tag.clone()).await {
            Ok(assets) => {
                releases[idx].assets = assets;
                if has_installable_assets(&releases[idx]) {
                    return WebAssetResolution::InstallableFound;
                }
                record(GithubHttpError::other(format!(
                    "GitHub expanded assets for {tag} did not contain installable Windows x64 zip and SHA256SUMS.txt"
                )));
            }
            Err(err) => {
                crate::app_log::warn(&format!(
                    "Failed fetching expanded assets for {tag}: {}",
                    err.message
                ));
                record(err);
            }
        }
    }

    WebAssetResolution::Failed(rate_limit_err.or(first_err).unwrap_or_else(|| {
        GithubHttpError::other("Failed resolving installable release assets from GitHub web page")
    }))
}

async fn fetch_latest_tag_via_redirect(
    proxy: Option<&UpdateProxySpec>,
) -> Result<String, GithubHttpError> {
    if !is_allowed_github_url(RELEASES_LATEST_PAGE_URL) {
        return Err(GithubHttpError::other("Blocked latest release URL"));
    }
    let client = build_http_client(proxy).map_err(GithubHttpError::other)?;
    let resp = client
        .head(RELEASES_LATEST_PAGE_URL)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| GithubHttpError::other(format!("Network request failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(classify_http_error(resp).await);
    }
    extract_release_tag_from_url(resp.url().as_str(), GITHUB_OWNER, GITHUB_REPO)
        .ok_or_else(|| GithubHttpError::other("Failed extracting latest tag from GitHub redirect"))
}

async fn get_github(
    url: &str,
    accept: &str,
    proxy: Option<&UpdateProxySpec>,
    request_timeout: Option<Duration>,
) -> Result<reqwest::Response, String> {
    let (_, maybe_resp) =
        get_github_with_etag(url, accept, proxy, request_timeout, None)
            .await
            .map_err(|e| e.message)?;
    maybe_resp.ok_or_else(|| "Unexpected HTTP 304 response".to_string())
}

fn parse_release_semver(tag: &str) -> Option<semver::Version> {
    let trimmed = tag.trim().trim_start_matches(['v', 'V']);
    semver::Version::parse(trimmed).ok()
}

fn pick_windows_zip_asset<'a>(tag: &str, assets: &'a [GitHubAsset]) -> Option<&'a GitHubAsset> {
    let exact_name = format!("Antlane-{tag}-windows-x64.zip");
    if let Some(exact) = assets.iter().find(|a| a.name.eq_ignore_ascii_case(&exact_name)) {
        return Some(exact);
    }
    assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower.contains("windows-x64") && lower.ends_with(".zip")
    })
}

fn pick_checksums_asset(assets: &[GitHubAsset]) -> Option<&GitHubAsset> {
    assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
}

pub fn split_bilingual_notes(body: &str) -> (Option<String>, Option<String>, String) {
    let normalized = body.replace("\r\n", "\n");
    let raw = normalized.trim().to_string();
    if raw.is_empty() {
        return (None, None, String::new());
    }

    let lines: Vec<&str> = normalized.lines().collect();
    let zh_idx = lines
        .iter()
        .position(|line| line.trim().eq_ignore_ascii_case("### 中文说明"));
    let en_idx = lines
        .iter()
        .position(|line| line.trim().eq_ignore_ascii_case("### English"));

    let extract_section = |start_idx: usize, stop_at: Option<usize>| -> Option<String> {
        let end_bound = stop_at.unwrap_or(lines.len());
        let mut buf: Vec<&str> = Vec::new();
        for &line in &lines[(start_idx + 1)..end_bound] {
            let trimmed = line.trim();
            if trimmed == "---" {
                break;
            }
            if trimmed.starts_with("### ")
                && !trimmed.eq_ignore_ascii_case("### 中文说明")
                && !trimmed.eq_ignore_ascii_case("### English")
            {
                break;
            }
            buf.push(line);
        }
        let text = buf.join("\n").trim().to_string();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    };

    let notes_zh = zh_idx.and_then(|idx| {
        let stop = en_idx.filter(|&e| e > idx);
        extract_section(idx, stop)
    });
    let notes_en = en_idx.and_then(|idx| {
        let stop = zh_idx.filter(|&z| z > idx);
        extract_section(idx, stop)
    });

    (notes_zh, notes_en, raw)
}

#[derive(Debug)]
struct SelectedUpdates {
    latest_version: Option<String>,
    latest_tag: Option<String>,
    latest_html_url: Option<String>,
    asset_name: Option<String>,
    asset_size: Option<u64>,
    asset_url: Option<String>,
    checksums_url: Option<String>,
    releases: Vec<ReleaseNoteEntry>,
}

fn select_updates(
    current_ver: &semver::Version,
    raw_releases: Vec<GitHubRelease>,
    include_prerelease: bool,
) -> SelectedUpdates {
    struct Candidate {
        ver: semver::Version,
        release: GitHubRelease,
        zip_asset: Option<GitHubAsset>,
        checksums_asset: Option<GitHubAsset>,
    }

    let mut candidates: Vec<Candidate> = raw_releases
        .into_iter()
        .filter(|r| !r.draft)
        .filter_map(|r| {
            let ver = validate_release_tag(&r.tag_name, current_ver).ok()?;
            let is_pre = r.prerelease || !ver.pre.is_empty();
            if !include_prerelease && is_pre {
                return None;
            }
            let zip_asset = pick_windows_zip_asset(&r.tag_name, &r.assets).cloned();
            let checksums_asset = pick_checksums_asset(&r.assets).cloned();
            Some(Candidate {
                ver,
                release: r,
                zip_asset,
                checksums_asset,
            })
        })
        .collect();

    candidates.sort_by(|a, b| b.ver.cmp(&a.ver));

    let installable_pos = candidates.iter().position(|c| {
        c.zip_asset
            .as_ref()
            .is_some_and(|a| is_allowed_github_url(&a.browser_download_url))
            && c.checksums_asset
                .as_ref()
                .is_some_and(|a| is_allowed_github_url(&a.browser_download_url))
    });

    let Some(pos) = installable_pos else {
        return SelectedUpdates {
            latest_version: None,
            latest_tag: None,
            latest_html_url: None,
            asset_name: None,
            asset_size: None,
            asset_url: None,
            checksums_url: None,
            releases: Vec::new(),
        };
    };

    let target_ver = candidates[pos].ver.clone();
    let target_tag = candidates[pos].release.tag_name.clone();
    let target_html_url = candidates[pos].release.html_url.clone();
    let zip = candidates[pos].zip_asset.as_ref().unwrap().clone();
    let sums = candidates[pos].checksums_asset.as_ref().unwrap().clone();

    let entries = candidates
        .into_iter()
        .filter(|c| c.ver <= target_ver)
        .map(|c| {
            let body = c.release.body.as_deref().unwrap_or("");
            let (notes_zh, notes_en, notes_raw) = split_bilingual_notes(body);
            let is_pre = c.release.prerelease || !c.ver.pre.is_empty();
            ReleaseNoteEntry {
                version: c.ver.to_string(),
                tag: c.release.tag_name.clone(),
                name: c
                    .release
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&c.release.tag_name)
                    .to_string(),
                published_at: c.release.published_at,
                prerelease: is_pre,
                html_url: c.release.html_url,
                notes_zh,
                notes_en,
                notes_raw,
            }
        })
        .collect();

    SelectedUpdates {
        latest_version: Some(target_ver.to_string()),
        latest_tag: Some(target_tag),
        latest_html_url: Some(target_html_url),
        asset_name: Some(zip.name),
        asset_size: Some(zip.size),
        asset_url: Some(zip.browser_download_url),
        checksums_url: Some(sums.browser_download_url),
        releases: entries,
    }
}

pub fn parse_sha256sums(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            continue;
        };
        let hash_lower = hash.trim().to_ascii_lowercase();
        if hash_lower.len() != 64 || !hash_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let filename = rest.trim().trim_start_matches('*');
        if let Some(leaf) = Path::new(filename).file_name().and_then(|n| n.to_str()) {
            map.insert(leaf.to_ascii_lowercase(), hash_lower);
        }
    }
    map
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

/// Convert a ZIP entry DOS timestamp (treated as UTC) to `SystemTime`.
fn zip_datetime_to_system_time(dt: zip::DateTime) -> Option<SystemTime> {
    let year = i64::from(dt.year());
    let month = i64::from(dt.month());
    let day = i64::from(dt.day());
    let hour = i64::from(dt.hour());
    let minute = i64::from(dt.minute());
    let second = i64::from(dt.second());
    if !(1980..=2107).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    // Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return None;
    }
    let secs = (days as u64)
        .checked_mul(86_400)?
        .checked_add((hour as u64) * 3_600)?
        .checked_add((minute as u64) * 60)?
        .checked_add(second as u64)?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|e| format!("Failed opening {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(bytes_to_hex(&hasher.finalize()))
}

fn validate_repair_checksums(
    tag: &str,
    checksums: &HashMap<String, String>,
    requirement: RepairRequirement,
) -> Result<(), String> {
    let (required_files, label) = match requirement {
        RepairRequirement::None => return Ok(()),
        RepairRequirement::BundledMihomo => (REQUIRED_MIHOMO_REPAIR_FILES, "built-in core file"),
        RepairRequirement::CliLauncher => (REQUIRED_CLI_REPAIR_FILES, "CLI launcher file"),
    };
    for required in required_files {
        if !checksums.contains_key(&required.to_ascii_lowercase()) {
            return Err(format!(
                "Release {tag} SHA256SUMS.txt does not list required {label}: {required}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
fn extract_and_verify_zip(
    zip_path: &Path,
    stage_dir: &Path,
    checksums: &HashMap<String, String>,
) -> Result<HashMap<String, String>, String> {
    extract_and_verify_zip_with_requirements(
        zip_path,
        stage_dir,
        checksums,
        RepairRequirement::None,
    )
}

fn extract_and_verify_zip_with_requirements(
    zip_path: &Path,
    stage_dir: &Path,
    checksums: &HashMap<String, String>,
    requirement: RepairRequirement,
) -> Result<HashMap<String, String>, String> {
    let file = File::open(zip_path).map_err(|e| format!("Failed opening archive: {e}"))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|e| format!("Invalid release zip archive: {e}"))?;

    let allowed: HashSet<&str> = ALLOWED_STAGE_FILES.iter().copied().collect();
    let mut seen_files: HashSet<String> = HashSet::new();
    let mut verified_hashes: HashMap<String, String> = HashMap::new();
    let mut total_uncompressed: u64 = 0;

    fs::create_dir_all(stage_dir)
        .map_err(|e| format!("Failed creating stage directory: {e}"))?;

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| format!("Failed reading zip entry #{idx}: {e}"))?;
        if entry.is_symlink() {
            return Err(format!(
                "Refusing symlink entry in update archive: {}",
                entry.name()
            ));
        }
        if entry.is_dir() {
            continue;
        }
        let Some(rel_path) = entry.enclosed_name() else {
            return Err(format!(
                "Refusing unsafe path in update archive: {}",
                entry.name()
            ));
        };
        let mut comps = rel_path.components();
        let (Some(Component::Normal(file_os)), None) = (comps.next(), comps.next()) else {
            continue;
        };
        let Some(file_name) = file_os.to_str() else {
            continue;
        };
        let Some(&canonical_name) = allowed.iter().find(|a| a.eq_ignore_ascii_case(file_name))
        else {
            continue;
        };

        let lower_key = canonical_name.to_ascii_lowercase();
        if !seen_files.insert(lower_key.clone()) {
            return Err(format!(
                "Duplicate entry in update archive: {canonical_name}"
            ));
        }

        if entry.size() > MAX_UNCOMPRESSED_FILE_BYTES {
            return Err(format!(
                "Archive entry {canonical_name} exceeds uncompressed size limit"
            ));
        }

        let entry_mtime = entry.last_modified().and_then(zip_datetime_to_system_time);
        let remaining_budget = MAX_UNCOMPRESSED_TOTAL_BYTES.saturating_sub(total_uncompressed);
        let entry_cap = MAX_UNCOMPRESSED_FILE_BYTES.min(remaining_budget);
        let out_path = stage_dir.join(canonical_name);
        let mut out_file = File::create(&out_path)
            .map_err(|e| format!("Failed creating staged file {}: {e}", out_path.display()))?;
        let copied = std::io::copy(&mut entry.take(entry_cap + 1), &mut out_file)
            .map_err(|e| format!("Failed extracting {}: {e}", out_path.display()))?;
        if copied > entry_cap {
            return Err(format!(
                "Decompressed size exceeded safety limit while extracting {canonical_name}"
            ));
        }
        total_uncompressed = total_uncompressed.saturating_add(copied);

        out_file
            .flush()
            .map_err(|e| format!("Failed flushing {}: {e}", out_path.display()))?;
        if let Some(mtime) = entry_mtime {
            let _ = out_file.set_modified(mtime);
        }
        drop(out_file);

        let actual_hash = sha256_file_hex(&out_path)?;
        let is_mandatory_bin = MANDATORY_HASH_BINARIES
            .iter()
            .any(|b| b.eq_ignore_ascii_case(canonical_name));
        if let Some(expected_hash) = checksums.get(&lower_key) {
            if &actual_hash != expected_hash {
                return Err(format!(
                    "Checksum mismatch for extracted {canonical_name}: expected {expected_hash}, got {actual_hash}"
                ));
            }
        } else if is_mandatory_bin {
            return Err(format!(
                "SHA256SUMS.txt does not list expected hash for extracted binary {canonical_name}"
            ));
        }
        verified_hashes.insert(lower_key, actual_hash);
    }

    for required in ["antlane.exe", "antlane-service.exe"] {
        if !stage_dir.join(required).is_file() {
            return Err(format!(
                "Update archive does not contain required binary: {required}"
            ));
        }
    }

    let (repair_files, repair_label): (&[&str], &str) = match requirement {
        RepairRequirement::None => (&[], ""),
        RepairRequirement::BundledMihomo => (REQUIRED_MIHOMO_REPAIR_FILES, "Built-in core"),
        RepairRequirement::CliLauncher => (REQUIRED_CLI_REPAIR_FILES, "CLI launcher"),
    };
    for required in repair_files {
        let lower = required.to_ascii_lowercase();
        if !stage_dir.join(required).is_file() {
            return Err(format!(
                "{repair_label} repair archive does not contain required file: {required}"
            ));
        }
        if !checksums.contains_key(&lower) || !verified_hashes.contains_key(&lower) {
            return Err(format!(
                "{repair_label} repair archive failed hash verification coverage for: {required}"
            ));
        }
    }

    Ok(verified_hashes)
}

pub fn format_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn normalize_win_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\").to_lowercase();
    let stripped = raw
        .strip_prefix("\\\\?\\unc\\")
        .map(|rest| format!("\\\\{rest}"))
        .or_else(|| raw.strip_prefix("\\\\?\\").map(str::to_string))
        .unwrap_or(raw);
    stripped.trim_end_matches('\\').to_string()
}

fn fallback_temp_updates_base_dir() -> PathBuf {
    std::env::temp_dir().join("Antlane-updates")
}

fn updates_base_dir() -> Result<PathBuf, String> {
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return Ok(PathBuf::from(local).join("Antlane").join("updates"));
    }
    Ok(fallback_temp_updates_base_dir())
}

fn candidate_updates_base_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    if let Ok(primary) = updates_base_dir() {
        let key = normalize_win_path_key(&primary);
        if seen.insert(key) {
            dirs.push(primary);
        }
    }
    let fallback = fallback_temp_updates_base_dir();
    if seen.insert(normalize_win_path_key(&fallback)) {
        dirs.push(fallback);
    }
    dirs
}

fn resolve_updates_base_dir(target_dir: &Path) -> Result<PathBuf, String> {
    let primary = updates_base_dir()?;
    let primary_norm = normalize_win_path_key(&primary);
    let target_canon = fs::canonicalize(target_dir).unwrap_or_else(|_| target_dir.to_path_buf());
    for candidate_target in [target_dir, target_canon.as_path()] {
        let target_norm = normalize_win_path_key(candidate_target);
        if primary_norm == target_norm || primary_norm.starts_with(&format!("{target_norm}\\")) {
            return Ok(fallback_temp_updates_base_dir());
        }
    }
    Ok(primary)
}

pub fn cleanup_stale_update_dirs() {
    for base in candidate_updates_base_dirs() {
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let _ = fs::remove_dir_all(path);
            }
        }
    }
}

pub fn take_last_update_error() -> Option<String> {
    for base in candidate_updates_base_dirs() {
        let err_file = base.join(LAST_ERROR_FILENAME);
        let Ok(content) = fs::read_to_string(&err_file) else {
            continue;
        };
        let _ = fs::remove_file(&err_file);
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

fn emit_progress(app: &AppHandle, phase: &str, downloaded_bytes: u64, total_bytes: Option<u64>) {
    let percent = total_bytes.and_then(|total| {
        if total == 0 {
            None
        } else {
            Some(((downloaded_bytes as f64 / total as f64) * 100.0).min(100.0))
        }
    });
    let _ = app.emit(
        "update-progress",
        UpdateProgressEvent {
            phase: phase.to_string(),
            downloaded_bytes,
            total_bytes,
            percent,
        },
    );
}

#[derive(Debug, PartialEq, Eq)]
enum HandshakeError {
    UpdaterExited(String),
    TimedOutStillRunning(String),
}

struct ProcessHandleGuard(HANDLE);

impl Drop for ProcessHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

fn read_and_clear_error_file(error_file: &Path) -> Option<String> {
    let raw = fs::read_to_string(error_file).ok()?;
    let trimmed = raw.trim().to_string();
    let _ = fs::remove_file(error_file);
    (!trimmed.is_empty()).then_some(trimmed)
}

fn wait_for_updater_handshake_with_probe(
    ready_file: &Path,
    error_file: &Path,
    timeout: Duration,
    mut has_exited: impl FnMut() -> bool,
) -> Result<(), HandshakeError> {
    let deadline = Instant::now() + timeout;
    loop {
        if ready_file.is_file() {
            return Ok(());
        }
        if has_exited() {
            let msg = read_and_clear_error_file(error_file)
                .unwrap_or_else(|| "Elevated updater exited before starting the update.".to_string());
            return Err(HandshakeError::UpdaterExited(msg));
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(50).min(deadline - now));
    }

    if ready_file.is_file() {
        return Ok(());
    }
    if let Some(msg) = read_and_clear_error_file(error_file) {
        return Err(HandshakeError::UpdaterExited(msg));
    }
    Err(HandshakeError::TimedOutStillRunning(
        "Timed out waiting for elevated updater to initialize; please retry.".to_string(),
    ))
}

fn launch_elevated_updater(
    trusted_service_exe: &Path,
    target_dir: &Path,
    stage_dir: &Path,
    gui_pid: u32,
    new_version: &str,
    error_file: &Path,
    ready_file: &Path,
    verified_hashes: &HashMap<String, String>,
) -> Result<(), HandshakeError> {
    let _ = fs::remove_file(ready_file);

    let mut args = vec![
        "apply-update".to_string(),
        "--target-dir".to_string(),
        format_windows_arg(&target_dir.to_string_lossy()),
        "--stage-dir".to_string(),
        format_windows_arg(&stage_dir.to_string_lossy()),
        "--wait-gui-pid".to_string(),
        gui_pid.to_string(),
        "--restart-gui".to_string(),
        "--new-version".to_string(),
        format_windows_arg(new_version),
        "--error-file".to_string(),
        format_windows_arg(&error_file.to_string_lossy()),
        "--ready-file".to_string(),
        format_windows_arg(&ready_file.to_string_lossy()),
    ];

    let mut sorted_keys: Vec<&String> = verified_hashes.keys().collect();
    sorted_keys.sort();
    for key in sorted_keys {
        if let Some(hash) = verified_hashes.get(key) {
            args.push("--verify-sha256".to_string());
            args.push(format_windows_arg(&format!("{key}={hash}")));
        }
    }
    let params = args.join(" ");

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = trusted_service_exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();
    let workdir: Vec<u16> = target_dir
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params_w.as_ptr();
    sei.lpDirectory = workdir.as_ptr();
    sei.nShow = SW_HIDE;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err(HandshakeError::UpdaterExited(
                "Administrator elevation was cancelled by user".to_string(),
            ));
        }
        return Err(HandshakeError::UpdaterExited(format!(
            "Failed launching elevated updater (win32={err})"
        )));
    }

    let proc_guard = ProcessHandleGuard(sei.hProcess);
    let handle_raw = proc_guard.0;
    wait_for_updater_handshake_with_probe(ready_file, error_file, Duration::from_secs(30), || {
        !handle_raw.is_null() && unsafe { WaitForSingleObject(handle_raw, 0) == WAIT_OBJECT_0 }
    })
}

async fn download_zip(
    app: &AppHandle,
    url: &str,
    zip_path: &Path,
    proxy: Option<&UpdateProxySpec>,
) -> Result<(u64, Option<u64>, String), String> {
    if !is_allowed_github_url(url) {
        return Err(format!("Blocked non-GitHub URL: {url}"));
    }

    let client = build_http_client(proxy)?;
    let resp = match client
        .get(url)
        .header("Accept", "application/octet-stream")
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => return Err(format_http_error(&r)),
        Err(e) => return Err(format!("Network request failed: {e}")),
    };

    let total_bytes = resp.content_length().filter(|&len| len > 0);
    if let Some(total) = total_bytes {
        if total > MAX_ZIP_BYTES {
            return Err("Update archive exceeds 256 MB safety limit".to_string());
        }
    }

    let mut zip_file = File::create(zip_path)
        .map_err(|e| format!("Failed creating {}: {e}", zip_path.display()))?;
    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_emit = Instant::now();
    let mut last_pct: i32 = -1;

    emit_progress(app, "downloading", 0, total_bytes);

    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        match chunk_res {
            Ok(chunk) => {
                downloaded = downloaded.saturating_add(chunk.len() as u64);
                if downloaded > MAX_ZIP_BYTES {
                    drop(zip_file);
                    let _ = fs::remove_file(zip_path);
                    return Err("Downloaded archive exceeded 256 MB safety limit".to_string());
                }
                if let Err(e) = zip_file.write_all(&chunk) {
                    drop(zip_file);
                    let _ = fs::remove_file(zip_path);
                    return Err(format!("Failed writing update package: {e}"));
                }
                hasher.update(&chunk);

                let cur_pct = total_bytes
                    .filter(|&t| t > 0)
                    .map(|t| ((downloaded as f64 / t as f64) * 100.0) as i32)
                    .unwrap_or(-1);
                if last_emit.elapsed() >= Duration::from_millis(80) || cur_pct != last_pct {
                    emit_progress(app, "downloading", downloaded, total_bytes);
                    last_emit = Instant::now();
                    last_pct = cur_pct;
                }
            }
            Err(e) => {
                drop(zip_file);
                let _ = fs::remove_file(zip_path);
                return Err(format!("Download interrupted: {e}"));
            }
        }
    }

    zip_file
        .flush()
        .map_err(|e| format!("Failed flushing update package: {e}"))?;
    drop(zip_file);

    emit_progress(
        app,
        "downloading",
        downloaded,
        total_bytes.or(Some(downloaded)),
    );
    Ok((
        downloaded,
        total_bytes,
        bytes_to_hex(&hasher.finalize()),
    ))
}

trait ReleaseCheckSources {
    fn fetch_manifest(
        &self,
        url: &str,
    ) -> impl std::future::Future<Output = Result<Vec<GitHubRelease>, GithubHttpError>> + Send;
    fn fetch_atom(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<GitHubRelease>, GithubHttpError>> + Send;
    fn fetch_expanded_assets(
        &self,
        tag: &str,
    ) -> impl std::future::Future<Output = Result<Vec<GitHubAsset>, GithubHttpError>> + Send;
    fn fetch_latest_tag_redirect(
        &self,
    ) -> impl std::future::Future<Output = Result<String, GithubHttpError>> + Send;
    fn fetch_api(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<GitHubRelease>, GithubHttpError>> + Send;
}

struct LiveReleaseSources<'a> {
    state: &'a UpdaterState,
    proxy: Option<&'a UpdateProxySpec>,
}

impl ReleaseCheckSources for LiveReleaseSources<'_> {
    async fn fetch_manifest(&self, url: &str) -> Result<Vec<GitHubRelease>, GithubHttpError> {
        fetch_manifest_releases(self.state, url, self.proxy).await
    }

    async fn fetch_atom(&self) -> Result<Vec<GitHubRelease>, GithubHttpError> {
        fetch_atom_releases(self.proxy).await
    }

    async fn fetch_expanded_assets(&self, tag: &str) -> Result<Vec<GitHubAsset>, GithubHttpError> {
        fetch_expanded_assets(tag, self.proxy).await
    }

    async fn fetch_latest_tag_redirect(&self) -> Result<String, GithubHttpError> {
        fetch_latest_tag_via_redirect(self.proxy).await
    }

    async fn fetch_api(&self) -> Result<Vec<GitHubRelease>, GithubHttpError> {
        fetch_api_releases(self.state, self.proxy).await
    }
}

async fn resolve_releases_for_check_with<S: ReleaseCheckSources>(
    current_ver: &semver::Version,
    include_prerelease: bool,
    sources: &S,
) -> Result<(Vec<GitHubRelease>, &'static str), GithubHttpError> {
    let mut primary_err: Option<GithubHttpError> = None;
    let mut rate_limit_err: Option<GithubHttpError> = None;
    let mut record_err = |err: GithubHttpError| {
        if err.is_rate_limit && rate_limit_err.is_none() {
            rate_limit_err = Some(err.clone());
        }
        if primary_err.is_none() {
            primary_err = Some(err);
        }
    };

    if !include_prerelease {
        let mut atom_saw_newer_candidate = false;

        // Tier 1: static releases-manifest.json from latest stable release (0 API quota).
        match sources.fetch_manifest(LATEST_MANIFEST_URL).await {
            Ok(releases) if !releases.is_empty() => return Ok((releases, "manifest")),
            Ok(_) => {
                crate::app_log::warn("Static releases manifest was empty; falling back");
            }
            Err(err) => {
                crate::app_log::warn(&format!(
                    "Static releases manifest unavailable ({}); falling back to web feed",
                    err.message
                ));
                record_err(err);
            }
        }

        // Tier 2: GitHub releases.atom + expanded_assets (0 API quota).
        match sources.fetch_atom().await {
            Ok(mut releases) if !releases.is_empty() => {
                match populate_web_assets_for_candidates_with(
                    current_ver,
                    &mut releases,
                    false,
                    |tag| async move { sources.fetch_expanded_assets(&tag).await },
                )
                .await
                {
                    WebAssetResolution::NoNewerCandidates
                    | WebAssetResolution::InstallableFound => {
                        return Ok((releases, "atom+web"));
                    }
                    WebAssetResolution::Failed(err) => {
                        atom_saw_newer_candidate = true;
                        crate::app_log::warn(&format!(
                            "Atom candidates found but web asset resolution failed ({}); falling back",
                            err.message
                        ));
                        record_err(err);
                    }
                }
            }
            Ok(_) => {
                crate::app_log::warn("GitHub releases.atom was empty; falling back");
            }
            Err(err) => {
                crate::app_log::warn(&format!(
                    "GitHub releases.atom failed ({}); trying latest redirect",
                    err.message
                ));
                record_err(err);
            }
        }

        // Tier 2b: HEAD releases/latest redirect + expanded_assets (0 API quota).
        match sources.fetch_latest_tag_redirect().await {
            Ok(tag) => {
                let html_url = format!(
                    "https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/tag/{tag}"
                );
                match parse_release_semver(&tag) {
                    Some(ver) if ver <= *current_ver => {
                        if !atom_saw_newer_candidate {
                            return Ok((
                                vec![GitHubRelease {
                                    tag_name: tag.clone(),
                                    name: Some(format!("Antlane {tag}")),
                                    body: Some(String::new()),
                                    draft: false,
                                    prerelease: false,
                                    published_at: None,
                                    html_url,
                                    assets: Vec::new(),
                                }],
                                "redirect+web",
                            ));
                        }
                        crate::app_log::warn(&format!(
                            "Latest redirect tag {tag} is <= current v{current_ver}, but Atom saw a newer candidate; falling back to API"
                        ));
                    }
                    Some(_) => match sources.fetch_expanded_assets(&tag).await {
                        Ok(assets) => {
                            let rel = GitHubRelease {
                                tag_name: tag.clone(),
                                name: Some(format!("Antlane {tag}")),
                                body: Some(String::new()),
                                draft: false,
                                prerelease: false,
                                published_at: None,
                                html_url,
                                assets,
                            };
                            if has_installable_assets(&rel) {
                                return Ok((vec![rel], "redirect+web"));
                            }
                            record_err(GithubHttpError::other(format!(
                                "Release {tag} expanded assets missing installable Windows x64 zip or SHA256SUMS.txt"
                            )));
                        }
                        Err(err) => record_err(err),
                    },
                    None => {
                        record_err(GithubHttpError::other(format!(
                            "Latest release redirect tag '{tag}' is not valid SemVer"
                        )));
                    }
                }
            }
            Err(err) => record_err(err),
        }

        // Tier 3: GitHub REST API with ETag / If-None-Match.
        match sources.fetch_api().await {
            Ok(releases) => return Ok((releases, "api")),
            Err(err) => record_err(err),
        }
    } else {
        // Prerelease flow: read Atom first (0 API quota), then try per-tag static manifest.
        match sources.fetch_atom().await {
            Ok(mut atom_releases) if !atom_releases.is_empty() => {
                let newest_tag = atom_releases
                    .iter()
                    .filter_map(|r| parse_release_semver(&r.tag_name).map(|v| (v, &r.tag_name)))
                    .max_by(|a, b| a.0.cmp(&b.0))
                    .map(|(_, tag)| tag.clone());

                if let Some(tag) = newest_tag {
                    let tag_manifest_url = format!(
                        "https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/download/{tag}/releases-manifest.json"
                    );
                    match sources.fetch_manifest(&tag_manifest_url).await {
                        Ok(releases) if !releases.is_empty() => {
                            return Ok((releases, "tag-manifest"));
                        }
                        Ok(_) => {}
                        Err(err) => {
                            crate::app_log::warn(&format!(
                                "Per-tag manifest for {tag} unavailable ({}); using atom+web",
                                err.message
                            ));
                        }
                    }
                }

                match populate_web_assets_for_candidates_with(
                    current_ver,
                    &mut atom_releases,
                    true,
                    |tag| async move { sources.fetch_expanded_assets(&tag).await },
                )
                .await
                {
                    WebAssetResolution::NoNewerCandidates
                    | WebAssetResolution::InstallableFound => {
                        return Ok((atom_releases, "atom+web"));
                    }
                    WebAssetResolution::Failed(err) => {
                        crate::app_log::warn(&format!(
                            "Prerelease Atom candidates found but web asset resolution failed ({}); falling back to API",
                            err.message
                        ));
                        record_err(err);
                    }
                }
            }
            Ok(_) => {
                crate::app_log::warn("GitHub releases.atom was empty; falling back");
            }
            Err(err) => {
                crate::app_log::warn(&format!(
                    "GitHub releases.atom failed ({}); falling back to API",
                    err.message
                ));
                record_err(err);
            }
        }

        // Fallback to REST API with ETag caching so prereleases are not missed.
        match sources.fetch_api().await {
            Ok(releases) => return Ok((releases, "api")),
            Err(err) => record_err(err),
        }

        // Last resort: latest stable manifest. Because it is a snapshot taken when the latest
        // stable release was published, it cannot prove no newer prerelease exists — only accept
        // it when it provides a genuinely installable update.
        match sources.fetch_manifest(LATEST_MANIFEST_URL).await {
            Ok(releases) if !releases.is_empty() => {
                if select_updates(current_ver, releases.clone(), true)
                    .latest_tag
                    .is_some()
                {
                    return Ok((releases, "manifest"));
                }
                crate::app_log::warn(
                    "Latest stable manifest contains no newer update and prerelease sources failed; surfacing error",
                );
            }
            Ok(_) => {}
            Err(err) => record_err(err),
        }
    }

    Err(rate_limit_err
        .or(primary_err)
        .unwrap_or_else(|| GithubHttpError::other("Failed checking for updates")))
}

async fn resolve_releases_for_check(
    state: &UpdaterState,
    current_ver: &semver::Version,
    include_prerelease: bool,
    proxy: Option<&UpdateProxySpec>,
) -> Result<(Vec<GitHubRelease>, &'static str), GithubHttpError> {
    resolve_releases_for_check_with(
        current_ver,
        include_prerelease,
        &LiveReleaseSources { state, proxy },
    )
    .await
}

async fn resolve_target_for_tag(
    state: &UpdaterState,
    tag: &str,
    current_ver: &semver::Version,
    allow_same_version: bool,
    proxy: Option<&UpdateProxySpec>,
    locale: crate::tray::AppLocale,
    use_proxy: bool,
) -> Result<CachedUpdateTarget, String> {
    let mut last_err: Option<GithubHttpError>;

    // Tier 1: GitHub expanded_assets (0 API quota, works for both new and historical tags).
    match fetch_expanded_assets(tag, proxy).await {
        Ok(assets) => {
            if let (Some(zip), Some(sums)) = (
                pick_windows_zip_asset(tag, &assets),
                pick_checksums_asset(&assets),
            ) {
                return Ok(CachedUpdateTarget {
                    tag: tag.to_string(),
                    asset_name: zip.name.clone(),
                    asset_url: zip.browser_download_url.clone(),
                    checksums_url: sums.browser_download_url.clone(),
                });
            }
            last_err = Some(GithubHttpError::other(format!(
                "Release {tag} expanded assets missing Windows x64 zip or SHA256SUMS.txt"
            )));
        }
        Err(err) => {
            crate::app_log::warn(&format!(
                "Failed resolving assets via expanded_assets for {tag}: {}",
                err.message
            ));
            last_err = Some(err);
        }
    }

    // Tier 2: per-tag static manifest.
    let manifest_url = format!(
        "https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/download/{tag}/releases-manifest.json"
    );
    match fetch_manifest_releases(state, &manifest_url, proxy).await {
        Ok(releases) => {
            if let Some(rel) = releases.into_iter().find(|r| r.tag_name == tag) {
                let _ =
                    validate_release_tag_inner(&rel.tag_name, current_ver, allow_same_version)?;
                if let (Some(zip), Some(sums)) = (
                    pick_windows_zip_asset(&rel.tag_name, &rel.assets),
                    pick_checksums_asset(&rel.assets),
                ) {
                    return Ok(CachedUpdateTarget {
                        tag: rel.tag_name,
                        asset_name: zip.name.clone(),
                        asset_url: zip.browser_download_url.clone(),
                        checksums_url: sums.browser_download_url.clone(),
                    });
                }
            }
        }
        Err(err) => {
            crate::app_log::warn(&format!(
                "Per-tag manifest unavailable for {tag}: {}",
                err.message
            ));
            if last_err.is_none() {
                last_err = Some(err);
            }
        }
    }

    // Tier 3: REST API fallback.
    let release_url =
        format!("https://api.github.com/repos/{GITHUB_OWNER}/{GITHUB_REPO}/releases/tags/{tag}");
    match get_github_with_etag(
        &release_url,
        "application/vnd.github+json",
        proxy,
        Some(Duration::from_secs(20)),
        None,
    )
    .await
    {
        Ok((_, Some(resp))) => {
            let bytes = read_response_bytes_bounded(resp, MAX_METADATA_BYTES).await?;
            let rel: GitHubRelease = serde_json::from_slice(&bytes)
                .map_err(|e| format!("Failed parsing release metadata: {e}"))?;
            let _ = validate_release_tag_inner(&rel.tag_name, current_ver, allow_same_version)?;
            let zip = pick_windows_zip_asset(&rel.tag_name, &rel.assets).ok_or_else(|| {
                format!(
                    "Release {} does not contain a Windows x64 zip asset",
                    rel.tag_name
                )
            })?;
            let sums = pick_checksums_asset(&rel.assets).ok_or_else(|| {
                format!("Release {} does not contain SHA256SUMS.txt", rel.tag_name)
            })?;
            Ok(CachedUpdateTarget {
                tag: rel.tag_name,
                asset_name: zip.name.clone(),
                asset_url: zip.browser_download_url.clone(),
                checksums_url: sums.browser_download_url.clone(),
            })
        }
        Ok((_, None)) => Err("Unexpected HTTP 304 for release metadata".to_string()),
        Err(api_err) => {
            let chosen = if api_err.is_rate_limit {
                api_err
            } else {
                last_err.unwrap_or(api_err)
            };
            Err(chosen.format_for_user(locale, use_proxy))
        }
    }
}

pub async fn check_for_updates(
    app: &AppHandle,
    include_prerelease: bool,
    use_cache: bool,
    use_proxy: bool,
) -> Result<UpdateCheckResult, String> {
    if use_cache {
        if let Some(cached) = try_get_cached_check(
            &app.state::<UpdaterState>(),
            include_prerelease,
            use_proxy,
            AUTO_CHECK_CACHE_TTL,
        ) {
            return Ok(cached);
        }
    }

    crate::app_log::info(&format!(
        "Checking for updates (include_prerelease={include_prerelease}, use_proxy={use_proxy})"
    ));
    let locale = current_app_locale(app);
    let current_ver = app.package_info().version.clone();
    let current_ver_str = current_ver.to_string();

    let proxy = match resolve_update_proxy(app, use_proxy).await {
        Ok(p) => p,
        Err(err) => {
            crate::app_log::warn(&format!("Update check failed: {err}"));
            return Err(err);
        }
    };

    let (raw_releases, source) = match resolve_releases_for_check(
        &app.state::<UpdaterState>(),
        &current_ver,
        include_prerelease,
        proxy.as_ref(),
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let msg = err.format_for_user(locale, use_proxy);
            crate::app_log::warn(&format!("Update check failed: {msg}"));
            return Err(msg);
        }
    };

    let selected = select_updates(&current_ver, raw_releases, include_prerelease);
    let has_update = selected.latest_tag.is_some();
    crate::app_log::info(&format!(
        "Update check finished via {source}: current={current_ver_str}, has_update={has_update}, latest={:?}",
        selected.latest_tag
    ));

    if let Ok(mut guard) = app.state::<UpdaterState>().latest_target.lock() {
        *guard = match (
            selected.latest_tag.clone(),
            selected.asset_name.clone(),
            selected.asset_url.clone(),
            selected.checksums_url.clone(),
        ) {
            (Some(tag), Some(asset_name), Some(asset_url), Some(checksums_url)) => {
                Some(CachedUpdateTarget {
                    tag,
                    asset_name,
                    asset_url,
                    checksums_url,
                })
            }
            _ => None,
        };
    }

    let result = UpdateCheckResult {
        current_version: current_ver_str,
        has_update,
        latest_version: selected.latest_version,
        latest_tag: selected.latest_tag,
        latest_html_url: selected.latest_html_url,
        asset_name: selected.asset_name,
        asset_size: selected.asset_size,
        releases: selected.releases,
        used_proxy_name: proxy.map(|p| p.proxy_name),
    };

    if let Ok(mut guard) = app.state::<UpdaterState>().cached_check.lock() {
        *guard = Some(CachedCheckResult {
            include_prerelease,
            use_proxy,
            checked_at: Instant::now(),
            result: result.clone(),
        });
    }

    Ok(result)
}

pub fn get_cli_entrypoint_status() -> CliEntrypointStatus {
    let install_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.to_path_buf()));
    let cli_exists = install_dir
        .as_ref()
        .is_some_and(|dir| dir.join("antlane.com").is_file());
    CliEntrypointStatus {
        cli_exists,
        install_dir: install_dir
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default(),
    }
}

pub async fn repair_bundled_mihomo(app: AppHandle, use_proxy: bool) -> Result<(), String> {
    let tag = format!("v{}", app.package_info().version);
    install_release_tag(app, tag, use_proxy, true, RepairRequirement::BundledMihomo).await
}

pub async fn repair_cli_launcher(app: AppHandle, use_proxy: bool) -> Result<(), String> {
    let tag = format!("v{}", app.package_info().version);
    install_release_tag(app, tag, use_proxy, true, RepairRequirement::CliLauncher).await
}

pub async fn download_and_install_update(
    app: AppHandle,
    tag: String,
    use_proxy: bool,
) -> Result<(), String> {
    crate::app_log::info(&format!(
        "Starting update download and install for tag {tag} (use_proxy={use_proxy})"
    ));
    let res = install_release_tag(app, tag.clone(), use_proxy, false, RepairRequirement::None).await;
    if let Err(ref e) = res {
        crate::app_log::error(&format!("Update install for {tag} failed: {e}"));
    } else {
        crate::app_log::info(&format!("Update install for {tag} handed off to updater"));
    }
    res
}

async fn install_release_tag(
    app: AppHandle,
    tag: String,
    use_proxy: bool,
    allow_same_version: bool,
    repair_requirement: RepairRequirement,
) -> Result<(), String> {
    let state = app.state::<UpdaterState>();
    if state
        .in_progress
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("An update is already in progress".to_string());
    }
    let _guard = InProgressGuard(&state.in_progress);

    let current_ver = app.package_info().version.clone();
    let _validated_ver = validate_release_tag_inner(&tag, &current_ver, allow_same_version)?;
    let proxy = resolve_update_proxy(&app, use_proxy).await?;

    let cached_target = if allow_same_version {
        None
    } else {
        state
            .latest_target
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .filter(|t| t.tag == tag)
    };

    let target = if let Some(t) = cached_target {
        t
    } else {
        let locale = current_app_locale(&app);
        resolve_target_for_tag(
            &state,
            &tag,
            &current_ver,
            allow_same_version,
            proxy.as_ref(),
            locale,
            use_proxy,
        )
        .await?
    };

    if !is_allowed_github_url(&target.asset_url) || !is_allowed_github_url(&target.checksums_url) {
        return Err("Blocked update URL outside GitHub allowlist".to_string());
    }

    let current_exe =
        std::env::current_exe().map_err(|e| format!("Failed resolving current exe path: {e}"))?;
    let target_dir = current_exe
        .parent()
        .ok_or_else(|| "Unable to determine application install directory".to_string())?
        .to_path_buf();

    let base_dir = resolve_updates_base_dir(&target_dir)?;
    for candidate in candidate_updates_base_dirs() {
        let _ = fs::remove_file(candidate.join(LAST_ERROR_FILENAME));
    }
    let error_file = base_dir.join(LAST_ERROR_FILENAME);

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let safe_tag: String = target
        .tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let work_dir = base_dir.join(format!("update-{safe_tag}-{nonce}"));
    let stage_dir = work_dir.join("stage");
    fs::create_dir_all(&stage_dir)
        .map_err(|e| format!("Failed creating temporary update folder: {e}"))?;
    let mut work_guard = WorkDirGuard::new(work_dir.clone());

    emit_progress(&app, "downloading", 0, None);

    let sums_resp = get_github(
        &target.checksums_url,
        "application/octet-stream",
        proxy.as_ref(),
        Some(Duration::from_secs(30)),
    )
    .await?;
    let sums_bytes = sums_resp
        .bytes()
        .await
        .map_err(|e| format!("Failed downloading SHA256SUMS.txt: {e}"))?;
    if sums_bytes.len() > MAX_CHECKSUMS_BYTES {
        return Err("SHA256SUMS.txt exceeds maximum allowed size".to_string());
    }
    let sums_text = String::from_utf8_lossy(&sums_bytes);
    let checksums = parse_sha256sums(&sums_text);
    validate_repair_checksums(&target.tag, &checksums, repair_requirement)?;
    let expected_zip_hash = checksums
        .get(&target.asset_name.to_ascii_lowercase())
        .cloned()
        .ok_or_else(|| {
            format!(
                "SHA256SUMS.txt does not list expected hash for {}",
                target.asset_name
            )
        })?;

    let zip_path = work_dir.join("package.zip");
    let (downloaded, _, actual_zip_hash) =
        download_zip(&app, &target.asset_url, &zip_path, proxy.as_ref()).await?;

    emit_progress(&app, "verifying", downloaded, Some(downloaded));
    if actual_zip_hash != expected_zip_hash {
        return Err(format!(
            "SHA-256 verification failed for {}: expected {}, got {}",
            target.asset_name, expected_zip_hash, actual_zip_hash
        ));
    }

    emit_progress(&app, "extracting", downloaded, Some(downloaded));
    let stage_dir_clone = stage_dir.clone();
    let zip_path_clone = zip_path.clone();
    let checksums_clone = checksums.clone();
    let verified_hashes = tokio::task::spawn_blocking(move || {
        extract_and_verify_zip_with_requirements(
            &zip_path_clone,
            &stage_dir_clone,
            &checksums_clone,
            repair_requirement,
        )
    })
    .await
    .map_err(|e| format!("Extraction task failed: {e}"))??;

    let locale = app.state::<crate::tray::AppLifecycleState>().locale();
    let trusted_service_exe = crate::service_bootstrap::find_service_exe(locale)?;

    emit_progress(&app, "launching_updater", downloaded, Some(downloaded));
    let gui_pid = std::process::id();
    let new_version = target.tag.trim_start_matches(['v', 'V']).to_string();
    let ready_file = work_dir.join("updater.ready");
    let trusted_svc_clone = trusted_service_exe.clone();
    let target_dir_clone = target_dir.clone();
    let stage_dir_clone = stage_dir.clone();
    let error_file_clone = error_file.clone();
    let ready_file_clone = ready_file.clone();
    let hashes_clone = verified_hashes.clone();
    let launch_res = tokio::task::spawn_blocking(move || {
        launch_elevated_updater(
            &trusted_svc_clone,
            &target_dir_clone,
            &stage_dir_clone,
            gui_pid,
            &new_version,
            &error_file_clone,
            &ready_file_clone,
            &hashes_clone,
        )
    })
    .await
    .map_err(|e| format!("Failed spawning elevated updater: {e}"))?;

    match launch_res {
        Ok(()) => {
            // Updater acquired the shared mutation lock and verified staging: keep staged files and exit GUI.
            work_guard.disarm();
        }
        Err(HandshakeError::UpdaterExited(msg)) => {
            // Updater exited early (e.g., lock conflict or UAC cancel); keep GUI open and clean up staging.
            return Err(msg);
        }
        Err(HandshakeError::TimedOutStillRunning(msg)) => {
            // Updater process has not exited yet; preserve staged files while keeping GUI open.
            work_guard.disarm();
            return Err(msg);
        }
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        crate::tray::capture_and_persist_main_window_bounds(&app_handle);
        app_handle
            .state::<crate::tray::AppLifecycleState>()
            .mark_quitting();
        if let Some(guard) = app_handle.try_state::<crate::single_instance::SingleInstanceGuard>() {
            guard.signal_shutdown();
        }
        app_handle.exit(0);
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_release(tag: &str, prerelease: bool, has_zip: bool, has_sums: bool) -> GitHubRelease {
        let mut assets = Vec::new();
        if has_zip {
            assets.push(GitHubAsset {
                name: format!("Antlane-{tag}-windows-x64.zip"),
                size: 12345,
                browser_download_url: format!(
                    "https://github.com/lprensoft/antlane/releases/download/{tag}/Antlane-{tag}-windows-x64.zip"
                ),
            });
        }
        if has_sums {
            assets.push(GitHubAsset {
                name: "SHA256SUMS.txt".to_string(),
                size: 256,
                browser_download_url: format!(
                    "https://github.com/lprensoft/antlane/releases/download/{tag}/SHA256SUMS.txt"
                ),
            });
        }
        GitHubRelease {
            tag_name: tag.to_string(),
            name: Some(format!("Antlane {tag}")),
            body: Some("### 中文说明\n\n#### 新增\n\n- 中文项\n\n---\n\n### English\n\n#### Added\n\n- English item".to_string()),
            draft: false,
            prerelease,
            published_at: Some("2026-11-28T10:00:00Z".to_string()),
            html_url: format!("https://github.com/lprensoft/antlane/releases/tag/{tag}"),
            assets,
        }
    }

    #[test]
    fn select_updates_filters_prereleases_and_orders_cumulative_releases() {
        let current = semver::Version::parse("0.1.0-beta.2").unwrap();
        let raw = vec![
            make_release("v0.1.0-beta.1", true, true, true),
            make_release("v0.1.0-beta.2", true, true, true),
            make_release("v0.1.0-beta.3", true, true, true),
            make_release("v0.1.0-beta.4", true, true, true),
            make_release("v0.1.0-beta.5", true, false, true),
        ];

        let with_pre = select_updates(&current, raw.clone(), true);
        assert_eq!(with_pre.latest_version.as_deref(), Some("0.1.0-beta.4"));
        let versions: Vec<&str> = with_pre.releases.iter().map(|r| r.version.as_str()).collect();
        assert_eq!(versions, vec!["0.1.0-beta.4", "0.1.0-beta.3"]);

        let stable_only = select_updates(&current, raw, false);
        assert!(stable_only.latest_version.is_none());
        assert!(stable_only.releases.is_empty());

        let raw_with_stable = vec![
            make_release("v0.1.0-beta.3", true, true, true),
            make_release("v0.1.0", false, true, true),
        ];
        let stable_found = select_updates(&current, raw_with_stable, false);
        assert_eq!(stable_found.latest_version.as_deref(), Some("0.1.0"));
        assert_eq!(stable_found.releases.len(), 1);
    }

    #[test]
    fn validate_release_tag_blocks_traversal_and_downgrades() {
        let current = semver::Version::parse("0.1.0-beta.2").unwrap();
        assert!(validate_release_tag("v0.1.0-beta.3", &current).is_ok());
        assert!(validate_release_tag("v0.1.0", &current).is_ok());

        assert!(validate_release_tag("v0.1.0-beta.2", &current).is_err());
        assert!(validate_release_tag("v0.1.0-beta.1", &current).is_err());

        assert!(validate_release_tag("../../evil/repo/releases/tags/v9.9.9", &current).is_err());
        assert!(validate_release_tag("v1.0.0?foo=bar", &current).is_err());
        assert!(validate_release_tag("v1.0.0#frag", &current).is_err());
        assert!(validate_release_tag("v1.0.0%2f", &current).is_err());
        assert!(validate_release_tag("v1.0.0 ", &current).is_err());

        // Same-version repair mode accepts only exact current version
        assert!(validate_release_tag_inner("v0.1.0-beta.2", &current, true).is_ok());
        assert!(validate_release_tag_inner("v0.1.0", &current, true).is_err());
        assert!(validate_release_tag_inner("v0.1.0-beta.1", &current, true).is_err());
    }

    #[test]
    fn split_bilingual_notes_extracts_zh_and_en_sections() {
        let md = "### 中文说明\n\n#### 新增\n\n- 功能 A\n\n---\n\n### English\n\n#### Added\n\n- Feature A\n";
        let (zh, en, raw) = split_bilingual_notes(md);
        assert_eq!(zh.as_deref(), Some("#### 新增\n\n- 功能 A"));
        assert_eq!(en.as_deref(), Some("#### Added\n\n- Feature A"));
        assert!(!raw.is_empty());

        let (zh2, en2, raw2) = split_bilingual_notes("- Plain release note");
        assert!(zh2.is_none());
        assert!(en2.is_none());
        assert_eq!(raw2, "- Plain release note");
    }

    #[test]
    fn parse_sha256sums_parses_standard_and_binary_formats() {
        let h1 = "a".repeat(64);
        let h2 = "B".repeat(64);
        let text = format!("{h1}  Antlane-v0.1.0-windows-x64.zip\n{h2} *antlane.exe\ninvalid line\n");
        let parsed = parse_sha256sums(&text);
        assert_eq!(
            parsed.get("antlane-v0.1.0-windows-x64.zip").map(String::as_str),
            Some(h1.as_str())
        );
        assert_eq!(
            parsed.get("antlane.exe").map(String::as_str),
            Some("b".repeat(64).as_str())
        );
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn is_allowed_github_url_enforces_repo_scope_and_https() {
        assert!(is_allowed_github_url("https://api.github.com/repos/lprensoft/antlane/releases"));
        assert!(is_allowed_github_url("https://github.com/lprensoft/antlane/releases"));
        assert!(is_allowed_github_url("https://github.com/lprensoft/antlane/releases.atom"));
        assert!(is_allowed_github_url("https://github.com/lprensoft/antlane/releases/latest"));
        assert!(is_allowed_github_url("https://github.com/lprensoft/antlane/releases/expanded_assets/v1.6.1"));
        assert!(is_allowed_github_url("https://github.com/lprensoft/antlane/releases/latest/download/releases-manifest.json"));
        assert!(is_allowed_github_url("https://github.com/lprensoft/antlane/releases/download/v0.1.0/a.zip"));
        assert!(is_allowed_github_url("https://objects.githubusercontent.com/github-production-release-asset/123"));
        assert!(is_allowed_github_url("https://release-assets.githubusercontent.com/abc"));

        assert!(!is_allowed_github_url("https://api.github.com/repos/evil/repo/releases"));
        assert!(!is_allowed_github_url("https://api.github.com/repos/lprensoft/antlane/issues"));
        assert!(!is_allowed_github_url("https://github.com/evil/repo/releases.atom"));
        assert!(!is_allowed_github_url("https://github.com/evil/repo/releases/download/v1.0.0/a.zip"));
        assert!(!is_allowed_github_url("https://github.com/lprensoft/antlane/archive/refs/heads/main.zip"));
        assert!(!is_allowed_github_url("https://github.com/lprensoft/antlane/releases/download/v0.1.0/%2f..%2fevil"));
        assert!(!is_allowed_github_url("https://github.com/lprensoft/antlane/releases/../issues"));
        assert!(!is_allowed_github_url("https://raw.githubusercontent.com/evil/repo/main/a.zip"));
        assert!(!is_allowed_github_url("https://user:pass@github.com/lprensoft/antlane/a.zip"));
        assert!(!is_allowed_github_url("https://github.com:8443/lprensoft/antlane/a.zip"));
        assert!(!is_allowed_github_url("http://github.com/lprensoft/antlane"));
        assert!(!is_allowed_github_url("https://github.com.evil.com/x"));
        assert!(!is_allowed_github_url("file:///C:/Windows/win.ini"));
    }

    #[test]
    fn parse_releases_manifest_json_handles_bom_and_schema_version() {
        let valid = "\u{feff}{\"schema_version\":1,\"releases\":[{\"tag_name\":\"v1.6.2\",\"name\":\"Antlane v1.6.2\",\"body\":\"### 中文说明\\n- 修复\",\"draft\":false,\"prerelease\":false,\"published_at\":\"2026-12-26T00:00:00Z\",\"html_url\":\"https://github.com/lprensoft/antlane/releases/tag/v1.6.2\",\"assets\":[{\"name\":\"Antlane-v1.6.2-windows-x64.zip\",\"size\":1024,\"browser_download_url\":\"https://github.com/lprensoft/antlane/releases/download/v1.6.2/Antlane-v1.6.2-windows-x64.zip\"}]}]}";
        let releases = parse_releases_manifest_json(valid.as_bytes()).unwrap();
        assert_eq!(releases.len(), 1);
        assert_eq!(releases[0].tag_name, "v1.6.2");
        assert_eq!(releases[0].assets.len(), 1);

        let bad_schema = br#"{"schema_version":2,"releases":[]}"#;
        assert!(parse_releases_manifest_json(bad_schema).is_err());

        let bad_json = b"{not json";
        assert!(parse_releases_manifest_json(bad_json).is_err());
    }

    #[test]
    fn atom_release_flows_through_select_updates_with_bilingual_notes() {
        let atom = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <updated>2026-12-26T10:00:00Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/lprensoft/antlane/releases/tag/v1.6.2"/>
    <title>Antlane v1.6.2</title>
    <content type="html">&lt;h3&gt;中文说明&lt;/h3&gt;&lt;h4&gt;修复&lt;/h4&gt;&lt;ul&gt;&lt;li&gt;修复限流&lt;/li&gt;&lt;/ul&gt;&lt;hr&gt;&lt;h3&gt;English&lt;/h3&gt;&lt;h4&gt;Fixed&lt;/h4&gt;&lt;ul&gt;&lt;li&gt;Fixed rate limit&lt;/li&gt;&lt;/ul&gt;</content>
  </entry>
</feed>"#;
        let parsed = parse_github_releases_atom(atom, GITHUB_OWNER, GITHUB_REPO);
        let mut raw: Vec<GitHubRelease> = parsed
            .into_iter()
            .map(|e| GitHubRelease {
                tag_name: e.tag_name.clone(),
                name: Some(e.title),
                body: Some(e.body_markdown),
                draft: false,
                prerelease: false,
                published_at: e.published_at,
                html_url: e.html_url,
                assets: vec![
                    GitHubAsset {
                        name: format!("Antlane-{}-windows-x64.zip", e.tag_name),
                        size: 2048,
                        browser_download_url: format!(
                            "https://github.com/lprensoft/antlane/releases/download/{}/Antlane-{}-windows-x64.zip",
                            e.tag_name, e.tag_name
                        ),
                    },
                    GitHubAsset {
                        name: "SHA256SUMS.txt".to_string(),
                        size: 256,
                        browser_download_url: format!(
                            "https://github.com/lprensoft/antlane/releases/download/{}/SHA256SUMS.txt",
                            e.tag_name
                        ),
                    },
                ],
            })
            .collect();

        let current = semver::Version::parse("1.6.1").unwrap();
        let selected = select_updates(&current, std::mem::take(&mut raw), false);
        assert_eq!(selected.latest_version.as_deref(), Some("1.6.2"));
        assert_eq!(selected.releases.len(), 1);
        assert!(selected.releases[0]
            .notes_zh
            .as_deref()
            .is_some_and(|s| s.contains("修复限流")));
        assert!(selected.releases[0]
            .notes_en
            .as_deref()
            .is_some_and(|s| s.contains("Fixed rate limit")));
    }

    #[test]
    fn format_rate_limit_error_localizes_and_reflects_proxy_mode() {
        let zh_proxy = format_rate_limit_error(crate::tray::AppLocale::ZhCn, true, Some(12));
        assert!(zh_proxy.contains("12 分钟"));
        assert!(zh_proxy.contains("切换其他代理节点"));

        let zh_direct = format_rate_limit_error(crate::tray::AppLocale::ZhCn, false, None);
        assert!(zh_direct.contains("开启「使用代理更新」"));

        let en_proxy = format_rate_limit_error(crate::tray::AppLocale::En, true, Some(5));
        assert!(en_proxy.contains("~5 min"));
        assert!(en_proxy.contains("switching proxy nodes"));

        let ru_direct = format_rate_limit_error(crate::tray::AppLocale::Ru, false, Some(7));
        assert!(ru_direct.contains("7 мин"));
        assert!(ru_direct.contains("включите «Обновлять через прокси»"));
    }

    #[test]
    fn format_windows_arg_quotes_spaces_and_trailing_backslashes() {
        assert_eq!(format_windows_arg("apply-update"), "apply-update");
        assert_eq!(
            format_windows_arg(r"C:\Program Files\Antlane\"),
            r#""C:\Program Files\Antlane\\""#
        );
        assert_eq!(
            format_windows_arg(r#"say "hi""#),
            r#""say \"hi\"""#
        );
    }

    #[test]
    fn extract_and_verify_zip_preserves_archive_mtime_for_geo_assets() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "antlane_ui_upd_mtime_{}_{}",
            std::process::id(),
            nonce
        ));
        let stage = root.join("stage");
        fs::create_dir_all(&root).unwrap();

        let gui_bytes = b"gui-binary-data";
        let svc_bytes = b"svc-binary-data";
        let geo_bytes = b"geoip-dat-bytes";
        let archived_dt = zip::DateTime::from_date_and_time(2025, 12, 15, 12, 30, 0).unwrap();
        let expected_mtime = zip_datetime_to_system_time(archived_dt).unwrap();

        let zip_path = root.join("geo.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let default_opts = zip::write::SimpleFileOptions::default();
            let geo_opts = default_opts.last_modified_time(archived_dt);
            zw.start_file("antlane.exe", default_opts).unwrap();
            zw.write_all(gui_bytes).unwrap();
            zw.start_file("antlane-service.exe", default_opts).unwrap();
            zw.write_all(svc_bytes).unwrap();
            zw.start_file("geoip.dat", geo_opts).unwrap();
            zw.write_all(geo_bytes).unwrap();
            zw.finish().unwrap();
        }

        let mut sums = HashMap::new();
        sums.insert(
            "antlane.exe".to_string(),
            bytes_to_hex(&Sha256::digest(gui_bytes)),
        );
        sums.insert(
            "antlane-service.exe".to_string(),
            bytes_to_hex(&Sha256::digest(svc_bytes)),
        );
        sums.insert(
            "geoip.dat".to_string(),
            bytes_to_hex(&Sha256::digest(geo_bytes)),
        );

        extract_and_verify_zip(&zip_path, &stage, &sums).unwrap();
        let extracted_mtime = fs::metadata(stage.join("geoip.dat"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(extracted_mtime, expected_mtime);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn extract_and_verify_zip_validates_hashes_duplicates_and_zip_slip() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("antlane_ui_upd_{}_{}", std::process::id(), nonce));
        let stage = root.join("stage");
        fs::create_dir_all(&root).unwrap();

        let gui_bytes = b"gui-binary-data";
        let svc_bytes = b"svc-binary-data";
        let zip_path = root.join("ok.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("antlane.exe", opts).unwrap();
            zw.write_all(gui_bytes).unwrap();
            zw.start_file("antlane-service.exe", opts).unwrap();
            zw.write_all(svc_bytes).unwrap();
            zw.start_file("README.md", opts).unwrap();
            zw.write_all(b"release readme").unwrap();
            zw.finish().unwrap();
        }

        let mut sums = HashMap::new();
        sums.insert(
            "antlane.exe".to_string(),
            bytes_to_hex(&Sha256::digest(gui_bytes)),
        );
        sums.insert(
            "antlane-service.exe".to_string(),
            bytes_to_hex(&Sha256::digest(svc_bytes)),
        );

        let verified = extract_and_verify_zip(&zip_path, &stage, &sums).unwrap();
        assert_eq!(verified.len(), 3);
        assert_eq!(
            verified.get("readme.md").map(String::as_str),
            Some(bytes_to_hex(&Sha256::digest(b"release readme")).as_str())
        );

        let mut incomplete_sums = sums.clone();
        incomplete_sums.remove("antlane-service.exe");
        assert!(extract_and_verify_zip(&zip_path, &root.join("stage_inc"), &incomplete_sums).is_err());

        sums.insert("antlane.exe".to_string(), "0".repeat(64));
        assert!(extract_and_verify_zip(&zip_path, &root.join("stage2"), &sums).is_err());

        let dup_zip = root.join("dup.zip");
        {
            let f = File::create(&dup_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("antlane.exe", opts).unwrap();
            zw.write_all(gui_bytes).unwrap();
            zw.start_file("Antlane.exe", opts).unwrap();
            zw.write_all(gui_bytes).unwrap();
            zw.start_file("antlane-service.exe", opts).unwrap();
            zw.write_all(svc_bytes).unwrap();
            zw.finish().unwrap();
        }
        assert!(extract_and_verify_zip(&dup_zip, &root.join("stage_dup"), &sums).is_err());

        let evil_zip = root.join("evil.zip");
        {
            let f = File::create(&evil_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("../antlane.exe", opts).unwrap();
            zw.write_all(gui_bytes).unwrap();
            zw.finish().unwrap();
        }
        assert!(extract_and_verify_zip(&evil_zip, &root.join("stage3"), &HashMap::new()).is_err());

        // Repair mode checksum & zip requirements reject legacy v0.1.0 packages without mihomo.exe / geoip.metadb
        assert!(validate_repair_checksums("v0.1.0", &sums, RepairRequirement::BundledMihomo).is_err());
        assert!(validate_repair_checksums("v0.8.1", &sums, RepairRequirement::CliLauncher).is_err());
        let mut repair_sums = HashMap::new();
        repair_sums.insert("antlane.exe".to_string(), bytes_to_hex(&Sha256::digest(gui_bytes)));
        repair_sums.insert(
            "antlane-service.exe".to_string(),
            bytes_to_hex(&Sha256::digest(svc_bytes)),
        );
        let mihomo_bytes = b"mihomo-core-binary";
        let geoip_bytes = b"geoip-metadb-data";
        repair_sums.insert(
            "mihomo.exe".to_string(),
            bytes_to_hex(&Sha256::digest(mihomo_bytes)),
        );
        repair_sums.insert(
            "geoip.metadb".to_string(),
            bytes_to_hex(&Sha256::digest(geoip_bytes)),
        );
        assert!(validate_repair_checksums("v0.2.0", &repair_sums, RepairRequirement::BundledMihomo).is_ok());

        // Zip without mihomo.exe & geoip.metadb must fail under BundledMihomo repair requirement
        assert!(extract_and_verify_zip_with_requirements(
            &zip_path,
            &root.join("stage_repair_missing"),
            &repair_sums,
            RepairRequirement::BundledMihomo,
        )
        .is_err());

        // Zip without antlane.com must fail under CliLauncher repair requirement
        assert!(extract_and_verify_zip_with_requirements(
            &zip_path,
            &root.join("stage_cli_missing"),
            &repair_sums,
            RepairRequirement::CliLauncher,
        )
        .is_err());

        let repair_zip = root.join("repair_ok.zip");
        {
            let f = File::create(&repair_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("antlane.exe", opts).unwrap();
            zw.write_all(gui_bytes).unwrap();
            zw.start_file("antlane-service.exe", opts).unwrap();
            zw.write_all(svc_bytes).unwrap();
            zw.start_file("mihomo.exe", opts).unwrap();
            zw.write_all(mihomo_bytes).unwrap();
            zw.start_file("geoip.metadb", opts).unwrap();
            zw.write_all(geoip_bytes).unwrap();
            zw.finish().unwrap();
        }
        let repair_verified = extract_and_verify_zip_with_requirements(
            &repair_zip,
            &root.join("stage_repair_ok"),
            &repair_sums,
            RepairRequirement::BundledMihomo,
        )
        .expect("complete package with mihomo.exe + geoip.metadb should pass repair verification");
        assert!(repair_verified.contains_key("mihomo.exe"));
        assert!(repair_verified.contains_key("geoip.metadb"));

        let cli_bytes = b"antlane-cli-console-com";
        let mut cli_sums = repair_sums.clone();
        cli_sums.insert(
            "antlane.com".to_string(),
            bytes_to_hex(&Sha256::digest(cli_bytes)),
        );
        assert!(validate_repair_checksums("v0.8.2", &cli_sums, RepairRequirement::CliLauncher).is_ok());
        let cli_repair_zip = root.join("cli_repair_ok.zip");
        {
            let f = File::create(&cli_repair_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("antlane.exe", opts).unwrap();
            zw.write_all(gui_bytes).unwrap();
            zw.start_file("antlane-service.exe", opts).unwrap();
            zw.write_all(svc_bytes).unwrap();
            zw.start_file("antlane.com", opts).unwrap();
            zw.write_all(cli_bytes).unwrap();
            zw.finish().unwrap();
        }
        let cli_verified = extract_and_verify_zip_with_requirements(
            &cli_repair_zip,
            &root.join("stage_cli_ok"),
            &cli_sums,
            RepairRequirement::CliLauncher,
        )
        .expect("complete package with antlane.com should pass CLI repair verification");
        assert!(cli_verified.contains_key("antlane.com"));

        // Archives introducing mihomo.exe and geodata files for 0.2.x must require valid hashes
        // and extract cleanly when listed in SHA256SUMS.txt
        let geodata_zip = root.join("with_mihomo.zip");
        {
            let f = File::create(&geodata_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("antlane.exe", opts).unwrap();
            zw.write_all(gui_bytes).unwrap();
            zw.start_file("antlane-service.exe", opts).unwrap();
            zw.write_all(svc_bytes).unwrap();
            zw.start_file("mihomo.exe", opts).unwrap();
            zw.write_all(mihomo_bytes).unwrap();
            zw.start_file("geoip.metadb", opts).unwrap();
            zw.write_all(geoip_bytes).unwrap();
            zw.finish().unwrap();
        }
        let mut partial_sums = HashMap::new();
        partial_sums.insert("antlane.exe".to_string(), bytes_to_hex(&Sha256::digest(gui_bytes)));
        partial_sums.insert(
            "antlane-service.exe".to_string(),
            bytes_to_hex(&Sha256::digest(svc_bytes)),
        );
        // Missing mihomo.exe / geoip.metadb hash must be rejected
        assert!(extract_and_verify_zip(&geodata_zip, &root.join("stage_no_mihomo_hash"), &partial_sums).is_err());

        partial_sums.insert(
            "mihomo.exe".to_string(),
            bytes_to_hex(&Sha256::digest(mihomo_bytes)),
        );
        partial_sums.insert(
            "geoip.metadb".to_string(),
            bytes_to_hex(&Sha256::digest(geoip_bytes)),
        );
        let stage_with_mihomo = root.join("stage_with_mihomo");
        let verified_mihomo =
            extract_and_verify_zip(&geodata_zip, &stage_with_mihomo, &partial_sums)
                .expect("zip with verified mihomo.exe and geoip.metadb should succeed");
        assert!(verified_mihomo.contains_key("mihomo.exe"));
        assert!(verified_mihomo.contains_key("geoip.metadb"));
        assert!(stage_with_mihomo.join("mihomo.exe").is_file());
        assert!(stage_with_mihomo.join("geoip.metadb").is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn classify_update_proxy_ipc_error_distinguishes_offline_from_permission_errors() {
        let offline_msg = proxy_service_offline_error(crate::tray::AppLocale::ZhCn);
        assert_eq!(
            classify_update_proxy_ipc_error(
                "Service offline or pipe unavailable (os error 2)",
                crate::tray::AppLocale::ZhCn
            ),
            offline_msg
        );
        assert_eq!(
            classify_update_proxy_ipc_error("IPC request timed out", crate::tray::AppLocale::ZhCn),
            offline_msg
        );

        let denied = "无权访问 Antlane 用户操作通道，请确认后台服务正常运行且当前进程未受代理规则管控";
        assert_eq!(
            classify_update_proxy_ipc_error(denied, crate::tray::AppLocale::ZhCn),
            denied
        );
        let admin_required = "该操作需要管理员权限，请以管理员身份重启 Antlane 后重试";
        assert_eq!(
            classify_update_proxy_ipc_error(admin_required, crate::tray::AppLocale::ZhCn),
            admin_required
        );
    }

    #[test]
    fn updater_handshake_handles_ready_early_exit_and_timeout() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "antlane_gui_handshake_{}_{}",
            std::process::id(),
            nonce
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. Ready file present -> Ok
        let ready = dir.join("updater.ready");
        let err_file = dir.join("last-update-error.txt");
        fs::write(&ready, "READY\n").unwrap();
        assert_eq!(
            wait_for_updater_handshake_with_probe(
                &ready,
                &err_file,
                Duration::from_millis(200),
                || false,
            ),
            Ok(())
        );
        fs::remove_file(&ready).unwrap();

        // 2. Updater exits early with lock error recorded in error_file -> UpdaterExited & cleans file
        fs::write(&err_file, "Another Antlane installation is in progress.\n").unwrap();
        let exited = wait_for_updater_handshake_with_probe(
            &ready,
            &err_file,
            Duration::from_millis(200),
            || true,
        );
        assert_eq!(
            exited,
            Err(HandshakeError::UpdaterExited(
                "Another Antlane installation is in progress.".to_string()
            ))
        );
        assert!(!err_file.exists());

        // 3. Timeout while still running -> TimedOutStillRunning
        let timed_out = wait_for_updater_handshake_with_probe(
            &ready,
            &err_file,
            Duration::from_millis(60),
            || false,
        );
        assert!(matches!(
            timed_out,
            Err(HandshakeError::TimedOutStillRunning(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cached_update_check_respects_prerelease_proxy_flag_and_ttl() {
        let state = UpdaterState::new();
        assert!(try_get_cached_check(&state, false, false, Duration::from_secs(60)).is_none());

        let sample = UpdateCheckResult {
            current_version: "0.3.0".to_string(),
            has_update: true,
            latest_version: Some("0.3.1".to_string()),
            latest_tag: Some("v0.3.1".to_string()),
            latest_html_url: None,
            asset_name: None,
            asset_size: None,
            releases: vec![],
            used_proxy_name: None,
        };
        *state.cached_check.lock().unwrap() = Some(CachedCheckResult {
            include_prerelease: false,
            use_proxy: false,
            checked_at: Instant::now(),
            result: sample.clone(),
        });

        let hit = try_get_cached_check(&state, false, false, Duration::from_secs(60)).unwrap();
        assert_eq!(hit.latest_tag.as_deref(), Some("v0.3.1"));

        // Mismatched prerelease channel -> miss
        assert!(try_get_cached_check(&state, true, false, Duration::from_secs(60)).is_none());

        // Mismatched use_proxy flag -> miss
        assert!(try_get_cached_check(&state, false, true, Duration::from_secs(60)).is_none());

        // Expired TTL -> miss
        *state.cached_check.lock().unwrap() = Some(CachedCheckResult {
            include_prerelease: false,
            use_proxy: false,
            checked_at: Instant::now() - Duration::from_secs(120),
            result: sample,
        });
        assert!(try_get_cached_check(&state, false, false, Duration::from_secs(60)).is_none());
    }

    #[test]
    fn has_installable_assets_requires_both_allowed_zip_and_checksums() {
        let ok_rel = make_release("v1.6.2", false, true, true);
        assert!(has_installable_assets(&ok_rel));

        let no_zip = make_release("v1.6.2", false, false, true);
        assert!(!has_installable_assets(&no_zip));

        let no_sums = make_release("v1.6.2", false, true, false);
        assert!(!has_installable_assets(&no_sums));

        let mut evil_rel = make_release("v1.6.2", false, true, true);
        evil_rel.assets[0].browser_download_url = "https://evil.example.com/Antlane-v1.6.2-windows-x64.zip".to_string();
        assert!(!has_installable_assets(&evil_rel));
    }

    #[tokio::test]
    async fn populate_web_assets_for_candidates_distinguishes_no_update_from_asset_failure() {
        let current = semver::Version::parse("1.6.1").unwrap();

        // Only <= current_ver -> NoNewerCandidates
        let mut up_to_date = vec![make_release("v1.6.1", false, false, false)];
        let res_none = populate_web_assets_for_candidates_with(
            &current,
            &mut up_to_date,
            false,
            |_tag| async { Err(GithubHttpError::other("should not be called")) },
        )
        .await;
        assert!(matches!(res_none, WebAssetResolution::NoNewerCandidates));

        // Newer candidate + HTTP failure -> Failed (must trigger fallback, never report up to date)
        let mut newer_err = vec![make_release("v1.6.2", false, false, false)];
        let res_err = populate_web_assets_for_candidates_with(
            &current,
            &mut newer_err,
            false,
            |_tag| async { Err(GithubHttpError::other("timeout")) },
        )
        .await;
        assert!(matches!(res_err, WebAssetResolution::Failed(e) if e.message.contains("timeout")));

        // Newer candidate + empty/missing assets -> Failed
        let mut newer_empty = vec![make_release("v1.6.2", false, false, false)];
        let res_empty = populate_web_assets_for_candidates_with(
            &current,
            &mut newer_empty,
            false,
            |_tag| async { Ok(Vec::new()) },
        )
        .await;
        assert!(matches!(res_empty, WebAssetResolution::Failed(_)));

        // Two newer candidates: newest lacks zip, 2nd has installable zip + SHA256SUMS -> InstallableFound
        let mut two_newer = vec![
            make_release("v1.6.3", false, false, false),
            make_release("v1.6.2", false, false, false),
        ];
        let installable_162 = make_release("v1.6.2", false, true, true).assets;
        let res_fallback = populate_web_assets_for_candidates_with(
            &current,
            &mut two_newer,
            false,
            move |tag| {
                let assets_162 = installable_162.clone();
                async move {
                    if tag == "v1.6.3" {
                        Ok(Vec::new())
                    } else {
                        Ok(assets_162)
                    }
                }
            },
        )
        .await;
        assert!(matches!(res_fallback, WebAssetResolution::InstallableFound));
        assert!(has_installable_assets(&two_newer[1]));
    }

    struct MockReleaseSources {
        manifest: Result<Vec<GitHubRelease>, GithubHttpError>,
        atom: Result<Vec<GitHubRelease>, GithubHttpError>,
        expanded_assets: Result<Vec<GitHubAsset>, GithubHttpError>,
        redirect: Result<String, GithubHttpError>,
        api: Result<Vec<GitHubRelease>, GithubHttpError>,
        api_called: AtomicBool,
    }

    impl MockReleaseSources {
        fn rate_limit_err() -> GithubHttpError {
            GithubHttpError {
                is_rate_limit: true,
                reset_minutes: Some(15),
                message: "rate limited".to_string(),
            }
        }
    }

    impl ReleaseCheckSources for MockReleaseSources {
        async fn fetch_manifest(&self, _url: &str) -> Result<Vec<GitHubRelease>, GithubHttpError> {
            self.manifest.clone()
        }

        async fn fetch_atom(&self) -> Result<Vec<GitHubRelease>, GithubHttpError> {
            self.atom.clone()
        }

        async fn fetch_expanded_assets(&self, _tag: &str) -> Result<Vec<GitHubAsset>, GithubHttpError> {
            self.expanded_assets.clone()
        }

        async fn fetch_latest_tag_redirect(&self) -> Result<String, GithubHttpError> {
            self.redirect.clone()
        }

        async fn fetch_api(&self) -> Result<Vec<GitHubRelease>, GithubHttpError> {
            self.api_called.store(true, Ordering::SeqCst);
            self.api.clone()
        }
    }

    #[tokio::test]
    async fn resolve_releases_stable_does_not_trust_stale_redirect_after_atom_saw_newer_candidate() {
        let current = semver::Version::parse("1.6.1").unwrap();
        let sources = MockReleaseSources {
            manifest: Err(GithubHttpError::other("manifest 404")),
            atom: Ok(vec![make_release("v1.6.2", false, false, false)]),
            expanded_assets: Err(GithubHttpError::other("timeout")),
            redirect: Ok("v1.6.1".to_string()),
            api: Ok(vec![make_release("v1.6.2", false, true, true)]),
            api_called: AtomicBool::new(false),
        };

        let (releases, via) = resolve_releases_for_check_with(&current, false, &sources)
            .await
            .unwrap();
        assert_eq!(via, "api");
        assert!(sources.api_called.load(Ordering::SeqCst));
        let selected = select_updates(&current, releases, false);
        assert_eq!(selected.latest_tag.as_deref(), Some("v1.6.2"));
    }

    #[tokio::test]
    async fn resolve_releases_stable_surfaces_error_when_atom_saw_newer_redirect_stale_and_api_rate_limited() {
        let current = semver::Version::parse("1.6.1").unwrap();
        let sources = MockReleaseSources {
            manifest: Err(GithubHttpError::other("manifest 404")),
            atom: Ok(vec![make_release("v1.6.2", false, false, false)]),
            expanded_assets: Err(GithubHttpError::other("timeout")),
            redirect: Ok("v1.6.1".to_string()),
            api: Err(MockReleaseSources::rate_limit_err()),
            api_called: AtomicBool::new(false),
        };

        let err = resolve_releases_for_check_with(&current, false, &sources)
            .await
            .unwrap_err();
        assert!(err.is_rate_limit);
        assert!(sources.api_called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn resolve_releases_stable_allows_redirect_up_to_date_when_atom_failed() {
        let current = semver::Version::parse("1.6.1").unwrap();
        let sources = MockReleaseSources {
            manifest: Err(GithubHttpError::other("manifest 404")),
            atom: Err(GithubHttpError::other("atom timeout")),
            expanded_assets: Err(GithubHttpError::other("unused")),
            redirect: Ok("v1.6.1".to_string()),
            api: Err(MockReleaseSources::rate_limit_err()),
            api_called: AtomicBool::new(false),
        };

        let (releases, via) = resolve_releases_for_check_with(&current, false, &sources)
            .await
            .unwrap();
        assert_eq!(via, "redirect+web");
        assert!(!sources.api_called.load(Ordering::SeqCst));
        assert!(select_updates(&current, releases, false).latest_tag.is_none());
    }

    #[tokio::test]
    async fn resolve_releases_prerelease_does_not_report_up_to_date_from_stable_manifest_when_all_prerelease_sources_fail() {
        let current = semver::Version::parse("1.6.1").unwrap();
        let sources = MockReleaseSources {
            manifest: Ok(vec![make_release("v1.6.1", false, true, true)]),
            atom: Err(GithubHttpError::other("atom timeout")),
            expanded_assets: Err(GithubHttpError::other("unused")),
            redirect: Err(GithubHttpError::other("unused")),
            api: Err(MockReleaseSources::rate_limit_err()),
            api_called: AtomicBool::new(false),
        };

        let err = resolve_releases_for_check_with(&current, true, &sources)
            .await
            .unwrap_err();
        assert!(err.is_rate_limit);
        assert!(sources.api_called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn resolve_releases_prerelease_accepts_stable_manifest_last_resort_only_when_it_has_installable_update() {
        let current = semver::Version::parse("1.6.1").unwrap();
        let sources = MockReleaseSources {
            manifest: Ok(vec![make_release("v1.6.2", false, true, true)]),
            atom: Err(GithubHttpError::other("atom timeout")),
            expanded_assets: Err(GithubHttpError::other("unused")),
            redirect: Err(GithubHttpError::other("unused")),
            api: Err(MockReleaseSources::rate_limit_err()),
            api_called: AtomicBool::new(false),
        };

        let (releases, via) = resolve_releases_for_check_with(&current, true, &sources)
            .await
            .unwrap();
        assert_eq!(via, "manifest");
        assert!(sources.api_called.load(Ordering::SeqCst));
        assert_eq!(
            select_updates(&current, releases, true).latest_tag.as_deref(),
            Some("v1.6.2")
        );
    }
}
