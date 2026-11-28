use crate::engine::{harden_program_data_dir, harden_program_data_path};
use antlane_common::{
    MihomoConfig, MihomoMode, MihomoStatus, ProxyHealthStatus, ProxyProtocol, ProxyServerConfig,
    BUILTIN_MIHOMO_PROXY_ID,
};
use anyhow::{anyhow, bail, Context, Result};
use serde_yaml::{Mapping, Value};
use std::collections::VecDeque;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{info, warn};
use uuid::Uuid;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const MAX_LOG_LINES: usize = 500;
const MAX_CONTROLLER_RESP_BYTES: usize = 1024 * 1024;
pub const MAX_LOCAL_YAML_BYTES: usize = 6 * 1024 * 1024;

const SYSTEM_FORBIDDEN_EXES: &[&str] = &[
    "antlane.exe",
    "antlane-service.exe",
    "agentwall.exe",
    "agentwall-service.exe",
    "svchost.exe",
    "lsass.exe",
    "services.exe",
    "csrss.exe",
    "wininit.exe",
    "smss.exe",
    "winlogon.exe",
    "system",
];

const CONFLICTING_YAML_KEYS: &[&str] = &[
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "mixed-port",
    "listeners",
    "external-controller",
    "external-controller-tls",
    "external-controller-unix",
    "external-controller-pipe",
    "external-controller-cors",
    "external-ui",
    "external-ui-name",
    "external-ui-url",
    "external-doh-server",
    "secret",
    "authentication",
    "allow-lan",
    "bind-address",
    "tun",
    "ebpf",
    "iptables",
    "routing-mark",
    "geox-url",
    "geo-auto-update",
    "geo-update-interval",
];

struct OwnedMihomoJob(HANDLE);

unsafe impl Send for OwnedMihomoJob {}
unsafe impl Sync for OwnedMihomoJob {}

impl Drop for OwnedMihomoJob {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

fn create_kill_on_close_job() -> Result<OwnedMihomoJob> {
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() || job == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        bail!("CreateJobObjectW failed (win32 error {})", err);
    }

    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ok = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseHandle(job);
        }
        bail!("SetInformationJobObject failed (win32 error {})", err);
    }
    Ok(OwnedMihomoJob(job))
}

fn assign_child_to_job(job: &OwnedMihomoJob, child: &Child) -> Result<()> {
    let Some(raw) = child.raw_handle() else {
        bail!("mihomo child process handle unavailable");
    };
    let ok = unsafe { AssignProcessToJobObject(job.0, raw as HANDLE) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        bail!("AssignProcessToJobObject failed (win32 error {})", err);
    }
    Ok(())
}

pub fn mihomo_config_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(|p| p.join("mihomo.json"))
        .unwrap_or_else(|| PathBuf::from("mihomo.json"))
}

pub fn mihomo_home_dir(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(|p| p.join("mihomo"))
        .unwrap_or_else(|| PathBuf::from("mihomo"))
}

pub fn default_bundled_mihomo_path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(|dir| dir.join("mihomo.exe"))
}

pub fn default_bundled_geoip_path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(|dir| dir.join("geoip.metadb"))
}

pub fn load_mihomo_config(path: &Path) -> MihomoConfig {
    if path.exists() {
        match fs::read_to_string(path) {
            Ok(text) => match serde_json::from_str::<MihomoConfig>(&text) {
                Ok(cfg) => return cfg,
                Err(e) => warn!("Failed parsing mihomo config {}: {}", path.display(), e),
            },
            Err(e) => warn!("Failed reading mihomo config {}: {}", path.display(), e),
        }
    }
    MihomoConfig::default()
}

pub fn save_mihomo_config_file(path: &Path, cfg: &MihomoConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        harden_program_data_dir(parent);
    }
    let tmp = path.with_extension(format!("{}.json.tmp", std::process::id()));
    let json = serde_json::to_string_pretty(cfg)?;
    fs::write(&tmp, json)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    harden_program_data_path(path);
    Ok(())
}

/// Ensures `path` and every existing ancestor directory are free of symlinks / NTFS reparse points.
pub fn validate_path_no_reparse_ancestors(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(ancestor) {
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                bail!(
                    "出于安全限制，路径及其上级目录不允许包含符号链接或重解析点: {}",
                    ancestor.display()
                );
            }
        }
    }
    Ok(())
}

/// Validates a user-provided custom `mihomo.exe` path.
/// Rejects relative paths, UNC paths, parent traversal (`..`), non-`.exe` targets,
/// symlinks/reparse points (on leaf or ancestors), and critical system/Antlane executables.
pub fn validate_custom_binary_path(raw: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("自定义内核路径不能为空");
    }
    let path = Path::new(trimmed);
    if crate::wfp::has_parent_traversal(path) {
        bail!("自定义内核路径不能包含 '..'");
    }
    let norm = crate::wfp::normalize_win_path(path);
    if norm.starts_with("\\\\") {
        bail!("禁止使用 UNC 网络路径作为内核可执行文件");
    }
    let bytes = norm.as_bytes();
    if !(bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\')
    {
        bail!("自定义内核路径必须是完整的本地磁盘绝对路径");
    }
    if !norm.ends_with(".exe") {
        bail!("自定义内核文件必须是 .exe 可执行文件");
    }
    let file_name = norm.rsplit('\\').next().unwrap_or("");
    if SYSTEM_FORBIDDEN_EXES.contains(&file_name) {
        bail!("禁止将系统或 Antlane 核心进程 '{}' 指定为内核", file_name);
    }

    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("找不到指定的内核文件: {}", path.display()))?;
    if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        bail!("出于安全限制，不允许使用符号链接或重解析点作为内核文件");
    }
    if !meta.is_file() {
        bail!("指定路径不是普通可执行文件: {}", path.display());
    }
    validate_path_no_reparse_ancestors(path)?;
    Ok(PathBuf::from(trimmed))
}

pub fn resolve_binary_path(cfg: &MihomoConfig) -> Result<PathBuf> {
    if let Some(custom) = cfg.custom_binary_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return validate_custom_binary_path(custom);
    }
    let bundled =
        default_bundled_mihomo_path().ok_or_else(|| anyhow!("无法定位内置 mihomo.exe 路径"))?;
    if bundled.exists() {
        validate_path_no_reparse_ancestors(&bundled)?;
    }
    Ok(bundled)
}

/// Verifies that `binary_path` is an authentic mihomo executable by running `<bin> -v`
/// inside a Kill-on-Close Job Object and checking its version banner.
pub async fn verify_mihomo_binary_version(binary_path: &Path) -> Result<String> {
    validate_path_no_reparse_ancestors(binary_path)?;
    let job = create_kill_on_close_job()?;
    let mut cmd = Command::new(binary_path);
    cmd.arg("-v")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .creation_flags(CREATE_NO_WINDOW);

    let child = cmd
        .spawn()
        .with_context(|| format!("无法启动内核版本校验 {}: ", binary_path.display()))?;
    assign_child_to_job(&job, &child)?;

    let output = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .map_err(|_| anyhow!("校验内核版本 (-v) 超时"))?
        .map_err(|e| anyhow!("执行内核版本校验失败: {e}"))?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        bail!(
            "所选文件未能通过 mihomo -v 校验 (exit {:?})",
            output.status.code()
        );
    }
    if !combined.to_ascii_lowercase().contains("mihomo") {
        bail!("所选可执行文件不是有效的 mihomo 内核（-v 输出中未包含 mihomo 标识）");
    }
    let banner = combined
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("mihomo")
        .to_string();
    Ok(banner)
}

fn generate_high_entropy_secret() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn allocate_loopback_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn mode_as_str(mode: MihomoMode) -> &'static str {
    match mode {
        MihomoMode::Rule => "rule",
        MihomoMode::Global => "global",
        MihomoMode::Direct => "direct",
    }
}

fn minimal_skeleton_yaml() -> &'static str {
    "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n"
}

/// Parses a Clash/mihomo profile YAML and produces a hardened `runtime.yaml` string:
/// - Forces `tun.enable: false` and strips conflicting/unsafe keys case-insensitively
/// - Discards any untrusted `listeners` and injects only Antlane's authenticated loopback listeners
/// - Strips `dns.listen` and enforces `dns.ipv6` aligned with `block_ipv6_on_proxy`
/// - Synchronizes `mode`, `ipv6`, `external-controller`, and `secret`
pub fn build_runtime_yaml(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    controller_port: u16,
    controller_secret: &str,
) -> Result<String> {
    let source = match profile_yaml {
        Some(raw) if !raw.trim().is_empty() => raw,
        _ => minimal_skeleton_yaml(),
    };

    let parsed: Value = serde_yaml::from_str(source)
        .map_err(|e| anyhow!("YAML 解析失败: {e}"))?;
    let mut root = match parsed {
        Value::Mapping(m) => m,
        _ => bail!("配置文件顶层必须是 YAML Mapping 对象"),
    };

    root.retain(|k, _| {
        !k.as_str()
            .map(|s| {
                CONFLICTING_YAML_KEYS
                    .iter()
                    .any(|bad| s.eq_ignore_ascii_case(bad))
                    || s.eq_ignore_ascii_case("mode")
                    || s.eq_ignore_ascii_case("log-level")
                    || s.eq_ignore_ascii_case("ipv6")
            })
            .unwrap_or(false)
    });

    // Harden nested `dns` block if present in imported YAML: remove `listen` and force `ipv6`
    let dns_key_existing = root
        .keys()
        .find(|k| k.as_str().map(|s| s.eq_ignore_ascii_case("dns")).unwrap_or(false))
        .cloned();
    if let Some(dns_key) = dns_key_existing {
        if let Some(Value::Mapping(dns_map)) = root.get_mut(&dns_key) {
            dns_map.retain(|k, _| {
                !k.as_str()
                    .map(|s| s.eq_ignore_ascii_case("listen") || s.eq_ignore_ascii_case("ipv6"))
                    .unwrap_or(false)
            });
            dns_map.insert(
                Value::String("ipv6".into()),
                Value::Bool(!block_ipv6_on_proxy),
            );
        }
    }

    root.insert(
        Value::String("mode".into()),
        Value::String(mode_as_str(cfg.mode).into()),
    );
    root.insert(Value::String("allow-lan".into()), Value::Bool(false));
    root.insert(
        Value::String("bind-address".into()),
        Value::String("127.0.0.1".into()),
    );
    root.insert(
        Value::String("log-level".into()),
        Value::String("info".into()),
    );
    root.insert(
        Value::String("ipv6".into()),
        Value::Bool(!block_ipv6_on_proxy),
    );
    root.insert(
        Value::String("external-controller".into()),
        Value::String(format!("127.0.0.1:{controller_port}")),
    );
    root.insert(
        Value::String("secret".into()),
        Value::String(controller_secret.to_string()),
    );

    let mut tun_map = Mapping::new();
    tun_map.insert(Value::String("enable".into()), Value::Bool(false));
    root.insert(Value::String("tun".into()), Value::Mapping(tun_map));

    let mut listeners: Vec<Value> = Vec::new();

    let mut internal_user = Mapping::new();
    internal_user.insert(Value::String("username".into()), Value::String("antlane".into()));
    internal_user.insert(
        Value::String("password".into()),
        Value::String(internal_socks_pass.to_string()),
    );
    let mut internal_socks = Mapping::new();
    internal_socks.insert(
        Value::String("name".into()),
        Value::String("antlane-internal-socks".into()),
    );
    internal_socks.insert(Value::String("type".into()), Value::String("socks".into()));
    internal_socks.insert(
        Value::String("port".into()),
        Value::Number(internal_socks_port.into()),
    );
    internal_socks.insert(
        Value::String("listen".into()),
        Value::String("127.0.0.1".into()),
    );
    internal_socks.insert(Value::String("udp".into()), Value::Bool(true));
    internal_socks.insert(
        Value::String("users".into()),
        Value::Sequence(vec![Value::Mapping(internal_user)]),
    );
    listeners.push(Value::Mapping(internal_socks));

    if cfg.mixed_port_enabled && cfg.mixed_port > 0 {
        let mut mixed = Mapping::new();
        mixed.insert(
            Value::String("name".into()),
            Value::String("antlane-mixed".into()),
        );
        mixed.insert(Value::String("type".into()), Value::String("mixed".into()));
        mixed.insert(
            Value::String("port".into()),
            Value::Number(cfg.mixed_port.into()),
        );
        mixed.insert(
            Value::String("listen".into()),
            Value::String("127.0.0.1".into()),
        );
        mixed.insert(Value::String("udp".into()), Value::Bool(true));
        listeners.push(Value::Mapping(mixed));
    }

    root.insert(Value::String("listeners".into()), Value::Sequence(listeners));

    let out = serde_yaml::to_string(&Value::Mapping(root))
        .map_err(|e| anyhow!("序列化运行时 YAML 失败: {e}"))?;
    Ok(out)
}

async fn validate_yaml_with_binary(
    binary_path: &Path,
    home_dir: &Path,
    candidate_path: &Path,
    yaml_text: &str,
) -> Result<()> {
    fs::create_dir_all(home_dir)?;
    harden_program_data_dir(home_dir);
    fs::write(candidate_path, yaml_text)?;
    harden_program_data_path(candidate_path);

    let job = create_kill_on_close_job().inspect_err(|_| {
        let _ = fs::remove_file(candidate_path);
    })?;
    let mut cmd = Command::new(binary_path);
    cmd.arg("-t")
        .arg("-d")
        .arg(home_dir)
        .arg("-f")
        .arg(candidate_path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .creation_flags(CREATE_NO_WINDOW);

    let child = cmd.spawn().map_err(|e| {
        let _ = fs::remove_file(candidate_path);
        anyhow!("无法执行 mihomo 配置测试: {e}")
    })?;
    if let Err(e) = assign_child_to_job(&job, &child) {
        let _ = fs::remove_file(candidate_path);
        return Err(e);
    }

    let output = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .map_err(|_| {
            let _ = fs::remove_file(candidate_path);
            anyhow!("mihomo 配置测试 (-t) 超时")
        })?
        .map_err(|e| {
            let _ = fs::remove_file(candidate_path);
            anyhow!("读取 mihomo 配置测试输出失败: {e}")
        })?;

    if !output.status.success() {
        let _ = fs::remove_file(candidate_path);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = format!("{} {}", stdout.trim(), stderr.trim())
            .trim()
            .to_string();
        bail!(
            "mihomo 配置校验失败 (exit {:?}): {}",
            output.status.code(),
            if detail.is_empty() {
                "未知错误".to_string()
            } else {
                detail
            }
        );
    }

    Ok(())
}

async fn controller_http_request(
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> Result<(u16, Vec<u8>)> {
    let addr = format!("127.0.0.1:{port}");
    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(&addr))
        .await
        .map_err(|_| anyhow!("连接 mihomo 控制接口超时 ({addr})"))?
        .with_context(|| format!("无法连接 mihomo 控制接口 ({addr})"))?;
    let _ = stream.set_nodelay(true);

    controller_http_request_on_stream(&mut stream, port, secret, method, path, json_body).await
}

async fn controller_http_request_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> Result<(u16, Vec<u8>)> {
    let body_bytes = json_body.map(|s| s.as_bytes()).unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n"
    );
    if !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::with_capacity(2048);
    let mut limited = stream.take((MAX_CONTROLLER_RESP_BYTES as u64) + 1);
    tokio::time::timeout(Duration::from_secs(5), limited.read_to_end(&mut raw))
        .await
        .map_err(|_| anyhow!("读取 mihomo 控制接口响应超时"))??;
    if raw.len() > MAX_CONTROLLER_RESP_BYTES {
        bail!("mihomo 控制接口响应体积超过 1 MiB 安全上限");
    }

    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        bail!("mihomo 控制接口返回无效 HTTP 响应");
    };
    let head_str = String::from_utf8_lossy(&raw[..header_end]);
    let status_line = head_str.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("无法解析 HTTP 状态行: {status_line}"))?;

    let mut body = raw[header_end + 4..].to_vec();
    let is_chunked = head_str
        .lines()
        .any(|l| l.to_ascii_lowercase().contains("transfer-encoding: chunked"));
    if is_chunked {
        body = decode_chunked_body(&body).unwrap_or(body);
    }

    Ok((status_code, body))
}

fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let rel_crlf = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf]).ok()?.trim();
        let size_hex = size_line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Some(out)
}

pub async fn fetch_controller_version(port: u16, secret: &str) -> Result<String> {
    let (status, body) = controller_http_request(port, secret, "GET", "/version", None).await?;
    parse_version_response(status, &body)
}

fn parse_version_response(status: u16, body: &[u8]) -> Result<String> {
    if !(200..300).contains(&status) {
        bail!(
            "mihomo /version 返回异常状态 {}: {}",
            status,
            String::from_utf8_lossy(body).trim()
        );
    }
    let val: serde_json::Value = serde_json::from_slice(body)
        .with_context(|| "解析 mihomo /version JSON 失败")?;
    let ver = val
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    Ok(ver)
}

pub async fn hot_reload_controller_config(
    port: u16,
    secret: &str,
    runtime_yaml_path: &Path,
) -> Result<()> {
    let payload = serde_json::json!({
        "path": runtime_yaml_path.to_string_lossy().into_owned(),
    })
    .to_string();
    let (status, body) =
        controller_http_request(port, secret, "PUT", "/configs?force=true", Some(&payload))
            .await?;
    parse_reload_response(status, &body)
}

fn parse_reload_response(status: u16, body: &[u8]) -> Result<()> {
    if !(200..300).contains(&status) {
        bail!(
            "mihomo 热重载失败 (HTTP {}): {}",
            status,
            String::from_utf8_lossy(body).trim()
        );
    }
    Ok(())
}

struct RuntimeEndpointParams<'a> {
    internal_socks_port: u16,
    internal_socks_pass: &'a str,
    controller_port: u16,
    controller_secret: &'a str,
}

struct MihomoRuntime {
    child: Child,
    _job: OwnedMihomoJob,
    pid: u32,
    binary_path: PathBuf,
    controller_port: u16,
    controller_secret: String,
    internal_socks_port: u16,
    internal_socks_pass: String,
    mixed_port: Option<u16>,
}

pub struct MihomoManager {
    config_file_path: PathBuf,
    home_dir: PathBuf,
    config: RwLock<MihomoConfig>,
    lifecycle_lock: AsyncMutex<()>,
    runtime: AsyncMutex<Option<MihomoRuntime>>,
    published_pid: Arc<AtomicU32>,
    published_proxy: RwLock<Option<ProxyServerConfig>>,
    published_controller: RwLock<Option<(u16, String)>>,
    published_version: RwLock<Option<String>>,
    published_ports: RwLock<(Option<u16>, Option<u16>, Option<u16>)>,
    last_error: RwLock<Option<String>>,
    logs: Arc<Mutex<VecDeque<String>>>,
    reload_grace_until: Mutex<Option<Instant>>,
    consecutive_failures: Mutex<u32>,
    next_restart_at: Mutex<Option<Instant>>,
}

impl MihomoManager {
    pub fn new(config_path: &Path, published_pid: Arc<AtomicU32>) -> Arc<Self> {
        let cfg_file = mihomo_config_path(config_path);
        let home_dir = mihomo_home_dir(config_path);
        let cfg = load_mihomo_config(&cfg_file);
        let mgr = Arc::new(Self {
            config_file_path: cfg_file,
            home_dir,
            config: RwLock::new(cfg),
            lifecycle_lock: AsyncMutex::new(()),
            runtime: AsyncMutex::new(None),
            published_pid,
            published_proxy: RwLock::new(None),
            published_controller: RwLock::new(None),
            published_version: RwLock::new(None),
            published_ports: RwLock::new((None, None, None)),
            last_error: RwLock::new(None),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES))),
            reload_grace_until: Mutex::new(None),
            consecutive_failures: Mutex::new(0),
            next_restart_at: Mutex::new(None),
        });
        mgr.prepare_home_dir_and_geoip();
        mgr
    }

    pub fn staged_custom_binary_path(&self) -> PathBuf {
        self.home_dir.join("custom-mihomo.exe")
    }

    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    pub fn profile_yaml_path(&self) -> PathBuf {
        self.home_dir.join("profile.yaml")
    }

    pub fn runtime_yaml_path(&self) -> PathBuf {
        self.home_dir.join("runtime.yaml")
    }

    pub fn config(&self) -> MihomoConfig {
        self.config.read().unwrap().clone()
    }

    pub fn active_binary_path(&self) -> Option<PathBuf> {
        let cfg = self.config.read().unwrap().clone();
        resolve_binary_path(&cfg).ok()
    }

    pub fn runtime_pid(&self) -> u32 {
        self.published_pid.load(Ordering::Relaxed)
    }

    pub fn runtime_proxy(&self) -> Option<ProxyServerConfig> {
        self.published_proxy.read().unwrap().clone()
    }

    pub fn is_in_reload_grace(&self) -> bool {
        let guard = self.reload_grace_until.lock().unwrap();
        guard
            .map(|deadline| Instant::now() < deadline)
            .unwrap_or(false)
    }

    pub fn recent_logs(&self, limit: usize) -> Vec<String> {
        let guard = self.logs.lock().unwrap();
        let take_n = limit.min(guard.len());
        let skip = guard.len().saturating_sub(take_n);
        guard.iter().skip(skip).cloned().collect()
    }

    fn push_log(logs: &Mutex<VecDeque<String>>, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut guard = logs.lock().unwrap();
        if guard.len() >= MAX_LOG_LINES {
            guard.pop_front();
        }
        guard.push_back(trimmed.to_string());
    }

    fn prepare_home_dir_and_geoip(&self) {
        if let Err(e) = fs::create_dir_all(&self.home_dir) {
            warn!("Failed creating mihomo home dir {}: {}", self.home_dir.display(), e);
            return;
        }
        harden_program_data_dir(&self.home_dir);

        let Some(bundled_geoip) = default_bundled_geoip_path() else {
            return;
        };
        if !bundled_geoip.is_file() {
            return;
        }
        let dst_geoip = self.home_dir.join("geoip.metadb");
        let should_copy = match (fs::metadata(&bundled_geoip), fs::metadata(&dst_geoip)) {
            (Ok(src_m), Ok(dst_m)) => {
                let src_mod = src_m.modified().ok();
                let dst_mod = dst_m.modified().ok();
                matches!((src_mod, dst_mod), (Some(s), Some(d)) if s > d) || dst_m.len() == 0
            }
            (Ok(_), Err(_)) => true,
            _ => false,
        };
        if should_copy {
            match fs::copy(&bundled_geoip, &dst_geoip) {
                Ok(_) => {
                    harden_program_data_path(&dst_geoip);
                    info!("Copied bundled geoip.metadb to {}", dst_geoip.display());
                }
                Err(e) => warn!("Failed copying bundled geoip.metadb: {}", e),
            }
        }
    }

    fn clear_published_state(&self) {
        self.published_pid.store(0, Ordering::SeqCst);
        *self.published_proxy.write().unwrap() = None;
        *self.published_controller.write().unwrap() = None;
        *self.published_version.write().unwrap() = None;
        *self.published_ports.write().unwrap() = (None, None, None);
    }

    fn read_profile_yaml(&self) -> Option<String> {
        let p = self.profile_yaml_path();
        fs::read_to_string(p).ok()
    }

    async fn generate_and_validate_runtime_yaml(
        &self,
        binary_path: &Path,
        cfg: &MihomoConfig,
        block_ipv6_on_proxy: bool,
        endpoints: RuntimeEndpointParams<'_>,
    ) -> Result<PathBuf> {
        let profile = self.read_profile_yaml();
        let yaml_text = build_runtime_yaml(
            profile.as_deref(),
            cfg,
            block_ipv6_on_proxy,
            endpoints.internal_socks_port,
            endpoints.internal_socks_pass,
            endpoints.controller_port,
            endpoints.controller_secret,
        )?;
        let candidate = self
            .home_dir
            .join(format!("runtime.candidate.{}.yaml", Uuid::new_v4().simple()));
        validate_yaml_with_binary(binary_path, &self.home_dir, &candidate, &yaml_text).await?;
        let final_path = self.runtime_yaml_path();
        if let Err(e) = fs::rename(&candidate, &final_path) {
            let _ = fs::remove_file(&candidate);
            return Err(e.into());
        }
        harden_program_data_path(&final_path);
        Ok(final_path)
    }

    pub async fn start(&self, block_ipv6_on_proxy: bool) -> Result<()> {
        let _life = self.lifecycle_lock.lock().await;
        self.start_locked(block_ipv6_on_proxy).await
    }

    async fn start_locked(&self, block_ipv6_on_proxy: bool) -> Result<()> {
        let mut rt_guard = self.runtime.lock().await;
        if let Some(rt) = rt_guard.as_mut() {
            if matches!(rt.child.try_wait(), Ok(None)) {
                return Ok(());
            }
            *rt_guard = None;
            self.clear_published_state();
        }

        self.prepare_home_dir_and_geoip();
        let cfg = self.config.read().unwrap().clone();
        let binary_path = match resolve_binary_path(&cfg) {
            Ok(p) => p,
            Err(e) => {
                *self.last_error.write().unwrap() = Some(e.to_string());
                return Err(e);
            }
        };
        if !binary_path.is_file() {
            let msg = format!("未找到 mihomo 内核文件: {}", binary_path.display());
            *self.last_error.write().unwrap() = Some(msg.clone());
            bail!(msg);
        }

        let controller_port = allocate_loopback_port()?;
        let internal_socks_port = allocate_loopback_port()?;
        let controller_secret = generate_high_entropy_secret();
        let internal_socks_pass = generate_high_entropy_secret();

        let runtime_yaml = match self
            .generate_and_validate_runtime_yaml(
                &binary_path,
                &cfg,
                block_ipv6_on_proxy,
                RuntimeEndpointParams {
                    internal_socks_port,
                    internal_socks_pass: &internal_socks_pass,
                    controller_port,
                    controller_secret: &controller_secret,
                },
            )
            .await
        {
            Ok(p) => p,
            Err(e) => {
                *self.last_error.write().unwrap() = Some(e.to_string());
                return Err(e);
            }
        };

        let job = create_kill_on_close_job()?;
        let mut cmd = Command::new(&binary_path);
        cmd.arg("-d")
            .arg(&self.home_dir)
            .arg("-f")
            .arg(&runtime_yaml)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let msg = format!("启动 mihomo 进程失败: {e}");
                *self.last_error.write().unwrap() = Some(msg.clone());
                return Err(anyhow!(msg));
            }
        };

        if let Err(e) = assign_child_to_job(&job, &child) {
            let _ = child.kill().await;
            let msg = e.to_string();
            *self.last_error.write().unwrap() = Some(msg.clone());
            return Err(anyhow!(msg));
        }

        let pid = child.id().unwrap_or(0);
        if let Some(stdout) = child.stdout.take() {
            let logs = Arc::clone(&self.logs);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    Self::push_log(&logs, &line);
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let logs = Arc::clone(&self.logs);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    Self::push_log(&logs, &format!("[stderr] {line}"));
                }
            });
        }

        // Publish PID immediately so WinDivert ignores mihomo outbound packets during startup!
        self.published_pid.store(pid, Ordering::SeqCst);
        let internal_proxy = ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "Built-in mihomo".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: internal_socks_port,
            username: Some("antlane".into()),
            password: Some(internal_socks_pass.clone()),
            udp_enabled: true,
        };
        *self.published_proxy.write().unwrap() = Some(internal_proxy);
        *self.published_controller.write().unwrap() =
            Some((controller_port, controller_secret.clone()));
        let mixed_effective = if cfg.mixed_port_enabled && cfg.mixed_port > 0 {
            Some(cfg.mixed_port)
        } else {
            None
        };
        *self.published_ports.write().unwrap() = (
            Some(internal_socks_port),
            Some(controller_port),
            mixed_effective,
        );

        let mut version = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                self.clear_published_state();
                let tail = self.recent_logs(5).join(" | ");
                let msg = format!(
                    "mihomo 启动后立即退出 (status={:?}){}",
                    status.code(),
                    if tail.is_empty() {
                        String::new()
                    } else {
                        format!(": {tail}")
                    }
                );
                *self.last_error.write().unwrap() = Some(msg.clone());
                bail!(msg);
            }
            if let Ok(ver) = fetch_controller_version(controller_port, &controller_secret).await {
                version = Some(ver);
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        if version.is_none() {
            let _ = child.kill().await;
            self.clear_published_state();
            let tail = self.recent_logs(5).join(" | ");
            let msg = format!(
                "mihomo 控制面未在 5 秒内就绪{}",
                if tail.is_empty() {
                    String::new()
                } else {
                    format!(": {tail}")
                }
            );
            *self.last_error.write().unwrap() = Some(msg.clone());
            bail!(msg);
        }

        *self.published_version.write().unwrap() = version.clone();
        *self.last_error.write().unwrap() = None;
        *self.consecutive_failures.lock().unwrap() = 0;
        *self.next_restart_at.lock().unwrap() = None;

        info!(
            "Started built-in mihomo sidecar (pid={}, version={}, socks=127.0.0.1:{}, ctrl=127.0.0.1:{})",
            pid,
            version.as_deref().unwrap_or("unknown"),
            internal_socks_port,
            controller_port
        );

        *rt_guard = Some(MihomoRuntime {
            child,
            _job: job,
            pid,
            binary_path,
            controller_port,
            controller_secret,
            internal_socks_port,
            internal_socks_pass,
            mixed_port: mixed_effective,
        });

        Ok(())
    }

    pub async fn stop(&self) {
        let _life = self.lifecycle_lock.lock().await;
        self.stop_locked().await;
    }

    async fn stop_locked(&self) {
        let mut rt_guard = self.runtime.lock().await;
        if let Some(mut rt) = rt_guard.take() {
            let pid = rt.pid;
            let _ = rt.child.kill().await;
            let _ = rt.child.wait().await;
            info!("Stopped built-in mihomo sidecar (pid={})", pid);
        }
        self.clear_published_state();
    }

    pub async fn reload(&self, block_ipv6_on_proxy: bool) -> Result<()> {
        let _life = self.lifecycle_lock.lock().await;
        self.reload_locked(block_ipv6_on_proxy).await
    }

    async fn reload_locked(&self, block_ipv6_on_proxy: bool) -> Result<()> {
        let cfg = self.config.read().unwrap().clone();
        if !cfg.enabled {
            self.stop_locked().await;
            return Ok(());
        }

        let target_bin = resolve_binary_path(&cfg)?;
        let need_restart = {
            let mut rt_guard = self.runtime.lock().await;
            match rt_guard.as_mut() {
                None => true,
                Some(rt) => {
                    if !matches!(rt.child.try_wait(), Ok(None)) {
                        *rt_guard = None;
                        self.clear_published_state();
                        true
                    } else {
                        rt.binary_path != target_bin
                    }
                }
            }
        };

        if need_restart {
            self.stop_locked().await;
            return self.start_locked(block_ipv6_on_proxy).await;
        }

        {
            let mut grace = self.reload_grace_until.lock().unwrap();
            *grace = Some(Instant::now() + Duration::from_secs(6));
        }

        let (binary_path, ctrl_port, ctrl_secret, socks_port, socks_pass) = {
            let rt_guard = self.runtime.lock().await;
            let rt = rt_guard
                .as_ref()
                .ok_or_else(|| anyhow!("mihomo 运行时不可用"))?;
            (
                rt.binary_path.clone(),
                rt.controller_port,
                rt.controller_secret.clone(),
                rt.internal_socks_port,
                rt.internal_socks_pass.clone(),
            )
        };

        let runtime_yaml = self
            .generate_and_validate_runtime_yaml(
                &binary_path,
                &cfg,
                block_ipv6_on_proxy,
                RuntimeEndpointParams {
                    internal_socks_port: socks_port,
                    internal_socks_pass: &socks_pass,
                    controller_port: ctrl_port,
                    controller_secret: &ctrl_secret,
                },
            )
            .await
            .inspect_err(|e| {
                *self.last_error.write().unwrap() = Some(e.to_string());
            })?;

        hot_reload_controller_config(ctrl_port, &ctrl_secret, &runtime_yaml)
            .await
            .inspect_err(|e| {
                *self.last_error.write().unwrap() = Some(e.to_string());
            })?;

        let mixed_effective = if cfg.mixed_port_enabled && cfg.mixed_port > 0 {
            Some(cfg.mixed_port)
        } else {
            None
        };
        {
            let mut rt_guard = self.runtime.lock().await;
            if let Some(rt) = rt_guard.as_mut() {
                rt.mixed_port = mixed_effective;
            }
        }
        *self.published_ports.write().unwrap() =
            (Some(socks_port), Some(ctrl_port), mixed_effective);
        *self.last_error.write().unwrap() = None;
        info!("Hot-reloaded built-in mihomo configuration");
        Ok(())
    }

    pub async fn save_config(
        &self,
        mut new_cfg: MihomoConfig,
        block_ipv6_on_proxy: bool,
        caller_elevated: bool,
    ) -> Result<()> {
        let _life = self.lifecycle_lock.lock().await;

        if new_cfg.mixed_port_enabled && new_cfg.mixed_port == 0 {
            bail!("Mixed 端口必须在 1..=65535 之间");
        }

        let existing_cfg = self.config.read().unwrap().clone();
        // Preserve active_profile_name managed by import_local_yaml if caller sent empty
        if new_cfg.active_profile_name.is_none() {
            new_cfg.active_profile_name = existing_cfg.active_profile_name.clone();
        }

        let incoming_custom = new_cfg
            .custom_binary_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let staged_path = self.staged_custom_binary_path();
        let staged_norm = crate::wfp::normalize_win_path(&staged_path);
        let existing_norm = existing_cfg
            .custom_binary_path
            .as_deref()
            .map(|s| crate::wfp::normalize_win_path(Path::new(s)));

        let mut remove_staged_after_stop = false;

        match incoming_custom {
            Some(ref src_raw) => {
                let src_norm = crate::wfp::normalize_win_path(Path::new(src_raw));
                let matches_existing = existing_norm.as_deref() == Some(src_norm.as_str());
                let matches_staged = src_norm == staged_norm && staged_path.is_file();

                if matches_existing && matches_staged {
                    new_cfg.custom_binary_path = Some(staged_path.to_string_lossy().into_owned());
                } else {
                    if !caller_elevated {
                        bail!("设置或更换自定义 mihomo 内核需要管理员权限，请通过 UAC 授权");
                    }
                    let validated_src = validate_custom_binary_path(src_raw)?;
                    self.prepare_home_dir_and_geoip();
                    let candidate_bin = self
                        .home_dir
                        .join(format!("custom-mihomo.{}.exe.tmp", Uuid::new_v4().simple()));
                    fs::copy(&validated_src, &candidate_bin).with_context(|| {
                        format!(
                            "复制自定义内核文件失败 ({} -> {})",
                            validated_src.display(),
                            candidate_bin.display()
                        )
                    })?;
                    harden_program_data_path(&candidate_bin);

                    if let Err(e) = verify_mihomo_binary_version(&candidate_bin).await {
                        let _ = fs::remove_file(&candidate_bin);
                        return Err(e);
                    }

                    // Stop current sidecar if it holds the target staged binary before replacing
                    let holding_staged = {
                        let rt_guard = self.runtime.lock().await;
                        rt_guard
                            .as_ref()
                            .map(|rt| crate::wfp::normalize_win_path(&rt.binary_path) == staged_norm)
                            .unwrap_or(false)
                    };
                    if holding_staged {
                        self.stop_locked().await;
                    }

                    if let Err(e) = fs::rename(&candidate_bin, &staged_path) {
                        let _ = fs::remove_file(&candidate_bin);
                        return Err(anyhow!("安装自定义 mihomo 内核失败: {e}"));
                    }
                    harden_program_data_path(&staged_path);
                    new_cfg.custom_binary_path = Some(staged_path.to_string_lossy().into_owned());
                }
            }
            None => {
                new_cfg.custom_binary_path = None;
                if existing_cfg.custom_binary_path.is_some() || staged_path.exists() {
                    remove_staged_after_stop = true;
                }
            }
        }

        {
            let mut guard = self.config.write().unwrap();
            save_mihomo_config_file(&self.config_file_path, &new_cfg)?;
            *guard = new_cfg.clone();
        }
        *self.consecutive_failures.lock().unwrap() = 0;
        *self.next_restart_at.lock().unwrap() = None;

        if remove_staged_after_stop {
            self.stop_locked().await;
            let _ = fs::remove_file(&staged_path);
        }

        if new_cfg.enabled {
            self.reload_locked(block_ipv6_on_proxy).await?;
        } else {
            self.stop_locked().await;
            *self.last_error.write().unwrap() = None;
        }
        Ok(())
    }

    pub async fn import_local_yaml(
        &self,
        name: String,
        yaml_content: String,
        block_ipv6_on_proxy: bool,
    ) -> Result<()> {
        let _life = self.lifecycle_lock.lock().await;

        if yaml_content.len() > MAX_LOCAL_YAML_BYTES {
            bail!("YAML 配置文件体积超过 6 MB 上限");
        }
        let clean_name = Path::new(name.trim())
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("profile.yaml")
            .to_string();

        let cfg = self.config.read().unwrap().clone();
        let test_socks = allocate_loopback_port().unwrap_or(19091);
        let test_ctrl = allocate_loopback_port().unwrap_or(19092);
        let candidate_yaml = build_runtime_yaml(
            Some(&yaml_content),
            &cfg,
            block_ipv6_on_proxy,
            test_socks,
            "validate-pass",
            test_ctrl,
            "validate-secret",
        )?;

        if let Ok(bin) = resolve_binary_path(&cfg) {
            if bin.is_file() {
                let candidate_path = self
                    .home_dir
                    .join(format!("import.candidate.{}.yaml", Uuid::new_v4().simple()));
                let res =
                    validate_yaml_with_binary(&bin, &self.home_dir, &candidate_path, &candidate_yaml)
                        .await;
                let _ = fs::remove_file(&candidate_path);
                res?;
            }
        }

        self.prepare_home_dir_and_geoip();
        let profile_path = self.profile_yaml_path();
        let tmp_path = self
            .home_dir
            .join(format!("profile.{}.yaml.tmp", Uuid::new_v4().simple()));
        fs::write(&tmp_path, yaml_content.as_bytes())?;
        if let Err(e) = fs::rename(&tmp_path, &profile_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        harden_program_data_path(&profile_path);

        {
            let mut guard = self.config.write().unwrap();
            guard.active_profile_name = Some(clean_name);
            save_mihomo_config_file(&self.config_file_path, &guard)?;
        }
        *self.consecutive_failures.lock().unwrap() = 0;
        *self.next_restart_at.lock().unwrap() = None;

        if cfg.enabled {
            self.reload_locked(block_ipv6_on_proxy).await?;
        }
        Ok(())
    }

    pub async fn probe_health(&self) -> ProxyHealthStatus {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let cfg = self.config.read().unwrap().clone();
        if !cfg.enabled {
            return ProxyHealthStatus {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                healthy: false,
                latency_ms: None,
                last_checked_ms: now_ms,
                last_error: Some("内置 mihomo 未启用".into()),
            };
        }

        let proxy_opt = self.published_proxy.read().unwrap().clone();
        let ctrl_opt = self.published_controller.read().unwrap().clone();
        let (Some(proxy), Some((ctrl_port, ctrl_secret))) = (proxy_opt, ctrl_opt) else {
            let err = self
                .last_error
                .read()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "内置 mihomo 未运行".into());
            return ProxyHealthStatus {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                healthy: false,
                latency_ms: None,
                last_checked_ms: now_ms,
                last_error: Some(err),
            };
        };

        let ctrl_ok = fetch_controller_version(ctrl_port, &ctrl_secret).await;
        let socks_probe = crate::proxy_client::probe_proxy(&proxy).await;

        match (ctrl_ok, socks_probe.healthy) {
            (Ok(ver), true) => {
                *self.published_version.write().unwrap() = Some(ver);
                socks_probe
            }
            (Err(e), _) => ProxyHealthStatus {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                healthy: false,
                latency_ms: None,
                last_checked_ms: now_ms,
                last_error: Some(e.to_string()),
            },
            (_, false) => ProxyHealthStatus {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                healthy: false,
                latency_ms: None,
                last_checked_ms: now_ms,
                last_error: Some(
                    socks_probe
                        .last_error
                        .unwrap_or_else(|| "内部 SOCKS5 通道探活失败".into()),
                ),
            },
        }
    }

    /// Checks whether the supervised `mihomo.exe` exited unexpectedly and restarts with backoff.
    /// Returns `true` if runtime availability changed.
    pub async fn reconcile_watchdog(&self, block_ipv6_on_proxy: bool) -> bool {
        let Ok(_life) = self.lifecycle_lock.try_lock() else {
            return false;
        };

        let enabled = self.config.read().unwrap().enabled;
        if !enabled {
            let was_running = self.published_pid.load(Ordering::Relaxed) != 0;
            if was_running {
                self.stop_locked().await;
                return true;
            }
            return false;
        }

        let exited_status = {
            let mut rt_guard = self.runtime.lock().await;
            if let Some(rt) = rt_guard.as_mut() {
                match rt.child.try_wait() {
                    Ok(None) => return false,
                    Ok(Some(st)) => {
                        *rt_guard = None;
                        Some(format!("exit {:?}", st.code()))
                    }
                    Err(e) => {
                        *rt_guard = None;
                        Some(format!("wait error: {e}"))
                    }
                }
            } else {
                None
            }
        };

        let mut state_changed = false;
        if let Some(reason) = exited_status {
            self.clear_published_state();
            state_changed = true;
            let tail = self.recent_logs(3).join(" | ");
            let msg = format!(
                "mihomo 意外退出 ({reason}){}",
                if tail.is_empty() {
                    String::new()
                } else {
                    format!(": {tail}")
                }
            );
            warn!("{}", msg);
            *self.last_error.write().unwrap() = Some(msg);
        }

        let should_restart = {
            let next_guard = self.next_restart_at.lock().unwrap();
            next_guard.map(|t| Instant::now() >= t).unwrap_or(true)
        };
        if !should_restart {
            return state_changed;
        }

        match self.start_locked(block_ipv6_on_proxy).await {
            Ok(()) => true,
            Err(_) => {
                let mut fails = self.consecutive_failures.lock().unwrap();
                *fails = fails.saturating_add(1);
                let backoff_secs = match *fails {
                    1 => 1,
                    2 => 2,
                    3 => 5,
                    _ => 10,
                };
                *self.next_restart_at.lock().unwrap() =
                    Some(Instant::now() + Duration::from_secs(backoff_secs));
                state_changed
            }
        }
    }

    pub async fn status(&self) -> MihomoStatus {
        let cfg = self.config.read().unwrap().clone();
        let resolved_bin = resolve_binary_path(&cfg).ok();
        let binary_exists = resolved_bin.as_ref().map(|p| p.is_file()).unwrap_or(false);
        let pid_val = self.published_pid.load(Ordering::Relaxed);
        let running = pid_val != 0;
        let (internal_socks_port, controller_port, mixed_port) =
            *self.published_ports.read().unwrap();
        let version = self.published_version.read().unwrap().clone();
        let last_error = self.last_error.read().unwrap().clone();

        MihomoStatus {
            enabled: cfg.enabled,
            running,
            pid: if running { Some(pid_val) } else { None },
            version,
            binary_path: resolved_bin.map(|p| p.to_string_lossy().into_owned()),
            binary_exists,
            has_profile: self.profile_yaml_path().is_file(),
            active_profile_name: cfg.active_profile_name.clone(),
            internal_socks_port,
            controller_port,
            mixed_port,
            last_error,
            config: cfg,
        }
    }
}

/// Offline elevated helper used by `antlane-service.exe set-mihomo-binary` when the daemon is not running.
pub async fn install_custom_mihomo_binary_offline(
    config_path: &Path,
    source_path: Option<&str>,
) -> Result<()> {
    let mgr = MihomoManager::new(config_path, Arc::new(AtomicU32::new(0)));
    let mut cfg = mgr.config();
    cfg.custom_binary_path = source_path.map(str::to_string);
    mgr.save_config(cfg, true, true).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_yaml_sanitizes_ports_forces_tun_off_and_respects_ipv6() {
        let user_yaml = r#"
port: 7890
socks-port: 7891
mixed-port: 7892
allow-lan: true
bind-address: "*"
external-controller: 0.0.0.0:9090
external-ui-url: https://evil.example/ui.zip
geox-url:
  geoip: https://evil.example/geoip.metadb
geo-auto-update: true
secret: leaked-secret
ipv6: true
TUN:
  enable: true
  stack: system
dns:
  enable: true
  listen: 0.0.0.0:53
  ipv6: true
listeners:
  - name: antlane-internal-socks
    type: socks
    port: 1234
  - name: rogue-tun
    type: tun
    device: evil0
  - name: custom-user-http
    type: http
    listen: 0.0.0.0
    port: 18080
proxies:
  - name: node-a
    type: socks5
    server: 1.2.3.4
    port: 1080
rules:
  - MATCH,DIRECT
"#;
        let cfg = MihomoConfig {
            enabled: true,
            custom_binary_path: None,
            mode: MihomoMode::Global,
            mixed_port_enabled: true,
            mixed_port: 7897,
            active_profile_name: Some("test.yaml".into()),
        };

        let out = build_runtime_yaml(
            Some(user_yaml),
            &cfg,
            true,
            23456,
            "internal-pass",
            23457,
            "ctrl-secret",
        )
        .expect("build_runtime_yaml should succeed");

        let val: Value = serde_yaml::from_str(&out).unwrap();
        let map = val.as_mapping().unwrap();

        assert_eq!(map.get("mode").and_then(|v| v.as_str()), Some("global"));
        assert_eq!(map.get("allow-lan").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(
            map.get("bind-address").and_then(|v| v.as_str()),
            Some("127.0.0.1")
        );
        assert_eq!(map.get("ipv6").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(
            map.get("external-controller").and_then(|v| v.as_str()),
            Some("127.0.0.1:23457")
        );
        assert_eq!(
            map.get("secret").and_then(|v| v.as_str()),
            Some("ctrl-secret")
        );
        assert!(map.get("port").is_none());
        assert!(map.get("socks-port").is_none());
        assert!(map.get("mixed-port").is_none());
        assert!(map.get("external-ui-url").is_none());
        assert!(map.get("geox-url").is_none());
        assert!(map.get("geo-auto-update").is_none());
        assert!(map.get("TUN").is_none());

        let tun_enable = map
            .get("tun")
            .and_then(|v| v.as_mapping())
            .and_then(|m| m.get("enable"))
            .and_then(|v| v.as_bool());
        assert_eq!(tun_enable, Some(false));

        let dns_map = map.get("dns").and_then(|v| v.as_mapping()).unwrap();
        assert!(dns_map.get("listen").is_none());
        assert_eq!(dns_map.get("ipv6").and_then(|v| v.as_bool()), Some(false));

        // Untrusted listeners (including rogue-tun and 0.0.0.0 listeners) must be completely discarded
        let listeners = map.get("listeners").and_then(|v| v.as_sequence()).unwrap();
        assert_eq!(listeners.len(), 2);
        assert_eq!(
            listeners[0].as_mapping().unwrap().get("name").and_then(|v| v.as_str()),
            Some("antlane-internal-socks")
        );
        assert_eq!(
            listeners[0].as_mapping().unwrap().get("port").and_then(|v| v.as_u64()),
            Some(23456)
        );
        assert_eq!(
            listeners[1].as_mapping().unwrap().get("name").and_then(|v| v.as_str()),
            Some("antlane-mixed")
        );
        assert_eq!(
            listeners[1].as_mapping().unwrap().get("port").and_then(|v| v.as_u64()),
            Some(7897)
        );

        // With block_ipv6_on_proxy = false, ipv6 should become true
        let out_v6 = build_runtime_yaml(
            None,
            &MihomoConfig::default(),
            false,
            24000,
            "p",
            24001,
            "s",
        )
        .unwrap();
        let val_v6: Value = serde_yaml::from_str(&out_v6).unwrap();
        assert_eq!(val_v6.get("ipv6").and_then(|v| v.as_bool()), Some(true));
        let listeners_v6 = val_v6.get("listeners").and_then(|v| v.as_sequence()).unwrap();
        assert_eq!(listeners_v6.len(), 1);
    }

    #[test]
    fn custom_binary_path_validation_rejects_unsafe_paths() {
        assert!(validate_custom_binary_path("").is_err());
        assert!(validate_custom_binary_path("mihomo.exe").is_err());
        assert!(validate_custom_binary_path(r"\\fileserver\share\mihomo.exe").is_err());
        assert!(validate_custom_binary_path(r"C:\tools\..\mihomo.exe").is_err());
        assert!(validate_custom_binary_path(r"C:\tools\mihomo.bat").is_err());
        assert!(validate_custom_binary_path(r"C:\Windows\System32\svchost.exe").is_err());
        assert!(validate_custom_binary_path(r"C:\tools\antlane-service.exe").is_err());

        let dir = std::env::temp_dir().join(format!("antlane_mihomo_bin_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("custom-mihomo.exe");
        fs::write(&bin, b"MZ").unwrap();

        let ok = validate_custom_binary_path(&bin.to_string_lossy()).expect("valid exe path");
        assert_eq!(ok, bin);

        // NTFS junction ancestor must be rejected to prevent TOCTOU directory swap
        let target_dir = dir.join("real_sub");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("m.exe"), b"MZ").unwrap();
        let junction_dir = dir.join("junc_sub");
        let mk = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_dir.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .output();
        if let Ok(out) = mk {
            if out.status.success() {
                let via_junction = junction_dir.join("m.exe");
                assert!(validate_custom_binary_path(&via_junction.to_string_lossy()).is_err());
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mihomo_config_save_and_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("antlane_mihomo_cfg_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("mihomo.json");

        let cfg = MihomoConfig {
            enabled: true,
            custom_binary_path: Some(r"D:\Tools\mihomo-alpha.exe".into()),
            mode: MihomoMode::Rule,
            mixed_port_enabled: true,
            mixed_port: 17897,
            active_profile_name: Some("airport.yaml".into()),
        };
        save_mihomo_config_file(&cfg_path, &cfg).unwrap();
        let loaded = load_mihomo_config(&cfg_path);
        assert_eq!(loaded, cfg);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn controller_http_client_sends_bearer_and_parses_responses() {
        // 1. GET /version over in-memory duplex stream (sandbox-safe, no TCP socket required)
        let (mut client, mut server) = tokio::io::duplex(4096);
        let srv1 = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let n = server.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(req.starts_with("GET /version HTTP/1.1"));
            assert!(req.contains("Authorization: Bearer test-secret-123\r\n"));
            let body = r#"{"meta":true,"version":"v1.19.34"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            server.write_all(resp.as_bytes()).await.unwrap();
            server.shutdown().await.unwrap();
        });

        let (st1, b1) = controller_http_request_on_stream(
            &mut client,
            19090,
            "test-secret-123",
            "GET",
            "/version",
            None,
        )
        .await
        .unwrap();
        let ver = parse_version_response(st1, &b1).unwrap();
        assert_eq!(ver, "v1.19.34");
        srv1.await.unwrap();

        // 2. PUT /configs?force=true with JSON body
        let (mut client2, mut server2) = tokio::io::duplex(4096);
        let srv2 = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let n = server2.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(req.starts_with("PUT /configs?force=true HTTP/1.1"));
            assert!(req.contains("Authorization: Bearer test-secret-123\r\n"));
            assert!(req.contains("runtime.yaml"));
            let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
            server2.write_all(resp.as_bytes()).await.unwrap();
            server2.shutdown().await.unwrap();
        });

        let payload = serde_json::json!({
            "path": r"C:\ProgramData\Antlane\mihomo\runtime.yaml"
        })
        .to_string();
        let (st2, b2) = controller_http_request_on_stream(
            &mut client2,
            19090,
            "test-secret-123",
            "PUT",
            "/configs?force=true",
            Some(&payload),
        )
        .await
        .unwrap();
        parse_reload_response(st2, &b2).unwrap();
        srv2.await.unwrap();
    }

    #[tokio::test]
    async fn verify_generated_runtime_yaml_passes_mihomo_config_test() {
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        if !bin.is_file() {
            return;
        }

        let dir = std::env::temp_dir().join(format!("antlane_mihomo_schema_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let geoip_src = bin.parent().unwrap().join("geoip.metadb");
        if geoip_src.is_file() {
            fs::copy(&geoip_src, dir.join("geoip.metadb")).unwrap();
        }

        let cfg = MihomoConfig {
            enabled: true,
            custom_binary_path: None,
            mode: MihomoMode::Rule,
            mixed_port_enabled: true,
            mixed_port: 27897,
            active_profile_name: Some("schema-check.yaml".into()),
        };
        let yaml = build_runtime_yaml(
            None,
            &cfg,
            true,
            27898,
            "schema-test-pass",
            27899,
            "schema-test-secret",
        )
        .expect("build_runtime_yaml should succeed");

        let candidate = dir.join("runtime.candidate.yaml");
        validate_yaml_with_binary(&bin, &dir, &candidate, &yaml)
            .await
            .expect("mihomo -t should accept Antlane generated runtime.yaml");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_config_requires_elevation_for_custom_binary_and_allows_clearing() {
        let dir = std::env::temp_dir().join(format!("antlane_mihomo_elev_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));

        let custom_exe = dir.join("custom.exe");
        fs::write(&custom_exe, b"MZ").unwrap();

        let cfg_custom = MihomoConfig {
            enabled: false,
            custom_binary_path: Some(custom_exe.to_string_lossy().into_owned()),
            mode: MihomoMode::Rule,
            mixed_port_enabled: false,
            mixed_port: 7897,
            active_profile_name: None,
        };
        assert!(mgr.save_config(cfg_custom, true, false).await.is_err());

        // Non-elevated caller can toggle disabled/mode/mixed_port or clear custom_binary_path
        let cfg_clear = MihomoConfig {
            enabled: false,
            custom_binary_path: None,
            mode: MihomoMode::Direct,
            mixed_port_enabled: true,
            mixed_port: 17897,
            active_profile_name: None,
        };
        mgr.save_config(cfg_clear.clone(), true, false)
            .await
            .expect("unprivileged mode/clear update should succeed");
        assert_eq!(mgr.config(), cfg_clear);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn controller_http_client_rejects_oversized_response() {
        let (mut client, mut server) = tokio::io::duplex(65536);
        let srv = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let _ = server.read(&mut buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                MAX_CONTROLLER_RESP_BYTES + 512
            );
            let _ = server.write_all(header.as_bytes()).await;
            let chunk = vec![b'a'; 32768];
            let mut sent = 0usize;
            while sent < MAX_CONTROLLER_RESP_BYTES + 512 {
                if server.write_all(&chunk).await.is_err() {
                    break;
                }
                sent += chunk.len();
            }
            let _ = server.shutdown().await;
        });

        let res = controller_http_request_on_stream(
            &mut client,
            19090,
            "secret",
            "GET",
            "/version",
            None,
        )
        .await;
        assert!(res.is_err());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn verify_mihomo_binary_version_rejects_non_mihomo_and_accepts_bundled() {
        let non_mihomo = Path::new(r"C:\Windows\System32\hostname.exe");
        if non_mihomo.is_file() {
            assert!(verify_mihomo_binary_version(non_mihomo).await.is_err());
        }

        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        if bin.is_file() {
            let banner = verify_mihomo_binary_version(&bin)
                .await
                .expect("bundled mihomo.exe should pass -v check");
            assert!(banner.to_ascii_lowercase().contains("mihomo"));
        }
    }
}
