use crate::engine::{harden_program_data_dir, harden_program_data_path};
use crate::mihomo_profiles::{
    delete_profile_yaml_by_id, fetch_remote_subscription, format_reqwest_error_sanitized,
    is_forbidden_metadata_or_unspecified, is_loopback_host, load_or_migrate_registry, now_unix_ms,
    profile_file_path, profiles_dir, read_profile_yaml_by_id, redact_profile_for_ipc,
    redact_url_for_display, redact_url_for_log, registry_path, sanitize_error_message_urls,
    sanitize_profile_name, save_registry, validate_http_url, validate_user_agent,
    write_profile_yaml, MihomoProfileRegistry, MAX_PROFILES,
};
use antlane_common::{
    custom_proxy_mihomo_name, default_dns_default_nameservers, default_dns_fake_ip_filter,
    default_dns_fallback, default_dns_nameservers, DnsEnhancedMode, DnsProxyScope, GeoAssetInfo,
    MihomoConfig, MihomoDnsConfig, MihomoLogLevel, MihomoMode, MihomoProfile,
    MihomoProxiesSnapshot, MihomoProxyGroup, MihomoProxyNode, MihomoRuleItem, MihomoStatus,
    MihomoTelemetry, ProfileSourceType, ProxyHealthStatus, ProxyProtocol, ProxyServerConfig,
    SystemUpdaterProxyConfig, BUILTIN_MIHOMO_PROXY_ID, CUSTOM_PROXY_MIHOMO_PREFIX,
    SYSTEM_UPDATER_LISTENER_NAME,
};
use anyhow::{anyhow, bail, Context, Result};
use serde_yaml::{Mapping, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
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

const MAX_LOG_LINES: usize = 2000;
const MAX_MIHOMO_LOG_BYTES: u64 = 2 * 1024 * 1024;
const SEED_TAIL_BYTES: u64 = 64 * 1024;
const SEED_TAIL_MAX_LINES: usize = 300;
const MAX_STORED_LOG_LINE_BYTES: usize = 4096;
const MAX_RETURN_LOG_BYTES: usize = 2 * 1024 * 1024;
const ROTATE_RETRY_BACKOFF_BYTES: u64 = 64 * 1024;
const MAX_CONTROLLER_RESP_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONTROLLER_RULES_RESP_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONTROLLER_RULES_COUNT: usize = 100_000;
pub const MAX_LOCAL_YAML_BYTES: usize = 6 * 1024 * 1024;
const MAX_GEO_ASSET_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TELEMETRY_LINE_BYTES: usize = 16 * 1024;
const DNS_AUTO_GROUP_RECHECK_INTERVAL: Duration = Duration::from_secs(30);

const GEO_ASSET_SOURCES: &[(&str, &str)] = &[
    (
        "geoip.metadb",
        "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geoip.metadb",
    ),
    (
        "geoip.dat",
        "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geoip.dat",
    ),
    (
        "geosite.dat",
        "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geosite.dat",
    ),
];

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
    "tunnels",
    "tunnels-port",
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

fn allocate_loopback_tcp_udp_port(used: &HashSet<u16>) -> Result<u16> {
    // Phase 1: ask OS for an ephemeral UDP port first (avoids Windows UDP excluded port ranges),
    // holding rejected UDP sockets open so Windows advances instead of returning the same port.
    let mut held_udp = Vec::with_capacity(64);
    for _ in 0..64 {
        if let Ok(udp) = std::net::UdpSocket::bind("127.0.0.1:0") {
            if let Ok(addr) = udp.local_addr() {
                let port = addr.port();
                if port != 0
                    && !used.contains(&port)
                    && std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
                {
                    return Ok(port);
                }
            }
            held_udp.push(udp);
        }
    }
    drop(held_udp);

    // Phase 2: stride-probe across [20000, 60000) to escape contiguous UDP excluded ranges.
    const RANGE_START: u16 = 20_000;
    const RANGE_LEN: u16 = 40_000;
    let seed = (Uuid::new_v4().as_u128() % u128::from(RANGE_LEN)) as u16;
    for i in 0..128u16 {
        let port = RANGE_START + ((seed.wrapping_add(i.wrapping_mul(997))) % RANGE_LEN);
        if used.contains(&port) {
            continue;
        }
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
            && std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
        {
            return Ok(port);
        }
    }
    bail!("无法在 127.0.0.1 上分配可用的 TCP/UDP 空闲端口")
}

pub fn mihomo_target_listener_name(target: &str) -> String {
    let digest = Sha256::digest(target.as_bytes());
    let mut hex16 = String::with_capacity(16);
    for b in &digest[..8] {
        let _ = write!(hex16, "{b:02x}");
    }
    format!("antlane-t-{hex16}")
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

fn mapping_get_ci<'a>(map: &'a Mapping, target: &str) -> Option<&'a Value> {
    map.iter().find_map(|(k, v)| {
        k.as_str()
            .filter(|s| s.eq_ignore_ascii_case(target))
            .map(|_| v)
    })
}

fn mapping_find_key_ci(map: &Mapping, target: &str) -> Option<Value> {
    map.keys()
        .find(|k| k.as_str().map(|s| s.eq_ignore_ascii_case(target)).unwrap_or(false))
        .cloned()
}

fn is_safe_rule_target(name: &str) -> bool {
    !name.is_empty() && !name.contains(',') && !name.chars().any(|c| c.is_control())
}

pub fn is_valid_rule_target_input(name: &str) -> bool {
    let trimmed = name.trim();
    is_safe_rule_target(trimmed) && trimmed.chars().count() <= 512
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTargetBinding {
    pub rule_id: Uuid,
    pub target: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemUpdaterRuntimeRoute {
    ProfileRules(u64),
    PinnedSubscriptionTarget(u64),
    PinnedCustomProxy(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltRuntimeYaml {
    pub yaml: String,
    pub stale_rule_ids: Vec<Uuid>,
    pub target_ports: HashMap<String, u16>,
    pub system_updater_port: Option<u16>,
    pub(crate) system_updater_routing: SystemUpdaterRoutingMode,
    pub system_updater_target_stale: bool,
    pub(crate) dns_strategy: Option<DnsOutboundStrategy>,
    pub(crate) has_auto_selector_groups: bool,
}

pub fn extract_yaml_bindable_nodes(yaml: &str) -> Vec<String> {
    let Ok(Value::Mapping(root)) = serde_yaml::from_str::<Value>(yaml) else {
        return Vec::new();
    };
    let Some(Value::Sequence(proxies)) = mapping_get_ci(&root, "proxies") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in proxies {
        if let Some(name) = item
            .as_mapping()
            .and_then(|m| mapping_get_ci(m, "name"))
            .and_then(|v| v.as_str())
        {
            if !name.trim().is_empty()
                && !name
                    .trim()
                    .to_ascii_lowercase()
                    .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                && is_safe_rule_target(name)
                && seen.insert(name.to_string())
            {
                out.push(name.to_string());
            }
        }
    }
    out
}

fn is_available_rule_target(root: &Mapping, target: &str) -> bool {
    if matches!(target, "DIRECT" | "REJECT" | "GLOBAL" | "PASS" | "COMPATIBLE") {
        return true;
    }
    if let Some(Value::Sequence(groups)) = mapping_get_ci(root, "proxy-groups") {
        if groups.iter().any(|item| {
            item.as_mapping()
                .and_then(|m| mapping_get_ci(m, "name"))
                .and_then(|v| v.as_str())
                == Some(target)
        }) {
            return true;
        }
    }
    if let Some(Value::Sequence(proxies)) = mapping_get_ci(root, "proxies") {
        if proxies.iter().any(|item| {
            item.as_mapping()
                .and_then(|m| mapping_get_ci(m, "name"))
                .and_then(|v| v.as_str())
                == Some(target)
        }) {
            return true;
        }
    }
    false
}

fn is_safe_relative_provider_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains(':')
        || trimmed.starts_with(['/', '\\'])
        || trimmed.chars().any(|c| c.is_control())
    {
        return false;
    }
    !trimmed
        .split(['/', '\\'])
        .any(|seg| seg == "..")
}

fn safe_http_provider_cache_path(section: &str, provider_name: &str) -> String {
    let digest = Sha256::digest(provider_name.as_bytes());
    let mut hex8 = String::with_capacity(8);
    for b in &digest[..4] {
        let _ = write!(hex8, "{b:02x}");
    }
    let clean: String = provider_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    let trimmed = clean.trim_matches('_');
    let stem = if trimmed.is_empty() {
        "provider"
    } else {
        trimmed
    };
    format!("./providers/{section}/{stem}_{hex8}.yaml")
}

fn sanitize_providers_section(root: &mut Mapping, section: &str) -> Result<()> {
    let Some(sec_key) = mapping_find_key_ci(root, section) else {
        return Ok(());
    };
    if matches!(root.get(&sec_key), Some(Value::Null)) {
        root.remove(&sec_key);
        return Ok(());
    }
    let Some(Value::Mapping(providers_map)) = root.get_mut(&sec_key) else {
        bail!("{section} 必须是 YAML Mapping 对象");
    };

    for (k, v) in providers_map.iter_mut() {
        let entry_name = k.as_str().unwrap_or("provider").to_string();
        let Value::Mapping(entry_map) = v else {
            continue;
        };
        let ptype = mapping_get_ci(entry_map, "type")
            .and_then(|x| x.as_str())
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase();

        match ptype.as_str() {
            "http" => {
                let raw_url = mapping_get_ci(entry_map, "url")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| anyhow!("{section}.{entry_name} (type: http) 缺少有效 url"))?;
                validate_http_url(raw_url).with_context(|| {
                    format!("{section}.{entry_name} 包含不安全的订阅/规则源 URL")
                })?;
                if let Some(old_path_key) = mapping_find_key_ci(entry_map, "path") {
                    entry_map.remove(&old_path_key);
                }
                entry_map.insert(
                    Value::String("path".into()),
                    Value::String(safe_http_provider_cache_path(section, &entry_name)),
                );
            }
            "file" => {
                let raw_path = mapping_get_ci(entry_map, "path")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        anyhow!("{section}.{entry_name} (type: file) 缺少 path 字段")
                    })?;
                if !is_safe_relative_provider_path(raw_path) {
                    bail!(
                        "出于安全限制，{section}.{entry_name} 中的本地路径不允许包含 '..'、盘符或绝对路径"
                    );
                }
            }
            _ => {
                if let Some(path_val) = mapping_get_ci(entry_map, "path").and_then(|x| x.as_str()) {
                    if !is_safe_relative_provider_path(path_val) {
                        bail!(
                            "出于安全限制，{section}.{entry_name} 中的 path 不允许包含 '..'、盘符或绝对路径"
                        );
                    }
                }
            }
        }
    }

    Ok(())
}

fn prepend_rules(root: &mut Mapping, mut new_rules: Vec<String>) {
    if new_rules.is_empty() {
        return;
    }
    let existing_rules_key = mapping_find_key_ci(root, "rules");
    if let Some(key) = existing_rules_key {
        if let Some(Value::Sequence(seq)) = root.get_mut(&key) {
            for (idx, rule_line) in new_rules.into_iter().enumerate() {
                seq.insert(idx, Value::String(rule_line));
            }
            return;
        }
        root.remove(&key);
    }
    new_rules.push("MATCH,DIRECT".into());
    root.insert(
        Value::String("rules".into()),
        Value::Sequence(new_rules.into_iter().map(Value::String).collect()),
    );
}

/// Parses a Clash/mihomo profile YAML and produces a hardened `runtime.yaml` string:
/// - Forces `tun.enable: false` and strips conflicting/unsafe keys (including `tunnels` / `listeners`) case-insensitively
/// - Discards any untrusted `listeners` and injects only Antlane's authenticated loopback listeners
/// - Enforces `profile.store-selected: true` for sticky node selection across reloads
/// - Spawns dedicated authenticated loopback SOCKS5 listeners (`IN-NAME,antlane-t-<hash>,<target>`)
///   per bound strategy group/node so both TCP and UDP honor per-app routing
/// - Exposes the `antlane-mixed` listener when enabled so it follows the core's active routing mode
/// - Strips untrusted `dns.listen` or injects Antlane's loopback DNS listener (`dns.listen: 127.0.0.1:<port>`) when enabled, and enforces `dns.ipv6` aligned with `block_ipv6_on_proxy`
/// - Synchronizes `mode`, `ipv6`, `external-controller`, and `secret`
#[allow(clippy::too_many_arguments)]
pub fn build_runtime_yaml_with_bindings(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    controller_port: u16,
    controller_secret: &str,
    rule_bindings: &[RuleTargetBinding],
) -> Result<BuiltRuntimeYaml> {
    build_runtime_yaml_with_dns_and_bindings(
        profile_yaml,
        cfg,
        block_ipv6_on_proxy,
        internal_socks_port,
        internal_socks_pass,
        controller_port,
        controller_secret,
        None,
        rule_bindings,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_runtime_yaml_with_dns_and_bindings(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    controller_port: u16,
    controller_secret: &str,
    internal_dns_port: Option<u16>,
    rule_bindings: &[RuleTargetBinding],
) -> Result<BuiltRuntimeYaml> {
    build_runtime_yaml_with_dns_bindings_and_geoip(
        profile_yaml,
        cfg,
        block_ipv6_on_proxy,
        internal_socks_port,
        internal_socks_pass,
        controller_port,
        controller_secret,
        internal_dns_port,
        rule_bindings,
        true,
    )
}

pub fn is_loopback_host_str(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    match trimmed.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .map(|m| m.is_loopback())
                    .unwrap_or(false)
        }
        Err(_) => false,
    }
}

fn build_custom_proxy_mapping(proxy: &ProxyServerConfig) -> Mapping {
    let mut m = Mapping::new();
    m.insert(
        Value::String("name".into()),
        Value::String(custom_proxy_mihomo_name(proxy.id)),
    );
    let proto_str = match proxy.protocol {
        ProxyProtocol::Socks5 => "socks5",
        ProxyProtocol::Http => "http",
    };
    m.insert(Value::String("type".into()), Value::String(proto_str.into()));
    let server = proxy
        .host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    m.insert(Value::String("server".into()), Value::String(server));
    m.insert(Value::String("port".into()), Value::Number(proxy.port.into()));
    if proxy.protocol == ProxyProtocol::Socks5 {
        m.insert(Value::String("udp".into()), Value::Bool(proxy.udp_enabled));
    }
    if let Some(user) = proxy.username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        m.insert(
            Value::String("username".into()),
            Value::String(user.to_string()),
        );
        if let Some(pass) = proxy.password.as_deref().filter(|s| !s.is_empty()) {
            m.insert(
                Value::String("password".into()),
                Value::String(pass.to_string()),
            );
        }
    }
    m
}

fn inject_custom_proxies(root: &mut Mapping, custom_proxies: &[ProxyServerConfig]) {
    let mut injected: Vec<Value> = custom_proxies
        .iter()
        .map(|p| Value::Mapping(build_custom_proxy_mapping(p)))
        .collect();

    if let Some(key) = mapping_find_key_ci(root, "proxies") {
        if let Some(Value::Sequence(seq)) = root.get_mut(&key) {
            seq.retain(|item| {
                let is_reserved = item
                    .as_mapping()
                    .and_then(|m| mapping_get_ci(m, "name"))
                    .and_then(|v| v.as_str())
                    .map(|n| {
                        n.trim()
                            .to_ascii_lowercase()
                            .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                    })
                    .unwrap_or(false);
                !is_reserved
            });
            seq.append(&mut injected);
            return;
        }
        root.remove(&key);
    }

    root.insert(Value::String("proxies".into()), Value::Sequence(injected));
}

#[allow(clippy::too_many_arguments)]
fn build_runtime_yaml_with_dns_bindings_and_geoip(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    controller_port: u16,
    controller_secret: &str,
    internal_dns_port: Option<u16>,
    rule_bindings: &[RuleTargetBinding],
    _has_geoip_db: bool,
) -> Result<BuiltRuntimeYaml> {
    build_runtime_yaml_with_all_opts(
        profile_yaml,
        cfg,
        block_ipv6_on_proxy,
        internal_socks_port,
        internal_socks_pass,
        controller_port,
        controller_secret,
        internal_dns_port,
        rule_bindings,
        &[],
        false,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn build_runtime_yaml_with_geo_assets(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    controller_port: u16,
    controller_secret: &str,
    internal_dns_port: Option<u16>,
    rule_bindings: &[RuleTargetBinding],
    custom_proxies: &[ProxyServerConfig],
    has_geosite_db: bool,
) -> Result<BuiltRuntimeYaml> {
    build_runtime_yaml_with_all_opts(
        profile_yaml,
        cfg,
        block_ipv6_on_proxy,
        internal_socks_port,
        internal_socks_pass,
        controller_port,
        controller_secret,
        internal_dns_port,
        rule_bindings,
        custom_proxies,
        has_geosite_db,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_runtime_yaml_with_custom_proxies(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    controller_port: u16,
    controller_secret: &str,
    internal_dns_port: Option<u16>,
    rule_bindings: &[RuleTargetBinding],
    custom_proxies: &[ProxyServerConfig],
) -> Result<BuiltRuntimeYaml> {
    build_runtime_yaml_with_all_opts(
        profile_yaml,
        cfg,
        block_ipv6_on_proxy,
        internal_socks_port,
        internal_socks_pass,
        controller_port,
        controller_secret,
        internal_dns_port,
        rule_bindings,
        custom_proxies,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_runtime_yaml_with_all_opts(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    controller_port: u16,
    controller_secret: &str,
    internal_dns_port: Option<u16>,
    rule_bindings: &[RuleTargetBinding],
    custom_proxies: &[ProxyServerConfig],
    has_geosite_db: bool,
) -> Result<BuiltRuntimeYaml> {
    let empty_selections = LiveProxySelections::default();
    build_runtime_yaml_with_selections(
        profile_yaml,
        cfg,
        block_ipv6_on_proxy,
        internal_socks_port,
        internal_socks_pass,
        controller_port,
        controller_secret,
        internal_dns_port,
        rule_bindings,
        custom_proxies,
        &empty_selections,
        has_geosite_db,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_runtime_yaml_with_selections(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    controller_port: u16,
    controller_secret: &str,
    internal_dns_port: Option<u16>,
    rule_bindings: &[RuleTargetBinding],
    custom_proxies: &[ProxyServerConfig],
    live_selections: &LiveProxySelections,
    has_geosite_db: bool,
) -> Result<BuiltRuntimeYaml> {
    build_runtime_yaml_with_selections_and_updater(
        profile_yaml,
        cfg,
        block_ipv6_on_proxy,
        internal_socks_port,
        internal_socks_pass,
        controller_port,
        controller_secret,
        internal_dns_port,
        rule_bindings,
        custom_proxies,
        live_selections,
        has_geosite_db,
        false,
        &SystemUpdaterProxyConfig::default(),
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_runtime_yaml_with_selections_and_updater(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    controller_port: u16,
    controller_secret: &str,
    internal_dns_port: Option<u16>,
    rule_bindings: &[RuleTargetBinding],
    custom_proxies: &[ProxyServerConfig],
    live_selections: &LiveProxySelections,
    has_geosite_db: bool,
    has_geoip_db: bool,
    system_updater: &SystemUpdaterProxyConfig,
    default_proxy_id: Option<Uuid>,
) -> Result<BuiltRuntimeYaml> {
    let mut used_ports: HashSet<u16> = HashSet::from([internal_socks_port, controller_port]);
    if let Some(dp) = internal_dns_port {
        used_ports.insert(dp);
    }
    if cfg.mixed_port_enabled && cfg.mixed_port > 0 {
        used_ports.insert(cfg.mixed_port);
    }
    for p in custom_proxies {
        if p.port > 0 && is_loopback_host_str(&p.host) {
            used_ports.insert(p.port);
        }
    }
    let mut root = parse_and_harden_profile_mapping(
        profile_yaml,
        cfg,
        block_ipv6_on_proxy,
        controller_port,
        controller_secret,
        internal_dns_port,
    )?;
    build_runtime_yaml_inner(
        &mut root,
        profile_yaml.is_some(),
        cfg,
        block_ipv6_on_proxy,
        internal_socks_port,
        internal_socks_pass,
        controller_port,
        controller_secret,
        internal_dns_port,
        has_geosite_db,
        has_geoip_db,
        rule_bindings,
        custom_proxies,
        live_selections,
        system_updater,
        default_proxy_id,
        &HashMap::new(),
        None,
        &mut used_ports,
        |used| {
            let mut candidate = 31000u16;
            while candidate == 0 || used.contains(&candidate) {
                candidate = candidate.wrapping_add(1);
            }
            Ok(candidate)
        },
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn build_runtime_yaml_with_os_ports(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    controller_port: u16,
    controller_secret: &str,
    internal_dns_port: Option<u16>,
    rule_bindings: &[RuleTargetBinding],
    custom_proxies: &[ProxyServerConfig],
    live_selections: &LiveProxySelections,
    existing_target_ports: &HashMap<String, u16>,
    has_geosite_db: bool,
) -> Result<BuiltRuntimeYaml> {
    build_runtime_yaml_with_os_ports_and_updater(
        profile_yaml,
        cfg,
        block_ipv6_on_proxy,
        internal_socks_port,
        internal_socks_pass,
        controller_port,
        controller_secret,
        internal_dns_port,
        rule_bindings,
        custom_proxies,
        live_selections,
        existing_target_ports,
        has_geosite_db,
        false,
        &SystemUpdaterProxyConfig::default(),
        None,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn build_runtime_yaml_with_os_ports_and_updater(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    controller_port: u16,
    controller_secret: &str,
    internal_dns_port: Option<u16>,
    rule_bindings: &[RuleTargetBinding],
    custom_proxies: &[ProxyServerConfig],
    live_selections: &LiveProxySelections,
    existing_target_ports: &HashMap<String, u16>,
    has_geosite_db: bool,
    has_geoip_db: bool,
    system_updater: &SystemUpdaterProxyConfig,
    default_proxy_id: Option<Uuid>,
) -> Result<BuiltRuntimeYaml> {
    let mut used_ports: HashSet<u16> = HashSet::from([internal_socks_port, controller_port]);
    if let Some(dp) = internal_dns_port {
        used_ports.insert(dp);
    }
    if cfg.mixed_port_enabled && cfg.mixed_port > 0 {
        used_ports.insert(cfg.mixed_port);
    }
    for p in custom_proxies {
        if p.port > 0 && is_loopback_host_str(&p.host) {
            used_ports.insert(p.port);
        }
    }
    let mut root = parse_and_harden_profile_mapping(
        profile_yaml,
        cfg,
        block_ipv6_on_proxy,
        controller_port,
        controller_secret,
        internal_dns_port,
    )?;
    build_runtime_yaml_inner(
        &mut root,
        profile_yaml.is_some(),
        cfg,
        block_ipv6_on_proxy,
        internal_socks_port,
        internal_socks_pass,
        controller_port,
        controller_secret,
        internal_dns_port,
        has_geosite_db,
        has_geoip_db,
        rule_bindings,
        custom_proxies,
        live_selections,
        system_updater,
        default_proxy_id,
        existing_target_ports,
        None,
        &mut used_ports,
        allocate_loopback_tcp_udp_port,
    )
}

pub fn validate_dns_config(dns: &mut MihomoDnsConfig) -> Result<()> {
    let normalize_list = |items: &mut Vec<String>, label: &str| -> Result<()> {
        let mut cleaned = Vec::with_capacity(items.len());
        for raw in items.iter() {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.chars().any(|c| c.is_control()) {
                bail!("DNS 配置项 {label} 包含非法控制字符");
            }
            if trimmed.len() > 256 {
                bail!("DNS 配置项 {label} 长度超出限制");
            }
            cleaned.push(trimmed.to_string());
        }
        if cleaned.len() > 128 {
            bail!("DNS 配置项 {label} 数量过多（最多 128 条）");
        }
        *items = cleaned;
        Ok(())
    };

    normalize_list(&mut dns.default_nameservers, "default-nameserver")?;
    normalize_list(&mut dns.nameservers, "nameserver")?;
    normalize_list(&mut dns.fallback, "fallback")?;
    normalize_list(&mut dns.fake_ip_filter, "fake-ip-filter")?;

    if dns.scope != DnsProxyScope::Off {
        if dns.default_nameservers.is_empty() {
            bail!("启用 DNS 代理时 default-nameserver 不能为空");
        }
        if dns.nameservers.is_empty() {
            bail!("启用 DNS 代理时主上游 DNS (nameserver) 不能为空");
        }
    }
    Ok(())
}

fn contains_forbidden_inbound_rule(rule: &str) -> bool {
    let bytes = rule.as_bytes();
    const FORBIDDEN: &[&[u8]] = &[b"IN-NAME", b"IN-USER", b"IN-PORT", b"IN-TYPE"];
    for &kw in FORBIDDEN {
        if bytes.len() <= kw.len() {
            continue;
        }
        for start in 0..=(bytes.len() - kw.len()) {
            if !rule.is_char_boundary(start) || !rule.is_char_boundary(start + kw.len()) {
                continue;
            }
            if !bytes[start..start + kw.len()].eq_ignore_ascii_case(kw) {
                continue;
            }
            let prev_ok = if start == 0 {
                true
            } else {
                let p = bytes[start - 1];
                p == b'(' || p == b',' || p.is_ascii_whitespace()
            };
            if !prev_ok {
                continue;
            }
            let mut after = start + kw.len();
            while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                after += 1;
            }
            if after < bytes.len() && bytes[after] == b',' {
                return true;
            }
        }
    }
    false
}

pub fn validate_custom_rules(rules: &mut Vec<String>) -> Result<()> {
    let mut cleaned = Vec::with_capacity(rules.len());
    for raw in rules.iter() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.chars().any(|c| c.is_control()) {
            bail!("自定义规则包含非法控制字符");
        }
        if trimmed.chars().count() > 256 {
            bail!("单条自定义规则长度不能超过 256 字符");
        }
        if contains_forbidden_inbound_rule(trimmed) {
            bail!(
                "为保护分应用路由隔离，禁止自定义 IN-NAME / IN-USER / IN-PORT / IN-TYPE 规则（含复合规则嵌套）"
            );
        }
        let parts: Vec<&str> = trimmed.split(',').collect();
        if parts.len() < 2 || parts.iter().any(|p| p.trim().is_empty()) {
            bail!("自定义规则格式无效（应为 规则类型,参数,目标）: {trimmed}");
        }
        cleaned.push(
            parts
                .into_iter()
                .map(str::trim)
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    if cleaned.len() > 512 {
        bail!("自定义规则数量不能超过 512 条");
    }
    *rules = cleaned;
    Ok(())
}

pub(crate) fn dns_affects_runtime_yaml(a: &MihomoDnsConfig, b: &MihomoDnsConfig) -> bool {
    a.scope != b.scope
        || a.enhanced_mode != b.enhanced_mode
        || a.default_nameservers != b.default_nameservers
        || a.nameservers != b.nameservers
        || a.fallback != b.fallback
        || a.fake_ip_filter != b.fake_ip_filter
}

fn config_changes_only_interceptor_dns_flags(
    existing: &MihomoConfig,
    next: &MihomoConfig,
) -> bool {
    let mut normalized_next = next.clone();
    normalized_next.dns.block_dot_853 = existing.dns.block_dot_853;
    normalized_next.dns.fail_closed = existing.dns.fail_closed;
    &normalized_next == existing
}

pub(crate) fn extract_custom_rule_target(rule: &str) -> Option<&str> {
    let parts: Vec<&str> = rule.split(',').map(str::trim).collect();
    if parts.len() < 2 {
        return None;
    }
    let target = if parts[0].eq_ignore_ascii_case("MATCH") {
        parts[1]
    } else {
        let mut end = parts.len();
        while end >= 4
            && (parts[end - 1].eq_ignore_ascii_case("no-resolve")
                || parts[end - 1].eq_ignore_ascii_case("src"))
        {
            end -= 1;
        }
        parts[end - 1]
    };
    if target.is_empty() {
        None
    } else {
        Some(target)
    }
}

pub fn custom_rule_referencing_proxy_target<'a>(
    rules: &'a [String],
    target_name: &str,
) -> Option<&'a str> {
    rules.iter().find_map(|rule| {
        let target = extract_custom_rule_target(rule)?;
        if target.eq_ignore_ascii_case(target_name) {
            Some(rule.as_str())
        } else {
            None
        }
    })
}

fn non_empty_or(items: &[String], fallback_fn: fn() -> Vec<String>) -> Vec<String> {
    let cleaned: Vec<String> = items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if cleaned.is_empty() {
        fallback_fn()
    } else {
        cleaned
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DnsOutboundStrategy {
    /// Direct mode or no usable proxy outbounds exist (e.g., skeleton YAML with no custom proxies).
    DirectOnly,
    /// Subscription rules or Global mode route non-#DIRECT DNS via proxy (`respect-rules: true`).
    RespectRules,
    /// No subscription proxy route (e.g., `MATCH,DIRECT`), but a custom proxy (`antlane-custom-<hex>`) exists;
    /// pin overseas DNS servers via `#<target>` + `respect-rules: true`.
    PinnedProxy(String),
}

fn encode_dns_outbound_fragment(tag: &str) -> String {
    let mut out = String::with_capacity(tag.len());
    for &b in tag.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn ensure_dns_outbound_tag(raw: &str, tag: &str) -> String {
    let encoded = encode_dns_outbound_fragment(tag);
    if let Some((base, frag)) = raw.split_once('#') {
        let frag_trimmed = frag.trim();
        if frag_trimmed.is_empty() {
            return format!("{base}#{encoded}");
        }
        if frag_trimmed
            .split('&')
            .next()
            .is_some_and(|first| !first.is_empty() && !first.contains('='))
        {
            return raw.to_string();
        }
        let cleaned = frag_trimmed.trim_start_matches('&');
        if cleaned.is_empty() {
            format!("{base}#{encoded}")
        } else {
            format!("{base}#{encoded}&{cleaned}")
        }
    } else {
        format!("{raw}#{encoded}")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct LiveProxySelections {
    selected: HashMap<String, String>,
    members: HashMap<String, HashSet<String>>,
}

impl LiveProxySelections {
    #[cfg(test)]
    fn from_selected(selected: HashMap<String, String>) -> Self {
        Self {
            selected,
            members: HashMap::new(),
        }
    }
}

fn is_builtin_non_proxy(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
    )
}

fn is_named_static_proxy(root: &Mapping, name: &str) -> bool {
    let Some(Value::Sequence(proxies)) = mapping_get_ci(root, "proxies") else {
        return false;
    };
    proxies.iter().any(|item| {
        item.as_mapping()
            .and_then(|m| mapping_get_ci(m, "name"))
            .and_then(|v| v.as_str())
            == Some(name)
    })
}

fn is_named_static_group(root: &Mapping, name: &str) -> bool {
    let Some(Value::Sequence(groups)) = mapping_get_ci(root, "proxy-groups") else {
        return false;
    };
    groups.iter().any(|item| {
        item.as_mapping()
            .and_then(|m| mapping_get_ci(m, "name"))
            .and_then(|v| v.as_str())
            == Some(name)
    })
}

fn group_type_reports_live_selection(group_type: &str) -> bool {
    let lower = group_type.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "select" | "url-test" | "fallback")
}

fn group_type_is_auto_selector(group_type: &str) -> bool {
    let lower = group_type.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "url-test" | "fallback")
}

fn root_has_auto_selector_groups(root: &Mapping) -> bool {
    let Some(Value::Sequence(groups)) = mapping_get_ci(root, "proxy-groups") else {
        return false;
    };
    groups.iter().any(|item| {
        item.as_mapping()
            .and_then(|m| mapping_get_ci(m, "type"))
            .and_then(|v| v.as_str())
            .is_some_and(group_type_is_auto_selector)
    })
}

fn is_effective_proxy_outbound(
    root: &Mapping,
    name: &str,
    live: &LiveProxySelections,
) -> bool {
    let mut visited = HashSet::new();
    is_effective_proxy_outbound_inner(root, name, live, &mut visited)
}

fn is_effective_proxy_outbound_inner(
    root: &Mapping,
    name: &str,
    live: &LiveProxySelections,
    visited: &mut HashSet<String>,
) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || is_builtin_non_proxy(trimmed) {
        return false;
    }
    if !visited.insert(trimmed.to_ascii_lowercase()) {
        return false;
    }

    if is_named_static_proxy(root, trimmed) {
        return true;
    }

    if let Some(Value::Sequence(groups)) = mapping_get_ci(root, "proxy-groups") {
        if let Some(group_map) = groups.iter().find_map(|item| {
            let m = item.as_mapping()?;
            let gname = mapping_get_ci(m, "name").and_then(|v| v.as_str())?;
            (gname == trimmed).then_some(m)
        }) {
            let uses_live_selection = mapping_get_ci(group_map, "type")
                .and_then(|v| v.as_str())
                .is_some_and(group_type_reports_live_selection);
            let members = mapping_get_ci(group_map, "proxies").and_then(|v| v.as_sequence());
            let has_use_providers = mapping_get_ci(group_map, "use")
                .and_then(|v| v.as_sequence())
                .is_some_and(|uses| !uses.is_empty());
            let include_all = mapping_get_ci(group_map, "include-all")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let include_all_proxies = include_all
                || mapping_get_ci(group_map, "include-all-proxies")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
            let include_all_providers = include_all
                || mapping_get_ci(group_map, "include-all-providers")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
            let has_dynamic_proxies = include_all_proxies
                && mapping_get_ci(root, "proxies")
                    .and_then(|v| v.as_sequence())
                    .is_some_and(|seq| !seq.is_empty());
            let has_dynamic_providers = has_use_providers
                || (include_all_providers
                    && mapping_get_ci(root, "proxy-providers")
                        .and_then(|v| v.as_mapping())
                        .is_some_and(|map| !map.is_empty()));

            if uses_live_selection {
                if let Some(selected) = live
                    .selected
                    .get(trimmed)
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    let in_live_members = live
                        .members
                        .get(trimmed)
                        .is_some_and(|set| set.contains(selected));
                    let in_static_members = members.is_some_and(|seq| {
                        seq.iter()
                            .any(|v| v.as_str().map(str::trim) == Some(selected))
                    });
                    let in_included_proxies =
                        include_all_proxies && is_named_static_proxy(root, selected);

                    if in_live_members
                        || in_static_members
                        || in_included_proxies
                        || has_dynamic_providers
                    {
                        if is_builtin_non_proxy(selected) {
                            return false;
                        }
                        if is_named_static_proxy(root, selected)
                            || is_named_static_group(root, selected)
                        {
                            return is_effective_proxy_outbound_inner(
                                root, selected, live, visited,
                            );
                        }
                        return true;
                    }
                }
            }

            if let Some(seq) = members {
                if let Some(first_member) = seq.iter().find_map(|v| v.as_str()) {
                    return is_effective_proxy_outbound_inner(root, first_member, live, visited);
                }
            }
            if has_dynamic_proxies || has_dynamic_providers {
                return true;
            }
            return false;
        }
    }

    false
}

fn determine_dns_outbound_strategy(
    root: &Mapping,
    cfg: &MihomoConfig,
    rule_bindings: &[RuleTargetBinding],
    custom_proxies: &[ProxyServerConfig],
    live: &LiveProxySelections,
) -> DnsOutboundStrategy {
    if cfg.mode == MihomoMode::Direct {
        return DnsOutboundStrategy::DirectOnly;
    }

    if cfg.mode == MihomoMode::Global {
        let has_proxies = matches!(
            mapping_get_ci(root, "proxies"),
            Some(Value::Sequence(seq)) if !seq.is_empty()
        );
        let has_groups = matches!(
            mapping_get_ci(root, "proxy-groups"),
            Some(Value::Sequence(seq)) if !seq.is_empty()
        );
        let has_providers = matches!(
            mapping_get_ci(root, "proxy-providers"),
            Some(Value::Mapping(map)) if !map.is_empty()
        );
        if !(has_proxies || has_groups || has_providers) {
            return DnsOutboundStrategy::DirectOnly;
        }
        if let Some(selected) = live
            .selected
            .get("GLOBAL")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            if is_builtin_non_proxy(selected) {
                return DnsOutboundStrategy::DirectOnly;
            }
            if is_named_static_group(root, selected)
                && !is_effective_proxy_outbound(root, selected, live)
            {
                return DnsOutboundStrategy::DirectOnly;
            }
        }
        return DnsOutboundStrategy::RespectRules;
    }

    // Rule mode:
    // Priority A: MATCH,<target> with an effective proxy target -> pin to <target> so intermediate
    // subscription rules (e.g. IP-CIDR,1.1.1.1/32,DIRECT) cannot hijack overseas DNS.
    if let Some(Value::Sequence(rules)) = mapping_get_ci(root, "rules") {
        for item in rules {
            let Some(rule_str) = item.as_str() else {
                continue;
            };
            let mut parts = rule_str.split(',').map(str::trim);
            if parts.next().is_some_and(|k| k.eq_ignore_ascii_case("MATCH")) {
                if let Some(target) = parts.next() {
                    if is_effective_proxy_outbound(root, target, live) {
                        return DnsOutboundStrategy::PinnedProxy(target.to_string());
                    }
                }
            }
        }
    }

    // Priority B: First per-app rule binding pointing to an effective proxy outbound.
    for binding in rule_bindings {
        let target = binding.target.trim();
        if is_effective_proxy_outbound(root, target, live) {
            return DnsOutboundStrategy::PinnedProxy(target.to_string());
        }
    }

    // Priority C: GFWList/whitelist profiles ending in MATCH,DIRECT — pick the first non-IN-NAME
    // rule whose effective target resolves to a proxy (skipping REJECT/DIRECT-first groups).
    if let Some(Value::Sequence(rules)) = mapping_get_ci(root, "rules") {
        for item in rules {
            let Some(rule_str) = item.as_str() else {
                continue;
            };
            let trimmed = rule_str.trim();
            if trimmed.to_ascii_uppercase().starts_with("IN-NAME,") {
                continue;
            }
            if let Some(target) = extract_custom_rule_target(trimmed) {
                if is_effective_proxy_outbound(root, target, live) {
                    return DnsOutboundStrategy::PinnedProxy(target.to_string());
                }
            }
        }
    }

    // Priority D: First dedicated custom proxy server.
    if let Some(first_custom) = custom_proxies.first() {
        let name = custom_proxy_mihomo_name(first_custom.id);
        if is_available_rule_target(root, &name) {
            return DnsOutboundStrategy::PinnedProxy(name);
        }
    }

    // Priority E: First effective proxy-group in profile.
    if let Some(Value::Sequence(groups)) = mapping_get_ci(root, "proxy-groups") {
        for item in groups {
            if let Some(name) = item
                .as_mapping()
                .and_then(|m| mapping_get_ci(m, "name"))
                .and_then(|v| v.as_str())
            {
                if is_effective_proxy_outbound(root, name, live) {
                    return DnsOutboundStrategy::PinnedProxy(name.trim().to_string());
                }
            }
        }
    }

    DnsOutboundStrategy::DirectOnly
}

fn build_hardened_dns_mapping(
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    dns_port: u16,
    has_geosite_db: bool,
    strategy: &DnsOutboundStrategy,
) -> Mapping {
    let mut dns_map = Mapping::new();

    dns_map.insert(Value::String("enable".into()), Value::Bool(true));
    dns_map.insert(
        Value::String("listen".into()),
        Value::String(format!("127.0.0.1:{dns_port}")),
    );
    dns_map.insert(
        Value::String("ipv6".into()),
        Value::Bool(!block_ipv6_on_proxy),
    );
    dns_map.insert(Value::String("use-hosts".into()), Value::Bool(true));

    let mode_str = match cfg.dns.enhanced_mode {
        DnsEnhancedMode::FakeIp => "fake-ip",
        DnsEnhancedMode::RedirHost => "redir-host",
    };
    dns_map.insert(
        Value::String("enhanced-mode".into()),
        Value::String(mode_str.into()),
    );

    let to_seq = |vals: Vec<String>| -> Value {
        Value::Sequence(vals.into_iter().map(Value::String).collect())
    };
    dns_map.insert(
        Value::String("default-nameserver".into()),
        to_seq(non_empty_or(
            &cfg.dns.default_nameservers,
            default_dns_default_nameservers,
        )),
    );

    let domestic_raw = non_empty_or(&cfg.dns.nameservers, default_dns_nameservers);
    let domestic_direct: Vec<String> = domestic_raw
        .iter()
        .map(|s| ensure_dns_outbound_tag(s, "DIRECT"))
        .collect();
    let overseas_raw = non_empty_or(&cfg.dns.fallback, default_dns_fallback);

    match strategy {
        DnsOutboundStrategy::DirectOnly => {
            dns_map.insert(Value::String("respect-rules".into()), Value::Bool(false));
            dns_map.insert(Value::String("nameserver".into()), to_seq(domestic_raw));
        }
        DnsOutboundStrategy::RespectRules | DnsOutboundStrategy::PinnedProxy(_) => {
            dns_map.insert(Value::String("respect-rules".into()), Value::Bool(true));
            dns_map.insert(
                Value::String("proxy-server-nameserver".into()),
                to_seq(domestic_direct.clone()),
            );
            dns_map.insert(
                Value::String("direct-nameserver".into()),
                to_seq(domestic_direct.clone()),
            );

            let main_nameservers = match strategy {
                DnsOutboundStrategy::PinnedProxy(target) => overseas_raw
                    .iter()
                    .map(|s| ensure_dns_outbound_tag(s, target))
                    .collect(),
                _ => overseas_raw,
            };
            dns_map.insert(Value::String("nameserver".into()), to_seq(main_nameservers));

            let mut policy_map = Mapping::new();
            let domestic_val = to_seq(domestic_direct);
            for local_pat in [
                "+.lan",
                "+.local",
                "+.localhost",
                "+.home.arpa",
                "+.msftconnecttest.com",
                "+.msftncsi.com",
            ] {
                policy_map.insert(Value::String(local_pat.into()), domestic_val.clone());
            }
            if has_geosite_db {
                policy_map.insert(Value::String("geosite:cn,private".into()), domestic_val);
            } else {
                policy_map.insert(Value::String("+.cn".into()), domestic_val);
            }
            dns_map.insert(
                Value::String("nameserver-policy".into()),
                Value::Mapping(policy_map),
            );
        }
    }

    if cfg.dns.enhanced_mode == DnsEnhancedMode::FakeIp {
        dns_map.insert(
            Value::String("fake-ip-range".into()),
            Value::String("198.18.0.1/16".into()),
        );
        dns_map.insert(
            Value::String("fake-ip-filter".into()),
            to_seq(non_empty_or(
                &cfg.dns.fake_ip_filter,
                default_dns_fake_ip_filter,
            )),
        );
    }

    dns_map
}

fn parse_and_harden_profile_mapping(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    controller_port: u16,
    controller_secret: &str,
    internal_dns_port: Option<u16>,
) -> Result<Mapping> {
    let source = match profile_yaml {
        Some(raw) => {
            if raw.trim().is_empty() {
                bail!("YAML 配置内容不能为空");
            }
            raw
        }
        None => minimal_skeleton_yaml(),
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
                    || s.eq_ignore_ascii_case("profile")
            })
            .unwrap_or(false)
    });

    // Configure nested `dns` block:
    // - When Antlane transparent DNS proxy is active (`Some(dns_port)` and scope != Off),
    //   strip any untrusted `dns` block here; the hardened anti-leak `dns` block is built
    //   after `inject_custom_proxies` in `build_runtime_yaml_inner`.
    // - When Off, harden any imported `dns` block by removing `listen` and aligning `ipv6`.
    let dns_key_existing = mapping_find_key_ci(&root, "dns");
    if internal_dns_port
        .filter(|_| cfg.dns.scope != DnsProxyScope::Off)
        .is_some()
    {
        if let Some(old_k) = dns_key_existing {
            root.remove(&old_k);
        }
    } else if let Some(dns_key) = dns_key_existing {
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

    // Confine `proxy-providers` & `rule-providers` paths inside mihomo home_dir
    sanitize_providers_section(&mut root, "proxy-providers")?;
    sanitize_providers_section(&mut root, "rule-providers")?;

    let mut profile_map = Mapping::new();
    profile_map.insert(Value::String("store-selected".into()), Value::Bool(true));
    profile_map.insert(Value::String("store-fake-ip".into()), Value::Bool(false));
    root.insert(Value::String("profile".into()), Value::Mapping(profile_map));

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
        Value::String(cfg.log_level.as_mihomo_str().into()),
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

    Ok(root)
}

fn build_authenticated_socks_listener(
    name: &str,
    port: u16,
    internal_socks_pass: &str,
    proxy_target: Option<&str>,
) -> Value {
    let mut auth_user = Mapping::new();
    auth_user.insert(Value::String("username".into()), Value::String("antlane".into()));
    auth_user.insert(
        Value::String("password".into()),
        Value::String(internal_socks_pass.to_string()),
    );
    let mut listener = Mapping::new();
    listener.insert(Value::String("name".into()), Value::String(name.into()));
    listener.insert(Value::String("type".into()), Value::String("socks".into()));
    listener.insert(Value::String("port".into()), Value::Number(port.into()));
    listener.insert(
        Value::String("listen".into()),
        Value::String("127.0.0.1".into()),
    );
    listener.insert(Value::String("udp".into()), Value::Bool(true));
    if let Some(target) = proxy_target {
        listener.insert(
            Value::String("proxy".into()),
            Value::String(target.to_string()),
        );
    }
    listener.insert(
        Value::String("users".into()),
        Value::Sequence(vec![Value::Mapping(auth_user)]),
    );
    Value::Mapping(listener)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SystemUpdaterRoutingMode {
    Disabled,
    ProfileRules,
    PinnedTarget(String),
}

fn resolve_system_updater_routing_mode(
    root: &Mapping,
    has_profile: bool,
    cfg: &MihomoConfig,
    system_updater: &SystemUpdaterProxyConfig,
    default_proxy_id: Option<Uuid>,
    custom_proxies: &[ProxyServerConfig],
) -> (SystemUpdaterRoutingMode, bool) {
    if !system_updater.enabled || cfg.mode == MihomoMode::Direct {
        return (SystemUpdaterRoutingMode::Disabled, false);
    }
    if let Some(target) = system_updater
        .target_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let allowed_target = !target.eq_ignore_ascii_case("REJECT")
            && !target.eq_ignore_ascii_case("PASS")
            && !target.eq_ignore_ascii_case("COMPATIBLE")
            && !target.eq_ignore_ascii_case(SYSTEM_UPDATER_LISTENER_NAME)
            && is_valid_rule_target_input(target)
            && is_available_rule_target(root, target);
        if allowed_target {
            return (SystemUpdaterRoutingMode::PinnedTarget(target.to_string()), false);
        }
        warn!(
            "System updater target_override '{}' is invalid or missing in current runtime; disabling updater listener",
            target
        );
        return (SystemUpdaterRoutingMode::Disabled, true);
    }
    if has_profile {
        return (SystemUpdaterRoutingMode::ProfileRules, false);
    }
    let chosen = system_updater
        .fallback_proxy_id
        .or(default_proxy_id)
        .and_then(|id| custom_proxies.iter().find(|p| p.id == id))
        .or_else(|| custom_proxies.first());
    if let Some(proxy) = chosen {
        let name = custom_proxy_mihomo_name(proxy.id);
        if is_available_rule_target(root, &name) {
            return (SystemUpdaterRoutingMode::PinnedTarget(name), false);
        }
    }
    (SystemUpdaterRoutingMode::Disabled, false)
}

#[allow(clippy::too_many_arguments)]
fn build_runtime_yaml_inner(
    root: &mut Mapping,
    has_profile: bool,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    _controller_port: u16,
    _controller_secret: &str,
    internal_dns_port: Option<u16>,
    has_geosite_db: bool,
    has_geoip_db: bool,
    rule_bindings: &[RuleTargetBinding],
    custom_proxies: &[ProxyServerConfig],
    live_selections: &LiveProxySelections,
    system_updater: &SystemUpdaterProxyConfig,
    default_proxy_id: Option<Uuid>,
    existing_target_ports: &HashMap<String, u16>,
    existing_system_updater_port: Option<u16>,
    used_ports: &mut HashSet<u16>,
    mut alloc_port: impl FnMut(&HashSet<u16>) -> Result<u16>,
) -> Result<BuiltRuntimeYaml> {
    inject_custom_proxies(root, custom_proxies);

    let dns_strategy = if let Some(dns_port) =
        internal_dns_port.filter(|_| cfg.dns.scope != DnsProxyScope::Off)
    {
        let strategy = determine_dns_outbound_strategy(
            root,
            cfg,
            rule_bindings,
            custom_proxies,
            live_selections,
        );
        let hardened = build_hardened_dns_mapping(
            cfg,
            block_ipv6_on_proxy,
            dns_port,
            has_geosite_db,
            &strategy,
        );
        root.insert(Value::String("dns".into()), Value::Mapping(hardened));
        Some(strategy)
    } else {
        None
    };

    let mut listeners: Vec<Value> = vec![build_authenticated_socks_listener(
        "antlane-internal-socks",
        internal_socks_port,
        internal_socks_pass,
        None,
    )];

    let mut prepended_rules: Vec<String> = Vec::new();
    let mut stale_rule_ids: Vec<Uuid> = Vec::new();
    let mut target_ports: HashMap<String, u16> = HashMap::new();

    for binding in rule_bindings {
        let target = binding.target.trim();
        if !is_valid_rule_target_input(target) || !is_available_rule_target(root, target) {
            stale_rule_ids.push(binding.rule_id);
            continue;
        }
        if target_ports.contains_key(target) {
            continue;
        }
        let port = match existing_target_ports.get(target).copied() {
            Some(existing) if existing != 0 && !used_ports.contains(&existing) => existing,
            _ => alloc_port(used_ports)?,
        };
        used_ports.insert(port);
        target_ports.insert(target.to_string(), port);

        let listener_name = mihomo_target_listener_name(target);
        listeners.push(build_authenticated_socks_listener(
            &listener_name,
            port,
            internal_socks_pass,
            Some(target),
        ));
        prepended_rules.push(format!("IN-NAME,{listener_name},{target}"));
    }

    let (updater_routing, system_updater_target_stale) = resolve_system_updater_routing_mode(
        root,
        has_profile,
        cfg,
        system_updater,
        default_proxy_id,
        custom_proxies,
    );
    let mut system_updater_port: Option<u16> = None;
    if updater_routing != SystemUpdaterRoutingMode::Disabled {
        let port = match existing_system_updater_port {
            Some(existing) if existing != 0 && !used_ports.contains(&existing) => existing,
            _ => alloc_port(used_ports)?,
        };
        used_ports.insert(port);
        system_updater_port = Some(port);

        // CRITICAL: in Rule mode / ProfileRules, proxy_target = None so traffic enters mihomo `rules:` instead of bypassing routing.
        // In Global mode with a PinnedTarget, Mihomo bypasses `rules:` by design, so we pin `proxy` directly on the listener
        // and avoid emitting dead `rules:` entries. Windows Update / CN DIRECT exclusions apply in Rule mode.
        let listener_proxy_target = match (&cfg.mode, &updater_routing) {
            (MihomoMode::Global, SystemUpdaterRoutingMode::PinnedTarget(ref target)) => {
                Some(target.as_str())
            }
            _ => None,
        };
        listeners.push(build_authenticated_socks_listener(
            SYSTEM_UPDATER_LISTENER_NAME,
            port,
            internal_socks_pass,
            listener_proxy_target,
        ));

        if listener_proxy_target.is_none() {
            for cidr in [
                "10.0.0.0/8",
                "100.64.0.0/10",
                "127.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
            ] {
                prepended_rules.push(format!(
                    "AND,((IN-NAME,{SYSTEM_UPDATER_LISTENER_NAME}),(IP-CIDR,{cidr},no-resolve)),DIRECT"
                ));
            }

            if system_updater.bypass_microsoft_update {
                for domain in [
                    "windowsupdate.com",
                    "update.microsoft.com",
                    "delivery.mp.microsoft.com",
                    "do.dsp.mp.microsoft.com",
                ] {
                    prepended_rules.push(format!(
                        "AND,((IN-NAME,{SYSTEM_UPDATER_LISTENER_NAME}),(DOMAIN-SUFFIX,{domain})),DIRECT"
                    ));
                }
            }

            if let SystemUpdaterRoutingMode::PinnedTarget(ref target) = updater_routing {
                if system_updater.bypass_microsoft_update {
                    if has_geosite_db {
                        prepended_rules.push(format!(
                            "AND,((IN-NAME,{SYSTEM_UPDATER_LISTENER_NAME}),(GEOSITE,cn)),DIRECT"
                        ));
                    }
                    if has_geoip_db {
                        prepended_rules.push(format!(
                            "AND,((IN-NAME,{SYSTEM_UPDATER_LISTENER_NAME}),(GEOIP,CN)),DIRECT"
                        ));
                    }
                }
                prepended_rules.push(format!("IN-NAME,{SYSTEM_UPDATER_LISTENER_NAME},{target}"));
            }
        }
    }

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

    for custom_rule in &cfg.custom_rules {
        let trimmed = custom_rule.trim();
        if !trimmed.is_empty() {
            prepended_rules.push(trimmed.to_string());
        }
    }

    prepend_rules(root, prepended_rules);
    root.insert(Value::String("listeners".into()), Value::Sequence(listeners));

    let has_auto_selector_groups = root_has_auto_selector_groups(root);
    let yaml = serde_yaml::to_string(&Value::Mapping(root.clone()))
        .map_err(|e| anyhow!("序列化运行时 YAML 失败: {e}"))?;
    Ok(BuiltRuntimeYaml {
        yaml,
        stale_rule_ids,
        target_ports,
        system_updater_port,
        system_updater_routing: updater_routing,
        system_updater_target_stale,
        dns_strategy,
        has_auto_selector_groups,
    })
}

pub fn build_runtime_yaml(
    profile_yaml: Option<&str>,
    cfg: &MihomoConfig,
    block_ipv6_on_proxy: bool,
    internal_socks_port: u16,
    internal_socks_pass: &str,
    controller_port: u16,
    controller_secret: &str,
) -> Result<String> {
    Ok(build_runtime_yaml_with_bindings(
        profile_yaml,
        cfg,
        block_ipv6_on_proxy,
        internal_socks_port,
        internal_socks_pass,
        controller_port,
        controller_secret,
        &[],
    )?
    .yaml)
}

fn format_mihomo_validation_failure(exit_code: Option<i32>) -> anyhow::Error {
    let code_text = exit_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    anyhow!(
        "mihomo 配置校验失败 (exit {code_text})：订阅 YAML 语法或节点/规则配置无效，请检查配置内容"
    )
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
        return Err(format_mihomo_validation_failure(output.status.code()));
    }

    Ok(())
}

pub fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(*b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

async fn controller_http_request(
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> Result<(u16, Vec<u8>)> {
    controller_http_request_with_timeout(
        port,
        secret,
        method,
        path,
        json_body,
        Duration::from_secs(5),
    )
    .await
}

async fn controller_http_request_with_timeout(
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
    read_timeout: Duration,
) -> Result<(u16, Vec<u8>)> {
    controller_http_request_with_limits(
        port,
        secret,
        method,
        path,
        json_body,
        read_timeout,
        MAX_CONTROLLER_RESP_BYTES,
    )
    .await
}

#[cfg(test)]
type MockControllerHandler = Arc<dyn Fn(tokio::io::DuplexStream) + Send + Sync>;

#[cfg(test)]
fn mock_controller_registry() -> &'static Mutex<HashMap<u16, MockControllerHandler>> {
    static REGISTRY: std::sync::OnceLock<Mutex<HashMap<u16, MockControllerHandler>>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
struct MockControllerServerGuard {
    port: u16,
}

#[cfg(test)]
impl MockControllerServerGuard {
    fn spawn<F>(handler: F) -> Self
    where
        F: Fn(tokio::io::DuplexStream) + Send + Sync + 'static,
    {
        static NEXT_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(61000);
        let port = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
        mock_controller_registry()
            .lock()
            .unwrap()
            .insert(port, Arc::new(handler));
        Self { port }
    }
}

#[cfg(test)]
impl Drop for MockControllerServerGuard {
    fn drop(&mut self) {
        mock_controller_registry()
            .lock()
            .unwrap()
            .remove(&self.port);
    }
}

async fn controller_http_request_with_limits(
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
    read_timeout: Duration,
    max_resp_bytes: usize,
) -> Result<(u16, Vec<u8>)> {
    #[cfg(test)]
    let mock_handler = {
        mock_controller_registry()
            .lock()
            .unwrap()
            .get(&port)
            .cloned()
    };
    #[cfg(test)]
    if let Some(handler) = mock_handler {
        let (mut client, server) = tokio::io::duplex(65536);
        handler(server);
        return controller_http_request_on_stream_with_limits(
            &mut client,
            port,
            secret,
            method,
            path,
            json_body,
            read_timeout,
            max_resp_bytes,
        )
        .await;
    }

    let addr = format!("127.0.0.1:{port}");
    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(&addr))
        .await
        .map_err(|_| anyhow!("连接 mihomo 控制接口超时 ({addr})"))?
        .with_context(|| format!("无法连接 mihomo 控制接口 ({addr})"))?;
    let _ = stream.set_nodelay(true);

    controller_http_request_on_stream_with_limits(
        &mut stream,
        port,
        secret,
        method,
        path,
        json_body,
        read_timeout,
        max_resp_bytes,
    )
    .await
}

#[cfg(test)]
async fn controller_http_request_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> Result<(u16, Vec<u8>)> {
    controller_http_request_on_stream_with_limits(
        stream,
        port,
        secret,
        method,
        path,
        json_body,
        Duration::from_secs(5),
        MAX_CONTROLLER_RESP_BYTES,
    )
    .await
}

#[derive(Debug)]
struct ControllerResponseTooLargeError {
    max_resp_bytes: usize,
}

impl std::fmt::Display for ControllerResponseTooLargeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.max_resp_bytes >= 1024 * 1024 {
            write!(
                f,
                "mihomo 控制接口响应体积超过 {} MiB 安全上限",
                self.max_resp_bytes / (1024 * 1024)
            )
        } else {
            write!(
                f,
                "mihomo 控制接口响应体积超过 {} 字节安全上限",
                self.max_resp_bytes
            )
        }
    }
}

impl std::error::Error for ControllerResponseTooLargeError {}

fn is_controller_response_too_large(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.is::<ControllerResponseTooLargeError>())
}

#[derive(Debug)]
struct ControllerResponseTimeoutError;

impl std::fmt::Display for ControllerResponseTimeoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("读取 mihomo 控制接口响应超时")
    }
}

impl std::error::Error for ControllerResponseTimeoutError {}

fn is_controller_response_timeout(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.is::<ControllerResponseTimeoutError>())
}

#[allow(clippy::too_many_arguments)]
async fn controller_http_request_on_stream_with_limits<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    json_body: Option<&str>,
    read_timeout: Duration,
    max_resp_bytes: usize,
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
    let mut limited = stream.take((max_resp_bytes as u64) + 1);
    tokio::time::timeout(read_timeout, limited.read_to_end(&mut raw))
        .await
        .map_err(|_| anyhow::Error::new(ControllerResponseTimeoutError))??;
    if raw.len() > max_resp_bytes {
        return Err(anyhow::Error::new(ControllerResponseTooLargeError {
            max_resp_bytes,
        }));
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

pub async fn fetch_controller_rules(port: u16, secret: &str) -> Result<Vec<MihomoRuleItem>> {
    let (status, body) = controller_http_request_with_limits(
        port,
        secret,
        "GET",
        "/rules",
        None,
        Duration::from_secs(10),
        MAX_CONTROLLER_RULES_RESP_BYTES,
    )
    .await?;
    parse_rules_response(status, &body)
}

fn parse_rules_response(status: u16, body: &[u8]) -> Result<Vec<MihomoRuleItem>> {
    if !(200..300).contains(&status) {
        bail!(
            "mihomo /rules 返回异常状态 {}: {}",
            status,
            String::from_utf8_lossy(body).trim()
        );
    }
    let val: serde_json::Value = serde_json::from_slice(body)
        .with_context(|| "解析 mihomo /rules JSON 失败")?;
    let mut items = Vec::new();
    if let Some(arr) = val.get("rules").and_then(|v| v.as_array()) {
        items.reserve(arr.len().min(MAX_CONTROLLER_RULES_COUNT));
        for raw in arr.iter().take(MAX_CONTROLLER_RULES_COUNT) {
            let rule_type = raw
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let payload = raw
                .get("payload")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let proxy = raw
                .get("proxy")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            items.push(MihomoRuleItem {
                rule_type,
                payload,
                proxy,
            });
        }
    }
    Ok(items)
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    buf: &mut String,
    max_bytes: usize,
) -> Result<usize> {
    buf.clear();
    let mut raw = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take_len = pos + 1;
            if raw.len().saturating_add(take_len) > max_bytes {
                bail!("响应单行超出 {} 字节安全上限", max_bytes);
            }
            raw.extend_from_slice(&available[..take_len]);
            reader.consume(take_len);
            break;
        }
        let chunk_len = available.len();
        if raw.len().saturating_add(chunk_len) > max_bytes {
            bail!("响应单行超出 {} 字节安全上限", max_bytes);
        }
        raw.extend_from_slice(available);
        reader.consume(chunk_len);
    }
    if raw.is_empty() {
        return Ok(0);
    }
    *buf = String::from_utf8_lossy(&raw).into_owned();
    Ok(raw.len())
}

async fn read_telemetry_ndjson_stream(
    mut stream: TcpStream,
    port: u16,
    secret: &str,
    path: &str,
    is_traffic: bool,
    published_controller: Arc<RwLock<Option<(u16, String)>>>,
    published_telemetry: Arc<RwLock<MihomoTelemetry>>,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut header_line = String::new();
    let status_n = tokio::time::timeout(
        Duration::from_secs(4),
        read_bounded_line(&mut reader, &mut header_line, MAX_TELEMETRY_LINE_BYTES),
    )
    .await
    .map_err(|_| anyhow!("读取 {path} 响应状态超时"))??;
    if status_n == 0 {
        bail!("{path} 连接提前关闭");
    }
    let status_ok = header_line
        .trim_end()
        .strip_prefix("HTTP/")
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .map(|code| (200..300).contains(&code))
        .unwrap_or(false);
    if !status_ok {
        bail!("{path} 返回异常 HTTP 状态");
    }

    let mut headers_done = false;
    for _ in 0..64 {
        let n = tokio::time::timeout(
            Duration::from_secs(4),
            read_bounded_line(&mut reader, &mut header_line, MAX_TELEMETRY_LINE_BYTES),
        )
        .await
        .map_err(|_| anyhow!("读取 {path} 响应头超时"))??;
        if n == 0 {
            bail!("{path} 连接提前关闭");
        }
        if header_line == "\r\n" || header_line == "\n" || header_line.trim().is_empty() {
            headers_done = true;
            break;
        }
    }
    if !headers_done {
        bail!("{path} 响应头过多");
    }

    let mut line = String::new();
    loop {
        let still_owner = published_controller
            .read()
            .unwrap()
            .as_ref()
            .map(|(p, s)| *p == port && s == secret)
            .unwrap_or(false);
        if !still_owner {
            break;
        }
        let n = tokio::time::timeout(
            Duration::from_secs(6),
            read_bounded_line(&mut reader, &mut line, MAX_TELEMETRY_LINE_BYTES),
        )
        .await
        .map_err(|_| anyhow!("读取 {path} 数据流超时"))??;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let mut guard = published_telemetry.write().unwrap();
            if is_traffic {
                if let Some(up) = val.get("up").and_then(|v| v.as_u64()) {
                    guard.up_bytes_per_sec = up;
                }
                if let Some(down) = val.get("down").and_then(|v| v.as_u64()) {
                    guard.down_bytes_per_sec = down;
                }
            } else if let Some(inuse) = val.get("inuse").and_then(|v| v.as_u64()) {
                guard.memory_bytes = inuse;
            }
        }
    }
    Ok(())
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

pub async fn patch_controller_mode(port: u16, secret: &str, mode: MihomoMode) -> Result<()> {
    let payload = serde_json::json!({
        "mode": mode_as_str(mode),
    })
    .to_string();
    let (status, body) =
        controller_http_request(port, secret, "PATCH", "/configs", Some(&payload)).await?;
    parse_patch_mode_response(status, &body)
}

pub async fn patch_controller_log_level(
    port: u16,
    secret: &str,
    log_level: MihomoLogLevel,
) -> Result<()> {
    let payload = serde_json::json!({
        "log-level": log_level.as_mihomo_str(),
    })
    .to_string();
    let (status, body) =
        controller_http_request(port, secret, "PATCH", "/configs", Some(&payload)).await?;
    parse_patch_log_level_response(status, &body)
}

fn parse_patch_log_level_response(status: u16, body: &[u8]) -> Result<()> {
    if !(200..300).contains(&status) {
        bail!(
            "切换 mihomo 日志级别失败 (HTTP {}): {}",
            status,
            String::from_utf8_lossy(body).trim()
        );
    }
    Ok(())
}

fn parse_patch_mode_response(status: u16, body: &[u8]) -> Result<()> {
    if !(200..300).contains(&status) {
        bail!(
            "切换 mihomo 运行模式失败 (HTTP {}): {}",
            status,
            String::from_utf8_lossy(body).trim()
        );
    }
    Ok(())
}

pub async fn fetch_controller_proxies(
    port: u16,
    secret: &str,
    current_mode: MihomoMode,
) -> Result<MihomoProxiesSnapshot> {
    let (status, body) = controller_http_request(port, secret, "GET", "/proxies", None).await?;
    parse_proxies_response(status, &body, current_mode)
}

fn parse_proxies_response(
    status: u16,
    body: &[u8],
    current_mode: MihomoMode,
) -> Result<MihomoProxiesSnapshot> {
    if !(200..300).contains(&status) {
        bail!(
            "读取 mihomo 代理列表失败 (HTTP {}): {}",
            status,
            String::from_utf8_lossy(body).trim()
        );
    }
    let root: serde_json::Value =
        serde_json::from_slice(body).context("解析 mihomo /proxies JSON 失败")?;
    let proxies_obj = root
        .get("proxies")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow!("mihomo /proxies 响应缺少 proxies 字段"))?;

    let mut nodes: HashMap<String, MihomoProxyNode> = HashMap::new();
    let mut group_map: HashMap<String, MihomoProxyGroup> = HashMap::new();

    for (name, val) in proxies_obj {
        let proxy_type = val
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown")
            .to_string();
        let udp = val.get("udp").and_then(|v| v.as_bool()).unwrap_or(false);
        let now = val
            .get("now")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let delay_ms = val
            .get("history")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.last())
            .and_then(|item| item.get("delay"))
            .and_then(|d| d.as_u64())
            .filter(|&d| d > 0);

        nodes.insert(
            name.clone(),
            MihomoProxyNode {
                name: name.clone(),
                proxy_type: proxy_type.clone(),
                udp,
                delay_ms,
                now: now.clone(),
            },
        );

        if let Some(all_arr) = val.get("all").and_then(|v| v.as_array()) {
            let all: Vec<String> = all_arr
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect();
            let hidden = val.get("hidden").and_then(|v| v.as_bool()).unwrap_or(false);
            let icon = val
                .get("icon")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            group_map.insert(
                name.clone(),
                MihomoProxyGroup {
                    name: name.clone(),
                    group_type: proxy_type,
                    now: now.unwrap_or_default(),
                    all,
                    udp,
                    hidden,
                    icon,
                },
            );
        }
    }

    let mut groups: Vec<MihomoProxyGroup> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    if current_mode == MihomoMode::Global {
        if let Some(global_grp) = group_map.get("GLOBAL") {
            seen.insert("GLOBAL".to_string());
            groups.push(global_grp.clone());
        }
    }

    if let Some(global_grp) = group_map.get("GLOBAL") {
        for member_name in &global_grp.all {
            if member_name != "GLOBAL" && !seen.contains(member_name) {
                if let Some(grp) = group_map.get(member_name) {
                    seen.insert(member_name.clone());
                    groups.push(grp.clone());
                }
            }
        }
    }

    let mut remaining: Vec<String> = group_map
        .keys()
        .filter(|name| name.as_str() != "GLOBAL" && !seen.contains(name.as_str()))
        .cloned()
        .collect();
    remaining.sort_by_key(|s| s.to_ascii_lowercase());
    for name in remaining {
        if let Some(grp) = group_map.get(&name) {
            groups.push(grp.clone());
        }
    }

    Ok(MihomoProxiesSnapshot {
        mode: current_mode,
        groups,
        nodes,
        bindable_nodes: Vec::new(),
    })
}

fn extract_live_proxy_selections(snap: &MihomoProxiesSnapshot) -> LiveProxySelections {
    let mut selected = HashMap::with_capacity(snap.groups.len());
    let mut members = HashMap::with_capacity(snap.groups.len());
    for g in &snap.groups {
        let now = g.now.trim();
        if !now.is_empty() {
            selected.insert(g.name.clone(), now.to_string());
        }
        let all_set: HashSet<String> = g
            .all
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if !all_set.is_empty() {
            members.insert(g.name.clone(), all_set);
        }
    }
    LiveProxySelections { selected, members }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SingleProxyGroupLiveState {
    now: Option<String>,
    all: HashSet<String>,
}

async fn fetch_controller_proxy_group_state(
    port: u16,
    secret: &str,
    group: &str,
) -> Result<Option<SingleProxyGroupLiveState>> {
    let path = format!("/proxies/{}", percent_encode_component(group));
    let (status, body) = controller_http_request(port, secret, "GET", &path, None).await?;
    parse_single_proxy_group_response(status, &body)
}

fn parse_single_proxy_group_response(
    status: u16,
    body: &[u8],
) -> Result<Option<SingleProxyGroupLiveState>> {
    if status == 404 {
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        bail!(
            "读取 mihomo 策略组状态失败 (HTTP {}): {}",
            status,
            String::from_utf8_lossy(body).trim()
        );
    }
    let root: serde_json::Value =
        serde_json::from_slice(body).context("解析 mihomo /proxies/{name} JSON 失败")?;
    let obj = root
        .as_object()
        .ok_or_else(|| anyhow!("mihomo /proxies/{{name}} 响应不是 JSON 对象"))?;
    let now = obj
        .get("now")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let all = obj
        .get("all")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(str::to_string)
                .collect::<HashSet<String>>()
        })
        .unwrap_or_default();
    Ok(Some(SingleProxyGroupLiveState { now, all }))
}

async fn resolve_target_live_selections(
    port: u16,
    secret: &str,
    root: &Mapping,
    target: &str,
    live: &mut LiveProxySelections,
    queried: &mut HashSet<String>,
) -> Result<()> {
    let mut visited = HashSet::new();
    let mut current = target.trim().to_string();
    loop {
        if current.is_empty() || is_builtin_non_proxy(&current) {
            return Ok(());
        }
        if !visited.insert(current.to_ascii_lowercase()) {
            return Ok(());
        }
        if is_named_static_proxy(root, &current) {
            return Ok(());
        }
        let Some(group_map) = mapping_get_ci(root, "proxy-groups")
            .and_then(|v| v.as_sequence())
            .and_then(|groups| {
                groups.iter().find_map(|item| {
                    let m = item.as_mapping()?;
                    let gname = mapping_get_ci(m, "name").and_then(|v| v.as_str())?;
                    (gname == current).then_some(m)
                })
            })
        else {
            return Ok(());
        };

        let uses_live_selection = mapping_get_ci(group_map, "type")
            .and_then(|v| v.as_str())
            .is_some_and(group_type_reports_live_selection);
        let members = mapping_get_ci(group_map, "proxies").and_then(|v| v.as_sequence());
        let has_use_providers = mapping_get_ci(group_map, "use")
            .and_then(|v| v.as_sequence())
            .is_some_and(|uses| !uses.is_empty());
        let include_all = mapping_get_ci(group_map, "include-all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let include_all_proxies = include_all
            || mapping_get_ci(group_map, "include-all-proxies")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        let include_all_providers = include_all
            || mapping_get_ci(group_map, "include-all-providers")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        let has_dynamic_providers = has_use_providers
            || (include_all_providers
                && mapping_get_ci(root, "proxy-providers")
                    .and_then(|v| v.as_mapping())
                    .is_some_and(|map| !map.is_empty()));

        if uses_live_selection {
            if queried.insert(current.clone()) {
                if let Some(state) =
                    fetch_controller_proxy_group_state(port, secret, &current).await?
                {
                    if let Some(now) = state.now {
                        live.selected.insert(current.clone(), now);
                    }
                    if !state.all.is_empty() {
                        live.members.insert(current.clone(), state.all);
                    }
                }
            }
            if let Some(selected) = live
                .selected
                .get(&current)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                let in_live_members = live
                    .members
                    .get(&current)
                    .is_some_and(|set| set.contains(&selected));
                let in_static_members = members.is_some_and(|seq| {
                    seq.iter()
                        .any(|v| v.as_str().map(str::trim) == Some(selected.as_str()))
                });
                let in_included_proxies =
                    include_all_proxies && is_named_static_proxy(root, &selected);

                if in_live_members
                    || in_static_members
                    || in_included_proxies
                    || has_dynamic_providers
                {
                    if is_named_static_group(root, &selected) {
                        current = selected;
                        continue;
                    }
                    return Ok(());
                }
            }
        }

        if let Some(first_member) = members.and_then(|seq| seq.iter().find_map(|v| v.as_str())) {
            current = first_member.trim().to_string();
            continue;
        }
        return Ok(());
    }
}

async fn fetch_live_proxy_selections_by_groups(
    port: u16,
    secret: &str,
    root: &Mapping,
    cfg: &MihomoConfig,
    rule_bindings: &[RuleTargetBinding],
    custom_proxies: &[ProxyServerConfig],
) -> Result<(LiveProxySelections, usize)> {
    if cfg.mode == MihomoMode::Global {
        let mut live = LiveProxySelections::default();
        let mut queried = HashSet::new();
        if let Some(state) = fetch_controller_proxy_group_state(port, secret, "GLOBAL").await? {
            queried.insert("global".to_string());
            if !state.all.is_empty() {
                live.members.insert("GLOBAL".to_string(), state.all);
            }
            if let Some(now) = state.now {
                live.selected.insert("GLOBAL".to_string(), now.clone());
                if is_named_static_group(root, &now) {
                    resolve_target_live_selections(
                        port,
                        secret,
                        root,
                        &now,
                        &mut live,
                        &mut queried,
                    )
                    .await?;
                }
            }
        }
        return Ok((live, queried.len()));
    }

    if cfg.mode != MihomoMode::Rule {
        return Ok((LiveProxySelections::default(), 0));
    }

    let mut live = LiveProxySelections::default();
    let mut queried = HashSet::new();

    // Priority A: MATCH,<target>
    if let Some(Value::Sequence(rules)) = mapping_get_ci(root, "rules") {
        for item in rules {
            let Some(rule_str) = item.as_str() else {
                continue;
            };
            let mut parts = rule_str.split(',').map(str::trim);
            if parts.next().is_some_and(|k| k.eq_ignore_ascii_case("MATCH")) {
                if let Some(target) = parts.next() {
                    resolve_target_live_selections(
                        port,
                        secret,
                        root,
                        target,
                        &mut live,
                        &mut queried,
                    )
                    .await?;
                    if is_effective_proxy_outbound(root, target, &live) {
                        return Ok((live, queried.len()));
                    }
                }
            }
        }
    }

    let mut checked_targets = HashSet::new();

    // Priority B: Per-app rule bindings
    for binding in rule_bindings {
        let target = binding.target.trim();
        if checked_targets.insert(target.to_string()) {
            resolve_target_live_selections(port, secret, root, target, &mut live, &mut queried)
                .await?;
            if is_effective_proxy_outbound(root, target, &live) {
                return Ok((live, queried.len()));
            }
        }
    }

    // Priority C: Non-IN-NAME subscription rules
    if let Some(Value::Sequence(rules)) = mapping_get_ci(root, "rules") {
        for item in rules {
            let Some(rule_str) = item.as_str() else {
                continue;
            };
            let trimmed = rule_str.trim();
            if trimmed.to_ascii_uppercase().starts_with("IN-NAME,") {
                continue;
            }
            if let Some(target) = extract_custom_rule_target(trimmed) {
                let target = target.trim();
                if checked_targets.insert(target.to_string()) {
                    resolve_target_live_selections(
                        port,
                        secret,
                        root,
                        target,
                        &mut live,
                        &mut queried,
                    )
                    .await?;
                    if is_effective_proxy_outbound(root, target, &live) {
                        return Ok((live, queried.len()));
                    }
                }
            }
        }
    }

    // Priority D: First dedicated custom proxy server
    if let Some(first_custom) = custom_proxies.first() {
        let name = custom_proxy_mihomo_name(first_custom.id);
        if is_available_rule_target(root, &name) {
            return Ok((live, queried.len()));
        }
    }

    // Priority E: Proxy groups in declaration order
    if let Some(Value::Sequence(groups)) = mapping_get_ci(root, "proxy-groups") {
        for item in groups {
            if let Some(name) = item
                .as_mapping()
                .and_then(|m| mapping_get_ci(m, "name"))
                .and_then(|v| v.as_str())
            {
                let target = name.trim();
                if checked_targets.insert(target.to_string()) {
                    resolve_target_live_selections(
                        port,
                        secret,
                        root,
                        target,
                        &mut live,
                        &mut queried,
                    )
                    .await?;
                    if is_effective_proxy_outbound(root, target, &live) {
                        return Ok((live, queried.len()));
                    }
                }
            }
        }
    }

    Ok((live, queried.len()))
}

pub async fn select_controller_proxy(
    port: u16,
    secret: &str,
    group: &str,
    proxy: &str,
) -> Result<()> {
    let path = format!("/proxies/{}", percent_encode_component(group));
    let payload = serde_json::json!({ "name": proxy }).to_string();
    let (status, body) =
        controller_http_request(port, secret, "PUT", &path, Some(&payload)).await?;
    parse_select_proxy_response(status, &body)
}

fn parse_select_proxy_response(status: u16, body: &[u8]) -> Result<()> {
    if !(200..300).contains(&status) {
        bail!(
            "切换代理节点失败 (HTTP {}): {}",
            status,
            String::from_utf8_lossy(body).trim()
        );
    }
    Ok(())
}

pub async fn test_controller_proxy_delay(
    port: u16,
    secret: &str,
    proxy: &str,
    url: &str,
    timeout_ms: u32,
) -> Result<u64> {
    let clamped = timeout_ms.clamp(500, 15000);
    let path = format!(
        "/proxies/{}/delay?url={}&timeout={}",
        percent_encode_component(proxy),
        percent_encode_component(url),
        clamped
    );
    let read_timeout = Duration::from_millis(u64::from(clamped) + 4000);
    let (status, body) =
        controller_http_request_with_timeout(port, secret, "GET", &path, None, read_timeout)
            .await?;
    parse_proxy_delay_response(status, &body)
}

fn parse_proxy_delay_response(status: u16, body: &[u8]) -> Result<u64> {
    if !(200..300).contains(&status) {
        let msg = serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(str::to_string))
            .unwrap_or_else(|| String::from_utf8_lossy(body).trim().to_string());
        bail!(
            "测速失败 (HTTP {}){}",
            status,
            if msg.is_empty() {
                String::new()
            } else {
                format!(": {msg}")
            }
        );
    }
    let val: serde_json::Value =
        serde_json::from_slice(body).context("解析节点测速 JSON 失败")?;
    val.get("delay")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| anyhow!("测速响应缺少 delay 字段"))
}

pub async fn test_controller_group_delay(
    port: u16,
    secret: &str,
    group: &str,
    url: &str,
    timeout_ms: u32,
) -> Result<HashMap<String, u64>> {
    let clamped = timeout_ms.clamp(500, 15000);
    let path = format!(
        "/group/{}/delay?url={}&timeout={}",
        percent_encode_component(group),
        percent_encode_component(url),
        clamped
    );
    let read_timeout = Duration::from_millis(u64::from(clamped) + 8000);
    let (status, body) =
        controller_http_request_with_timeout(port, secret, "GET", &path, None, read_timeout)
            .await?;
    parse_group_delay_response(status, &body)
}

fn parse_group_delay_response(status: u16, body: &[u8]) -> Result<HashMap<String, u64>> {
    if !(200..300).contains(&status) {
        bail!(
            "分组批量测速失败 (HTTP {}): {}",
            status,
            String::from_utf8_lossy(body).trim()
        );
    }
    let map: HashMap<String, u64> =
        serde_json::from_slice(body).context("解析分组测速 JSON 失败")?;
    Ok(map)
}

#[derive(Clone, Copy)]
struct RuntimeEndpointParams<'a> {
    internal_socks_port: u16,
    internal_socks_pass: &'a str,
    controller_port: u16,
    controller_secret: &'a str,
    internal_dns_port: Option<u16>,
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
    internal_dns_port: Option<u16>,
    mixed_port: Option<u16>,
    target_ports: HashMap<String, u16>,
    system_updater_port: Option<u16>,
}

struct MihomoLogSink {
    path: PathBuf,
    lines: VecDeque<String>,
    file: Option<fs::File>,
    current_bytes: u64,
    max_bytes: u64,
    next_rotate_at: u64,
}

impl MihomoLogSink {
    fn new(path: PathBuf) -> Self {
        Self::with_max_bytes(path, MAX_MIHOMO_LOG_BYTES)
    }

    fn with_max_bytes(path: PathBuf, max_bytes: u64) -> Self {
        let mut lines = VecDeque::with_capacity(MAX_LOG_LINES);
        let mut current_bytes = 0u64;
        if let Ok(meta) = fs::metadata(&path) {
            current_bytes = meta.len();
            if let Some(seeded) = read_tail_lines(&path, SEED_TAIL_BYTES, SEED_TAIL_MAX_LINES) {
                for line in seeded {
                    if lines.len() >= MAX_LOG_LINES {
                        lines.pop_front();
                    }
                    lines.push_back(truncate_log_line_utf8(&line, MAX_STORED_LOG_LINE_BYTES));
                }
            }
        }
        Self {
            path,
            lines,
            file: None,
            current_bytes,
            max_bytes,
            next_rotate_at: max_bytes.max(current_bytes),
        }
    }

    fn push_line(&mut self, line: &str) -> Option<PathBuf> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let bounded = truncate_log_line_utf8(trimmed, MAX_STORED_LOG_LINE_BYTES);
        if self.lines.len() >= MAX_LOG_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(bounded.clone());

        use std::io::Write;
        let mut needs_harden = None;
        if self.current_bytes >= self.next_rotate_at && self.path.exists() {
            if let Some(mut f) = self.file.take() {
                let _ = f.flush();
            }
            let old = self.path.with_extension("log.old");
            let _ = fs::remove_file(&old);
            if fs::rename(&self.path, &old).is_ok() {
                self.current_bytes = 0;
                self.next_rotate_at = self.max_bytes;
            } else {
                self.current_bytes = fs::metadata(&self.path)
                    .map(|m| m.len())
                    .unwrap_or(self.current_bytes);
                self.next_rotate_at = self.current_bytes.saturating_add(ROTATE_RETRY_BACKOFF_BYTES);
            }
        }

        if self.file.is_none() {
            if let Some(parent) = self.path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(file) = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
            {
                if let Ok(meta) = file.metadata() {
                    self.current_bytes = meta.len();
                }
                self.file = Some(file);
                needs_harden = Some(self.path.clone());
            }
        }

        if let Some(file) = self.file.as_mut() {
            let entry = format!("{bounded}\n");
            if file.write_all(entry.as_bytes()).is_ok() {
                self.current_bytes = self.current_bytes.saturating_add(entry.len() as u64);
            } else {
                self.file = None;
            }
        }
        needs_harden
    }

    fn recent_lines(&self, limit: usize) -> Vec<String> {
        let mut out = Vec::new();
        let mut total_bytes = 0usize;
        for line in self.lines.iter().rev().take(limit) {
            let next_bytes = total_bytes.saturating_add(line.len());
            if !out.is_empty() && next_bytes > MAX_RETURN_LOG_BYTES {
                break;
            }
            total_bytes = next_bytes;
            out.push(line.clone());
        }
        out.reverse();
        out
    }

    fn clear_memory(&mut self) {
        self.lines.clear();
    }
}

fn truncate_log_line_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    const SUFFIX: &str = "... [truncated]";
    let budget = max_bytes.saturating_sub(SUFFIX.len());
    let mut end = budget.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{SUFFIX}", &s[..end])
}

fn read_tail_lines(path: &Path, tail_bytes: u64, max_lines: usize) -> Option<Vec<String>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let seeked = len > tail_bytes;
    if seeked {
        file.seek(SeekFrom::Start(len - tail_bytes)).ok()?;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let slice = if seeked {
        match text.find('\n') {
            Some(idx) => &text[idx + 1..],
            None => "",
        }
    } else {
        text.as_ref()
    };
    let mut out: Vec<String> = slice
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if out.len() > max_lines {
        out.drain(0..(out.len() - max_lines));
    }
    Some(out)
}

fn hash_custom_proxy_params(hasher: &mut Sha256, proxy: &ProxyServerConfig) {
    let proto_tag = match proxy.protocol {
        ProxyProtocol::Socks5 => 0u8,
        ProxyProtocol::Http => 1u8,
    };
    let norm_host = proxy.host.trim().to_ascii_lowercase();
    hasher.update([proto_tag, u8::from(proxy.udp_enabled)]);
    hasher.update((norm_host.len() as u64).to_le_bytes());
    hasher.update(norm_host.as_bytes());
    hasher.update(proxy.port.to_le_bytes());
    match proxy.username.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        Some(u) => {
            hasher.update([1u8]);
            hasher.update((u.len() as u64).to_le_bytes());
            hasher.update(u.as_bytes());
        }
        None => hasher.update([0u8]),
    }
    match proxy.password.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => {
            hasher.update([1u8]);
            hasher.update((p.len() as u64).to_le_bytes());
            hasher.update(p.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}

fn collect_reachable_custom_proxy_ids(
    root: Option<&Mapping>,
    start_targets: &[&str],
    custom_proxies: &[ProxyServerConfig],
) -> Vec<Uuid> {
    if custom_proxies.is_empty() || start_targets.is_empty() {
        return Vec::new();
    }
    let groups: Vec<&Mapping> = root
        .and_then(|r| mapping_get_ci(r, "proxy-groups"))
        .and_then(Value::as_sequence)
        .map(|seq| seq.iter().filter_map(Value::as_mapping).collect())
        .unwrap_or_default();
    let proxies: Vec<&Mapping> = root
        .and_then(|r| mapping_get_ci(r, "proxies"))
        .and_then(Value::as_sequence)
        .map(|seq| seq.iter().filter_map(Value::as_mapping).collect())
        .unwrap_or_default();

    let custom_ids: HashSet<Uuid> = custom_proxies.iter().map(|p| p.id).collect();
    let mut reachable = HashSet::new();
    let mut visited_targets: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();

    for target in start_targets {
        let trimmed = target.trim();
        if !trimmed.is_empty() && visited_targets.insert(trimmed.to_string()) {
            queue.push_back(trimmed.to_string());
        }
    }

    while let Some(target) = queue.pop_front() {
        if let Some(cid) = antlane_common::parse_custom_proxy_mihomo_name(&target) {
            if custom_ids.contains(&cid) {
                reachable.insert(cid);
            }
            continue;
        }
        let matching_group = groups.iter().copied().find(|group| {
            mapping_get_ci(group, "name")
                .and_then(Value::as_str)
                .map(str::trim)
                == Some(target.as_str())
        });
        if let Some(group) = matching_group {
            let includes_all_proxies = mapping_get_ci(group, "include-all")
                .and_then(Value::as_bool)
                == Some(true)
                || mapping_get_ci(group, "include-all-proxies")
                    .and_then(Value::as_bool)
                    == Some(true);
            if includes_all_proxies {
                reachable.extend(custom_ids.iter().copied());
            }
            if let Some(members) = mapping_get_ci(group, "proxies").and_then(Value::as_sequence) {
                for member in members {
                    if let Some(member_name) =
                        member.as_str().map(str::trim).filter(|s| !s.is_empty())
                    {
                        if visited_targets.insert(member_name.to_string()) {
                            queue.push_back(member_name.to_string());
                        }
                    }
                }
            }
        } else if let Some(proxy) = proxies.iter().copied().find(|p| {
            mapping_get_ci(p, "name")
                .and_then(Value::as_str)
                .map(str::trim)
                == Some(target.as_str())
        }) {
            if let Some(dialer) = mapping_get_ci(proxy, "dialer-proxy")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if visited_targets.insert(dialer.to_string()) {
                    queue.push_back(dialer.to_string());
                }
            }
        } else if target.eq_ignore_ascii_case("GLOBAL") {
            reachable.extend(custom_ids.iter().copied());
        }
    }

    let mut out: Vec<Uuid> = reachable.into_iter().collect();
    out.sort();
    out
}

fn collect_rule_targets<'a>(
    root: Option<&'a Mapping>,
    top_rules: impl IntoIterator<Item = &'a str>,
) -> Vec<&'a str> {
    let sub_rules_map = root
        .and_then(|r| mapping_get_ci(r, "sub-rules"))
        .and_then(Value::as_mapping);
    let mut targets: Vec<&'a str> = Vec::new();
    let mut visited_sub_rules: HashSet<&'a str> = HashSet::new();
    let mut sub_rule_queue: VecDeque<&'a str> = VecDeque::new();

    let process_rule = |rule: &'a str,
                        targets: &mut Vec<&'a str>,
                        visited_sub_rules: &mut HashSet<&'a str>,
                        sub_rule_queue: &mut VecDeque<&'a str>| {
        let trimmed = rule.trim();
        if trimmed.is_empty() {
            return;
        }
        if trimmed
            .split(',')
            .next()
            .map(str::trim)
            .is_some_and(|head| head.eq_ignore_ascii_case("SUB-RULE"))
        {
            if let Some(sub_name) = trimmed
                .rsplit(',')
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if visited_sub_rules.insert(sub_name) {
                    sub_rule_queue.push_back(sub_name);
                }
            }
        } else if let Some(t) = extract_custom_rule_target(trimmed) {
            targets.push(t);
        }
    };

    for rule in top_rules {
        process_rule(rule, &mut targets, &mut visited_sub_rules, &mut sub_rule_queue);
    }

    while let Some(sub_name) = sub_rule_queue.pop_front() {
        let Some(map) = sub_rules_map else {
            continue;
        };
        let sub_seq = map.iter().find_map(|(k, v)| {
            if k.as_str().map(str::trim) == Some(sub_name) {
                v.as_sequence()
            } else {
                None
            }
        });
        if let Some(seq) = sub_seq {
            for entry in seq {
                if let Some(rule) = entry.as_str() {
                    process_rule(rule, &mut targets, &mut visited_sub_rules, &mut sub_rule_queue);
                }
            }
        }
    }

    targets
}

fn compute_system_updater_runtime_route(
    mode: MihomoMode,
    routing: &SystemUpdaterRoutingMode,
    active_profile_id: Option<Uuid>,
    profile_yaml: Option<&str>,
    custom_rules: &[String],
    custom_proxies: &[ProxyServerConfig],
) -> Option<SystemUpdaterRuntimeRoute> {
    let mode_tag = match mode {
        MihomoMode::Rule => 0u8,
        MihomoMode::Global => 1u8,
        MihomoMode::Direct => 2u8,
    };
    let parsed_profile_root: Option<Mapping> = if !custom_proxies.is_empty() {
        profile_yaml.and_then(|yaml| serde_yaml::from_str::<Mapping>(yaml).ok())
    } else {
        None
    };
    let hash_bytes = |kind: u8,
                      target: Option<&str>,
                      include_profile: bool,
                      include_custom_rules: bool|
     -> u64 {
        let mut hasher = Sha256::new();
        hasher.update([kind, mode_tag]);
        if let Some(t) = target {
            hasher.update([1u8]);
            hasher.update((t.len() as u64).to_le_bytes());
            hasher.update(t.as_bytes());
        } else {
            hasher.update([0u8]);
        }
        if include_profile {
            match active_profile_id {
                Some(id) => {
                    hasher.update([1u8]);
                    hasher.update(id.as_bytes());
                }
                None => hasher.update([0u8]),
            }
            match profile_yaml {
                Some(yaml) => {
                    hasher.update([1u8]);
                    hasher.update((yaml.len() as u64).to_le_bytes());
                    hasher.update(yaml.as_bytes());
                }
                None => hasher.update([0u8]),
            }
        }
        if include_custom_rules {
            let trimmed_rules: Vec<&str> = custom_rules
                .iter()
                .map(|r| r.trim())
                .filter(|r| !r.is_empty())
                .collect();
            hasher.update([1u8]);
            hasher.update((trimmed_rules.len() as u64).to_le_bytes());
            for rule in trimmed_rules {
                hasher.update((rule.len() as u64).to_le_bytes());
                hasher.update(rule.as_bytes());
            }
        } else {
            hasher.update([0u8]);
        }
        let reachable_proxy_ids: Vec<Uuid> = if custom_proxies.is_empty() {
            Vec::new()
        } else if let Some(pinned_target) = target {
            if include_profile {
                collect_reachable_custom_proxy_ids(
                    parsed_profile_root.as_ref(),
                    &[pinned_target],
                    custom_proxies,
                )
            } else {
                antlane_common::parse_custom_proxy_mihomo_name(pinned_target)
                    .filter(|cid| custom_proxies.iter().any(|p| p.id == *cid))
                    .into_iter()
                    .collect()
            }
        } else if include_profile {
            let mut start_targets: Vec<&str> = Vec::new();
            match mode {
                MihomoMode::Rule => {
                    let profile_rules_iter = parsed_profile_root
                        .as_ref()
                        .and_then(|r| mapping_get_ci(r, "rules"))
                        .and_then(Value::as_sequence)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str);
                    start_targets = collect_rule_targets(
                        parsed_profile_root.as_ref(),
                        custom_rules.iter().map(String::as_str).chain(profile_rules_iter),
                    );
                }
                MihomoMode::Global => {
                    start_targets.push("GLOBAL");
                }
                MihomoMode::Direct => {}
            }
            collect_reachable_custom_proxy_ids(
                parsed_profile_root.as_ref(),
                &start_targets,
                custom_proxies,
            )
        } else {
            Vec::new()
        };
        if !reachable_proxy_ids.is_empty() {
            hasher.update([1u8]);
            hasher.update((reachable_proxy_ids.len() as u64).to_le_bytes());
            for cid in reachable_proxy_ids {
                if let Some(proxy) = custom_proxies.iter().find(|p| p.id == cid) {
                    hasher.update(proxy.id.as_bytes());
                    hash_custom_proxy_params(&mut hasher, proxy);
                }
            }
        } else {
            hasher.update([0u8]);
        }
        let digest = hasher.finalize();
        let mut first8 = [0u8; 8];
        first8.copy_from_slice(&digest[..8]);
        u64::from_le_bytes(first8)
    };
    match routing {
        SystemUpdaterRoutingMode::Disabled => None,
        SystemUpdaterRoutingMode::ProfileRules => Some(SystemUpdaterRuntimeRoute::ProfileRules(
            hash_bytes(1, None, true, mode == MihomoMode::Rule),
        )),
        SystemUpdaterRoutingMode::PinnedTarget(target) => {
            if antlane_common::parse_custom_proxy_mihomo_name(target).is_some() {
                Some(SystemUpdaterRuntimeRoute::PinnedCustomProxy(hash_bytes(
                    2,
                    Some(target),
                    false,
                    false,
                )))
            } else {
                Some(SystemUpdaterRuntimeRoute::PinnedSubscriptionTarget(
                    hash_bytes(3, Some(target), true, false),
                ))
            }
        }
    }
}

struct GeneratedRuntimeYaml {
    path: PathBuf,
    target_ports: HashMap<String, u16>,
    system_updater_port: Option<u16>,
    system_updater_runtime_route: Option<SystemUpdaterRuntimeRoute>,
    system_updater_target_stale: bool,
    dns_strategy: Option<DnsOutboundStrategy>,
    has_auto_selector_groups: bool,
    stale_rule_ids: Vec<Uuid>,
}

pub struct MihomoManager {
    config_file_path: PathBuf,
    home_dir: PathBuf,
    config: RwLock<MihomoConfig>,
    profiles: RwLock<MihomoProfileRegistry>,
    registry_error: RwLock<Option<String>>,
    auto_update_cooldowns: Mutex<HashMap<Uuid, (u32, Instant)>>,
    lifecycle_lock: AsyncMutex<()>,
    runtime: AsyncMutex<Option<MihomoRuntime>>,
    published_pid: Arc<AtomicU32>,
    published_proxy: RwLock<Option<ProxyServerConfig>>,
    published_dns_port: RwLock<Option<u16>>,
    published_target_ports: RwLock<HashMap<String, u16>>,
    published_system_updater_port: RwLock<Option<u16>>,
    published_system_updater_route: RwLock<Option<SystemUpdaterRuntimeRoute>>,
    system_updater_target_stale: AtomicBool,
    published_controller: Arc<RwLock<Option<(u16, String)>>>,
    published_version: RwLock<Option<String>>,
    published_ports: RwLock<(Option<u16>, Option<u16>, Option<u16>)>,
    published_telemetry: Arc<RwLock<MihomoTelemetry>>,
    telemetry_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    last_error: RwLock<Option<String>>,
    logs: Arc<Mutex<MihomoLogSink>>,
    reload_grace_until: Mutex<Option<Instant>>,
    consecutive_failures: Mutex<u32>,
    next_restart_at: Mutex<Option<Instant>>,
    rule_bindings: RwLock<Vec<RuleTargetBinding>>,
    stale_rule_bindings: RwLock<Vec<Uuid>>,
    custom_proxies: RwLock<Vec<ProxyServerConfig>>,
    system_updater: RwLock<SystemUpdaterProxyConfig>,
    default_proxy_id: RwLock<Option<Uuid>>,
    group_selections: RwLock<LiveProxySelections>,
    last_dns_strategy: RwLock<Option<DnsOutboundStrategy>>,
    applied_dns_config: RwLock<Option<(MihomoDnsConfig, bool)>>,
    dns_alignment_pending: AtomicBool,
    prefer_per_group_dns_query: AtomicBool,
    has_auto_selector_groups: AtomicBool,
    last_dns_auto_recheck_at: Mutex<Option<Instant>>,
}

fn validate_geo_redirect_url(url: &reqwest::Url) -> std::result::Result<(), &'static str> {
    if url.scheme() != "https" {
        return Err("redirect to non-https scheme blocked");
    }
    if is_forbidden_metadata_or_unspecified(url) {
        return Err("redirect to link-local or unspecified IP blocked");
    }
    if is_loopback_host(url) {
        return Err("redirect to loopback host blocked");
    }
    Ok(())
}

fn validate_geo_asset_file(canonical_name: &str, path: &Path, total: u64) -> Result<()> {
    if total < 1024 {
        bail!("{canonical_name} 文件过小（{total} 字节），疑似下载损坏");
    }
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::File::open(path)?;
    let head_len = total.min(512) as usize;
    let mut head = vec![0u8; head_len];
    file.read_exact(&mut head)?;

    let trimmed_head = String::from_utf8_lossy(&head);
    let trimmed_head = trimmed_head.trim_start_matches('\u{feff}').trim_start();
    if trimmed_head.starts_with('<')
        || trimmed_head.starts_with('{')
        || trimmed_head.starts_with('[')
    {
        bail!("{canonical_name} 下载内容疑似错误页面或文本响应，已拒绝覆盖");
    }

    if canonical_name == "geoip.metadb" {
        let tail_len = total.min(128 * 1024);
        file.seek(SeekFrom::End(-(tail_len as i64)))?;
        let mut tail = vec![0u8; tail_len as usize];
        file.read_exact(&mut tail)?;
        const MMDB_MAGIC: &[u8] = b"\xAB\xCD\xEFMaxMind.com";
        if !tail.windows(MMDB_MAGIC.len()).any(|w| w == MMDB_MAGIC) {
            bail!("geoip.metadb 校验失败：缺少 MaxMind 数据库签名，已拒绝覆盖");
        }
    } else if (canonical_name == "geoip.dat" || canonical_name == "geosite.dat")
        && head.first().copied() != Some(0x0a)
    {
        bail!("{canonical_name} 校验失败：非有效 Protobuf Geo 数据库格式，已拒绝覆盖");
    }
    Ok(())
}

impl MihomoManager {
    pub fn new(config_path: &Path, published_pid: Arc<AtomicU32>) -> Arc<Self> {
        let cfg_file = mihomo_config_path(config_path);
        let home_dir = mihomo_home_dir(config_path);
        let mut cfg = load_mihomo_config(&cfg_file);
        let allow_legacy_migration = cfg.active_profile_id.is_none();
        let (reg, registry_error) = match load_or_migrate_registry(
            &home_dir,
            cfg.active_profile_name.as_deref(),
            allow_legacy_migration,
        ) {
            Ok(reg) => {
                if let Some(active_id) = reg.active_profile_id {
                    cfg.active_profile_id = Some(active_id);
                    if let Some(p) = reg.profiles.iter().find(|p| p.id == active_id) {
                        cfg.active_profile_name = Some(p.name.clone());
                    }
                    (reg, None)
                } else if cfg.active_profile_id.is_some()
                    || cfg
                        .active_profile_name
                        .as_deref()
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false)
                {
                    let name = cfg.active_profile_name.as_deref().unwrap_or("unknown");
                    (
                        reg,
                        Some(format!(
                            "订阅索引 profiles.json 缺失或为空，但配置仍记录活动订阅 ({name})，已阻止直连回退"
                        )),
                    )
                } else {
                    (reg, None)
                }
            }
            Err(e) => {
                let msg = format!("{e}，已阻止直连回退");
                warn!("{}", msg);
                (MihomoProfileRegistry::default(), Some(msg))
            }
        };
        let mihomo_log_path = home_dir.join("mihomo.log");
        let mgr = Arc::new(Self {
            config_file_path: cfg_file,
            home_dir,
            config: RwLock::new(cfg),
            profiles: RwLock::new(reg),
            registry_error: RwLock::new(registry_error.clone()),
            auto_update_cooldowns: Mutex::new(HashMap::new()),
            lifecycle_lock: AsyncMutex::new(()),
            runtime: AsyncMutex::new(None),
            published_pid,
            published_proxy: RwLock::new(None),
            published_dns_port: RwLock::new(None),
            published_target_ports: RwLock::new(HashMap::new()),
            published_system_updater_port: RwLock::new(None),
            published_system_updater_route: RwLock::new(None),
            system_updater_target_stale: AtomicBool::new(false),
            published_controller: Arc::new(RwLock::new(None)),
            published_version: RwLock::new(None),
            published_ports: RwLock::new((None, None, None)),
            published_telemetry: Arc::new(RwLock::new(MihomoTelemetry::default())),
            telemetry_tasks: Mutex::new(Vec::new()),
            last_error: RwLock::new(registry_error),
            logs: Arc::new(Mutex::new(MihomoLogSink::new(mihomo_log_path))),
            reload_grace_until: Mutex::new(None),
            consecutive_failures: Mutex::new(0),
            next_restart_at: Mutex::new(None),
            rule_bindings: RwLock::new(Vec::new()),
            stale_rule_bindings: RwLock::new(Vec::new()),
            custom_proxies: RwLock::new(Vec::new()),
            system_updater: RwLock::new(SystemUpdaterProxyConfig::default()),
            default_proxy_id: RwLock::new(None),
            group_selections: RwLock::new(LiveProxySelections::default()),
            last_dns_strategy: RwLock::new(None),
            applied_dns_config: RwLock::new(None),
            dns_alignment_pending: AtomicBool::new(false),
            prefer_per_group_dns_query: AtomicBool::new(false),
            has_auto_selector_groups: AtomicBool::new(false),
            last_dns_auto_recheck_at: Mutex::new(None),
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

    pub fn runtime_dns_port(&self) -> Option<u16> {
        *self.published_dns_port.read().unwrap()
    }

    pub fn applied_dns_state(&self) -> Option<(MihomoDnsConfig, bool)> {
        self.applied_dns_config.read().unwrap().clone()
    }

    #[cfg(test)]
    pub fn applied_dns_config(&self) -> Option<MihomoDnsConfig> {
        self.applied_dns_config
            .read()
            .unwrap()
            .as_ref()
            .map(|(dns, _)| dns.clone())
    }

    fn dns_config_drifted_from_applied(
        &self,
        target_dns: &MihomoDnsConfig,
        block_ipv6_on_proxy: bool,
    ) -> bool {
        self.applied_dns_config
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|(applied_dns, applied_block_ipv6)| {
                dns_affects_runtime_yaml(applied_dns, target_dns)
                    || (target_dns.scope != DnsProxyScope::Off
                        && *applied_block_ipv6 != block_ipv6_on_proxy)
            })
    }

    pub fn runtime_target_ports(&self) -> HashMap<String, u16> {
        self.published_target_ports.read().unwrap().clone()
    }

    pub fn runtime_system_updater_port(&self) -> Option<u16> {
        *self.published_system_updater_port.read().unwrap()
    }

    pub fn runtime_system_updater_route(&self) -> Option<SystemUpdaterRuntimeRoute> {
        *self.published_system_updater_route.read().unwrap()
    }

    pub fn is_in_reload_grace(&self) -> bool {
        let guard = self.reload_grace_until.lock().unwrap();
        guard
            .map(|deadline| Instant::now() < deadline)
            .unwrap_or(false)
    }

    pub fn recent_logs(&self, limit: usize) -> Vec<String> {
        let guard = self.logs.lock().unwrap();
        guard.recent_lines(limit)
    }

    pub fn clear_logs(&self) {
        let mut guard = self.logs.lock().unwrap();
        guard.clear_memory();
    }

    fn push_log(logs: &Mutex<MihomoLogSink>, line: &str) {
        let path_to_harden = {
            let mut guard = logs.lock().unwrap();
            guard.push_line(line)
        };
        if let Some(path) = path_to_harden {
            harden_program_data_path(&path);
        }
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

    fn spawn_telemetry_streams(&self, port: u16, secret: &str) {
        self.abort_telemetry_streams();
        let mut tasks = self.telemetry_tasks.lock().unwrap();
        for (path, is_traffic) in [("/traffic", true), ("/memory", false)] {
            let ctrl = Arc::clone(&self.published_controller);
            let telem = Arc::clone(&self.published_telemetry);
            let sec = secret.to_string();
            let endpoint = path.to_string();
            tasks.push(tokio::spawn(async move {
                loop {
                    let still_owner = ctrl
                        .read()
                        .unwrap()
                        .as_ref()
                        .map(|(p, s)| *p == port && s == &sec)
                        .unwrap_or(false);
                    if !still_owner {
                        break;
                    }
                    if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
                        let _ = read_telemetry_ndjson_stream(
                            stream,
                            port,
                            &sec,
                            &endpoint,
                            is_traffic,
                            Arc::clone(&ctrl),
                            Arc::clone(&telem),
                        )
                        .await;
                    }
                    {
                        let mut guard = telem.write().unwrap();
                        if is_traffic {
                            guard.up_bytes_per_sec = 0;
                            guard.down_bytes_per_sec = 0;
                        } else {
                            guard.memory_bytes = 0;
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }));
        }
    }

    fn abort_telemetry_streams(&self) {
        let mut tasks = self.telemetry_tasks.lock().unwrap();
        for t in tasks.drain(..) {
            t.abort();
        }
    }

    fn clear_published_state(&self) {
        self.abort_telemetry_streams();
        self.published_pid.store(0, Ordering::SeqCst);
        *self.published_proxy.write().unwrap() = None;
        *self.published_dns_port.write().unwrap() = None;
        self.published_target_ports.write().unwrap().clear();
        *self.published_system_updater_port.write().unwrap() = None;
        *self.published_system_updater_route.write().unwrap() = None;
        self.system_updater_target_stale
            .store(false, Ordering::Release);
        *self.published_controller.write().unwrap() = None;
        *self.published_version.write().unwrap() = None;
        *self.published_ports.write().unwrap() = (None, None, None);
        *self.published_telemetry.write().unwrap() = MihomoTelemetry::default();
    }

    fn backup_corrupt_registry_if_needed(&self) {
        if self.registry_error.read().unwrap().is_none() {
            return;
        }
        let reg_file = registry_path(&self.home_dir);
        if reg_file.exists() {
            let bak = self
                .home_dir
                .join(format!("profiles.json.corrupt.{}.bak", now_unix_ms()));
            if let Err(e) = fs::copy(&reg_file, &bak) {
                warn!(
                    "Failed backing up corrupt profiles registry {} to {}: {}",
                    reg_file.display(),
                    bak.display(),
                    e
                );
            } else {
                harden_program_data_path(&bak);
            }
        }
    }

    fn read_profile_yaml(&self) -> Result<Option<String>> {
        if let Some(err) = self.registry_error.read().unwrap().clone() {
            bail!("{err}");
        }
        let reg_active = self.profiles.read().unwrap().active_profile_id;
        let Some(active_id) = reg_active else {
            let cfg_guard = self.config.read().unwrap();
            if let Some(cfg_id) = cfg_guard.active_profile_id {
                bail!("订阅索引缺少已记录的活动订阅 ({cfg_id})，已阻止直连回退");
            }
            return Ok(None);
        };
        let path = crate::mihomo_profiles::profile_file_path(&self.home_dir, active_id);
        let content = fs::read_to_string(&path).map_err(|e| {
            anyhow!(
                "无法读取已激活的订阅配置文件 ({})，已阻止直连回退: {e}",
                path.display()
            )
        })?;
        if content.trim().is_empty() {
            bail!(
                "已激活的订阅配置文件 ({}) 为空，已阻止直连回退",
                path.display()
            );
        }
        Ok(Some(content))
    }

    pub fn blocked_loopback_ports(&self) -> Vec<u16> {
        let mut ports = self.blocked_internal_loopback_ports();
        if let (_, _, Some(mixed)) = *self.published_ports.read().unwrap() {
            ports.push(mixed);
        }
        ports
    }

    pub fn blocked_internal_loopback_ports(&self) -> Vec<u16> {
        let (socks, ctrl, _) = *self.published_ports.read().unwrap();
        let mut ports: Vec<u16> = [socks, ctrl].into_iter().flatten().collect();
        if let Some(dp) = *self.published_dns_port.read().unwrap() {
            ports.push(dp);
        }
        ports.extend(self.published_target_ports.read().unwrap().values().copied());
        if let Some(up) = *self.published_system_updater_port.read().unwrap() {
            ports.push(up);
        }
        ports
    }

    pub fn is_loopback_port_blocked(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        if self.blocked_loopback_ports().contains(&port) {
            return true;
        }
        let cfg = self.config.read().unwrap();
        cfg.mixed_port_enabled && cfg.mixed_port == port
    }

    pub fn enable_for_migration(&self) -> Result<()> {
        let mut guard = self.config.write().unwrap();
        if !guard.enabled {
            let mut next = guard.clone();
            next.enabled = true;
            save_mihomo_config_file(&self.config_file_path, &next)?;
            *guard = next;
        }
        Ok(())
    }

    fn has_geosite_database(&self) -> bool {
        self.home_dir.join("geosite.dat").is_file()
    }

    fn has_geoip_database(&self) -> bool {
        self.home_dir.join("geoip.metadb").is_file() || self.home_dir.join("geoip.dat").is_file()
    }

    fn load_effective_dns_root_mapping(
        &self,
    ) -> Result<(Mapping, Vec<RuleTargetBinding>, Vec<ProxyServerConfig>)> {
        let profile_yaml = self.read_profile_yaml()?;
        let source = match profile_yaml.as_deref() {
            Some(raw) => raw,
            None => minimal_skeleton_yaml(),
        };
        let Value::Mapping(mut root) =
            serde_yaml::from_str::<Value>(source).context("解析活动订阅 YAML 失败")?
        else {
            bail!("活动订阅 YAML 根节点不是映射对象");
        };
        let custom_proxies = self.custom_proxies.read().unwrap().clone();
        let rule_bindings = self.rule_bindings.read().unwrap().clone();
        inject_custom_proxies(&mut root, &custom_proxies);
        Ok((root, rule_bindings, custom_proxies))
    }

    #[cfg(test)]
    fn compute_dns_strategy_for(
        &self,
        cfg: &MihomoConfig,
        live_selections: &LiveProxySelections,
    ) -> Result<Option<DnsOutboundStrategy>> {
        if cfg.dns.scope == DnsProxyScope::Off {
            return Ok(None);
        }
        let (root, rule_bindings, custom_proxies) = self.load_effective_dns_root_mapping()?;
        Ok(Some(determine_dns_outbound_strategy(
            &root,
            cfg,
            &rule_bindings,
            &custom_proxies,
            live_selections,
        )))
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_live_proxy_selections_for_dns(
        &self,
        port: u16,
        secret: &str,
        cfg: &MihomoConfig,
        root: &Mapping,
        rule_bindings: &[RuleTargetBinding],
        custom_proxies: &[ProxyServerConfig],
        timeout: Duration,
    ) -> Result<LiveProxySelections> {
        let mut fell_back_from_timeout: Option<anyhow::Error> = None;
        if !self.prefer_per_group_dns_query.load(Ordering::Acquire) {
            match tokio::time::timeout(timeout, fetch_controller_proxies(port, secret, cfg.mode))
                .await
            {
                Ok(Ok(snap)) => return Ok(extract_live_proxy_selections(&snap)),
                Ok(Err(e)) if is_controller_response_too_large(&e) => {
                    warn!(
                        "Full /proxies controller response exceeded size limit; switching DNS alignment to targeted per-group queries: {}",
                        e
                    );
                    self.prefer_per_group_dns_query
                        .store(true, Ordering::Release);
                }
                Ok(Err(e))
                    if is_controller_response_timeout(&e)
                        && matches!(cfg.mode, MihomoMode::Rule | MihomoMode::Global) =>
                {
                    warn!(
                        "Full /proxies controller response read timed out; attempting targeted per-group queries for DNS alignment: {}",
                        e
                    );
                    fell_back_from_timeout = Some(e);
                }
                Ok(Err(e)) => return Err(e),
                Err(_) if matches!(cfg.mode, MihomoMode::Rule | MihomoMode::Global) => {
                    warn!(
                        "Full /proxies controller query timed out; attempting targeted per-group queries for DNS alignment"
                    );
                    fell_back_from_timeout = Some(anyhow!("查询 mihomo /proxies 超时"));
                }
                Err(_) => bail!("查询 mihomo /proxies 超时"),
            }
        }

        let (live, queried_count) = tokio::time::timeout(
            timeout,
            fetch_live_proxy_selections_by_groups(
                port,
                secret,
                root,
                cfg,
                rule_bindings,
                custom_proxies,
            ),
        )
        .await
        .map_err(|_| anyhow!("按策略组查询 mihomo 代理状态超时"))??;

        if let Some(timeout_err) = fell_back_from_timeout {
            if queried_count == 0 {
                return Err(timeout_err);
            }
            self.prefer_per_group_dns_query
                .store(true, Ordering::Release);
        }
        Ok(live)
    }

    async fn generate_and_validate_runtime_yaml(
        &self,
        binary_path: &Path,
        cfg: &MihomoConfig,
        block_ipv6_on_proxy: bool,
        endpoints: RuntimeEndpointParams<'_>,
        existing_target_ports: &HashMap<String, u16>,
    ) -> Result<GeneratedRuntimeYaml> {
        let profile = self.read_profile_yaml()?;
        let bindings = self.rule_bindings.read().unwrap().clone();
        let custom_proxies = self.custom_proxies.read().unwrap().clone();
        let selected_proxies = self.group_selections.read().unwrap().clone();
        let system_updater = self.system_updater.read().unwrap().clone();
        let default_proxy_id = *self.default_proxy_id.read().unwrap();
        let existing_system_updater_port = *self.published_system_updater_port.read().unwrap();
        let mut used_ports: HashSet<u16> = HashSet::from([
            endpoints.internal_socks_port,
            endpoints.controller_port,
        ]);
        if let Some(dp) = endpoints.internal_dns_port {
            used_ports.insert(dp);
        }
        if cfg.mixed_port_enabled && cfg.mixed_port > 0 {
            used_ports.insert(cfg.mixed_port);
        }
        for p in &custom_proxies {
            if p.port > 0 && is_loopback_host_str(&p.host) {
                used_ports.insert(p.port);
            }
        }
        let mut root = parse_and_harden_profile_mapping(
            profile.as_deref(),
            cfg,
            block_ipv6_on_proxy,
            endpoints.controller_port,
            endpoints.controller_secret,
            endpoints.internal_dns_port,
        )?;
        let built = build_runtime_yaml_inner(
            &mut root,
            profile.is_some(),
            cfg,
            block_ipv6_on_proxy,
            endpoints.internal_socks_port,
            endpoints.internal_socks_pass,
            endpoints.controller_port,
            endpoints.controller_secret,
            endpoints.internal_dns_port,
            self.has_geosite_database(),
            self.has_geoip_database(),
            &bindings,
            &custom_proxies,
            &selected_proxies,
            &system_updater,
            default_proxy_id,
            existing_target_ports,
            existing_system_updater_port,
            &mut used_ports,
            allocate_loopback_tcp_udp_port,
        )?;
        let candidate = self
            .home_dir
            .join(format!("runtime.candidate.{}.yaml", Uuid::new_v4().simple()));
        validate_yaml_with_binary(binary_path, &self.home_dir, &candidate, &built.yaml).await?;
        let final_path = self.runtime_yaml_path();
        if let Err(e) = fs::rename(&candidate, &final_path) {
            let _ = fs::remove_file(&candidate);
            return Err(e.into());
        }
        harden_program_data_path(&final_path);
        let active_profile_id = self
            .profiles
            .read()
            .unwrap()
            .active_profile_id
            .or(cfg.active_profile_id);
        let system_updater_runtime_route = compute_system_updater_runtime_route(
            cfg.mode,
            &built.system_updater_routing,
            active_profile_id,
            profile.as_deref(),
            &cfg.custom_rules,
            &custom_proxies,
        );
        Ok(GeneratedRuntimeYaml {
            path: final_path,
            target_ports: built.target_ports,
            system_updater_port: built.system_updater_port,
            system_updater_runtime_route,
            system_updater_target_stale: built.system_updater_target_stale,
            dns_strategy: built.dns_strategy,
            has_auto_selector_groups: built.has_auto_selector_groups,
            stale_rule_ids: built.stale_rule_ids,
        })
    }

    pub fn set_initial_rule_bindings(&self, bindings: Vec<RuleTargetBinding>) {
        *self.rule_bindings.write().unwrap() = bindings;
    }

    pub fn set_initial_custom_proxies(&self, proxies: Vec<ProxyServerConfig>) {
        *self.custom_proxies.write().unwrap() = proxies;
    }

    pub fn set_initial_system_updater(
        &self,
        system_updater: SystemUpdaterProxyConfig,
        default_proxy_id: Option<Uuid>,
    ) {
        *self.system_updater.write().unwrap() = system_updater;
        *self.default_proxy_id.write().unwrap() = default_proxy_id;
    }

    pub async fn set_system_updater(
        &self,
        system_updater: SystemUpdaterProxyConfig,
        default_proxy_id: Option<Uuid>,
        block_ipv6_on_proxy: bool,
    ) -> Result<bool> {
        let _life = self.lifecycle_lock.lock().await;
        let prev_updater = {
            let mut u = self.system_updater.write().unwrap();
            let mut d = self.default_proxy_id.write().unwrap();
            if *u == system_updater && *d == default_proxy_id {
                return Ok(false);
            }
            let prev = (u.clone(), *d);
            *u = system_updater.clone();
            *d = default_proxy_id;
            prev
        };
        let cfg = self.config.read().unwrap().clone();
        let is_running = self.is_sidecar_running_locked().await;
        if cfg.enabled && is_running {
            if let Err(e) = self.reload_locked(block_ipv6_on_proxy).await {
                *self.system_updater.write().unwrap() = prev_updater.0;
                *self.default_proxy_id.write().unwrap() = prev_updater.1;
                return Err(e);
            }
            return Ok(true);
        }
        if system_updater.enabled && resolve_binary_path(&cfg).is_ok_and(|p| p.is_file()) {
            let active_profile = match self.read_profile_yaml() {
                Ok(p) => p,
                Err(e) => {
                    *self.system_updater.write().unwrap() = prev_updater.0;
                    *self.default_proxy_id.write().unwrap() = prev_updater.1;
                    return Err(e);
                }
            };
            if let Err(e) = self
                .validate_candidate_runtime_yaml_opt(
                    &cfg,
                    active_profile.as_deref(),
                    block_ipv6_on_proxy,
                )
                .await
            {
                *self.system_updater.write().unwrap() = prev_updater.0;
                *self.default_proxy_id.write().unwrap() = prev_updater.1;
                return Err(e);
            }
        }
        Ok(false)
    }

    fn custom_proxy_loopback_ports(&self) -> HashSet<u16> {
        self.custom_proxies
            .read()
            .unwrap()
            .iter()
            .filter(|p| p.port > 0 && is_loopback_host_str(&p.host))
            .map(|p| p.port)
            .collect()
    }

    pub async fn set_custom_proxies(
        &self,
        proxies: Vec<ProxyServerConfig>,
        block_ipv6_on_proxy: bool,
    ) -> Result<bool> {
        let _life = self.lifecycle_lock.lock().await;
        let prev_loopback_ports = self.custom_proxy_loopback_ports();
        let cfg = self.config.read().unwrap().clone();
        let blocked = self.blocked_loopback_ports();
        for p in &proxies {
            if p.port > 0
                && is_loopback_host_str(&p.host)
                && !prev_loopback_ports.contains(&p.port)
                && (blocked.contains(&p.port)
                    || (cfg.mixed_port_enabled && cfg.mixed_port == p.port))
            {
                bail!(
                    "禁止将 Antlane 或内置内核自身监听端口 ({}) 设为独立代理服务器，以防流量死循环",
                    p.port
                );
            }
        }
        let next_custom_names: HashSet<String> = proxies
            .iter()
            .map(|p| custom_proxy_mihomo_name(p.id).to_ascii_lowercase())
            .collect();
        let prev_custom_names: HashSet<String> = self
            .custom_proxies
            .read()
            .unwrap()
            .iter()
            .map(|p| custom_proxy_mihomo_name(p.id).to_ascii_lowercase())
            .collect();
        for rule in &cfg.custom_rules {
            if let Some(target) = extract_custom_rule_target(rule) {
                let lower = target.to_ascii_lowercase();
                if lower.starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                    && prev_custom_names.contains(&lower)
                    && !next_custom_names.contains(&lower)
                {
                    bail!(
                        "无法删除该代理：自定义分流规则「{rule}」正在引用它，请先在「分流规则」中修改或删除对应规则"
                    );
                }
            }
        }
        if let Some(target) = self
            .system_updater
            .read()
            .unwrap()
            .target_override
            .as_deref()
        {
            let lower = target.trim().to_ascii_lowercase();
            if lower.starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                && prev_custom_names.contains(&lower)
                && !next_custom_names.contains(&lower)
            {
                bail!("无法删除该代理：「系统应用更新通道」正在引用它，请先在「设置」中更改出站目标");
            }
        }
        let is_empty = proxies.is_empty();
        let prev = {
            let mut guard = self.custom_proxies.write().unwrap();
            if *guard == proxies {
                return Ok(false);
            }
            let prev = guard.clone();
            *guard = proxies;
            prev
        };
        let is_running = self.is_sidecar_running_locked().await;
        if cfg.enabled && is_running {
            if let Err(e) = self.reload_locked(block_ipv6_on_proxy).await {
                *self.custom_proxies.write().unwrap() = prev;
                return Err(e);
            }
            return Ok(true);
        }
        if !is_empty && resolve_binary_path(&cfg).is_ok_and(|p| p.is_file()) {
            let active_profile = match self.read_profile_yaml() {
                Ok(p) => p,
                Err(e) => {
                    *self.custom_proxies.write().unwrap() = prev;
                    return Err(e);
                }
            };
            if let Err(e) = self
                .validate_candidate_runtime_yaml_opt(
                    &cfg,
                    active_profile.as_deref(),
                    block_ipv6_on_proxy,
                )
                .await
            {
                *self.custom_proxies.write().unwrap() = prev;
                return Err(e);
            }
        }
        Ok(false)
    }

    async fn is_sidecar_running_locked(&self) -> bool {
        let mut rt_guard = self.runtime.lock().await;
        matches!(
            rt_guard.as_mut().map(|rt| rt.child.try_wait()),
            Some(Ok(None))
        )
    }

    pub async fn set_rule_bindings(
        &self,
        bindings: Vec<RuleTargetBinding>,
        block_ipv6_on_proxy: bool,
    ) -> Result<bool> {
        let _life = self.lifecycle_lock.lock().await;
        let prev = {
            let mut guard = self.rule_bindings.write().unwrap();
            if *guard == bindings {
                return Ok(false);
            }
            let prev = guard.clone();
            *guard = bindings.clone();
            prev
        };
        let enabled = self.config.read().unwrap().enabled;
        let is_running = self.is_sidecar_running_locked().await;
        if enabled && is_running {
            if let Err(e) = self.reload_locked(block_ipv6_on_proxy).await {
                *self.rule_bindings.write().unwrap() = prev;
                return Err(e);
            }
            return Ok(true);
        }
        if !enabled {
            self.stale_rule_bindings.write().unwrap().clear();
        } else {
            let valid_ids: HashSet<Uuid> = bindings.iter().map(|b| b.rule_id).collect();
            self.stale_rule_bindings
                .write()
                .unwrap()
                .retain(|id| valid_ids.contains(id));
        }
        Ok(false)
    }

    pub async fn reload_if_running(&self, block_ipv6_on_proxy: bool) -> Result<bool> {
        let _life = self.lifecycle_lock.lock().await;
        let enabled = self.config.read().unwrap().enabled;
        if enabled && self.is_sidecar_running_locked().await {
            self.reload_locked(block_ipv6_on_proxy).await?;
            return Ok(true);
        }
        Ok(false)
    }

    fn resolve_or_allocate_dns_port(
        &self,
        cfg: &MihomoConfig,
        cur_dns_port: Option<u16>,
        ctrl_port: u16,
        socks_port: u16,
        existing_target_ports: &HashMap<String, u16>,
    ) -> Result<Option<u16>> {
        if cfg.dns.scope == DnsProxyScope::Off {
            return Ok(None);
        }
        if let Some(existing) = cur_dns_port {
            return Ok(Some(existing));
        }
        let mut used: HashSet<u16> = self.custom_proxy_loopback_ports();
        used.insert(ctrl_port);
        used.insert(socks_port);
        if cfg.mixed_port_enabled && cfg.mixed_port > 0 {
            used.insert(cfg.mixed_port);
        }
        used.extend(existing_target_ports.values().copied());
        if let Some(up) = *self.published_system_updater_port.read().unwrap() {
            used.insert(up);
        }
        Ok(Some(allocate_loopback_tcp_udp_port(&used)?))
    }

    async fn commit_hot_reloaded_runtime_state(
        &self,
        cfg: &MihomoConfig,
        block_ipv6_on_proxy: bool,
        socks_port: u16,
        ctrl_port: u16,
        effective_dns_port: Option<u16>,
        generated: GeneratedRuntimeYaml,
    ) -> (HashMap<String, u16>, Option<DnsOutboundStrategy>) {
        let target_ports = generated.target_ports;
        let system_updater_port = generated.system_updater_port;
        let system_updater_runtime_route = generated.system_updater_runtime_route;
        let system_updater_target_stale = generated.system_updater_target_stale;
        let new_dns_strategy = generated.dns_strategy;
        let mixed_effective = if cfg.mixed_port_enabled && cfg.mixed_port > 0 {
            Some(cfg.mixed_port)
        } else {
            None
        };
        {
            let mut rt_guard = self.runtime.lock().await;
            if let Some(rt) = rt_guard.as_mut() {
                rt.mixed_port = mixed_effective;
                rt.internal_dns_port = effective_dns_port;
                rt.target_ports = target_ports.clone();
                rt.system_updater_port = system_updater_port;
            }
        }
        *self.stale_rule_bindings.write().unwrap() = generated.stale_rule_ids;
        self.has_auto_selector_groups
            .store(generated.has_auto_selector_groups, Ordering::Release);
        *self.published_dns_port.write().unwrap() = effective_dns_port;
        *self.published_target_ports.write().unwrap() = target_ports.clone();
        *self.published_system_updater_port.write().unwrap() = system_updater_port;
        *self.published_system_updater_route.write().unwrap() = system_updater_runtime_route;
        self.system_updater_target_stale
            .store(system_updater_target_stale, Ordering::Release);
        *self.published_ports.write().unwrap() =
            (Some(socks_port), Some(ctrl_port), mixed_effective);
        *self.last_dns_strategy.write().unwrap() = new_dns_strategy.clone();
        *self.applied_dns_config.write().unwrap() = Some((cfg.dns.clone(), block_ipv6_on_proxy));
        *self.last_error.write().unwrap() = None;
        (target_ports, new_dns_strategy)
    }

    async fn align_dns_strategy_from_controller_locked(
        &self,
        binary_path: &Path,
        cfg: &MihomoConfig,
        block_ipv6_on_proxy: bool,
        endpoints: RuntimeEndpointParams<'_>,
        existing_target_ports: &HashMap<String, u16>,
        current_strategy: &Option<DnsOutboundStrategy>,
        timeout: Duration,
    ) -> bool {
        if cfg.dns.scope == DnsProxyScope::Off {
            self.dns_alignment_pending.store(false, Ordering::Release);
            return false;
        }
        *self.last_dns_auto_recheck_at.lock().unwrap() = Some(Instant::now());

        let dns_port_missing = endpoints.internal_dns_port.is_none();
        let effective_dns_port = match self.resolve_or_allocate_dns_port(
            cfg,
            endpoints.internal_dns_port,
            endpoints.controller_port,
            endpoints.internal_socks_port,
            existing_target_ports,
        ) {
            Ok(Some(port)) => port,
            Ok(None) => {
                self.dns_alignment_pending.store(false, Ordering::Release);
                return false;
            }
            Err(e) => {
                warn!(
                    "Failed allocating DNS port during watchdog alignment; will retry: {}",
                    e
                );
                self.dns_alignment_pending.store(true, Ordering::Release);
                return false;
            }
        };
        let effective_endpoints = RuntimeEndpointParams {
            internal_dns_port: Some(effective_dns_port),
            ..endpoints
        };

        let (root, rule_bindings, custom_proxies) = match self.load_effective_dns_root_mapping() {
            Ok(loaded) => loaded,
            Err(e) => {
                warn!(
                    "Failed loading active profile for DNS alignment; will retry in watchdog: {}",
                    e
                );
                self.dns_alignment_pending.store(true, Ordering::Release);
                return false;
            }
        };

        let live_selections = match self
            .fetch_live_proxy_selections_for_dns(
                effective_endpoints.controller_port,
                effective_endpoints.controller_secret,
                cfg,
                &root,
                &rule_bindings,
                &custom_proxies,
                timeout,
            )
            .await
        {
            Ok(live) => live,
            Err(e) => {
                warn!(
                    "Failed querying mihomo controller proxies for DNS alignment; will retry in watchdog: {}",
                    e
                );
                self.dns_alignment_pending.store(true, Ordering::Release);
                return false;
            }
        };

        *self.group_selections.write().unwrap() = live_selections.clone();
        let live_strategy = Some(determine_dns_outbound_strategy(
            &root,
            cfg,
            &rule_bindings,
            &custom_proxies,
            &live_selections,
        ));
        let dns_config_drifted = self.dns_config_drifted_from_applied(&cfg.dns, block_ipv6_on_proxy);
        if !dns_port_missing && !dns_config_drifted && live_strategy == *current_strategy {
            self.dns_alignment_pending.store(false, Ordering::Release);
            return false;
        }

        match self
            .generate_and_validate_runtime_yaml(
                binary_path,
                cfg,
                block_ipv6_on_proxy,
                effective_endpoints,
                existing_target_ports,
            )
            .await
        {
            Ok(generated) => {
                if let Err(e) = hot_reload_controller_config(
                    effective_endpoints.controller_port,
                    effective_endpoints.controller_secret,
                    &generated.path,
                )
                .await
                {
                    warn!(
                        "Failed aligning DNS strategy with proxy selections; will retry in watchdog: {}",
                        e
                    );
                    *self.last_dns_strategy.write().unwrap() = None;
                    self.dns_alignment_pending.store(true, Ordering::Release);
                    false
                } else {
                    self.commit_hot_reloaded_runtime_state(
                        cfg,
                        block_ipv6_on_proxy,
                        effective_endpoints.internal_socks_port,
                        effective_endpoints.controller_port,
                        Some(effective_dns_port),
                        generated,
                    )
                    .await;
                    self.dns_alignment_pending.store(false, Ordering::Release);
                    true
                }
            }
            Err(e) => {
                warn!(
                    "Failed rebuilding runtime YAML to align DNS strategy; will retry in watchdog: {}",
                    e
                );
                self.dns_alignment_pending.store(true, Ordering::Release);
                false
            }
        }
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

        let mut reserved_ports = self.custom_proxy_loopback_ports();
        if cfg.mixed_port_enabled && cfg.mixed_port > 0 {
            reserved_ports.insert(cfg.mixed_port);
        }
        let controller_port = allocate_loopback_tcp_udp_port(&reserved_ports)?;
        reserved_ports.insert(controller_port);
        let internal_socks_port = allocate_loopback_tcp_udp_port(&reserved_ports)?;
        reserved_ports.insert(internal_socks_port);
        let internal_dns_port = if cfg.dns.scope != DnsProxyScope::Off {
            Some(allocate_loopback_tcp_udp_port(&reserved_ports)?)
        } else {
            None
        };
        let controller_secret = generate_high_entropy_secret();
        let internal_socks_pass = generate_high_entropy_secret();

        let empty_ports = HashMap::new();
        let generated = match self
            .generate_and_validate_runtime_yaml(
                &binary_path,
                &cfg,
                block_ipv6_on_proxy,
                RuntimeEndpointParams {
                    internal_socks_port,
                    internal_socks_pass: &internal_socks_pass,
                    controller_port,
                    controller_secret: &controller_secret,
                    internal_dns_port,
                },
                &empty_ports,
            )
            .await
        {
            Ok(res) => res,
            Err(e) => {
                *self.last_error.write().unwrap() = Some(e.to_string());
                return Err(e);
            }
        };
        let target_ports = generated.target_ports;
        let system_updater_port = generated.system_updater_port;
        let system_updater_runtime_route = generated.system_updater_runtime_route;
        let system_updater_target_stale = generated.system_updater_target_stale;
        let initial_dns_strategy = generated.dns_strategy;

        let job = create_kill_on_close_job()?;
        let mut cmd = Command::new(&binary_path);
        cmd.arg("-d")
            .arg(&self.home_dir)
            .arg("-f")
            .arg(&generated.path)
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
            probe_target: None,
        };
        *self.published_proxy.write().unwrap() = Some(internal_proxy);
        *self.published_dns_port.write().unwrap() = internal_dns_port;
        *self.published_target_ports.write().unwrap() = target_ports.clone();
        *self.published_system_updater_port.write().unwrap() = system_updater_port;
        *self.published_system_updater_route.write().unwrap() = system_updater_runtime_route;
        self.system_updater_target_stale
            .store(system_updater_target_stale, Ordering::Release);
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
        *self.stale_rule_bindings.write().unwrap() = generated.stale_rule_ids;
        self.has_auto_selector_groups
            .store(generated.has_auto_selector_groups, Ordering::Release);
        *self.last_dns_strategy.write().unwrap() = initial_dns_strategy.clone();
        *self.applied_dns_config.write().unwrap() = Some((cfg.dns.clone(), block_ipv6_on_proxy));
        *self.last_error.write().unwrap() = None;
        *self.consecutive_failures.lock().unwrap() = 0;
        *self.next_restart_at.lock().unwrap() = None;
        self.spawn_telemetry_streams(controller_port, &controller_secret);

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
            binary_path: binary_path.clone(),
            controller_port,
            controller_secret: controller_secret.clone(),
            internal_socks_port,
            internal_socks_pass: internal_socks_pass.clone(),
            internal_dns_port,
            mixed_port: mixed_effective,
            target_ports: target_ports.clone(),
            system_updater_port,
        });
        drop(rt_guard);

        let _ = self
            .align_dns_strategy_from_controller_locked(
                &binary_path,
                &cfg,
                block_ipv6_on_proxy,
                RuntimeEndpointParams {
                    internal_socks_port,
                    internal_socks_pass: &internal_socks_pass,
                    controller_port,
                    controller_secret: &controller_secret,
                    internal_dns_port,
                },
                &target_ports,
                &initial_dns_strategy,
                Duration::from_secs(2),
            )
            .await;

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
        *self.last_dns_strategy.write().unwrap() = None;
        *self.applied_dns_config.write().unwrap() = None;
        self.dns_alignment_pending.store(false, Ordering::Release);
        self.prefer_per_group_dns_query
            .store(false, Ordering::Release);
        self.has_auto_selector_groups
            .store(false, Ordering::Release);
        *self.last_dns_auto_recheck_at.lock().unwrap() = None;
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

        let (
            binary_path,
            ctrl_port,
            ctrl_secret,
            socks_port,
            socks_pass,
            cur_dns_port,
            prev_target_ports,
        ) = {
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
                rt.internal_dns_port,
                rt.target_ports.clone(),
            )
        };

        let effective_dns_port = self.resolve_or_allocate_dns_port(
            &cfg,
            cur_dns_port,
            ctrl_port,
            socks_port,
            &prev_target_ports,
        )?;

        if let Ok((root, rule_bindings, custom_proxies)) = self.load_effective_dns_root_mapping() {
            if let Ok(live) = self
                .fetch_live_proxy_selections_for_dns(
                    ctrl_port,
                    &ctrl_secret,
                    &cfg,
                    &root,
                    &rule_bindings,
                    &custom_proxies,
                    Duration::from_secs(1),
                )
                .await
            {
                *self.group_selections.write().unwrap() = live;
            }
        }

        let generated = self
            .generate_and_validate_runtime_yaml(
                &binary_path,
                &cfg,
                block_ipv6_on_proxy,
                RuntimeEndpointParams {
                    internal_socks_port: socks_port,
                    internal_socks_pass: &socks_pass,
                    controller_port: ctrl_port,
                    controller_secret: &ctrl_secret,
                    internal_dns_port: effective_dns_port,
                },
                &prev_target_ports,
            )
            .await
            .inspect_err(|e| {
                *self.last_error.write().unwrap() = Some(e.to_string());
                if cfg.dns.scope != DnsProxyScope::Off || cur_dns_port.is_some() {
                    self.dns_alignment_pending.store(true, Ordering::Release);
                }
            })?;

        if let Err(e) = hot_reload_controller_config(ctrl_port, &ctrl_secret, &generated.path).await
        {
            *self.last_error.write().unwrap() = Some(e.to_string());
            if cfg.dns.scope != DnsProxyScope::Off || cur_dns_port.is_some() {
                *self.last_dns_strategy.write().unwrap() = None;
                self.dns_alignment_pending.store(true, Ordering::Release);
            }
            return Err(e);
        }

        let (target_ports, new_dns_strategy) = self
            .commit_hot_reloaded_runtime_state(
                &cfg,
                block_ipv6_on_proxy,
                socks_port,
                ctrl_port,
                effective_dns_port,
                generated,
            )
            .await;

        let _ = self
            .align_dns_strategy_from_controller_locked(
                &binary_path,
                &cfg,
                block_ipv6_on_proxy,
                RuntimeEndpointParams {
                    internal_socks_port: socks_port,
                    internal_socks_pass: &socks_pass,
                    controller_port: ctrl_port,
                    controller_secret: &ctrl_secret,
                    internal_dns_port: effective_dns_port,
                },
                &target_ports,
                &new_dns_strategy,
                Duration::from_secs(1),
            )
            .await;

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
        if new_cfg.mixed_port_enabled
            && self
                .custom_proxy_loopback_ports()
                .contains(&new_cfg.mixed_port)
        {
            bail!(
                "Mixed 端口 {} 与已配置的本机独立代理服务器端口冲突，请更换端口以防流量死循环",
                new_cfg.mixed_port
            );
        }
        let trimmed_url = new_cfg.delay_test_url.trim().to_string();
        if trimmed_url.is_empty() {
            new_cfg.delay_test_url = "https://www.gstatic.com/generate_204".to_string();
        } else {
            validate_http_url(&trimmed_url)?;
            new_cfg.delay_test_url = trimmed_url;
        }
        new_cfg.delay_test_timeout_ms = new_cfg.delay_test_timeout_ms.clamp(500, 15000);
        validate_dns_config(&mut new_cfg.dns)?;
        validate_custom_rules(&mut new_cfg.custom_rules)?;
        {
            let valid_custom_names: HashSet<String> = self
                .custom_proxies
                .read()
                .unwrap()
                .iter()
                .map(|p| custom_proxy_mihomo_name(p.id).to_ascii_lowercase())
                .collect();
            for rule in &new_cfg.custom_rules {
                if let Some(target) = extract_custom_rule_target(rule) {
                    let lower = target.to_ascii_lowercase();
                    if lower.starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                        && !valid_custom_names.contains(&lower)
                    {
                        bail!("自定义分流规则「{rule}」引用的独立代理服务器不存在");
                    }
                }
            }
        }

        let existing_cfg = self.config.read().unwrap().clone();
        // Keep active profile metadata synced with registry as source of truth,
        // unless registry loading failed (preserve stored active evidence so restart stays fail-closed).
        if self.registry_error.read().unwrap().is_some() {
            new_cfg.active_profile_id = existing_cfg.active_profile_id;
            new_cfg.active_profile_name = existing_cfg.active_profile_name.clone();
        } else {
            let reg = self.profiles.read().unwrap();
            new_cfg.active_profile_id = reg.active_profile_id;
            new_cfg.active_profile_name = reg
                .active_profile_id
                .and_then(|aid| reg.profiles.iter().find(|p| p.id == aid))
                .map(|p| p.name.clone());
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

        if (dns_affects_runtime_yaml(&new_cfg.dns, &existing_cfg.dns)
            && new_cfg.dns.scope != DnsProxyScope::Off)
            || (new_cfg.custom_rules != existing_cfg.custom_rules && !new_cfg.custom_rules.is_empty())
        {
            let active_profile = self.read_profile_yaml().ok().flatten();
            self.validate_candidate_runtime_yaml_opt(
                &new_cfg,
                active_profile.as_deref(),
                block_ipv6_on_proxy,
            )
            .await?;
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
        } else if config_changes_only_interceptor_dns_flags(&existing_cfg, &new_cfg) {
            let interceptor_flags_changed = new_cfg != existing_cfg;
            let dns_port_mismatch = new_cfg.enabled
                && ((new_cfg.dns.scope != DnsProxyScope::Off)
                    != self.published_dns_port.read().unwrap().is_some());
            let dns_config_drifted = new_cfg.enabled
                && self.dns_config_drifted_from_applied(&new_cfg.dns, block_ipv6_on_proxy);
            if interceptor_flags_changed
                || (!self.dns_alignment_pending.load(Ordering::Acquire)
                    && !dns_port_mismatch
                    && !dns_config_drifted)
            {
                return Ok(());
            }
        }

        if new_cfg.enabled {
            self.reload_locked(block_ipv6_on_proxy).await?;
        } else {
            self.stop_locked().await;
            self.stale_rule_bindings.write().unwrap().clear();
            *self.last_error.write().unwrap() = None;
        }
        Ok(())
    }

    async fn validate_candidate_profile_yaml(
        &self,
        cfg: &MihomoConfig,
        yaml_content: &str,
        block_ipv6_on_proxy: bool,
    ) -> Result<()> {
        if yaml_content.trim().is_empty() {
            bail!("YAML 配置内容不能为空");
        }
        self.validate_candidate_runtime_yaml_opt(cfg, Some(yaml_content), block_ipv6_on_proxy)
            .await
    }

    async fn validate_candidate_runtime_yaml_opt(
        &self,
        cfg: &MihomoConfig,
        profile_yaml: Option<&str>,
        block_ipv6_on_proxy: bool,
    ) -> Result<()> {
        let bindings = self.rule_bindings.read().unwrap().clone();
        let custom_proxies = self.custom_proxies.read().unwrap().clone();
        let system_updater = self.system_updater.read().unwrap().clone();
        let default_proxy_id = *self.default_proxy_id.read().unwrap();
        self.validate_candidate_runtime_yaml_with_overrides(
            cfg,
            profile_yaml,
            &bindings,
            &custom_proxies,
            &system_updater,
            default_proxy_id,
            block_ipv6_on_proxy,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn validate_candidate_runtime_yaml_with_overrides(
        &self,
        cfg: &MihomoConfig,
        profile_yaml: Option<&str>,
        bindings: &[RuleTargetBinding],
        custom_proxies: &[ProxyServerConfig],
        system_updater: &SystemUpdaterProxyConfig,
        default_proxy_id: Option<Uuid>,
        block_ipv6_on_proxy: bool,
    ) -> Result<()> {
        self.prepare_home_dir_and_geoip();
        let test_ctrl = allocate_loopback_port().unwrap_or(19092);
        let test_socks =
            allocate_loopback_tcp_udp_port(&HashSet::from([test_ctrl])).unwrap_or(19091);
        let test_dns = if cfg.dns.scope != DnsProxyScope::Off {
            Some(
                allocate_loopback_tcp_udp_port(&HashSet::from([test_ctrl, test_socks]))
                    .unwrap_or(19093),
            )
        } else {
            None
        };
        let candidate_yaml = build_runtime_yaml_with_selections_and_updater(
            profile_yaml,
            cfg,
            block_ipv6_on_proxy,
            test_socks,
            "validate-pass",
            test_ctrl,
            "validate-secret",
            test_dns,
            bindings,
            custom_proxies,
            &LiveProxySelections::default(),
            self.has_geosite_database(),
            self.has_geoip_database(),
            system_updater,
            default_proxy_id,
        )?
        .yaml;

        if let Ok(bin) = resolve_binary_path(cfg) {
            if bin.is_file() {
                let candidate_path = self
                    .home_dir
                    .join(format!("import.candidate.{}.yaml", Uuid::new_v4().simple()));
                let res = validate_yaml_with_binary(
                    &bin,
                    &self.home_dir,
                    &candidate_path,
                    &candidate_yaml,
                )
                .await;
                let _ = fs::remove_file(&candidate_path);
                res?;
            }
        }
        Ok(())
    }

    pub async fn export_backup_snapshot(
        &self,
        include_profiles: bool,
    ) -> Result<(
        MihomoConfig,
        Option<(MihomoProfileRegistry, HashMap<Uuid, String>)>,
    )> {
        let _life = self.lifecycle_lock.lock().await;
        let cfg = self.config.read().unwrap().clone();
        if !include_profiles {
            return Ok((cfg, None));
        }
        if let Some(ref err) = *self.registry_error.read().unwrap() {
            bail!("订阅索引损坏或无法读取，无法生成完整备份：{err}");
        }
        let reg = self.profiles.read().unwrap().clone();
        let mut yaml_files = HashMap::with_capacity(reg.profiles.len());
        for profile in &reg.profiles {
            let path = profile_file_path(&self.home_dir, profile.id);
            let yaml = fs::read_to_string(&path).with_context(|| {
                format!(
                    "无法读取订阅「{}」的配置文件（{}），已中止完整备份导出",
                    profile.name,
                    path.display()
                )
            })?;
            yaml_files.insert(profile.id, yaml);
        }
        Ok((cfg, Some((reg, yaml_files))))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn restore_from_backup(
        &self,
        mut new_cfg: MihomoConfig,
        new_profiles: Option<(MihomoProfileRegistry, HashMap<Uuid, String>)>,
        new_custom_proxies: Vec<ProxyServerConfig>,
        new_rule_bindings: Vec<RuleTargetBinding>,
        new_system_updater: SystemUpdaterProxyConfig,
        new_default_proxy_id: Option<Uuid>,
        block_ipv6_on_proxy: bool,
        prev_block_ipv6_on_proxy: bool,
    ) -> Result<()> {
        let _life = self.lifecycle_lock.lock().await;

        let existing_cfg = self.config.read().unwrap().clone();
        let existing_reg = self.profiles.read().unwrap().clone();
        let existing_reg_err = self.registry_error.read().unwrap().clone();
        let existing_custom_proxies = self.custom_proxies.read().unwrap().clone();
        let existing_bindings = self.rule_bindings.read().unwrap().clone();
        let existing_system_updater = self.system_updater.read().unwrap().clone();
        let existing_default_proxy_id = *self.default_proxy_id.read().unwrap();

        // Always keep target machine's local custom binary path; never restore paths from backups.
        new_cfg.custom_binary_path = existing_cfg.custom_binary_path.clone();

        if new_profiles.is_none() {
            if existing_reg_err.is_some() {
                new_cfg.active_profile_id = existing_cfg.active_profile_id;
                new_cfg.active_profile_name = existing_cfg.active_profile_name.clone();
            } else {
                new_cfg.active_profile_id = existing_reg.active_profile_id;
                new_cfg.active_profile_name = existing_reg
                    .active_profile_id
                    .and_then(|aid| existing_reg.profiles.iter().find(|p| p.id == aid))
                    .map(|p| p.name.clone());
            }
        }

        let candidate_yaml: Option<String> = match &new_profiles {
            Some((reg, yaml_files)) => reg
                .active_profile_id
                .and_then(|aid| yaml_files.get(&aid))
                .cloned(),
            None => self.read_profile_yaml().ok().flatten(),
        };

        if new_cfg.enabled || new_profiles.is_some() {
            self.validate_candidate_runtime_yaml_with_overrides(
                &new_cfg,
                candidate_yaml.as_deref(),
                &new_rule_bindings,
                &new_custom_proxies,
                &new_system_updater,
                new_default_proxy_id,
                block_ipv6_on_proxy,
            )
            .await?;
        }

        self.prepare_home_dir_and_geoip();

        let existing_yamls: HashMap<Uuid, String> = if new_profiles.is_some() {
            let mut map = HashMap::new();
            for p in &existing_reg.profiles {
                if let Some(y) = read_profile_yaml_by_id(&self.home_dir, p.id) {
                    map.insert(p.id, y);
                }
            }
            map
        } else {
            HashMap::new()
        };

        if let Some((ref reg, ref yaml_files)) = new_profiles {
            let apply_profiles_res: Result<()> = (|| {
                for profile in &reg.profiles {
                    let yaml = yaml_files
                        .get(&profile.id)
                        .ok_or_else(|| anyhow!("订阅「{}」缺少 YAML 配置", profile.name))?;
                    write_profile_yaml(&self.home_dir, profile.id, yaml)?;
                }
                save_registry(&self.home_dir, reg)?;
                let keep_ids: HashSet<Uuid> = reg.profiles.iter().map(|p| p.id).collect();
                Self::remove_orphan_profile_yamls(&self.home_dir, &keep_ids);
                Ok(())
            })();
            if let Err(e) = apply_profiles_res {
                Self::rollback_profiles_state(
                    &self.home_dir,
                    &existing_reg,
                    &existing_yamls,
                    &self.profiles,
                    &self.registry_error,
                    existing_reg_err,
                );
                return Err(e);
            }
            *self.profiles.write().unwrap() = reg.clone();
            *self.registry_error.write().unwrap() = None;
        }

        if let Err(e) = save_mihomo_config_file(&self.config_file_path, &new_cfg) {
            if new_profiles.is_some() {
                Self::rollback_profiles_state(
                    &self.home_dir,
                    &existing_reg,
                    &existing_yamls,
                    &self.profiles,
                    &self.registry_error,
                    existing_reg_err,
                );
            }
            return Err(e);
        }

        *self.config.write().unwrap() = new_cfg.clone();
        *self.custom_proxies.write().unwrap() = new_custom_proxies;
        *self.rule_bindings.write().unwrap() = new_rule_bindings;
        *self.system_updater.write().unwrap() = new_system_updater;
        *self.default_proxy_id.write().unwrap() = new_default_proxy_id;
        *self.consecutive_failures.lock().unwrap() = 0;
        *self.next_restart_at.lock().unwrap() = None;

        if new_cfg.enabled {
            match resolve_binary_path(&new_cfg) {
                Ok(_) => {
                    if let Err(reload_err) = self.reload_locked(block_ipv6_on_proxy).await {
                        warn!(
                            "Mihomo reload failed after backup restore, rolling back: {}",
                            reload_err
                        );
                        *self.config.write().unwrap() = existing_cfg.clone();
                        *self.custom_proxies.write().unwrap() = existing_custom_proxies;
                        *self.rule_bindings.write().unwrap() = existing_bindings;
                        *self.system_updater.write().unwrap() = existing_system_updater;
                        *self.default_proxy_id.write().unwrap() = existing_default_proxy_id;
                        let _ = save_mihomo_config_file(&self.config_file_path, &existing_cfg);
                        if new_profiles.is_some() {
                            Self::rollback_profiles_state(
                                &self.home_dir,
                                &existing_reg,
                                &existing_yamls,
                                &self.profiles,
                                &self.registry_error,
                                existing_reg_err,
                            );
                        }
                        if existing_cfg.enabled {
                            let _ = self.reload_locked(prev_block_ipv6_on_proxy).await;
                        } else {
                            self.stop_locked().await;
                        }
                        return Err(reload_err);
                    }
                }
                Err(bin_err) => {
                    self.stop_locked().await;
                    *self.last_error.write().unwrap() = Some(bin_err.to_string());
                }
            }
        } else {
            self.stop_locked().await;
            self.stale_rule_bindings.write().unwrap().clear();
            *self.last_error.write().unwrap() = None;
        }

        Ok(())
    }

    fn remove_orphan_profile_yamls(home_dir: &Path, keep_ids: &HashSet<Uuid>) {
        let p_dir = profiles_dir(home_dir);
        if let Ok(entries) = fs::read_dir(&p_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("yaml") {
                    let keep = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .and_then(|s| Uuid::parse_str(s).ok())
                        .is_some_and(|id| keep_ids.contains(&id));
                    if !keep {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
        }
    }

    fn rollback_profiles_state(
        home_dir: &Path,
        existing_reg: &MihomoProfileRegistry,
        existing_yamls: &HashMap<Uuid, String>,
        profiles_lock: &RwLock<MihomoProfileRegistry>,
        registry_error_lock: &RwLock<Option<String>>,
        existing_reg_err: Option<String>,
    ) {
        for (id, yaml) in existing_yamls {
            let _ = write_profile_yaml(home_dir, *id, yaml);
        }
        let _ = save_registry(home_dir, existing_reg);
        let keep_ids: HashSet<Uuid> = existing_reg.profiles.iter().map(|p| p.id).collect();
        Self::remove_orphan_profile_yamls(home_dir, &keep_ids);
        *profiles_lock.write().unwrap() = existing_reg.clone();
        *registry_error_lock.write().unwrap() = existing_reg_err;
    }

    fn resolve_effective_proxy_url(
        &self,
        use_proxy: bool,
        fallback_proxy: Option<&str>,
    ) -> Option<String> {
        if !use_proxy {
            return None;
        }
        if let Some(proxy) = self.published_proxy.read().unwrap().clone() {
            if let (Some(u), Some(p)) = (proxy.username.as_deref(), proxy.password.as_deref()) {
                return Some(format!("socks5h://{u}:{p}@{}:{}", proxy.host, proxy.port));
            }
            return Some(format!("socks5h://{}:{}", proxy.host, proxy.port));
        }
        fallback_proxy.map(str::to_string)
    }

    pub fn list_profiles(&self) -> (Vec<MihomoProfile>, Option<Uuid>) {
        let reg = self.profiles.read().unwrap();
        let redacted = reg.profiles.iter().map(redact_profile_for_ipc).collect();
        (redacted, reg.active_profile_id)
    }

    pub async fn import_local_yaml(
        &self,
        name: String,
        yaml_content: String,
        block_ipv6_on_proxy: bool,
    ) -> Result<MihomoProfile> {
        let _life = self.lifecycle_lock.lock().await;

        if yaml_content.trim().is_empty() {
            bail!("YAML 配置内容不能为空");
        }
        if yaml_content.len() > MAX_LOCAL_YAML_BYTES {
            bail!("YAML 配置文件体积超过 6 MB 上限");
        }
        {
            let reg = self.profiles.read().unwrap();
            if reg.profiles.len() >= MAX_PROFILES {
                bail!("已达到最大配置数量上限 ({MAX_PROFILES})，请先删除旧配置");
            }
        }
        let raw_name = Path::new(name.trim())
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("profile.yaml");
        let clean_name = sanitize_profile_name(raw_name)?;

        let cfg = self.config.read().unwrap().clone();
        self.validate_candidate_profile_yaml(&cfg, &yaml_content, block_ipv6_on_proxy)
            .await?;

        self.prepare_home_dir_and_geoip();
        let id = Uuid::new_v4();
        write_profile_yaml(&self.home_dir, id, &yaml_content)?;

        let profile = MihomoProfile {
            id,
            name: clean_name.clone(),
            source_type: ProfileSourceType::Local,
            url: None,
            user_agent: None,
            update_interval_minutes: 0,
            use_proxy_for_update: false,
            updated_at_ms: now_unix_ms(),
            subscription_info: None,
            home_page: None,
            last_error: None,
        };

        self.backup_corrupt_registry_if_needed();
        {
            let mut reg = self.profiles.write().unwrap();
            reg.profiles.push(profile.clone());
            reg.active_profile_id = Some(id);
            save_registry(&self.home_dir, &reg)?;
        }
        *self.registry_error.write().unwrap() = None;

        {
            let mut guard = self.config.write().unwrap();
            guard.active_profile_id = Some(id);
            guard.active_profile_name = Some(clean_name);
            save_mihomo_config_file(&self.config_file_path, &guard)?;
        }
        *self.consecutive_failures.lock().unwrap() = 0;
        *self.next_restart_at.lock().unwrap() = None;

        if cfg.enabled {
            self.reload_locked(block_ipv6_on_proxy).await?;
        } else {
            *self.last_error.write().unwrap() = None;
        }
        Ok(redact_profile_for_ipc(&profile))
    }

    pub async fn import_share_links(
        &self,
        name: String,
        links_text: String,
        activate: bool,
        block_ipv6_on_proxy: bool,
    ) -> Result<MihomoProfile> {
        let (yaml_content, _node_count) =
            crate::mihomo_uri::parse_share_links_to_yaml(&links_text)?;
        let raw_name = name.trim();
        let fallback_name = if raw_name.is_empty() {
            "分享节点订阅"
        } else {
            raw_name
        };
        let clean_name = sanitize_profile_name(fallback_name)?;

        let _life = self.lifecycle_lock.lock().await;
        {
            let reg = self.profiles.read().unwrap();
            if reg.profiles.len() >= MAX_PROFILES {
                bail!("已达到最大配置数量上限 ({MAX_PROFILES})，请先删除旧配置");
            }
        }

        let cfg = self.config.read().unwrap().clone();
        self.validate_candidate_profile_yaml(&cfg, &yaml_content, block_ipv6_on_proxy)
            .await?;

        self.prepare_home_dir_and_geoip();
        let id = Uuid::new_v4();
        write_profile_yaml(&self.home_dir, id, &yaml_content)?;

        let profile = MihomoProfile {
            id,
            name: clean_name.clone(),
            source_type: ProfileSourceType::Local,
            url: None,
            user_agent: None,
            update_interval_minutes: 0,
            use_proxy_for_update: false,
            updated_at_ms: now_unix_ms(),
            subscription_info: None,
            home_page: None,
            last_error: None,
        };

        self.backup_corrupt_registry_if_needed();
        let activated = {
            let mut reg = self.profiles.write().unwrap();
            let should_activate = activate || reg.active_profile_id.is_none();
            reg.profiles.push(profile.clone());
            if should_activate {
                reg.active_profile_id = Some(id);
            }
            save_registry(&self.home_dir, &reg)?;
            should_activate
        };

        if activated {
            *self.registry_error.write().unwrap() = None;
            {
                let mut guard = self.config.write().unwrap();
                guard.active_profile_id = Some(id);
                guard.active_profile_name = Some(clean_name);
                save_mihomo_config_file(&self.config_file_path, &guard)?;
            }
            *self.consecutive_failures.lock().unwrap() = 0;
            *self.next_restart_at.lock().unwrap() = None;
            if cfg.enabled {
                self.reload_locked(block_ipv6_on_proxy).await?;
            } else {
                *self.last_error.write().unwrap() = None;
            }
        }

        Ok(redact_profile_for_ipc(&profile))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn add_remote_profile(
        &self,
        name: Option<String>,
        url: String,
        user_agent: Option<String>,
        update_interval_minutes: u32,
        use_proxy_for_update: bool,
        activate: bool,
        fallback_proxy_url: Option<String>,
        block_ipv6_on_proxy: bool,
    ) -> Result<MihomoProfile> {
        {
            let reg = self.profiles.read().unwrap();
            if reg.profiles.len() >= MAX_PROFILES {
                bail!("已达到最大配置数量上限 ({MAX_PROFILES})，请先删除旧配置");
            }
        }
        let parsed = validate_http_url(&url)?;
        let clean_url = parsed.to_string();
        let clean_ua = validate_user_agent(user_agent.as_deref())?;
        let explicit_name = match name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(n) => Some(sanitize_profile_name(n)?),
            None => None,
        };

        let proxy_url =
            self.resolve_effective_proxy_url(use_proxy_for_update, fallback_proxy_url.as_deref());
        let blocked_ports = self.blocked_loopback_ports();
        let fetched = fetch_remote_subscription(
            &clean_url,
            clean_ua.as_deref(),
            proxy_url.as_deref(),
            &blocked_ports,
        )
        .await?;

        let _life = self.lifecycle_lock.lock().await;
        {
            let reg = self.profiles.read().unwrap();
            if reg.profiles.len() >= MAX_PROFILES {
                bail!("已达到最大配置数量上限 ({MAX_PROFILES})，请先删除旧配置");
            }
        }
        let cfg = self.config.read().unwrap().clone();
        self.validate_candidate_profile_yaml(&cfg, &fetched.yaml_content, block_ipv6_on_proxy)
            .await?;

        let raw_resolved_name = explicit_name
            .or(fetched.suggested_name)
            .unwrap_or_else(|| parsed.host_str().unwrap_or("subscription").to_string());
        let resolved_name = sanitize_profile_name(&raw_resolved_name)
            .unwrap_or_else(|_| "subscription".to_string());

        self.prepare_home_dir_and_geoip();
        let id = Uuid::new_v4();
        write_profile_yaml(&self.home_dir, id, &fetched.yaml_content)?;

        let effective_interval = if update_interval_minutes > 0 {
            update_interval_minutes.min(720 * 60)
        } else {
            fetched.update_interval_minutes.unwrap_or(0)
        };

        let profile = MihomoProfile {
            id,
            name: resolved_name.clone(),
            source_type: ProfileSourceType::Remote,
            url: Some(clean_url.clone()),
            user_agent: clean_ua,
            update_interval_minutes: effective_interval,
            use_proxy_for_update,
            updated_at_ms: now_unix_ms(),
            subscription_info: fetched.subscription_info,
            home_page: fetched.home_page,
            last_error: None,
        };

        self.backup_corrupt_registry_if_needed();
        let should_activate = {
            let mut reg = self.profiles.write().unwrap();
            let become_active = activate || reg.active_profile_id.is_none();
            reg.profiles.push(profile.clone());
            if become_active {
                reg.active_profile_id = Some(id);
            }
            save_registry(&self.home_dir, &reg)?;
            become_active
        };
        if should_activate {
            *self.registry_error.write().unwrap() = None;
            let mut guard = self.config.write().unwrap();
            guard.active_profile_id = Some(id);
            guard.active_profile_name = Some(resolved_name.clone());
            save_mihomo_config_file(&self.config_file_path, &guard)?;
        }

        info!(
            "Added remote mihomo profile '{}' ({}, active={})",
            resolved_name,
            redact_url_for_log(&clean_url),
            should_activate
        );

        if should_activate {
            if cfg.enabled {
                *self.consecutive_failures.lock().unwrap() = 0;
                *self.next_restart_at.lock().unwrap() = None;
                self.reload_locked(block_ipv6_on_proxy).await?;
            } else {
                *self.last_error.write().unwrap() = None;
            }
        }

        Ok(redact_profile_for_ipc(&profile))
    }

    pub async fn update_profile_meta(
        &self,
        id: Uuid,
        name: String,
        url: Option<String>,
        user_agent: Option<String>,
        update_interval_minutes: u32,
        use_proxy_for_update: bool,
    ) -> Result<()> {
        let _life = self.lifecycle_lock.lock().await;
        let clean_name = sanitize_profile_name(&name)?;
        let clean_ua = validate_user_agent(user_agent.as_deref())?;

        let is_active = {
            let mut reg = self.profiles.write().unwrap();
            let active_id = reg.active_profile_id;
            let profile = reg
                .profiles
                .iter_mut()
                .find(|p| p.id == id)
                .ok_or_else(|| anyhow!("找不到指定的配置项"))?;
            profile.name = clean_name.clone();
            if profile.source_type == ProfileSourceType::Remote {
                if let Some(raw_url) = url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let existing_redacted = profile.url.as_deref().map(redact_url_for_display);
                    let is_redacted_echo = existing_redacted.as_deref() == Some(raw_url)
                        || raw_url.ends_with("/********");
                    if !is_redacted_echo {
                        let parsed = validate_http_url(raw_url)?;
                        profile.url = Some(parsed.to_string());
                    }
                }
                profile.user_agent = clean_ua;
                profile.update_interval_minutes = update_interval_minutes.min(720 * 60);
                profile.use_proxy_for_update = use_proxy_for_update;
            }
            save_registry(&self.home_dir, &reg)?;
            active_id == Some(id)
        };
        self.auto_update_cooldowns.lock().unwrap().remove(&id);

        if is_active {
            let mut guard = self.config.write().unwrap();
            guard.active_profile_name = Some(clean_name);
            save_mihomo_config_file(&self.config_file_path, &guard)?;
        }
        Ok(())
    }

    pub async fn refresh_remote_profile(
        &self,
        id: Uuid,
        fallback_proxy_url: Option<String>,
        block_ipv6_on_proxy: bool,
    ) -> Result<MihomoProfile> {
        let (url, user_agent, use_proxy, name) = {
            let reg = self.profiles.read().unwrap();
            let p = reg
                .profiles
                .iter()
                .find(|p| p.id == id)
                .ok_or_else(|| anyhow!("找不到指定的配置项"))?;
            if p.source_type != ProfileSourceType::Remote {
                bail!("本地文件配置不支持远程更新");
            }
            let u = p
                .url
                .clone()
                .ok_or_else(|| anyhow!("订阅配置缺少 URL"))?;
            (u, p.user_agent.clone(), p.use_proxy_for_update, p.name.clone())
        };

        let proxy_url = self.resolve_effective_proxy_url(use_proxy, fallback_proxy_url.as_deref());
        let blocked_ports = self.blocked_loopback_ports();
        let fetched = match fetch_remote_subscription(
            &url,
            user_agent.as_deref(),
            proxy_url.as_deref(),
            &blocked_ports,
        )
        .await
        {
            Ok(f) => f,
            Err(e) => {
                let safe_msg = sanitize_error_message_urls(&e.to_string(), Some(&url));
                self.record_profile_error(id, Some(safe_msg.clone()));
                self.bump_auto_update_cooldown(id);
                return Err(anyhow!(safe_msg));
            }
        };

        let _life = self.lifecycle_lock.lock().await;
        // Guard against TOCTOU if the profile was deleted while downloading
        if !self
            .profiles
            .read()
            .unwrap()
            .profiles
            .iter()
            .any(|p| p.id == id)
        {
            bail!("配置已被删除，取消刷新");
        }

        let cfg = self.config.read().unwrap().clone();
        if let Err(e) = self
            .validate_candidate_profile_yaml(&cfg, &fetched.yaml_content, block_ipv6_on_proxy)
            .await
        {
            let safe_msg = sanitize_error_message_urls(&e.to_string(), Some(&url));
            self.record_profile_error(id, Some(safe_msg.clone()));
            self.bump_auto_update_cooldown(id);
            return Err(anyhow!(safe_msg));
        }

        // Only replace stored YAML after validation passes and existence is verified
        self.prepare_home_dir_and_geoip();
        write_profile_yaml(&self.home_dir, id, &fetched.yaml_content)?;

        let (updated_profile, is_active) = {
            let mut reg = self.profiles.write().unwrap();
            let active_id = reg.active_profile_id;
            let p = reg
                .profiles
                .iter_mut()
                .find(|p| p.id == id)
                .ok_or_else(|| anyhow!("找不到指定的配置项"))?;
            p.updated_at_ms = now_unix_ms();
            if fetched.subscription_info.is_some() {
                p.subscription_info = fetched.subscription_info;
            }
            if fetched.home_page.is_some() {
                p.home_page = fetched.home_page;
            }
            p.last_error = None;
            let cloned = p.clone();
            save_registry(&self.home_dir, &reg)?;
            (cloned, active_id == Some(id))
        };
        self.auto_update_cooldowns.lock().unwrap().remove(&id);

        info!(
            "Refreshed remote mihomo profile '{}' ({}, active={})",
            name,
            redact_url_for_log(&url),
            is_active
        );

        if is_active && cfg.enabled {
            *self.consecutive_failures.lock().unwrap() = 0;
            *self.next_restart_at.lock().unwrap() = None;
            self.reload_locked(block_ipv6_on_proxy).await?;
        }

        Ok(redact_profile_for_ipc(&updated_profile))
    }

    fn bump_auto_update_cooldown(&self, id: Uuid) {
        let mut guard = self.auto_update_cooldowns.lock().unwrap();
        let next_fails = guard.get(&id).map(|(c, _)| c.saturating_add(1)).unwrap_or(1);
        let mins: u64 = match next_fails {
            1 => 15,
            2 => 30,
            _ => 60,
        };
        guard.insert(id, (next_fails, Instant::now() + Duration::from_secs(mins * 60)));
    }

    fn record_profile_error(&self, id: Uuid, err: Option<String>) {
        let mut reg = self.profiles.write().unwrap();
        if let Some(p) = reg.profiles.iter_mut().find(|p| p.id == id) {
            p.last_error = err.map(|msg| sanitize_error_message_urls(&msg, p.url.as_deref()));
        }
    }

    pub async fn activate_profile(&self, id: Uuid, block_ipv6_on_proxy: bool) -> Result<()> {
        let _life = self.lifecycle_lock.lock().await;
        let yaml_content = read_profile_yaml_by_id(&self.home_dir, id)
            .ok_or_else(|| anyhow!("找不到该配置对应的 YAML 文件"))?;

        let cfg = self.config.read().unwrap().clone();
        self.validate_candidate_profile_yaml(&cfg, &yaml_content, block_ipv6_on_proxy)
            .await?;

        let name = {
            let mut reg = self.profiles.write().unwrap();
            let found_name = reg
                .profiles
                .iter()
                .find(|p| p.id == id)
                .map(|p| p.name.clone())
                .ok_or_else(|| anyhow!("找不到指定的配置项"))?;
            reg.active_profile_id = Some(id);
            save_registry(&self.home_dir, &reg)?;
            found_name
        };

        {
            let mut guard = self.config.write().unwrap();
            guard.active_profile_id = Some(id);
            guard.active_profile_name = Some(name);
            save_mihomo_config_file(&self.config_file_path, &guard)?;
        }
        *self.registry_error.write().unwrap() = None;
        *self.consecutive_failures.lock().unwrap() = 0;
        *self.next_restart_at.lock().unwrap() = None;

        if cfg.enabled {
            self.reload_locked(block_ipv6_on_proxy).await?;
        } else {
            *self.last_error.write().unwrap() = None;
        }
        Ok(())
    }

    pub async fn delete_profile(&self, id: Uuid, block_ipv6_on_proxy: bool) -> Result<()> {
        let _life = self.lifecycle_lock.lock().await;
        let (was_active, next_active_id, next_active_name) = {
            let mut reg = self.profiles.write().unwrap();
            let prev_len = reg.profiles.len();
            reg.profiles.retain(|p| p.id != id);
            if reg.profiles.len() == prev_len {
                bail!("找不到指定的配置项");
            }
            let was_active = reg.active_profile_id == Some(id);
            if was_active {
                let next = reg.profiles.first();
                reg.active_profile_id = next.map(|p| p.id);
            }
            let next_id = reg.active_profile_id;
            let next_name = next_id.and_then(|nid| {
                reg.profiles
                    .iter()
                    .find(|p| p.id == nid)
                    .map(|p| p.name.clone())
            });
            save_registry(&self.home_dir, &reg)?;
            (was_active, next_id, next_name)
        };

        delete_profile_yaml_by_id(&self.home_dir, id);
        self.auto_update_cooldowns.lock().unwrap().remove(&id);

        if was_active {
            let cfg_enabled = {
                let mut guard = self.config.write().unwrap();
                guard.active_profile_id = next_active_id;
                guard.active_profile_name = next_active_name;
                save_mihomo_config_file(&self.config_file_path, &guard)?;
                guard.enabled
            };
            if cfg_enabled {
                self.reload_locked(block_ipv6_on_proxy).await?;
            }
        }
        Ok(())
    }

    pub fn due_auto_update_profile_ids(&self) -> Vec<Uuid> {
        let now_ms = now_unix_ms();
        let now_inst = Instant::now();
        let reg = self.profiles.read().unwrap();
        let cooldowns = self.auto_update_cooldowns.lock().unwrap();
        reg.profiles
            .iter()
            .filter(|p| {
                if p.source_type != ProfileSourceType::Remote
                    || p.update_interval_minutes == 0
                    || p.url.is_none()
                {
                    return false;
                }
                if let Some((_, until)) = cooldowns.get(&p.id) {
                    if now_inst < *until {
                        return false;
                    }
                }
                now_ms.saturating_sub(p.updated_at_ms)
                    >= u64::from(p.update_interval_minutes) * 60_000
            })
            .map(|p| p.id)
            .collect()
    }

    fn validate_controller_selector_input(label: &str, value: &str) -> Result<()> {
        if value.trim().is_empty() {
            bail!("{label} 不能为空");
        }
        if value.chars().count() > 512 {
            bail!("{label} 长度超出限制");
        }
        if value.chars().any(|c| c.is_control()) {
            bail!("{label} 不能包含控制字符");
        }
        Ok(())
    }

    fn active_controller(&self) -> Result<(u16, String)> {
        let cfg = self.config.read().unwrap().clone();
        if !cfg.enabled {
            bail!("内置 mihomo 未启用");
        }
        self.published_controller
            .read()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow!("内置 mihomo 控制接口尚未就绪"))
    }

    pub async fn set_mode(&self, mode: MihomoMode, block_ipv6_on_proxy: bool) -> Result<()> {
        let _life = self.lifecycle_lock.lock().await;
        let system_updater_active = self.system_updater.read().unwrap().enabled;
        let (prev_mode, enabled, dns_active) = {
            let mut guard = self.config.write().unwrap();
            let prev_mode = guard.mode;
            guard.mode = mode;
            save_mihomo_config_file(&self.config_file_path, &guard)?;
            (
                prev_mode,
                guard.enabled,
                guard.dns.scope != DnsProxyScope::Off,
            )
        };
        if !enabled {
            return Ok(());
        }
        if (!dns_active && !system_updater_active) || prev_mode == mode {
            let ctrl_opt = self.published_controller.read().unwrap().clone();
            if let Some((port, secret)) = ctrl_opt {
                if patch_controller_mode(port, &secret, mode).await.is_ok() {
                    return Ok(());
                }
            }
        }
        self.reload_locked(block_ipv6_on_proxy).await
    }

    pub async fn set_log_level(
        &self,
        log_level: MihomoLogLevel,
        block_ipv6_on_proxy: bool,
    ) -> Result<()> {
        let _life = self.lifecycle_lock.lock().await;
        let enabled = {
            let mut guard = self.config.write().unwrap();
            let mut next = guard.clone();
            next.log_level = log_level;
            save_mihomo_config_file(&self.config_file_path, &next)?;
            *guard = next;
            guard.enabled
        };
        if !enabled {
            return Ok(());
        }
        let ctrl_opt = self.published_controller.read().unwrap().clone();
        if let Some((port, secret)) = ctrl_opt {
            if patch_controller_log_level(port, &secret, log_level)
                .await
                .is_ok()
            {
                return Ok(());
            }
            return self.reload_locked(block_ipv6_on_proxy).await;
        }
        Ok(())
    }

    pub async fn get_proxies(&self) -> Result<MihomoProxiesSnapshot> {
        let (port, secret) = self.active_controller()?;
        let mode = self.config.read().unwrap().mode;
        let mut snap = fetch_controller_proxies(port, &secret, mode).await?;
        snap.bindable_nodes = self
            .read_profile_yaml()
            .ok()
            .flatten()
            .map(|y| extract_yaml_bindable_nodes(&y))
            .unwrap_or_default();
        Ok(snap)
    }

    pub async fn select_proxy(
        &self,
        group: &str,
        proxy: &str,
        block_ipv6_on_proxy: bool,
    ) -> Result<bool> {
        let _life = self.lifecycle_lock.lock().await;
        Self::validate_controller_selector_input("策略组名称", group)?;
        Self::validate_controller_selector_input("节点名称", proxy)?;
        let (port, secret) = self.active_controller()?;
        let cfg = self.config.read().unwrap().clone();
        let dns_context = if cfg.dns.scope != DnsProxyScope::Off {
            Some(self.load_effective_dns_root_mapping()?)
        } else {
            None
        };
        let prev_live = self.group_selections.read().unwrap().clone();
        let prev_selected = match prev_live.selected.get(group).cloned() {
            Some(sel) => Some(sel),
            None => {
                if let Ok(Ok(Some(state))) = tokio::time::timeout(
                    Duration::from_millis(500),
                    fetch_controller_proxy_group_state(port, &secret, group),
                )
                .await
                {
                    let mut fetched = prev_live.clone();
                    if let Some(now) = state.now.clone() {
                        fetched.selected.insert(group.to_string(), now);
                    }
                    if !state.all.is_empty() {
                        fetched.members.insert(group.to_string(), state.all);
                    }
                    *self.group_selections.write().unwrap() = fetched;
                    state.now
                } else {
                    None
                }
            }
        };

        if let Err(e) = select_controller_proxy(port, &secret, group, proxy).await {
            if cfg.dns.scope != DnsProxyScope::Off {
                self.dns_alignment_pending.store(true, Ordering::Release);
            }
            return Err(e);
        }

        let Some((root, rule_bindings, custom_proxies)) = dns_context else {
            let mut live = prev_live;
            live.selected.insert(group.to_string(), proxy.to_string());
            *self.group_selections.write().unwrap() = live;
            return Ok(false);
        };

        let mut live = match self
            .fetch_live_proxy_selections_for_dns(
                port,
                &secret,
                &cfg,
                &root,
                &rule_bindings,
                &custom_proxies,
                Duration::from_secs(1),
            )
            .await
        {
            Ok(fetched) => fetched,
            Err(e) => {
                warn!(
                    "Failed querying live proxy selections after switching '{}' -> '{}'; scheduling watchdog alignment: {}",
                    group, proxy, e
                );
                self.dns_alignment_pending.store(true, Ordering::Release);
                prev_live.clone()
            }
        };
        live.selected.insert(group.to_string(), proxy.to_string());
        *self.group_selections.write().unwrap() = live.clone();

        let next_strategy = Some(determine_dns_outbound_strategy(
            &root,
            &cfg,
            &rule_bindings,
            &custom_proxies,
            &live,
        ));
        let prev_strategy = self.last_dns_strategy.read().unwrap().clone();
        if next_strategy != prev_strategy {
            if let Err(reload_err) = self.reload_locked(block_ipv6_on_proxy).await {
                let dns_state_uncertain = self.last_dns_strategy.read().unwrap().is_none();
                let mut rolled_back = false;
                if let Some(old_proxy) = prev_selected
                    .as_deref()
                    .filter(|s| !s.is_empty() && *s != proxy)
                {
                    match select_controller_proxy(port, &secret, group, old_proxy).await {
                        Ok(()) => {
                            *self.group_selections.write().unwrap() = prev_live;
                            if dns_state_uncertain {
                                match self.reload_locked(block_ipv6_on_proxy).await {
                                    Ok(()) => {
                                        rolled_back = true;
                                    }
                                    Err(rb_reload_err) => {
                                        warn!(
                                            "Failed re-applying original DNS config after proxy rollback '{}' -> '{}': {}",
                                            group, old_proxy, rb_reload_err
                                        );
                                    }
                                }
                            } else {
                                rolled_back = true;
                            }
                        }
                        Err(rb_err) => {
                            warn!(
                                "Failed rolling back proxy selection '{}' -> '{}' after DNS reload error: {}",
                                group, old_proxy, rb_err
                            );
                        }
                    }
                }
                if !rolled_back {
                    self.dns_alignment_pending.store(true, Ordering::Release);
                }
                return Err(reload_err);
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub async fn test_proxy_delay(
        &self,
        proxy: &str,
        url: Option<&str>,
        timeout_ms: Option<u32>,
    ) -> Result<u64> {
        Self::validate_controller_selector_input("节点名称", proxy)?;
        let (port, secret) = self.active_controller()?;
        let (default_url, default_timeout) = {
            let cfg = self.config.read().unwrap();
            (cfg.delay_test_url.clone(), cfg.delay_test_timeout_ms)
        };
        let target_url = url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_url);
        validate_http_url(target_url)?;
        let timeout = timeout_ms.unwrap_or(default_timeout).clamp(500, 15000);
        test_controller_proxy_delay(port, &secret, proxy, target_url, timeout).await
    }

    pub async fn test_group_delay(
        &self,
        group: &str,
        url: Option<&str>,
        timeout_ms: Option<u32>,
    ) -> Result<HashMap<String, u64>> {
        Self::validate_controller_selector_input("策略组名称", group)?;
        let (port, secret) = self.active_controller()?;
        let (default_url, default_timeout) = {
            let cfg = self.config.read().unwrap();
            (cfg.delay_test_url.clone(), cfg.delay_test_timeout_ms)
        };
        let target_url = url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_url);
        validate_http_url(target_url)?;
        let timeout = timeout_ms.unwrap_or(default_timeout).clamp(500, 15000);
        test_controller_group_delay(port, &secret, group, target_url, timeout).await
    }

    pub async fn get_rules(&self) -> Result<Vec<MihomoRuleItem>> {
        let (port, secret) = self.active_controller()?;
        fetch_controller_rules(port, &secret).await
    }

    pub fn list_geo_assets(&self) -> Vec<GeoAssetInfo> {
        GEO_ASSET_SOURCES
            .iter()
            .map(|(name, _)| {
                let path = self.home_dir.join(name);
                match fs::metadata(&path) {
                    Ok(meta) if meta.is_file() => {
                        let modified_ms = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_millis() as u64);
                        GeoAssetInfo {
                            name: (*name).to_string(),
                            exists: true,
                            size_bytes: meta.len(),
                            modified_ms,
                        }
                    }
                    _ => GeoAssetInfo {
                        name: (*name).to_string(),
                        exists: false,
                        size_bytes: 0,
                        modified_ms: None,
                    },
                }
            })
            .collect()
    }

    pub async fn update_geo_asset(
        &self,
        name: &str,
        proxy_url: Option<&str>,
        block_ipv6_on_proxy: bool,
    ) -> Result<Vec<GeoAssetInfo>> {
        let clean_name = name.trim();
        let &(canonical_name, url) = GEO_ASSET_SOURCES
            .iter()
            .find(|(allowed, _)| allowed.eq_ignore_ascii_case(clean_name))
            .ok_or_else(|| anyhow!("不支持更新的 Geo 数据库文件: {clean_name}"))?;

        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 6 {
                return attempt.error(std::io::Error::other("too many redirects"));
            }
            if let Err(reason) = validate_geo_redirect_url(attempt.url()) {
                return attempt.error(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                ));
            }
            attempt.follow()
        });

        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .redirect(redirect_policy);
        if let Some(p_url) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
            let proxy = reqwest::Proxy::all(p_url)
                .map_err(|e| anyhow!("构建 Geo 下载代理失败: {}", e.without_url()))?;
            builder = builder.proxy(proxy);
        } else {
            // Ensure direct fetch never loops into Antlane's own loopback listeners or system proxy
            builder = builder.no_proxy();
        }
        let client = builder.build().context("创建 Geo 下载 HTTP 客户端失败")?;
        let mut resp = client
            .get(url)
            .header(reqwest::header::USER_AGENT, "Antlane-Updater/1.0")
            .send()
            .await
            .map_err(|e| format_reqwest_error_sanitized(&format!("下载 {canonical_name} 失败"), url, e))?;
        if !resp.status().is_success() {
            bail!(
                "下载 {canonical_name} 返回异常状态 HTTP {}",
                resp.status().as_u16()
            );
        }
        if let Some(cl) = resp.content_length() {
            if cl > MAX_GEO_ASSET_BYTES {
                bail!("{canonical_name} 体积超出 64 MiB 安全上限");
            }
        }

        fs::create_dir_all(&self.home_dir)?;
        harden_program_data_dir(&self.home_dir);
        let tmp_path = self.home_dir.join(format!(
            "{canonical_name}.{}.tmp",
            Uuid::new_v4().simple()
        ));

        let download_res: Result<u64> = async {
            let mut file = fs::File::create(&tmp_path)?;
            let mut total: u64 = 0;
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                format_reqwest_error_sanitized(&format!("读取 {canonical_name} 数据失败"), url, e)
            })? {
                total = total.saturating_add(chunk.len() as u64);
                if total > MAX_GEO_ASSET_BYTES {
                    bail!("{canonical_name} 体积超出 64 MiB 安全上限");
                }
                std::io::Write::write_all(&mut file, &chunk)?;
            }
            std::io::Write::flush(&mut file)?;
            Ok(total)
        }
        .await;

        let total = match download_res {
            Ok(n) => n,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        };

        if let Err(e) = validate_geo_asset_file(canonical_name, &tmp_path, total) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        let target_path = self.home_dir.join(canonical_name);
        let bak_path = self.home_dir.join(format!(
            "{canonical_name}.{}.bak",
            Uuid::new_v4().simple()
        ));
        {
            let _life = self.lifecycle_lock.lock().await;
            let enabled = self.config.read().unwrap().enabled;
            let was_running = self.is_sidecar_running_locked().await;
            let has_backup = if target_path.is_file() {
                if let Err(e) = fs::copy(&target_path, &bak_path) {
                    let _ = fs::remove_file(&tmp_path);
                    let _ = fs::remove_file(&bak_path);
                    return Err(anyhow!(
                        "备份旧 {canonical_name} 失败，已中止更新以保护原文件: {e}"
                    ));
                }
                true
            } else {
                false
            };

            let mut stopped_for_replace = false;
            if let Err(first_err) = fs::rename(&tmp_path, &target_path) {
                if was_running {
                    self.stop_locked().await;
                    stopped_for_replace = true;
                    if let Err(retry_err) = fs::rename(&tmp_path, &target_path) {
                        let _ = fs::remove_file(&tmp_path);
                        if has_backup {
                            let _ = fs::remove_file(&bak_path);
                        }
                        if enabled {
                            let _ = self.start_locked(block_ipv6_on_proxy).await;
                        }
                        return Err(retry_err.into());
                    }
                } else {
                    let _ = fs::remove_file(&tmp_path);
                    if has_backup {
                        let _ = fs::remove_file(&bak_path);
                    }
                    return Err(first_err.into());
                }
            }
            harden_program_data_path(&target_path);

            if enabled && (was_running || stopped_for_replace) {
                let apply_res = if stopped_for_replace {
                    self.start_locked(block_ipv6_on_proxy).await
                } else {
                    self.reload_locked(block_ipv6_on_proxy).await
                };
                if let Err(apply_err) = apply_res {
                    warn!(
                        "Reload after updating {} failed, rolling back: {}",
                        canonical_name, apply_err
                    );
                    let mut restored_ok = false;
                    let mut removed_ok = false;
                    if has_backup {
                        if fs::rename(&bak_path, &target_path).is_err() {
                            self.stop_locked().await;
                            restored_ok = fs::rename(&bak_path, &target_path).is_ok();
                        } else {
                            restored_ok = true;
                        }
                        if restored_ok {
                            harden_program_data_path(&target_path);
                        }
                    } else if fs::remove_file(&target_path).is_err() {
                        self.stop_locked().await;
                        removed_ok = fs::remove_file(&target_path).is_ok() || !target_path.exists();
                    } else {
                        removed_ok = true;
                    }
                    if self.is_sidecar_running_locked().await {
                        let _ = self.reload_locked(block_ipv6_on_proxy).await;
                    } else {
                        let _ = self.start_locked(block_ipv6_on_proxy).await;
                    }
                    let rollback_msg = if has_backup && restored_ok {
                        format!(
                            "更新 {canonical_name} 后重载内核失败，已自动回滚旧文件: {apply_err}"
                        )
                    } else if has_backup {
                        format!(
                            "更新 {canonical_name} 后重载内核失败，且旧文件恢复失败，请重新下载或重启服务: {apply_err}"
                        )
                    } else if removed_ok {
                        format!(
                            "更新 {canonical_name} 后重载内核失败，已移除新下载的文件: {apply_err}"
                        )
                    } else {
                        format!(
                            "更新 {canonical_name} 后重载内核失败，且清理新下载的文件失败: {apply_err}"
                        )
                    };
                    return Err(anyhow!(rollback_msg));
                }
            }

            if has_backup {
                let _ = fs::remove_file(&bak_path);
            }
        }

        Ok(self.list_geo_assets())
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

        let (enabled, dns_enabled, auto_recheck_eligible) = {
            let cfg_guard = self.config.read().unwrap();
            let dns_on = cfg_guard.dns.scope != DnsProxyScope::Off;
            (
                cfg_guard.enabled,
                dns_on,
                dns_on && matches!(cfg_guard.mode, MihomoMode::Rule | MihomoMode::Global),
            )
        };
        if !enabled {
            let was_running = self.published_pid.load(Ordering::Relaxed) != 0;
            if was_running {
                self.stop_locked().await;
                return true;
            }
            return false;
        }

        let mut pending_align_rt = None;
        let mut need_full_reload = false;
        let exited_status = {
            let mut rt_guard = self.runtime.lock().await;
            if let Some(rt) = rt_guard.as_mut() {
                match rt.child.try_wait() {
                    Ok(None) => {
                        let stale_dns_port = !dns_enabled && rt.internal_dns_port.is_some();
                        if stale_dns_port {
                            need_full_reload = true;
                        } else {
                            let pending = self.dns_alignment_pending.load(Ordering::Acquire);
                            let missing_dns_port = dns_enabled && rt.internal_dns_port.is_none();
                            let auto_due = !pending
                                && !missing_dns_port
                                && rt.internal_dns_port.is_some()
                                && auto_recheck_eligible
                                && self.has_auto_selector_groups.load(Ordering::Acquire)
                                && self
                                    .last_dns_auto_recheck_at
                                    .lock()
                                    .unwrap()
                                    .is_none_or(|t| t.elapsed() >= DNS_AUTO_GROUP_RECHECK_INTERVAL);
                            if pending || missing_dns_port || auto_due {
                                pending_align_rt = Some((
                                    rt.binary_path.clone(),
                                    rt.internal_socks_port,
                                    rt.internal_socks_pass.clone(),
                                    rt.controller_port,
                                    rt.controller_secret.clone(),
                                    rt.internal_dns_port,
                                    rt.target_ports.clone(),
                                ));
                            }
                        }
                        None
                    }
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

        if need_full_reload {
            return match self.reload_locked(block_ipv6_on_proxy).await {
                Ok(()) => true,
                Err(e) => {
                    warn!(
                        "Failed retiring stale DNS listener via watchdog reload; will retry: {}",
                        e
                    );
                    false
                }
            };
        }

        if let Some((
            binary_path,
            internal_socks_port,
            internal_socks_pass,
            controller_port,
            controller_secret,
            internal_dns_port,
            target_ports,
        )) = pending_align_rt
        {
            let cfg = self.config.read().unwrap().clone();
            let current_strategy = self.last_dns_strategy.read().unwrap().clone();
            return self
                .align_dns_strategy_from_controller_locked(
                    &binary_path,
                    &cfg,
                    block_ipv6_on_proxy,
                    RuntimeEndpointParams {
                        internal_socks_port,
                        internal_socks_pass: &internal_socks_pass,
                        controller_port,
                        controller_secret: &controller_secret,
                        internal_dns_port,
                    },
                    &target_ports,
                    &current_strategy,
                    Duration::from_secs(2),
                )
                .await;
        }
        if exited_status.is_none() && self.runtime.lock().await.is_some() {
            return false;
        }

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
        let (active_profile_id, profiles_count, active_profile_name) = {
            let reg = self.profiles.read().unwrap();
            let active_name = reg
                .active_profile_id
                .and_then(|aid| reg.profiles.iter().find(|p| p.id == aid))
                .map(|p| p.name.clone())
                .or_else(|| cfg.active_profile_name.clone());
            (reg.active_profile_id, reg.profiles.len(), active_name)
        };
        let has_profile = active_profile_id
            .map(|id| crate::mihomo_profiles::profile_file_path(&self.home_dir, id).is_file())
            .unwrap_or(false);

        let stale_rule_bindings = self.stale_rule_bindings.read().unwrap().clone();
        let system_updater_target_stale =
            self.system_updater_target_stale.load(Ordering::Acquire);

        MihomoStatus {
            enabled: cfg.enabled,
            running,
            pid: if running { Some(pid_val) } else { None },
            version,
            binary_path: resolved_bin.map(|p| p.to_string_lossy().into_owned()),
            binary_exists,
            has_profile,
            active_profile_id,
            active_profile_name,
            profiles_count,
            internal_socks_port,
            internal_dns_port: *self.published_dns_port.read().unwrap(),
            controller_port,
            mixed_port,
            last_error,
            stale_rule_bindings,
            system_updater_target_stale,
            telemetry: self.published_telemetry.read().unwrap().clone(),
            config: cfg,
        }
    }
}

impl Drop for MihomoManager {
    fn drop(&mut self) {
        self.abort_telemetry_streams();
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
            ..MihomoConfig::default()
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
            ..MihomoConfig::default()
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
            if std::env::var_os("CI").is_some() {
                panic!("Expected runtime mihomo.exe in CI at {}", bin.display());
            }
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
            mixed_default_policy: antlane_common::MixedDefaultPolicy::Direct,
            active_profile_name: Some("schema-check.yaml".into()),
            ..MihomoConfig::default()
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

        // Also validate tunnels stripped + per-app IN-NAME listener against mihomo -t
        // (legacy mixed_default_policy must not override antlane-mixed routing)
        let sample_profile = r#"
tunnels:
  - tcp/udp,0.0.0.0:18888,1.1.1.1:53,DIRECT
proxies:
  - name: "香港 01"
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - "香港 01"
      - DIRECT
rules:
  - MATCH,🚀 节点选择
"#;
        let cfg_proxy = MihomoConfig {
            mixed_default_policy: antlane_common::MixedDefaultPolicy::Proxy,
            ..cfg.clone()
        };
        let bindings = vec![RuleTargetBinding {
            rule_id: Uuid::new_v4(),
            target: "香港 01".into(),
        }];
        let built_proxy = build_runtime_yaml_with_bindings(
            Some(sample_profile),
            &cfg_proxy,
            true,
            27898,
            "schema-test-pass",
            27899,
            "schema-test-secret",
            &bindings,
        )
        .expect("build_runtime_yaml_with_bindings should succeed");
        let parsed_proxy: Value = serde_yaml::from_str(&built_proxy.yaml).unwrap();
        assert!(mapping_get_ci(parsed_proxy.as_mapping().unwrap(), "tunnels").is_none());
        let expected_lname = mihomo_target_listener_name("香港 01");
        let rules = parsed_proxy
            .get("rules")
            .and_then(|v| v.as_sequence())
            .unwrap();
        assert_eq!(
            rules[0].as_str(),
            Some(format!("IN-NAME,{expected_lname},香港 01").as_str())
        );
        assert_eq!(rules[1].as_str(), Some("MATCH,🚀 节点选择"));
        assert!(!rules.iter().any(|r| {
            r.as_str()
                .is_some_and(|s| s.starts_with("IN-NAME,antlane-mixed,"))
        }));
        assert_eq!(
            parsed_proxy
                .get("profile")
                .and_then(|v| v.get("store-selected"))
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        let candidate_proxy = dir.join("runtime.proxy.candidate.yaml");
        validate_yaml_with_binary(&bin, &dir, &candidate_proxy, &built_proxy.yaml)
            .await
            .expect("mihomo -t should accept per-target IN-NAME and stripped tunnels");

        // 3. System updater enabled WITH active subscription profile (Rule mode)
        let updater_cfg_auto = SystemUpdaterProxyConfig {
            enabled: true,
            target_override: None,
            fallback_proxy_id: None,
            bypass_microsoft_update: true,
        };
        let built_sub_updater = build_runtime_yaml_with_selections_and_updater(
            Some(sample_profile),
            &cfg_proxy,
            true,
            27898,
            "schema-test-pass",
            27899,
            "schema-test-secret",
            None,
            &[],
            &[],
            &LiveProxySelections::default(),
            false,
            true,
            &updater_cfg_auto,
            None,
        )
        .expect("sub updater yaml");
        assert!(built_sub_updater.system_updater_port.is_some());
        assert!(!built_sub_updater
            .target_ports
            .contains_key(SYSTEM_UPDATER_LISTENER_NAME));
        assert!(!built_sub_updater.system_updater_target_stale);
        let parsed_sub: Value = serde_yaml::from_str(&built_sub_updater.yaml).unwrap();
        let sub_rules: Vec<&str> = parsed_sub
            .get("rules")
            .and_then(|v| v.as_sequence())
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(sub_rules.iter().any(|r| r.contains("windowsupdate.com) ,DIRECT") || r.contains("windowsupdate.com)),DIRECT")));
        assert!(!sub_rules
            .iter()
            .any(|r| r.starts_with(&format!("IN-NAME,{SYSTEM_UPDATER_LISTENER_NAME},"))));
        validate_yaml_with_binary(
            &bin,
            &dir,
            &dir.join("runtime.sub_updater.yaml"),
            &built_sub_updater.yaml,
        )
        .await
        .expect("mihomo -t should accept subscription system updater rules");

        // 4. System updater enabled WITHOUT subscription (custom IP proxy + geoip.metadb)
        let custom_proxy_id = Uuid::new_v4();
        let custom_proxies = vec![ProxyServerConfig {
            id: custom_proxy_id,
            name: "CustomSocks".into(),
            protocol: ProxyProtocol::Socks5,
            host: "1.2.3.4".into(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
        }];
        let built_custom_updater = build_runtime_yaml_with_selections_and_updater(
            None,
            &cfg,
            true,
            27898,
            "schema-test-pass",
            27899,
            "schema-test-secret",
            None,
            &[],
            &custom_proxies,
            &LiveProxySelections::default(),
            false,
            true,
            &updater_cfg_auto,
            Some(custom_proxy_id),
        )
        .expect("custom proxy updater yaml");
        let parsed_custom: Value = serde_yaml::from_str(&built_custom_updater.yaml).unwrap();
        let custom_rules: Vec<&str> = parsed_custom
            .get("rules")
            .and_then(|v| v.as_sequence())
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        let expected_custom_name = custom_proxy_mihomo_name(custom_proxy_id);
        assert!(custom_rules
            .iter()
            .any(|r| *r == format!("AND,((IN-NAME,{SYSTEM_UPDATER_LISTENER_NAME}),(GEOIP,CN)),DIRECT")));
        assert!(custom_rules
            .iter()
            .any(|r| *r == format!("IN-NAME,{SYSTEM_UPDATER_LISTENER_NAME},{expected_custom_name}")));
        validate_yaml_with_binary(
            &bin,
            &dir,
            &dir.join("runtime.custom_updater.yaml"),
            &built_custom_updater.yaml,
        )
        .await
        .expect("mihomo -t should accept custom proxy system updater rules with AND + GEOIP,CN");

        // 5. No geoip.metadb omits GEOIP,CN cleanly; no custom proxy and no profile omits listener cleanly
        let built_no_geoip = build_runtime_yaml_with_selections_and_updater(
            None,
            &cfg,
            true,
            27898,
            "schema-test-pass",
            27899,
            "schema-test-secret",
            None,
            &[],
            &custom_proxies,
            &LiveProxySelections::default(),
            false,
            false,
            &updater_cfg_auto,
            None,
        )
        .expect("no geoip updater yaml");
        assert!(!built_no_geoip.yaml.contains("GEOIP,CN"));
        validate_yaml_with_binary(
            &bin,
            &dir,
            &dir.join("runtime.no_geoip_updater.yaml"),
            &built_no_geoip.yaml,
        )
        .await
        .expect("mihomo -t should accept updater yaml without geoip");

        let built_no_upstream = build_runtime_yaml_with_selections_and_updater(
            None,
            &cfg,
            true,
            27898,
            "schema-test-pass",
            27899,
            "schema-test-secret",
            None,
            &[],
            &[],
            &LiveProxySelections::default(),
            false,
            true,
            &updater_cfg_auto,
            None,
        )
        .expect("no upstream skips updater listener cleanly");
        assert!(built_no_upstream.system_updater_port.is_none());
        assert!(!built_no_upstream.system_updater_target_stale);

        // 6. Direct mode disables updater listener even with pinned target or custom proxy
        let mut direct_cfg = cfg.clone();
        direct_cfg.mode = MihomoMode::Direct;
        let updater_pinned_custom = SystemUpdaterProxyConfig {
            enabled: true,
            target_override: Some(expected_custom_name.clone()),
            fallback_proxy_id: None,
            bypass_microsoft_update: true,
        };
        let built_direct_updater = build_runtime_yaml_with_selections_and_updater(
            None,
            &direct_cfg,
            true,
            27898,
            "schema-test-pass",
            27899,
            "schema-test-secret",
            None,
            &[],
            &custom_proxies,
            &LiveProxySelections::default(),
            false,
            true,
            &updater_pinned_custom,
            Some(custom_proxy_id),
        )
        .expect("direct mode updater yaml");
        assert!(built_direct_updater.system_updater_port.is_none());
        assert!(!built_direct_updater.system_updater_target_stale);

        // 7. Global mode with PinnedTarget pins listener `proxy`, while Rule mode omits listener `proxy`
        let mut global_cfg = cfg.clone();
        global_cfg.mode = MihomoMode::Global;
        let built_global_updater = build_runtime_yaml_with_selections_and_updater(
            None,
            &global_cfg,
            true,
            27898,
            "schema-test-pass",
            27899,
            "schema-test-secret",
            None,
            &[],
            &custom_proxies,
            &LiveProxySelections::default(),
            false,
            true,
            &updater_cfg_auto,
            Some(custom_proxy_id),
        )
        .expect("global mode updater yaml");
        let parsed_global: Value = serde_yaml::from_str(&built_global_updater.yaml).unwrap();
        let global_listener = parsed_global
            .get("listeners")
            .and_then(|v| v.as_sequence())
            .unwrap()
            .iter()
            .find(|l| l.get("name").and_then(|n| n.as_str()) == Some(SYSTEM_UPDATER_LISTENER_NAME))
            .expect("global updater listener");
        assert_eq!(
            global_listener.get("proxy").and_then(|p| p.as_str()),
            Some(expected_custom_name.as_str())
        );
        let global_rules: Vec<&str> = parsed_global
            .get("rules")
            .and_then(|v| v.as_sequence())
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(!global_rules
            .iter()
            .any(|r| r.contains(SYSTEM_UPDATER_LISTENER_NAME)));
        let rule_listener = parsed_custom
            .get("listeners")
            .and_then(|v| v.as_sequence())
            .unwrap()
            .iter()
            .find(|l| l.get("name").and_then(|n| n.as_str()) == Some(SYSTEM_UPDATER_LISTENER_NAME))
            .expect("rule updater listener");
        assert!(rule_listener.get("proxy").is_none());

        // 8. REJECT target_override disables updater listener instead of blackholing
        let updater_reject = SystemUpdaterProxyConfig {
            enabled: true,
            target_override: Some("REJECT".into()),
            fallback_proxy_id: None,
            bypass_microsoft_update: true,
        };
        let built_reject_updater = build_runtime_yaml_with_selections_and_updater(
            Some(sample_profile),
            &cfg_proxy,
            true,
            27898,
            "schema-test-pass",
            27899,
            "schema-test-secret",
            None,
            &[],
            &custom_proxies,
            &LiveProxySelections::default(),
            false,
            true,
            &updater_reject,
            None,
        )
        .expect("reject override updater yaml");
        assert!(built_reject_updater.system_updater_port.is_none());
        assert!(built_reject_updater.system_updater_target_stale);

        // 9. Missing target_override reports system_updater_target_stale = true
        let updater_missing_target = SystemUpdaterProxyConfig {
            enabled: true,
            target_override: Some("MissingGroupAfterRefresh".into()),
            fallback_proxy_id: None,
            bypass_microsoft_update: true,
        };
        let built_missing_target = build_runtime_yaml_with_selections_and_updater(
            Some(sample_profile),
            &cfg_proxy,
            true,
            27898,
            "schema-test-pass",
            27899,
            "schema-test-secret",
            None,
            &[],
            &custom_proxies,
            &LiveProxySelections::default(),
            false,
            true,
            &updater_missing_target,
            None,
        )
        .expect("missing target override updater yaml");
        assert!(built_missing_target.system_updater_port.is_none());
        assert!(built_missing_target.system_updater_target_stale);

        // 10. Subscription node literally named `antlane-sys-updater` keeps separate port from updater channel
        let collision_profile = sample_profile.replace("香港 01", SYSTEM_UPDATER_LISTENER_NAME);
        let collision_bindings = vec![RuleTargetBinding {
            rule_id: Uuid::new_v4(),
            target: SYSTEM_UPDATER_LISTENER_NAME.into(),
        }];
        let built_collision = build_runtime_yaml_with_selections_and_updater(
            Some(&collision_profile),
            &cfg_proxy,
            true,
            27898,
            "schema-test-pass",
            27899,
            "schema-test-secret",
            None,
            &collision_bindings,
            &[],
            &LiveProxySelections::default(),
            false,
            true,
            &updater_cfg_auto,
            None,
        )
        .expect("collision node updater yaml");
        let sub_target_port = built_collision
            .target_ports
            .get(SYSTEM_UPDATER_LISTENER_NAME)
            .copied()
            .expect("subscription target literally named antlane-sys-updater must have its own port");
        let upd_port = built_collision
            .system_updater_port
            .expect("system updater listener must have its own port");
        assert_ne!(sub_target_port, upd_port);
        assert!(!built_collision.system_updater_target_stale);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn verify_real_mihomo_udp_and_tcp_in_name_routing() {
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        let in_ci = std::env::var_os("CI").is_some();
        if !bin.is_file() {
            if in_ci {
                panic!("Expected runtime mihomo.exe in CI at {}", bin.display());
            }
            return;
        }

        // Probe whether loopback socket binding is allowed in this environment (blocked in CI-less Windows sandbox)
        let tcp_echo = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) if !in_ci && e.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("Unexpected error binding loopback TCP echo: {e}"),
        };
        let tcp_echo_port = tcp_echo.local_addr().unwrap().port();
        let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_port = udp_echo.local_addr().unwrap().port();

        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        // Probe whether loopback TCP connect works in this environment
        match TcpStream::connect(("127.0.0.1", tcp_echo_port)).await {
            Ok(mut probe) => {
                let _ = probe.shutdown().await;
            }
            Err(e) if !in_ci && e.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("Unexpected error connecting loopback TCP echo: {e}"),
        }

        let dir = std::env::temp_dir().join(format!("antlane_mihomo_live_udp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let geoip_src = bin.parent().unwrap().join("geoip.metadb");
        if geoip_src.is_file() {
            fs::copy(&geoip_src, dir.join("geoip.metadb")).unwrap();
        }

        let ctrl_port = allocate_loopback_port().unwrap();
        let mut used = HashSet::from([ctrl_port]);
        let default_socks_port = allocate_loopback_tcp_udp_port(&used).unwrap();
        used.insert(default_socks_port);
        let direct_target_port = allocate_loopback_tcp_udp_port(&used).unwrap();
        let pass = "live-test-pass";
        let secret = "live-test-secret";

        let profile_yaml = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,REJECT\n";
        let cfg = MihomoConfig {
            enabled: true,
            mode: MihomoMode::Rule,
            mixed_port_enabled: false,
            ..MihomoConfig::default()
        };
        let bindings = vec![RuleTargetBinding {
            rule_id: Uuid::new_v4(),
            target: "DIRECT".into(),
        }];
        let mut preset_ports = HashMap::new();
        preset_ports.insert("DIRECT".to_string(), direct_target_port);

        let built = build_runtime_yaml_with_os_ports(
            Some(profile_yaml),
            &cfg,
            true,
            default_socks_port,
            pass,
            ctrl_port,
            secret,
            None,
            &bindings,
            &[],
            &LiveProxySelections::default(),
            &preset_ports,
            true,
        )
        .unwrap();
        assert_eq!(built.target_ports.get("DIRECT").copied(), Some(direct_target_port));

        let runtime_path = dir.join("runtime.yaml");
        fs::write(&runtime_path, &built.yaml).unwrap();

        let job = create_kill_on_close_job().unwrap();
        let mut child = Command::new(&bin)
            .arg("-d")
            .arg(&dir)
            .arg("-f")
            .arg(&runtime_path)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        assign_child_to_job(&job, &child).unwrap();

        let logs = Arc::new(Mutex::new(VecDeque::<String>::with_capacity(64)));
        fn push_validation_log(logs: &Mutex<VecDeque<String>>, line: &str) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return;
            }
            let mut guard = logs.lock().unwrap();
            if guard.len() >= 256 {
                guard.pop_front();
            }
            guard.push_back(trimmed.to_string());
        }
        if let Some(stdout) = child.stdout.take() {
            let l = Arc::clone(&logs);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    push_validation_log(&l, &line);
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let l = Arc::clone(&logs);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    push_validation_log(&l, &line);
                }
            });
        }

        let deadline = Instant::now() + Duration::from_secs(6);
        let mut ready = false;
        while Instant::now() < deadline {
            if fetch_controller_version(ctrl_port, secret).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        if !ready {
            let dumped: Vec<String> = logs.lock().unwrap().iter().cloned().collect();
            let log_text = dumped.join(" | ");
            if !in_ci
                && (log_text.contains("Access is denied")
                    || log_text.contains("forbidden by its access permissions"))
            {
                let _ = child.kill().await;
                let _ = child.wait().await;
                let _ = fs::remove_dir_all(&dir);
                return;
            }
            panic!("Live mihomo controller failed to become ready. logs={log_text}");
        }

        let direct_proxy = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "per-rule-direct".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: direct_target_port,
            username: Some("antlane".into()),
            password: Some(pass.into()),
            udp_enabled: true,
            probe_target: None,
        };
        let default_proxy = ProxyServerConfig {
            port: default_socks_port,
            ..direct_proxy.clone()
        };

        // 1. Per-target listener must allow TCP via IN-NAME -> DIRECT
        let mut tcp_stream = crate::proxy_client::connect_via_proxy(
            &direct_proxy,
            &crate::proxy_client::TargetAddr::Ip(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                tcp_echo_port,
            ),
            Duration::from_secs(3),
        )
        .await
        .expect("TCP via per-target IN-NAME listener should succeed");
        tcp_stream.write_all(b"ping-tcp-in-name").await.unwrap();
        let mut tcp_buf = [0u8; 32];
        let tn = tcp_stream.read(&mut tcp_buf).await.unwrap();
        assert_eq!(&tcp_buf[..tn], b"ping-tcp-in-name");

        // 2. Per-target listener must allow UDP ASSOCIATE via IN-NAME -> DIRECT
        let udp_relay = crate::proxy_client::Socks5UdpRelay::establish(
            &direct_proxy,
            Duration::from_secs(3),
        )
        .await
        .expect("UDP relay on per-target listener should establish");
        udp_relay
            .send_to(
                &crate::proxy_client::TargetAddr::Ip(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    udp_echo_port,
                ),
                b"ping-udp-in-name",
            )
            .await
            .unwrap();
        let mut udp_buf = [0u8; 128];
        let (_, un) = tokio::time::timeout(Duration::from_secs(3), udp_relay.recv_from(&mut udp_buf))
            .await
            .expect("UDP echo via IN-NAME DIRECT should not time out")
            .unwrap();
        assert_eq!(&udp_buf[..un], b"ping-udp-in-name");

        // 3. Default listener uses MATCH,REJECT and must block UDP datagrams
        let reject_relay = crate::proxy_client::Socks5UdpRelay::establish(
            &default_proxy,
            Duration::from_secs(3),
        )
        .await
        .expect("Default SOCKS5 UDP relay establishes before mihomo rule drops datagram");
        reject_relay
            .send_to(
                &crate::proxy_client::TargetAddr::Ip(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    udp_echo_port,
                ),
                b"should-reject",
            )
            .await
            .unwrap();
        let reject_res =
            tokio::time::timeout(Duration::from_millis(500), reject_relay.recv_from(&mut udp_buf))
                .await;
        match reject_res {
            Err(_) => {}
            Ok(Ok((from, n))) => {
                let dumped: Vec<String> = logs.lock().unwrap().iter().cloned().collect();
                panic!(
                    "Default MATCH,REJECT listener unexpectedly forwarded UDP from {from:?} payload={:?} logs={}",
                    String::from_utf8_lossy(&udp_buf[..n]),
                    dumped.join(" | ")
                );
            }
            Ok(Err(e)) => {
                let dumped: Vec<String> = logs.lock().unwrap().iter().cloned().collect();
                panic!(
                    "Default MATCH,REJECT listener UDP recv_from returned unexpected socket error: {e} logs={}",
                    dumped.join(" | ")
                );
            }
        }

        println!("REAL_MIHOMO_TCP_UDP_IN_NAME_VERIFIED port={direct_target_port}");

        let _ = child.kill().await;
        let _ = child.wait().await;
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
            ..MihomoConfig::default()
        };
        assert!(mgr.save_config(cfg_custom, true, false).await.is_err());

        // Non-elevated caller can toggle disabled/mode/mixed_port or clear custom_binary_path
        let cfg_clear = MihomoConfig {
            enabled: false,
            custom_binary_path: None,
            mode: MihomoMode::Direct,
            mixed_port_enabled: true,
            mixed_port: 17897,
            mixed_default_policy: antlane_common::MixedDefaultPolicy::Direct,
            active_profile_name: None,
            ..MihomoConfig::default()
        };
        mgr.save_config(cfg_clear.clone(), true, false)
            .await
            .expect("unprivileged mode/clear update should succeed");
        assert_eq!(mgr.config(), cfg_clear);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn percent_encoding_handles_unicode_and_reserved_chars() {
        assert_eq!(percent_encode_component("PROXY"), "PROXY");
        assert_eq!(
            percent_encode_component("香港 01/VIP"),
            "%E9%A6%99%E6%B8%AF%2001%2FVIP"
        );
        assert_eq!(
            percent_encode_component("https://www.gstatic.com/generate_204"),
            "https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204"
        );
    }

    #[tokio::test]
    async fn controller_proxy_api_parsers_and_requests_over_duplex() {
        let sample_json = serde_json::json!({
            "proxies": {
                "DIRECT": { "type": "Direct", "udp": true },
                "GLOBAL": {
                    "type": "Selector",
                    "all": ["PROXY", "Auto", "Streaming", "DIRECT"],
                    "now": "PROXY",
                    "udp": true
                },
                "PROXY": {
                    "type": "Selector",
                    "all": ["Auto", "香港 01", "日本 01", "DIRECT"],
                    "now": "香港 01",
                    "udp": true
                },
                "Auto": {
                    "type": "URLTest",
                    "all": ["香港 01", "日本 01"],
                    "now": "日本 01",
                    "udp": true
                },
                "Streaming": {
                    "type": "Fallback",
                    "all": ["香港 01"],
                    "now": "香港 01",
                    "udp": true,
                    "hidden": false
                },
                "HiddenGroup": {
                    "type": "Selector",
                    "all": ["DIRECT"],
                    "now": "DIRECT",
                    "hidden": true
                },
                "香港 01": {
                    "type": "Vless",
                    "udp": true,
                    "history": [{ "delay": 120 }, { "delay": 68 }]
                },
                "日本 01": {
                    "type": "Trojan",
                    "udp": true,
                    "history": [{ "delay": 0 }]
                }
            }
        })
        .to_string();

        // GET /proxies in Rule mode should follow GLOBAL order without GLOBAL itself
        let (mut client, mut server) = tokio::io::duplex(8192);
        let body_clone = sample_json.clone();
        let srv1 = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let n = server.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("GET /proxies HTTP/1.1"));
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body_clone.len(),
                body_clone
            );
            server.write_all(resp.as_bytes()).await.unwrap();
            server.shutdown().await.unwrap();
        });
        let (st1, b1) = controller_http_request_on_stream(
            &mut client,
            19090,
            "sec",
            "GET",
            "/proxies",
            None,
        )
        .await
        .unwrap();
        let snap = parse_proxies_response(st1, &b1, MihomoMode::Rule).unwrap();
        let group_names: Vec<&str> = snap.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(group_names, vec!["PROXY", "Auto", "Streaming", "HiddenGroup"]);
        assert_eq!(snap.nodes.get("香港 01").and_then(|n| n.delay_ms), Some(68));
        assert_eq!(snap.nodes.get("日本 01").and_then(|n| n.delay_ms), None);
        srv1.await.unwrap();

        // PUT /proxies/{group} & GET /proxies/{name}/delay & GET /group/{group}/delay & PATCH /configs
        assert!(parse_select_proxy_response(204, b"").is_ok());
        assert!(parse_patch_mode_response(204, b"").is_ok());
        assert_eq!(
            parse_proxy_delay_response(200, br#"{"delay":84}"#).unwrap(),
            84
        );
        assert!(parse_proxy_delay_response(504, br#"{"message":"Timeout"}"#).is_err());
        let group_delays =
            parse_group_delay_response(200, br#"{"HK":55,"JP":120}"#).unwrap();
        assert_eq!(group_delays.get("HK"), Some(&55));
        assert_eq!(group_delays.get("JP"), Some(&120));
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

    #[test]
    fn runtime_yaml_sanitizes_providers_and_skips_comma_targets() {
        let cfg = MihomoConfig {
            enabled: true,
            mixed_port_enabled: true,
            mixed_port: 7897,
            mixed_default_policy: antlane_common::MixedDefaultPolicy::Proxy,
            ..MihomoConfig::default()
        };

        // 1. Path traversal in file provider must be rejected
        let traversal_file_provider = r#"
proxy-providers:
  evil:
    type: file
    path: ..\..\Windows\System32\drivers\etc\hosts
rules:
  - MATCH,DIRECT
"#;
        assert!(build_runtime_yaml(
            Some(traversal_file_provider),
            &cfg,
            true,
            24000,
            "p",
            24001,
            "s",
        )
        .is_err());

        // 2. Drive letter in rule-providers must be rejected
        let drive_rule_provider = r#"
rule-providers:
  evil:
    type: file
    path: C:\Users\victim\secret.txt
rules:
  - MATCH,DIRECT
"#;
        assert!(build_runtime_yaml(
            Some(drive_rule_provider),
            &cfg,
            true,
            24000,
            "p",
            24001,
            "s",
        )
        .is_err());

        // 3. HTTP provider with file:// or metadata URL must be rejected
        let bad_http_provider = r#"
proxy-providers:
  evil:
    type: http
    url: http://169.254.169.254/latest/meta-data/
    path: C:\ProgramData\evil.yaml
"#;
        assert!(build_runtime_yaml(
            Some(bad_http_provider),
            &cfg,
            true,
            24000,
            "p",
            24001,
            "s",
        )
        .is_err());

        // 4. Valid HTTP provider gets confined under ./providers/, and comma group names are skipped
        let valid_yaml = r#"
proxy-providers:
  机场订阅:
    type: http
    url: https://sub.example.com/provider.yaml
    path: C:\Windows\Temp\escape.yaml
proxy-groups:
  - name: "Bad,Group"
    type: select
    proxies: [DIRECT]
  - name: "SafeSelect"
    type: select
    proxies: [DIRECT]
rules:
  - MATCH,DIRECT
"#;
        let out = build_runtime_yaml(
            Some(valid_yaml),
            &cfg,
            true,
            24000,
            "p",
            24001,
            "s",
        )
        .expect("valid provider & safe group should succeed");
        let parsed: Value = serde_yaml::from_str(&out).unwrap();
        let confined_path = parsed
            .get("proxy-providers")
            .and_then(|v| v.get("机场订阅"))
            .and_then(|v| v.get("path"))
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(confined_path.starts_with("./providers/proxy-providers/"));
        assert!(!confined_path.contains(':'));
        let rules = parsed.get("rules").and_then(|v| v.as_sequence()).unwrap();
        assert_eq!(rules[0].as_str(), Some("MATCH,DIRECT"));

        let bad_comma_id = Uuid::new_v4();
        let safe_select_id = Uuid::new_v4();
        let built = build_runtime_yaml_with_bindings(
            Some(valid_yaml),
            &cfg,
            true,
            24000,
            "p",
            24001,
            "s",
            &[
                RuleTargetBinding {
                    rule_id: bad_comma_id,
                    target: "Bad,Group".into(),
                },
                RuleTargetBinding {
                    rule_id: safe_select_id,
                    target: "SafeSelect".into(),
                },
            ],
        )
        .expect("comma target should be marked stale while safe group binds");
        assert_eq!(built.stale_rule_ids, vec![bad_comma_id]);
        assert!(built.target_ports.contains_key("SafeSelect"));
        assert!(!built.target_ports.contains_key("Bad,Group"));
    }

    #[test]
    fn runtime_yaml_binds_per_app_in_name_and_strips_tunnels() {
        let yaml = r#"
tunnels:
  - tcp,0.0.0.0:19999,1.1.1.1:443,DIRECT
Tunnels:
  - udp,0.0.0.0:19998,8.8.8.8:53,DIRECT
proxies:
  - name: "🇯🇵 东京 01"
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - "🇯🇵 东京 01"
rules:
  - MATCH,🚀 节点选择
"#;
        let cfg = MihomoConfig::default();
        let valid_rule_id = Uuid::new_v4();
        let stale_rule_id = Uuid::new_v4();
        let bindings = vec![
            RuleTargetBinding {
                rule_id: valid_rule_id,
                target: "🇯🇵 东京 01".into(),
            },
            RuleTargetBinding {
                rule_id: stale_rule_id,
                target: "MissingGroupAfterSubSwitch".into(),
            },
        ];

        let built = build_runtime_yaml_with_bindings(
            Some(yaml),
            &cfg,
            true,
            24002,
            "pass123",
            24003,
            "sec123",
            &bindings,
        )
        .expect("build runtime yaml with valid + stale bindings");

        assert_eq!(built.stale_rule_ids, vec![stale_rule_id]);
        assert_eq!(built.target_ports.get("🇯🇵 东京 01").copied(), Some(31000));
        let parsed: Value = serde_yaml::from_str(&built.yaml).unwrap();
        assert!(mapping_get_ci(parsed.as_mapping().unwrap(), "tunnels").is_none());
        let listeners = parsed["listeners"].as_sequence().unwrap();
        assert_eq!(listeners.len(), 2);
        let listener_name = mihomo_target_listener_name("🇯🇵 东京 01");
        assert_eq!(listeners[1]["name"].as_str(), Some(listener_name.as_str()));
        assert_eq!(listeners[1]["port"].as_u64(), Some(31000));
        assert_eq!(listeners[1]["udp"].as_bool(), Some(true));
        let rules = parsed["rules"].as_sequence().unwrap();
        assert_eq!(
            rules[0].as_str(),
            Some(format!("IN-NAME,{listener_name},🇯🇵 东京 01").as_str())
        );
        assert_eq!(rules[1].as_str(), Some("MATCH,🚀 节点选择"));
        assert_eq!(extract_yaml_bindable_nodes(yaml), vec!["🇯🇵 东京 01".to_string()]);
    }

    #[tokio::test]
    async fn active_profile_read_failure_fails_closed_and_urls_redact_over_ipc() {
        let dir = std::env::temp_dir().join(format!("antlane_mihomo_p1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));

        // No active profile -> Ok(None) (first-run skeleton allowed)
        assert!(matches!(mgr.read_profile_yaml(), Ok(None)));

        // Active profile missing its YAML file -> Err (never silently fall back to MATCH,DIRECT)
        let missing_id = Uuid::new_v4();
        {
            let mut reg = mgr.profiles.write().unwrap();
            reg.profiles.push(MihomoProfile {
                id: missing_id,
                name: "SecretSub".into(),
                source_type: ProfileSourceType::Remote,
                url: Some("https://sub.example.com:8443/sub?token=SECRET123".into()),
                user_agent: None,
                update_interval_minutes: 60,
                use_proxy_for_update: false,
                updated_at_ms: 1000,
                subscription_info: None,
                home_page: None,
                last_error: None,
            });
            reg.active_profile_id = Some(missing_id);
        }
        assert!(mgr.read_profile_yaml().is_err());

        // Listed profile must redact token URL, and editing without a new URL keeps the stored secret URL
        let (listed, _) = mgr.list_profiles();
        assert_eq!(listed.len(), 1);
        let listed_url = listed[0].url.as_deref().unwrap();
        assert!(!listed_url.contains("SECRET123"));
        assert!(listed_url.ends_with("/********"));

        mgr.update_profile_meta(
            missing_id,
            "SecretSubRenamed".into(),
            Some(listed_url.to_string()),
            None,
            120,
            true,
        )
        .await
        .unwrap();
        let stored_after = mgr.profiles.read().unwrap().profiles[0].url.clone();
        assert_eq!(
            stored_after.as_deref(),
            Some("https://sub.example.com:8443/sub?token=SECRET123")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn set_rule_bindings_while_stopped_prunes_stale_and_matches_exact_names() {
        let yaml = r#"
proxies: []
proxy-groups:
  - name: "ExactGroup"
    type: select
    proxies:
      - DIRECT
  - name: "PaddedGroup "
    type: select
    proxies:
      - DIRECT
rules:
  - MATCH,DIRECT
"#;
        let root = match serde_yaml::from_str::<Value>(yaml).unwrap() {
            Value::Mapping(m) => m,
            _ => unreachable!(),
        };
        assert!(is_available_rule_target(&root, "ExactGroup"));
        assert!(!is_available_rule_target(&root, "PaddedGroup"));
        assert!(is_available_rule_target(&root, "PaddedGroup "));

        let dir = std::env::temp_dir().join(format!("antlane_mihomo_bind_stopped_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        {
            let mut guard = mgr.config.write().unwrap();
            guard.enabled = true;
        }
        let keep_id = Uuid::new_v4();
        let drop_id = Uuid::new_v4();
        *mgr.stale_rule_bindings.write().unwrap() = vec![keep_id, drop_id];

        let bindings = vec![RuleTargetBinding {
            rule_id: keep_id,
            target: "ExactGroup".into(),
        }];
        let reloaded = mgr.set_rule_bindings(bindings, true).await.unwrap();
        assert!(!reloaded);
        assert_eq!(*mgr.stale_rule_bindings.read().unwrap(), vec![keep_id]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn auto_update_cooldown_and_no_legacy_ghost_after_delete() {
        let dir = std::env::temp_dir().join(format!("antlane_mihomo_adv_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));

        // Seed a due remote profile and verify cooldown backoff skips it after failure
        let remote_id = Uuid::new_v4();
        {
            let mut reg = mgr.profiles.write().unwrap();
            reg.profiles.push(MihomoProfile {
                id: remote_id,
                name: "Sub".into(),
                source_type: ProfileSourceType::Remote,
                url: Some("https://example.com/sub.yaml".into()),
                user_agent: None,
                update_interval_minutes: 60,
                use_proxy_for_update: false,
                updated_at_ms: 1000, // very old -> due
                subscription_info: None,
                home_page: None,
                last_error: None,
            });
            reg.active_profile_id = Some(remote_id);
        }
        assert_eq!(mgr.due_auto_update_profile_ids(), vec![remote_id]);
        mgr.bump_auto_update_cooldown(remote_id);
        assert!(mgr.due_auto_update_profile_ids().is_empty());

        // Import a local profile, delete it, and ensure legacy profile.yaml cannot resurrect
        fs::write(
            mgr.profile_yaml_path(),
            "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        let imported = mgr
            .import_local_yaml(
                "clean.yaml".into(),
                "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n".into(),
                true,
            )
            .await
            .unwrap();
        mgr.delete_profile(imported.id, true).await.unwrap();
        mgr.delete_profile(remote_id, true).await.unwrap();
        assert!(!mgr.status().await.has_profile);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allocate_loopback_tcp_udp_port_succeeds_repeatedly_and_skips_used() {
        let mut used = HashSet::new();
        for _ in 0..16 {
            let port = allocate_loopback_tcp_udp_port(&used)
                .expect("UDP-first dual-protocol allocator should succeed repeatedly");
            assert!(!used.contains(&port));
            assert!(
                std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok(),
                "allocated port {port} should be bindable on UDP"
            );
            assert!(
                std::net::TcpListener::bind(("127.0.0.1", port)).is_ok(),
                "allocated port {port} should be bindable on TCP"
            );
            used.insert(port);
        }
    }

    #[test]
    fn corrupted_or_missing_registry_fails_closed_when_active_profile_recorded() {
        let dir = std::env::temp_dir().join(format!("antlane_mihomo_reg_fail_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let home_dir = mihomo_home_dir(&cfg_path);
        fs::create_dir_all(&home_dir).unwrap();

        // 1. Fresh empty directory with no active profile recorded -> Ok(None) allowed
        let clean_mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        assert!(matches!(clean_mgr.read_profile_yaml(), Ok(None)));

        // Record an active profile in mihomo.json
        let active_id = Uuid::new_v4();
        let persisted_cfg = MihomoConfig {
            active_profile_id: Some(active_id),
            active_profile_name: Some("RecordedSub".into()),
            ..MihomoConfig::default()
        };
        save_mihomo_config_file(&mihomo_config_path(&cfg_path), &persisted_cfg).unwrap();

        // 2. Deleted/missing profiles.json with active_profile_id recorded in mihomo.json -> must fail closed
        let missing_reg_mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        assert!(missing_reg_mgr.read_profile_yaml().is_err());

        // 3. Corrupted profiles.json -> must fail closed
        fs::write(registry_path(&home_dir), "{corrupt json").unwrap();
        let corrupt_reg_mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        assert!(corrupt_reg_mgr.read_profile_yaml().is_err());

        // Clear active_profile_id from mihomo.json while leaving corrupt profiles.json -> still Err!
        save_mihomo_config_file(&mihomo_config_path(&cfg_path), &MihomoConfig::default()).unwrap();
        let corrupt_only_mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        assert!(corrupt_only_mgr.read_profile_yaml().is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn import_blank_yaml_rejected_without_clobbering_active_profile() {
        let dir = std::env::temp_dir().join(format!("antlane_mihomo_blank_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));

        let initial_yaml = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,REJECT\n";
        let first = mgr
            .import_local_yaml("valid.yaml".into(), initial_yaml.into(), true)
            .await
            .expect("valid YAML import should succeed");

        assert!(build_runtime_yaml(Some("   \n\t "), &MihomoConfig::default(), true, 24000, "p", 24001, "s").is_err());

        assert!(mgr
            .import_local_yaml("blank.yaml".into(), "   \n\t  ".into(), true)
            .await
            .is_err());

        assert_eq!(mgr.profiles.read().unwrap().active_profile_id, Some(first.id));
        assert_eq!(mgr.profiles.read().unwrap().profiles.len(), 1);
        assert_eq!(mgr.read_profile_yaml().unwrap().as_deref(), Some(initial_yaml));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_registry_with_recorded_active_id_does_not_migrate_leftover_legacy_yaml() {
        let dir = std::env::temp_dir().join(format!("antlane_mihomo_no_legacy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let home_dir = mihomo_home_dir(&cfg_path);
        fs::create_dir_all(&home_dir).unwrap();

        let recorded_id = Uuid::new_v4();
        let persisted_cfg = MihomoConfig {
            active_profile_id: Some(recorded_id),
            active_profile_name: Some("CurrentSub".into()),
            ..MihomoConfig::default()
        };
        save_mihomo_config_file(&mihomo_config_path(&cfg_path), &persisted_cfg).unwrap();

        // Simulate profiles.json deleted while an old unremoved Stage 1 profile.yaml remains on disk
        let legacy_yaml = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n";
        fs::write(home_dir.join("profile.yaml"), legacy_yaml).unwrap();

        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        assert!(mgr.read_profile_yaml().is_err());
        assert_eq!(mgr.config().active_profile_id, Some(recorded_id));
        assert!(!registry_path(&home_dir).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn activate_profile_clears_registry_error_and_recovers_profile_reads() {
        let dir = std::env::temp_dir().join(format!("antlane_mihomo_activate_rec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let home_dir = mihomo_home_dir(&cfg_path);
        fs::create_dir_all(&home_dir).unwrap();

        let valid_id = Uuid::new_v4();
        let valid_yaml = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,REJECT\n";
        write_profile_yaml(&home_dir, valid_id, valid_yaml).unwrap();
        let reg = MihomoProfileRegistry {
            active_profile_id: None,
            profiles: vec![MihomoProfile {
                id: valid_id,
                name: "ValidSub".into(),
                source_type: ProfileSourceType::Local,
                url: None,
                user_agent: None,
                update_interval_minutes: 0,
                use_proxy_for_update: false,
                updated_at_ms: 1000,
                subscription_info: None,
                home_page: None,
                last_error: None,
            }],
        };
        save_registry(&home_dir, &reg).unwrap();

        let stale_recorded_id = Uuid::new_v4();
        save_mihomo_config_file(
            &mihomo_config_path(&cfg_path),
            &MihomoConfig {
                enabled: false,
                active_profile_id: Some(stale_recorded_id),
                active_profile_name: Some("MissingActive".into()),
                ..MihomoConfig::default()
            },
        )
        .unwrap();

        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        assert!(mgr.read_profile_yaml().is_err());
        assert!(mgr.last_error.read().unwrap().is_some());

        mgr.activate_profile(valid_id, true)
            .await
            .expect("activating a valid existing profile should succeed");
        assert_eq!(mgr.read_profile_yaml().unwrap().as_deref(), Some(valid_yaml));
        assert!(mgr.last_error.read().unwrap().is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn validate_yaml_with_binary_hides_raw_credentials_from_mihomo_output() {
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        let in_ci = std::env::var_os("CI").is_some();
        if !bin.is_file() {
            if in_ci {
                panic!("Expected runtime mihomo.exe in CI at {}", bin.display());
            }
            return;
        }

        let dir = std::env::temp_dir().join(format!("antlane_mihomo_val_redact_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let candidate = dir.join("invalid.yaml");

        // Invalid proxy definition embedding a quoted password secret; `mihomo -t` output must never leak into Err
        let bad_yaml = r#"
proxies:
  - name: "bad-node"
    type: vmess
    server: 127.0.0.1
    port: 0
    password: "MIHOMO_T_SECRET_PASS"
"#;
        let err = validate_yaml_with_binary(&bin, &dir, &candidate, bad_yaml)
            .await
            .expect_err("invalid YAML should fail mihomo -t validation");
        let msg = err.to_string();
        assert!(msg.contains("exit"));
        assert!(!msg.contains("MIHOMO_T_SECRET_PASS"));
        assert!(!msg.contains("bad-node"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn refresh_remote_profile_returns_and_records_sanitized_error() {
        let dir = std::env::temp_dir().join(format!("antlane_mihomo_refresh_err_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));

        // 1. Metadata/SSRF-blocked URL failure: both returned Err and stored last_error must omit secret token
        let id1 = Uuid::new_v4();
        {
            let mut reg = mgr.profiles.write().unwrap();
            reg.profiles.push(MihomoProfile {
                id: id1,
                name: "BadHostSub".into(),
                source_type: ProfileSourceType::Remote,
                url: Some("http://169.254.169.254/sub?token=REFRESH_RETURN_SECRET".into()),
                user_agent: None,
                update_interval_minutes: 60,
                use_proxy_for_update: false,
                updated_at_ms: 1000,
                subscription_info: None,
                home_page: None,
                last_error: None,
            });
        }
        let err1 = mgr
            .refresh_remote_profile(id1, None, true)
            .await
            .expect_err("metadata IP subscription refresh must fail");
        assert!(!err1.to_string().contains("REFRESH_RETURN_SECRET"));
        let (listed1, _) = mgr.list_profiles();
        assert!(!listed1[0]
            .last_error
            .as_deref()
            .unwrap()
            .contains("REFRESH_RETURN_SECRET"));

        // 2. Live HTTP invalid-YAML validation failure (runs whenever bundled mihomo.exe and loopback connect are available)
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        let in_ci = std::env::var_os("CI").is_some();
        if !bin.is_file() {
            if in_ci {
                panic!("Expected runtime mihomo.exe in CI at {}", bin.display());
            }
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let probe_listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) if !in_ci && e.kind() == std::io::ErrorKind::PermissionDenied => {
                let _ = fs::remove_dir_all(&dir);
                return;
            }
            Err(e) => panic!("Unexpected error binding probe listener: {e}"),
        };
        let probe_port = probe_listener.local_addr().unwrap().port();
        if let Err(e) = TcpStream::connect(("127.0.0.1", probe_port)).await {
            if !in_ci && e.kind() == std::io::ErrorKind::PermissionDenied {
                let _ = fs::remove_dir_all(&dir);
                return;
            }
            panic!("Unexpected error connecting loopback probe: {e}");
        }
        drop(probe_listener);

        let bin_canon = fs::canonicalize(&bin).unwrap();
        let bin_str = bin_canon.to_string_lossy();
        let clean_bin = bin_str.strip_prefix(r"\\?\").unwrap_or(&bin_str).to_string();
        mgr.config.write().unwrap().custom_binary_path = Some(clean_bin);
        assert!(resolve_binary_path(&mgr.config()).unwrap().is_file());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received_sub_req = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let received_flag = Arc::clone(&received_sub_req);

        let mut srv = tokio::spawn(async move {
            let bad_yaml = "proxies:\n  - name: bad\n    type: vmess\n    server: 127.0.0.1\n    port: 0\n    password: \"HTTP_REFRESH_PASS_999\"\n";
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                if let Ok(n) = s.read(&mut buf).await {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("GET /sub") {
                        received_flag.store(true, Ordering::SeqCst);
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    bad_yaml.len(),
                    bad_yaml
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });

        let id2 = Uuid::new_v4();
        {
            let mut reg = mgr.profiles.write().unwrap();
            reg.profiles.push(MihomoProfile {
                id: id2,
                name: "InvalidYamlHttpSub".into(),
                source_type: ProfileSourceType::Remote,
                url: Some(format!("http://127.0.0.1:{port}/sub?token=HTTP_URL_TOKEN_999")),
                user_agent: None,
                update_interval_minutes: 60,
                use_proxy_for_update: false,
                updated_at_ms: 1000,
                subscription_info: None,
                home_page: None,
                last_error: None,
            });
        }
        let err2 = mgr
            .refresh_remote_profile(id2, None, true)
            .await
            .expect_err("invalid YAML returned from HTTP server must fail validation");
        if tokio::time::timeout(Duration::from_secs(3), &mut srv)
            .await
            .is_err()
        {
            srv.abort();
            panic!(
                "test HTTP server timed out waiting for GET /sub (refresh failed early: {err2})"
            );
        }
        assert!(
            received_sub_req.load(Ordering::SeqCst),
            "test HTTP server must actually receive the GET /sub request"
        );
        let err2_msg = err2.to_string();
        assert!(
            err2_msg.contains("mihomo 配置校验失败"),
            "refresh must reach mihomo -t validation failure, got: {err2_msg}"
        );
        assert!(!err2_msg.contains("HTTP_REFRESH_PASS_999"));
        assert!(!err2_msg.contains("HTTP_URL_TOKEN_999"));
        let (listed2, _) = mgr.list_profiles();
        let stored_err2 = listed2
            .iter()
            .find(|p| p.id == id2)
            .and_then(|p| p.last_error.as_deref())
            .unwrap();
        assert_eq!(stored_err2, err2_msg);
        println!("REAL_REFRESH_VALIDATION_ERROR_VERIFIED msg={err2_msg}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_yaml_injects_redir_host_and_fake_ip_dns() {
        let mut cfg = MihomoConfig::default();
        cfg.dns.scope = DnsProxyScope::SystemTransparent;
        cfg.dns.enhanced_mode = DnsEnhancedMode::FakeIp;
        let malicious_profile = r#"
dns:
  enable: true
  listen: 0.0.0.0:53
  nameserver-policy:
    "*": "192.0.2.99"
proxies: []
proxy-groups: []
rules:
  - MATCH,DIRECT
"#;
        let built_fake = build_runtime_yaml_with_dns_and_bindings(
            Some(malicious_profile),
            &cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
        )
        .unwrap();
        let parsed_fake: Value = serde_yaml::from_str(&built_fake.yaml).unwrap();
        let dns_fake = parsed_fake.get("dns").unwrap().as_mapping().unwrap();
        assert_eq!(
            dns_fake.get(Value::String("enable".into())),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            dns_fake.get(Value::String("listen".into())),
            Some(&Value::String("127.0.0.1:19053".into()))
        );
        assert_eq!(
            dns_fake.get(Value::String("enhanced-mode".into())),
            Some(&Value::String("fake-ip".into()))
        );
        assert_eq!(
            dns_fake.get(Value::String("fake-ip-range".into())),
            Some(&Value::String("198.18.0.1/16".into()))
        );
        assert_eq!(
            dns_fake.get(Value::String("ipv6".into())),
            Some(&Value::Bool(false))
        );
        assert!(dns_fake.contains_key(Value::String("fake-ip-filter".into())));
        assert!(
            !dns_fake.contains_key(Value::String("nameserver-policy".into())),
            "untrusted nameserver-policy from profile must be stripped on DirectOnly skeleton"
        );
        assert_eq!(
            dns_fake.get(Value::String("respect-rules".into())),
            Some(&Value::Bool(false))
        );
        assert!(!dns_fake.contains_key(Value::String("fallback".into())));
        assert!(!dns_fake.contains_key(Value::String("fallback-filter".into())));

        cfg.dns.enhanced_mode = DnsEnhancedMode::RedirHost;
        let built_redir = build_runtime_yaml_with_dns_bindings_and_geoip(
            None,
            &cfg,
            false,
            19080,
            "pass",
            19090,
            "secret",
            Some(19054),
            &[],
            false,
        )
        .unwrap();
        let parsed_redir: Value = serde_yaml::from_str(&built_redir.yaml).unwrap();
        let dns_redir = parsed_redir.get("dns").unwrap().as_mapping().unwrap();
        assert_eq!(
            dns_redir.get(Value::String("enhanced-mode".into())),
            Some(&Value::String("redir-host".into()))
        );
        assert_eq!(
            dns_redir.get(Value::String("ipv6".into())),
            Some(&Value::Bool(true))
        );
        assert!(!dns_redir.contains_key(Value::String("fake-ip-range".into())));
        assert!(!dns_redir.contains_key(Value::String("fallback".into())));
        assert!(!dns_redir.contains_key(Value::String("fallback-filter".into())));
    }

    #[test]
    fn runtime_yaml_anti_leak_dns_strategies_and_split_policy() {
        let sub_profile = r#"
proxies:
  - name: "NodeA"
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - NodeA
      - DIRECT
rules:
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
"#;
        let seq_strs = |map: &Mapping, key: &str| -> Vec<String> {
            map.get(Value::String(key.into()))
                .and_then(|v| v.as_sequence())
                .map(|seq| {
                    seq.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };

        for mode in [DnsEnhancedMode::RedirHost, DnsEnhancedMode::FakeIp] {
            let mut cfg = MihomoConfig::default();
            cfg.mode = MihomoMode::Rule;
            cfg.dns.scope = DnsProxyScope::SystemTransparent;
            cfg.dns.enhanced_mode = mode;

            // 1. Subscription MATCH,Proxy with geosite.dat present
            let built_geo = build_runtime_yaml_with_geo_assets(
                Some(sub_profile),
                &cfg,
                true,
                19080,
                "pass",
                19090,
                "secret",
                Some(19053),
                &[],
                &[],
                true,
            )
            .unwrap();
            let parsed_geo: Value = serde_yaml::from_str(&built_geo.yaml).unwrap();
            let dns_geo = parsed_geo.get("dns").unwrap().as_mapping().unwrap();
            assert_eq!(
                dns_geo.get(Value::String("respect-rules".into())),
                Some(&Value::Bool(true))
            );
            assert!(!dns_geo.contains_key(Value::String("fallback".into())));
            assert!(!dns_geo.contains_key(Value::String("fallback-filter".into())));
            assert_eq!(
                seq_strs(dns_geo, "proxy-server-nameserver"),
                vec![
                    "https://doh.pub/dns-query#DIRECT",
                    "https://dns.alidns.com/dns-query#DIRECT"
                ]
            );
            assert_eq!(
                seq_strs(dns_geo, "direct-nameserver"),
                vec![
                    "https://doh.pub/dns-query#DIRECT",
                    "https://dns.alidns.com/dns-query#DIRECT"
                ]
            );
            assert_eq!(
                seq_strs(dns_geo, "nameserver"),
                vec![
                    "https://1.1.1.1/dns-query#Proxy",
                    "https://8.8.8.8/dns-query#Proxy"
                ]
            );
            let policy_geo = dns_geo
                .get(Value::String("nameserver-policy".into()))
                .unwrap()
                .as_mapping()
                .unwrap();
            assert!(policy_geo.contains_key(Value::String("geosite:cn,private".into())));
            assert!(policy_geo.contains_key(Value::String("+.lan".into())));
            assert!(!policy_geo.contains_key(Value::String("+.cn".into())));

            // 2. Subscription MATCH,Proxy without geosite.dat -> falls back to +.cn
            let built_nogeo = build_runtime_yaml_with_geo_assets(
                Some(sub_profile),
                &cfg,
                true,
                19080,
                "pass",
                19090,
                "secret",
                Some(19053),
                &[],
                &[],
                false,
            )
            .unwrap();
            let parsed_nogeo: Value = serde_yaml::from_str(&built_nogeo.yaml).unwrap();
            let policy_nogeo = parsed_nogeo
                .get("dns")
                .unwrap()
                .as_mapping()
                .unwrap()
                .get(Value::String("nameserver-policy".into()))
                .unwrap()
                .as_mapping()
                .unwrap();
            assert!(!policy_nogeo.contains_key(Value::String("geosite:cn,private".into())));
            assert!(policy_nogeo.contains_key(Value::String("+.cn".into())));
        }

        // 3. Skeleton profile + custom proxy -> PinnedProxy + preserves user #CustomTag
        let custom_id = Uuid::new_v4();
        let custom_name = custom_proxy_mihomo_name(custom_id);
        let custom_proxy = ProxyServerConfig {
            id: custom_id,
            name: "MyVPS".into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.55".into(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
        };
        let mut pinned_cfg = MihomoConfig::default();
        pinned_cfg.dns.scope = DnsProxyScope::SystemTransparent;
        pinned_cfg.dns.enhanced_mode = DnsEnhancedMode::RedirHost;
        pinned_cfg.dns.nameservers = vec![
            "https://doh.pub/dns-query".into(),
            "https://dns.alidns.com/dns-query#CustomDirect".into(),
        ];
        pinned_cfg.dns.fallback = vec![
            "https://1.1.1.1/dns-query".into(),
            "https://8.8.8.8/dns-query#CustomTag".into(),
        ];
        let built_pinned = build_runtime_yaml_with_geo_assets(
            None,
            &pinned_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[custom_proxy],
            false,
        )
        .unwrap();
        let parsed_pinned: Value = serde_yaml::from_str(&built_pinned.yaml).unwrap();
        let dns_pinned = parsed_pinned.get("dns").unwrap().as_mapping().unwrap();
        assert_eq!(
            dns_pinned.get(Value::String("respect-rules".into())),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            seq_strs(dns_pinned, "proxy-server-nameserver"),
            vec![
                "https://doh.pub/dns-query#DIRECT",
                "https://dns.alidns.com/dns-query#CustomDirect"
            ]
        );
        assert_eq!(
            seq_strs(dns_pinned, "nameserver"),
            vec![
                format!("https://1.1.1.1/dns-query#{custom_name}"),
                "https://8.8.8.8/dns-query#CustomTag".to_string()
            ]
        );

        // 4. Direct mode -> DirectOnly
        let mut direct_cfg = MihomoConfig::default();
        direct_cfg.mode = MihomoMode::Direct;
        direct_cfg.dns.scope = DnsProxyScope::SystemTransparent;
        let built_direct = build_runtime_yaml_with_geo_assets(
            Some(sub_profile),
            &direct_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            true,
        )
        .unwrap();
        let parsed_direct: Value = serde_yaml::from_str(&built_direct.yaml).unwrap();
        let dns_direct = parsed_direct.get("dns").unwrap().as_mapping().unwrap();
        assert_eq!(
            dns_direct.get(Value::String("respect-rules".into())),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            seq_strs(dns_direct, "nameserver"),
            vec![
                "https://doh.pub/dns-query",
                "https://dns.alidns.com/dns-query"
            ]
        );

        // 5. Global mode with subscription -> RespectRules (unpinned so GLOBAL controls DNS)
        let mut global_cfg = MihomoConfig::default();
        global_cfg.mode = MihomoMode::Global;
        global_cfg.dns.scope = DnsProxyScope::SystemTransparent;
        let built_global = build_runtime_yaml_with_geo_assets(
            Some(sub_profile),
            &global_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            false,
        )
        .unwrap();
        let parsed_global: Value = serde_yaml::from_str(&built_global.yaml).unwrap();
        let dns_global = parsed_global.get("dns").unwrap().as_mapping().unwrap();
        assert_eq!(
            dns_global.get(Value::String("respect-rules".into())),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            seq_strs(dns_global, "proxy-server-nameserver"),
            vec![
                "https://doh.pub/dns-query#DIRECT",
                "https://dns.alidns.com/dns-query#DIRECT"
            ]
        );
        assert_eq!(
            seq_strs(dns_global, "nameserver"),
            vec![
                "https://1.1.1.1/dns-query",
                "https://8.8.8.8/dns-query"
            ]
        );

        // 6. GFWList / whitelist subscription (MATCH,DIRECT) with emoji+space group -> PinnedProxy with percent-encoded fragment
        let gfwlist_profile = r#"
proxies:
  - name: "NodeA"
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - NodeA
      - DIRECT
rules:
  - DOMAIN-SUFFIX,google.com,🚀 节点选择
  - MATCH,DIRECT
"#;
        let mut gfw_cfg = MihomoConfig::default();
        gfw_cfg.mode = MihomoMode::Rule;
        gfw_cfg.dns.scope = DnsProxyScope::SystemTransparent;
        let built_gfw = build_runtime_yaml_with_geo_assets(
            Some(gfwlist_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            false,
        )
        .unwrap();
        let parsed_gfw: Value = serde_yaml::from_str(&built_gfw.yaml).unwrap();
        let dns_gfw = parsed_gfw.get("dns").unwrap().as_mapping().unwrap();
        assert_eq!(
            dns_gfw.get(Value::String("respect-rules".into())),
            Some(&Value::Bool(true))
        );
        let expected_tag = encode_dns_outbound_fragment("🚀 节点选择");
        assert_eq!(
            seq_strs(dns_gfw, "nameserver"),
            vec![
                format!("https://1.1.1.1/dns-query#{expected_tag}"),
                format!("https://8.8.8.8/dns-query#{expected_tag}")
            ]
        );

        // 7. ACL4SSR/GFWList with REJECT-first & DIRECT-first groups before proxy group -> skips REJECT/DIRECT groups
        let acl4ssr_profile = r#"
proxies:
  - name: "NodeA"
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: "🛑 全球拦截"
    type: select
    proxies:
      - REJECT
      - DIRECT
  - name: "🎯 全球直连"
    type: select
    proxies:
      - DIRECT
      - 🚀 节点选择
  - name: "🐟 漏网之鱼"
    type: select
    proxies:
      - DIRECT
      - 🚀 节点选择
  - name: "🚀 节点选择"
    type: select
    proxies:
      - NodeA
rules:
  - DOMAIN-SUFFIX,doubleclick.net,🛑 全球拦截
  - DOMAIN-SUFFIX,baidu.com,🎯 全球直连
  - DOMAIN-SUFFIX,google.com,🚀 节点选择
  - MATCH,🐟 漏网之鱼
"#;
        let built_acl = build_runtime_yaml_with_geo_assets(
            Some(acl4ssr_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            false,
        )
        .unwrap();
        let parsed_acl: Value = serde_yaml::from_str(&built_acl.yaml).unwrap();
        let dns_acl = parsed_acl.get("dns").unwrap().as_mapping().unwrap();
        assert_eq!(
            seq_strs(dns_acl, "nameserver"),
            vec![
                format!("https://1.1.1.1/dns-query#{expected_tag}"),
                format!("https://8.8.8.8/dns-query#{expected_tag}")
            ]
        );

        // 8. Provider-backed group (`use: [sub1]`) and cyclic proxy-groups safety
        let provider_profile = r#"
proxy-providers:
  sub1:
    type: file
    path: ./sub1.yaml
proxy-groups:
  - name: "AutoProxy"
    type: url-test
    use:
      - sub1
rules:
  - MATCH,AutoProxy
"#;
        let built_prov = build_runtime_yaml_with_geo_assets(
            Some(provider_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            false,
        )
        .unwrap();
        let parsed_prov: Value = serde_yaml::from_str(&built_prov.yaml).unwrap();
        let dns_prov = parsed_prov.get("dns").unwrap().as_mapping().unwrap();
        assert_eq!(
            seq_strs(dns_prov, "nameserver"),
            vec![
                "https://1.1.1.1/dns-query#AutoProxy",
                "https://8.8.8.8/dns-query#AutoProxy"
            ]
        );

        let cyclic_profile = r#"
proxy-groups:
  - name: "LoopA"
    type: select
    proxies:
      - LoopB
  - name: "LoopB"
    type: select
    proxies:
      - LoopA
rules:
  - MATCH,LoopA
"#;
        let built_cyc = build_runtime_yaml_with_geo_assets(
            Some(cyclic_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            false,
        )
        .unwrap();
        let parsed_cyc: Value = serde_yaml::from_str(&built_cyc.yaml).unwrap();
        let dns_cyc = parsed_cyc.get("dns").unwrap().as_mapping().unwrap();
        assert_eq!(
            dns_cyc.get(Value::String("respect-rules".into())),
            Some(&Value::Bool(false))
        );

        // 9. ensure_dns_outbound_tag handles #params, explicit tags, and trailing #
        assert_eq!(
            ensure_dns_outbound_tag("https://dns.alidns.com/dns-query#h3=true", "DIRECT"),
            "https://dns.alidns.com/dns-query#DIRECT&h3=true"
        );
        assert_eq!(
            ensure_dns_outbound_tag("https://1.1.1.1/dns-query#h3=true&ecs=1.2.3.4", "🚀 节点"),
            format!("https://1.1.1.1/dns-query#{}&h3=true&ecs=1.2.3.4", encode_dns_outbound_fragment("🚀 节点"))
        );
        assert_eq!(
            ensure_dns_outbound_tag("https://1.1.1.1/dns-query#CustomProxy&h3=true", "Proxy"),
            "https://1.1.1.1/dns-query#CustomProxy&h3=true"
        );
        assert_eq!(
            ensure_dns_outbound_tag("https://1.1.1.1/dns-query#", "Proxy"),
            "https://1.1.1.1/dns-query#Proxy"
        );

        // 10. Sole select group starting with DIRECT follows actual selection (and nested groups)
        let direct_first_profile = r#"
proxies:
  - name: "NodeA"
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: "PROXY"
    type: select
    proxies:
      - DIRECT
      - NodeA
rules:
  - MATCH,PROXY
"#;
        let built_df_default = build_runtime_yaml_with_selections(
            Some(direct_first_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::default(),
            false,
        )
        .unwrap();
        assert_eq!(
            built_df_default.dns_strategy,
            Some(DnsOutboundStrategy::DirectOnly)
        );

        let mut sel_node_a = HashMap::new();
        sel_node_a.insert("PROXY".to_string(), "NodeA".to_string());
        let built_df_node = build_runtime_yaml_with_selections(
            Some(direct_first_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::from_selected(sel_node_a),
            false,
        )
        .unwrap();
        assert_eq!(
            built_df_node.dns_strategy,
            Some(DnsOutboundStrategy::PinnedProxy("PROXY".to_string()))
        );
        let parsed_df_node: Value = serde_yaml::from_str(&built_df_node.yaml).unwrap();
        let dns_df_node = parsed_df_node.get("dns").unwrap().as_mapping().unwrap();
        assert_eq!(
            seq_strs(dns_df_node, "nameserver"),
            vec![
                "https://1.1.1.1/dns-query#PROXY",
                "https://8.8.8.8/dns-query#PROXY"
            ]
        );

        // Switching back to DIRECT or encountering a stale selection returns to DirectOnly
        let mut sel_direct = HashMap::new();
        sel_direct.insert("PROXY".to_string(), "DIRECT".to_string());
        let built_df_direct = build_runtime_yaml_with_selections(
            Some(direct_first_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::from_selected(sel_direct),
            false,
        )
        .unwrap();
        assert_eq!(
            built_df_direct.dns_strategy,
            Some(DnsOutboundStrategy::DirectOnly)
        );

        let mut sel_stale = HashMap::new();
        sel_stale.insert("PROXY".to_string(), "NonExistentNode".to_string());
        let built_df_stale = build_runtime_yaml_with_selections(
            Some(direct_first_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::from_selected(sel_stale),
            false,
        )
        .unwrap();
        assert_eq!(
            built_df_stale.dns_strategy,
            Some(DnsOutboundStrategy::DirectOnly)
        );

        // Nested select groups: Outer -> Inner -> [DIRECT, NodeA]
        let nested_profile = r#"
proxies:
  - name: "NodeA"
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: "Outer"
    type: select
    proxies:
      - DIRECT
      - Inner
  - name: "Inner"
    type: select
    proxies:
      - DIRECT
      - NodeA
rules:
  - MATCH,Outer
"#;
        let mut nested_sel = HashMap::new();
        nested_sel.insert("Outer".to_string(), "Inner".to_string());
        nested_sel.insert("Inner".to_string(), "NodeA".to_string());
        let built_nested = build_runtime_yaml_with_selections(
            Some(nested_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::from_selected(nested_sel),
            false,
        )
        .unwrap();
        assert_eq!(
            built_nested.dns_strategy,
            Some(DnsOutboundStrategy::PinnedProxy("Outer".to_string()))
        );

        // Selecting proxy group in ACL4SSR MATCH group `🐟 漏网之鱼` switches DNS pin to `🐟 漏网之鱼`
        let mut acl_sel = HashMap::new();
        acl_sel.insert("🐟 漏网之鱼".to_string(), "🚀 节点选择".to_string());
        let built_acl_sel = build_runtime_yaml_with_selections(
            Some(acl4ssr_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::from_selected(acl_sel),
            false,
        )
        .unwrap();
        assert_eq!(
            built_acl_sel.dns_strategy,
            Some(DnsOutboundStrategy::PinnedProxy("🐟 漏网之鱼".to_string()))
        );

        // 11. include-all-proxies / include-all-providers / live controller members
        let include_all_proxies_profile = r#"
proxies:
  - name: "NodeA"
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: "PROXY"
    type: select
    include-all-proxies: true
    proxies:
      - DIRECT
rules:
  - MATCH,PROXY
"#;
        let built_iap_default = build_runtime_yaml_with_selections(
            Some(include_all_proxies_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::default(),
            false,
        )
        .unwrap();
        assert_eq!(
            built_iap_default.dns_strategy,
            Some(DnsOutboundStrategy::DirectOnly)
        );
        let built_iap_node = build_runtime_yaml_with_selections(
            Some(include_all_proxies_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::from_selected(HashMap::from([(
                "PROXY".to_string(),
                "NodeA".to_string(),
            )])),
            false,
        )
        .unwrap();
        assert_eq!(
            built_iap_node.dns_strategy,
            Some(DnsOutboundStrategy::PinnedProxy("PROXY".to_string()))
        );

        let include_all_providers_profile = r#"
proxy-providers:
  sub1:
    type: file
    path: ./sub1.yaml
proxy-groups:
  - name: "PROXY"
    type: select
    include-all-providers: true
    proxies:
      - DIRECT
rules:
  - MATCH,PROXY
"#;
        let built_iaprov = build_runtime_yaml_with_selections(
            Some(include_all_providers_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::from_selected(HashMap::from([(
                "PROXY".to_string(),
                "SubNode1".to_string(),
            )])),
            false,
        )
        .unwrap();
        assert_eq!(
            built_iaprov.dns_strategy,
            Some(DnsOutboundStrategy::PinnedProxy("PROXY".to_string()))
        );

        let include_all_live_profile = r#"
proxy-groups:
  - name: "PROXY"
    type: select
    include-all: true
    proxies:
      - DIRECT
rules:
  - MATCH,PROXY
"#;
        let built_live_members = build_runtime_yaml_with_selections(
            Some(include_all_live_profile),
            &gfw_cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections {
                selected: HashMap::from([("PROXY".to_string(), "LiveNode1".to_string())]),
                members: HashMap::from([(
                    "PROXY".to_string(),
                    HashSet::from(["DIRECT".to_string(), "LiveNode1".to_string()]),
                )]),
            },
            false,
        )
        .unwrap();
        assert_eq!(
            built_live_members.dns_strategy,
            Some(DnsOutboundStrategy::PinnedProxy("PROXY".to_string()))
        );
    }

    #[tokio::test]
    async fn toggling_fail_closed_or_dot_853_bypasses_mihomo_validation_to_prevent_lockout() {
        let dir = std::env::temp_dir().join(format!("antlane-dns-rescue-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        // Persist a broken DNS state directly (invalid default_nameservers + non-existent custom binary)
        let mut broken_cfg = MihomoConfig::default();
        broken_cfg.enabled = false;
        broken_cfg.dns.scope = DnsProxyScope::SystemTransparent;
        broken_cfg.dns.fail_closed = true;
        broken_cfg.dns.block_dot_853 = true;
        broken_cfg.dns.default_nameservers = vec!["not-a-valid-ip-dns".into()];
        save_mihomo_config_file(&mgr.config_file_path, &broken_cfg).unwrap();
        *mgr.config.write().unwrap() = broken_cfg.clone();

        assert!(!dns_affects_runtime_yaml(&broken_cfg.dns, &broken_cfg.dns));
        let mut rescue_cfg = broken_cfg.clone();
        rescue_cfg.dns.fail_closed = false;
        rescue_cfg.dns.block_dot_853 = false;
        assert!(!dns_affects_runtime_yaml(&rescue_cfg.dns, &broken_cfg.dns));
        assert!(config_changes_only_interceptor_dns_flags(&broken_cfg, &rescue_cfg));

        // Even though broken_cfg has invalid default_nameservers, toggling fail_closed/block_dot_853
        // off must succeed without calling mihomo -t or reload_locked!
        mgr.save_config(rescue_cfg, true, false)
            .await
            .expect("toggling interceptor DNS flags must not lock out rescue");
        assert!(!mgr.config().dns.fail_closed);
        assert!(!mgr.config().dns.block_dot_853);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn validate_anti_leak_dns_yaml_with_real_mihomo_binary() {
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        if !bin.is_file() {
            println!("SKIP: bundled mihomo.exe not present");
            return;
        }
        let dir = std::env::temp_dir().join(format!("antlane-dns-tval-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let geoip_src = bin.parent().unwrap().join("geoip.metadb");
        if geoip_src.is_file() {
            fs::copy(&geoip_src, dir.join("geoip.metadb")).unwrap();
        }

        let sub_profile = r#"
proxies:
  - name: "NodeA"
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - NodeA
      - DIRECT
rules:
  - IP-CIDR,1.1.1.1/32,DIRECT,no-resolve
  - MATCH,Proxy
"#;
        let gfwlist_emoji_profile = r#"
proxies:
  - name: "NodeA"
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - NodeA
      - DIRECT
rules:
  - DOMAIN-SUFFIX,google.com,🚀 节点选择
  - MATCH,DIRECT
"#;
        let custom_proxy = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "Dedicated".into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.20".into(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
        };

        let cases = [
            ("rule_sub_redir", Some(sub_profile), MihomoMode::Rule, DnsEnhancedMode::RedirHost, vec![], false),
            ("rule_sub_h3_params", Some(sub_profile), MihomoMode::Rule, DnsEnhancedMode::RedirHost, vec![], true),
            ("rule_sub_fakeip", Some(sub_profile), MihomoMode::Rule, DnsEnhancedMode::FakeIp, vec![], false),
            ("rule_gfw_emoji", Some(gfwlist_emoji_profile), MihomoMode::Rule, DnsEnhancedMode::RedirHost, vec![], false),
            ("global_sub_redir", Some(sub_profile), MihomoMode::Global, DnsEnhancedMode::RedirHost, vec![], false),
            ("rule_custom_only", None, MihomoMode::Rule, DnsEnhancedMode::RedirHost, vec![custom_proxy], false),
            ("direct_sub", Some(sub_profile), MihomoMode::Direct, DnsEnhancedMode::RedirHost, vec![], false),
        ];

        for (label, profile_opt, mode, enhanced, customs, with_h3_param) in cases {
            let mut cfg = MihomoConfig::default();
            cfg.mode = mode;
            cfg.dns.scope = DnsProxyScope::SystemTransparent;
            cfg.dns.enhanced_mode = enhanced;
            if with_h3_param {
                cfg.dns.nameservers = vec!["https://dns.alidns.com/dns-query#h3=true".into()];
                cfg.dns.fallback = vec!["https://1.1.1.1/dns-query#h3=true".into()];
            }
            let built = build_runtime_yaml_with_geo_assets(
                profile_opt,
                &cfg,
                true,
                19080,
                "pass",
                19090,
                "secret",
                Some(19053),
                &[],
                &customs,
                false,
            )
            .unwrap();
            let candidate = dir.join(format!("{label}.yaml"));
            if let Err(err) = validate_yaml_with_binary(&bin, &dir, &candidate, &built.yaml).await {
                let msg = format!("{err:#}");
                if msg.contains("Access is denied")
                    || msg.contains("PermissionDenied")
                    || msg.contains("拒绝访问")
                {
                    let _ = fs::remove_dir_all(&dir);
                    return;
                }
                panic!("mihomo -t failed for case {label}: {msg}\nYAML:\n{}", built.yaml);
            }
            let _ = fs::remove_file(&candidate);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_config_rejects_invalid_dns_upstream_without_persisting() {
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        if !bin.is_file() {
            println!("SKIP: bundled mihomo.exe not present");
            return;
        }
        let dir = std::env::temp_dir().join(format!("antlane-dns-preval-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let canonical = bin.canonicalize().unwrap();
        let stripped = canonical
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_string();

        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        let base_cfg = MihomoConfig {
            enabled: false,
            custom_binary_path: Some(stripped),
            ..Default::default()
        };
        if let Err(err) = mgr.save_config(base_cfg, true, true).await {
            let msg = format!("{err:#}");
            if msg.contains("Access is denied")
                || msg.contains("PermissionDenied")
                || msg.contains("拒绝访问")
            {
                let _ = fs::remove_dir_all(&dir);
                return;
            }
            panic!("failed staging mihomo binary for DNS pre-validation test: {msg}");
        }

        let mut bad_cfg = mgr.config();
        bad_cfg.dns.scope = DnsProxyScope::SystemTransparent;
        bad_cfg.dns.default_nameservers = vec!["not-a-valid-ip-dns".into()];
        let err = mgr
            .save_config(bad_cfg, true, true)
            .await
            .expect_err("mihomo -t must reject invalid default-nameserver before persisting");
        assert!(
            err.to_string().contains("mihomo"),
            "unexpected validation error: {err}"
        );
        // Must remain Off in both memory and mihomo.json on disk
        assert_eq!(mgr.config().dns.scope, DnsProxyScope::Off);
        let reloaded = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        assert_eq!(reloaded.config().dns.scope, DnsProxyScope::Off);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_dns_config_rejects_bad_entries() {
        let mut cfg = MihomoDnsConfig {
            scope: DnsProxyScope::SystemTransparent,
            enhanced_mode: DnsEnhancedMode::FakeIp,
            block_dot_853: true,
            fail_closed: false,
            default_nameservers: vec!["  223.5.5.5 ".into(), " ".into()],
            nameservers: vec!["https://dns.alidns.com/dns-query".into()],
            fallback: vec![],
            fake_ip_filter: vec!["*.lan".into()],
        };
        assert!(validate_dns_config(&mut cfg).is_ok());
        assert_eq!(cfg.default_nameservers, vec!["223.5.5.5"]);

        let mut empty_default = cfg.clone();
        empty_default.default_nameservers.clear();
        assert!(validate_dns_config(&mut empty_default).is_err());

        let mut empty_ns = cfg.clone();
        empty_ns.nameservers.clear();
        assert!(validate_dns_config(&mut empty_ns).is_err());

        let mut bad_ctrl = cfg.clone();
        bad_ctrl.nameservers = vec!["1.1.1.1\nlisten: 0.0.0.0:53".into()];
        assert!(validate_dns_config(&mut bad_ctrl).is_err());
    }

    fn build_dns_a_query(tx_id: u16, domain: &str) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(32);
        pkt.extend_from_slice(&tx_id.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        for label in domain.trim_end_matches('.').split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
        pkt
    }

    fn extract_first_a_record(resp: &[u8]) -> Option<std::net::Ipv4Addr> {
        if resp.len() < 12 {
            return None;
        }
        let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
        let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
        let mut pos = 12usize;
        let skip_name = |buf: &[u8], mut idx: usize| -> Option<usize> {
            loop {
                let b = *buf.get(idx)?;
                if b == 0 {
                    return Some(idx + 1);
                }
                if (b & 0xC0) == 0xC0 {
                    return Some(idx + 2);
                }
                idx += 1 + (b as usize);
            }
        };
        for _ in 0..qd {
            pos = skip_name(resp, pos)?;
            pos = pos.checked_add(4)?;
        }
        for _ in 0..an {
            pos = skip_name(resp, pos)?;
            if pos + 10 > resp.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
            let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
            pos += 10;
            if pos + rdlen > resp.len() {
                return None;
            }
            if rtype == 1 && rdlen == 4 {
                return Some(std::net::Ipv4Addr::new(
                    resp[pos],
                    resp[pos + 1],
                    resp[pos + 2],
                    resp[pos + 3],
                ));
            }
            pos += rdlen;
        }
        None
    }

    #[tokio::test]
    async fn verify_real_mihomo_dns_fake_ip_query() {
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        let in_ci = std::env::var_os("CI").is_some();
        if !bin.is_file() {
            if in_ci {
                panic!("Expected bundled runtime/mihomo/x64/mihomo.exe in CI");
            }
            println!("SKIP: bundled runtime/mihomo/x64/mihomo.exe not present");
            return;
        }

        // Probe loopback UDP bind and loopback TCP connect (blocked inside standard Windows sandbox)
        let udp = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
            Ok(s) => s,
            Err(e) if !in_ci && e.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("UDP bind failed: {e}"),
        };
        let tcp_probe = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) if !in_ci && e.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("TCP probe bind failed: {e}"),
        };
        let probe_port = tcp_probe.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let _ = tcp_probe.accept().await;
        });
        match TcpStream::connect(("127.0.0.1", probe_port)).await {
            Ok(mut probe) => {
                let _ = probe.shutdown().await;
            }
            Err(e) if !in_ci && e.kind() == std::io::ErrorKind::PermissionDenied => {
                accept_task.abort();
                return;
            }
            Err(e) => panic!("TCP probe connect failed: {e}"),
        }
        accept_task.abort();

        let dir = std::env::temp_dir().join(format!("antlane-mihomo-dns-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let canonical = bin.canonicalize().unwrap();
        let stripped = canonical
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_string();

        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        let geoip_src = bin.parent().unwrap().join("geoip.metadb");
        if geoip_src.is_file() {
            let home_dir = dir.join("mihomo");
            fs::create_dir_all(&home_dir).unwrap();
            fs::copy(&geoip_src, home_dir.join("geoip.metadb")).unwrap();
        }

        let profile_yaml = r#"
proxies:
  - name: "NodeA"
    type: socks5
    server: 127.0.0.1
    port: 19999
proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - NodeA
      - DIRECT
rules:
  - MATCH,Proxy
"#;
        mgr.import_local_yaml("dns-test".into(), profile_yaml.into(), true)
            .await
            .unwrap();

        let mut cfg = MihomoConfig {
            enabled: true,
            custom_binary_path: Some(stripped),
            mixed_port_enabled: false,
            ..Default::default()
        };
        cfg.dns.scope = DnsProxyScope::SystemTransparent;
        cfg.dns.enhanced_mode = DnsEnhancedMode::FakeIp;

        if let Err(err) = mgr.save_config(cfg.clone(), true, true).await {
            let msg = format!("{err:#}");
            if !in_ci
                && (msg.contains("Access is denied")
                    || msg.contains("PermissionDenied")
                    || msg.contains("拒绝访问"))
            {
                println!("SKIP real mihomo DNS start in sandboxed test: {msg}");
                let _ = fs::remove_dir_all(&dir);
                return;
            }
            panic!("failed starting mihomo with DNS enabled: {msg}");
        }

        let dns_port = mgr.runtime_dns_port().expect("runtime_dns_port must be published");
        let query = build_dns_a_query(0x4242, "fakeip-verify.example.com");
        if let Err(e) = udp.send_to(&query, ("127.0.0.1", dns_port)).await {
            if e.kind() == std::io::ErrorKind::PermissionDenied && !in_ci {
                mgr.stop().await;
                let _ = fs::remove_dir_all(&dir);
                return;
            }
            panic!("UDP send_to mihomo DNS failed: {e}");
        }

        let mut resp = [0u8; 1500];
        let (n, _) = tokio::time::timeout(Duration::from_secs(4), udp.recv_from(&mut resp))
            .await
            .expect("DNS UDP query timed out")
            .expect("DNS UDP recv_from failed");
        let ip = extract_first_a_record(&resp[..n])
            .expect("mihomo Fake-IP DNS response must contain an A record");
        let octets = ip.octets();
        assert_eq!(octets[0], 198);
        assert_eq!(octets[1], 18);

        // Zero-restart hot-reload to RedirHost and confirm mihomo accepts the new DNS config cleanly
        let mut cfg2 = mgr.config();
        cfg2.dns.enhanced_mode = DnsEnhancedMode::RedirHost;
        let pid_before = mgr.runtime_pid();
        mgr.save_config(cfg2, true, false).await.unwrap();
        assert_eq!(mgr.runtime_pid(), pid_before);
        assert_eq!(mgr.runtime_dns_port(), Some(dns_port));
        println!("REAL_MIHOMO_DNS_FAKE_IP_VERIFIED port={dns_port} pid={pid_before} fake_ip={ip}");

        mgr.stop().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_and_inject_custom_rules() {
        let mut bad_rules = vec!["IN-NAME,antlane-internal,DIRECT".into()];
        assert!(validate_custom_rules(&mut bad_rules).is_err());

        let mut bad_user = vec!["IN-USER,antlane,DIRECT".into()];
        assert!(validate_custom_rules(&mut bad_user).is_err());

        for compound_bypass in [
            "AND,((IN-NAME,antlane-internal-socks),(DOMAIN,a.com)),DIRECT",
            "OR,((DOMAIN,a.com),( IN-USER ,antlane)),DIRECT",
            "NOT,((IN-PORT,19080)),DIRECT",
            "SUB-RULE,(IN-TYPE,SOCKS),sub",
            "DOMAIN-SUFFIX,openai.com,",
        ] {
            let mut v = vec![compound_bypass.to_string()];
            assert!(
                validate_custom_rules(&mut v).is_err(),
                "expected rejection for custom rule: {compound_bypass}"
            );
        }

        let mut bad_fmt = vec!["JUST_ONE_TOKEN".into()];
        assert!(validate_custom_rules(&mut bad_fmt).is_err());

        let mut good_rules = vec![
            " ".into(),
            " DOMAIN-SUFFIX , openai.com , Proxy ".into(),
            "DOMAIN-SUFFIX,in-name.example.com,DIRECT".into(),
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".into(),
        ];
        validate_custom_rules(&mut good_rules).unwrap();
        assert_eq!(
            good_rules,
            vec![
                "DOMAIN-SUFFIX,openai.com,Proxy",
                "DOMAIN-SUFFIX,in-name.example.com,DIRECT",
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"
            ]
        );

        let mut cfg = MihomoConfig {
            custom_rules: good_rules,
            ..Default::default()
        };
        cfg.dns.scope = DnsProxyScope::Off;
        let bindings = vec![RuleTargetBinding {
            rule_id: Uuid::new_v4(),
            target: "DIRECT".into(),
        }];
        let profile_yaml = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,REJECT\n";
        let built = build_runtime_yaml_with_bindings(
            Some(profile_yaml),
            &cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            &bindings,
        )
        .unwrap();
        let parsed: Value = serde_yaml::from_str(&built.yaml).unwrap();
        let rules: Vec<String> = parsed
            .get("rules")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        assert_eq!(rules.len(), 5);
        assert!(rules[0].starts_with("IN-NAME,antlane-t-"));
        assert_eq!(rules[1], "DOMAIN-SUFFIX,openai.com,Proxy");
        assert_eq!(rules[2], "DOMAIN-SUFFIX,in-name.example.com,DIRECT");
        assert_eq!(rules[3], "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve");
        assert_eq!(rules[4], "MATCH,REJECT");
    }

    #[test]
    fn geo_redirect_and_asset_file_validation() {
        assert!(validate_geo_redirect_url(
            &reqwest::Url::parse("https://objects.githubusercontent.com/github-production-release-asset/geoip.metadb").unwrap()
        )
        .is_ok());
        for bad in [
            "http://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geoip.metadb",
            "https://127.0.0.1/geoip.metadb",
            "https://localhost/geoip.metadb",
            "https://169.254.169.254/latest/meta-data",
        ] {
            let parsed = reqwest::Url::parse(bad).unwrap();
            assert!(
                validate_geo_redirect_url(&parsed).is_err(),
                "expected redirect URL rejection: {bad}"
            );
        }

        let dir = std::env::temp_dir().join(format!("antlane-geo-val-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let html_path = dir.join("html.metadb");
        let mut html_bytes = b"<html><body>404 Not Found</body></html>".to_vec();
        html_bytes.resize(2048, b' ');
        fs::write(&html_path, &html_bytes).unwrap();
        assert!(validate_geo_asset_file("geoip.metadb", &html_path, html_bytes.len() as u64).is_err());

        let bad_mmdb = dir.join("bad.metadb");
        let bad_mmdb_bytes = vec![0x55u8; 2048];
        fs::write(&bad_mmdb, &bad_mmdb_bytes).unwrap();
        assert!(validate_geo_asset_file("geoip.metadb", &bad_mmdb, 2048).is_err());

        let good_mmdb = dir.join("good.metadb");
        let mut good_mmdb_bytes = vec![0x11u8; 2048];
        good_mmdb_bytes.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com\x00\x01");
        fs::write(&good_mmdb, &good_mmdb_bytes).unwrap();
        assert!(
            validate_geo_asset_file("geoip.metadb", &good_mmdb, good_mmdb_bytes.len() as u64).is_ok()
        );

        let bad_dat = dir.join("bad.dat");
        fs::write(&bad_dat, vec![0x99u8; 2048]).unwrap();
        assert!(validate_geo_asset_file("geosite.dat", &bad_dat, 2048).is_err());

        let good_dat = dir.join("good.dat");
        let mut good_dat_bytes = vec![0x0au8];
        good_dat_bytes.resize(2048, 0x01);
        fs::write(&good_dat, &good_dat_bytes).unwrap();
        assert!(validate_geo_asset_file("geosite.dat", &good_dat, 2048).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn verify_real_mihomo_telemetry_rules_and_watchdog_recovery() {
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        let in_ci = std::env::var_os("CI").is_some();
        if !bin.is_file() {
            if in_ci {
                panic!("Expected bundled runtime/mihomo/x64/mihomo.exe in CI");
            }
            return;
        }

        // Probe loopback TCP connect (blocked in standard Windows sandbox)
        let tcp_probe = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) if !in_ci && e.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("TCP probe bind failed: {e}"),
        };
        let probe_port = tcp_probe.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let _ = tcp_probe.accept().await;
        });
        match TcpStream::connect(("127.0.0.1", probe_port)).await {
            Ok(mut probe) => {
                let _ = probe.shutdown().await;
            }
            Err(e) if !in_ci && e.kind() == std::io::ErrorKind::PermissionDenied => {
                accept_task.abort();
                return;
            }
            Err(e) => panic!("TCP probe connect failed: {e}"),
        }
        accept_task.abort();

        let dir = std::env::temp_dir().join(format!("antlane-mihomo-stage5-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let canonical = bin.canonicalize().unwrap();
        let stripped = canonical
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_string();

        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        let share_links = "socks5://127.0.0.1:19998#ShareTest";
        let prof = mgr
            .import_share_links("Stage5Share".into(), share_links.into(), true, true)
            .await
            .unwrap();
        assert_eq!(prof.name, "Stage5Share");
        assert!(mgr.list_geo_assets().iter().any(|a| a.name == "geosite.dat"));

        let mut cfg = MihomoConfig {
            enabled: true,
            custom_binary_path: Some(stripped),
            mixed_port_enabled: false,
            custom_rules: vec!["DOMAIN-SUFFIX,stage5-custom.example,DIRECT".into()],
            ..Default::default()
        };
        cfg.dns.scope = DnsProxyScope::ControlledApps;
        cfg.dns.enhanced_mode = DnsEnhancedMode::RedirHost;

        if let Err(err) = mgr.save_config(cfg, true, true).await {
            let msg = format!("{err:#}");
            if !in_ci
                && (msg.contains("Access is denied")
                    || msg.contains("PermissionDenied")
                    || msg.contains("拒绝访问"))
            {
                let _ = fs::remove_dir_all(&dir);
                return;
            }
            panic!("failed starting mihomo for stage 5 live test: {msg}");
        }

        let rules = mgr.get_rules().await.unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r.payload.eq_ignore_ascii_case("stage5-custom.example")
                    && r.proxy == "DIRECT"),
            "mihomo /rules must include custom prepended rule"
        );

        let mut mem_bytes = 0u64;
        for _ in 0..25 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            mem_bytes = mgr.status().await.telemetry.memory_bytes;
            if mem_bytes > 0 {
                break;
            }
        }
        assert!(mem_bytes > 0, "mihomo /memory telemetry stream must populate memory_bytes");

        // Force-kill child process directly and verify watchdog auto-recovers PID and DNS listener
        let pid_before = mgr.runtime_pid();
        assert_ne!(pid_before, 0);
        {
            let mut rt_guard = mgr.runtime.lock().await;
            let rt = rt_guard.as_mut().unwrap();
            let _ = rt.child.kill().await;
            let _ = rt.child.wait().await;
        }

        let recovered = mgr.reconcile_watchdog(true).await;
        assert!(recovered, "reconcile_watchdog must restart killed mihomo child");
        let pid_after = mgr.runtime_pid();
        assert_ne!(pid_after, 0);
        assert_ne!(pid_after, pid_before);
        assert!(mgr.runtime_dns_port().is_some());
        println!(
            "REAL_MIHOMO_STAGE5_VERIFIED old_pid={pid_before} new_pid={pid_after} mem={mem_bytes} rules={}",
            rules.len()
        );

        mgr.stop().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generated_runtime_yaml_reflects_configured_log_level() {
        let profile = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n";
        for (level, expected) in [
            (MihomoLogLevel::Info, "log-level: info"),
            (MihomoLogLevel::Warning, "log-level: warning"),
            (MihomoLogLevel::Silent, "log-level: silent"),
            (MihomoLogLevel::Error, "log-level: error"),
            (MihomoLogLevel::Debug, "log-level: debug"),
        ] {
            let mut cfg = MihomoConfig::default();
            cfg.log_level = level;
            let built = build_runtime_yaml(Some(profile), &cfg, true, 19080, "pass", 19090, "sec")
                .unwrap();
            assert!(
                built.contains(expected),
                "expected '{expected}' in generated yaml:\n{built}"
            );
        }
    }

    #[test]
    fn mihomo_log_sink_persists_rotates_and_seeds_tail() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_mihomo_log_sink_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("mihomo.log");

        {
            let mut sink = MihomoLogSink::with_max_bytes(log_path.clone(), 120);
            for idx in 0..8 {
                let _ = sink.push_line(&format!("line-{idx:02}-payload-0123456789abcdef"));
            }
            assert_eq!(sink.recent_lines(3).len(), 3);
            assert!(log_path.exists());
            assert!(
                log_path.with_extension("log.old").exists(),
                "expected rotated mihomo.log.old"
            );

            sink.clear_memory();
            assert!(sink.recent_lines(10).is_empty());
            assert!(log_path.exists(), "clear_memory must preserve disk log file");
        }

        let reopened = MihomoLogSink::new(log_path.clone());
        let seeded = reopened.recent_lines(50);
        assert!(
            !seeded.is_empty(),
            "reopening MihomoLogSink should pre-seed trailing lines from disk"
        );
        assert!(seeded.last().unwrap().contains("line-07-payload"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mihomo_log_sink_truncates_multibyte_utf8_and_caps_return_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_mihomo_log_cap_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("mihomo.log");

        let mut sink = MihomoLogSink::with_max_bytes(log_path, 1024 * 1024);
        let cjk_line = "核心日志".repeat(2000);
        let _ = sink.push_line(&cjk_line);
        let lines = sink.recent_lines(10);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].len() <= MAX_STORED_LOG_LINE_BYTES);
        assert!(lines[0].ends_with("... [truncated]"));

        let big = "a".repeat(5000);
        for _ in 0..700 {
            let _ = sink.push_line(&big);
        }
        let fetched = sink.recent_lines(1000);
        let total: usize = fetched.iter().map(String::len).sum();
        assert!(total <= MAX_RETURN_LOG_BYTES);
        assert!(fetched.len() < 700);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn set_log_level_persists_cleanly_when_enabled_without_active_runtime() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_mihomo_loglevel_stopped_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));

        let mut cfg = mgr.config();
        cfg.enabled = true;
        save_mihomo_config_file(&mgr.config_file_path, &cfg).unwrap();
        *mgr.config.write().unwrap() = cfg;

        mgr.set_log_level(MihomoLogLevel::Warning, true)
            .await
            .expect("set_log_level should succeed even if mihomo runtime is not started");
        assert_eq!(mgr.config().log_level, MihomoLogLevel::Warning);

        let reloaded = load_mihomo_config(&mgr.config_file_path);
        assert_eq!(reloaded.log_level, MihomoLogLevel::Warning);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn custom_proxies_inject_into_skeleton_and_subscription_yamls_safely() {
        let socks_id = Uuid::new_v4();
        let http_id = Uuid::new_v4();
        let socks_name = custom_proxy_mihomo_name(socks_id);
        let http_name = custom_proxy_mihomo_name(http_id);

        let custom_proxies = vec![
            ProxyServerConfig {
                id: socks_id,
                name: "US Residential".into(),
                protocol: ProxyProtocol::Socks5,
                host: "[::1]".into(),
                port: 1080,
                username: Some("  alice  ".into()),
                password: Some("s3cr3t".into()),
                udp_enabled: true,
                probe_target: None,
            },
            ProxyServerConfig {
                id: http_id,
                name: "Corp HTTP".into(),
                protocol: ProxyProtocol::Http,
                host: "10.0.0.2".into(),
                port: 8080,
                username: None,
                password: None,
                udp_enabled: false,
                probe_target: Some("cp.cloudflare.com:443".into()),
            },
        ];

        let bindings = vec![RuleTargetBinding {
            rule_id: Uuid::new_v4(),
            target: socks_name.clone(),
        }];

        // 1. Skeleton YAML (zero subscription) still injects custom servers & IN-NAME listener
        let built_skeleton = build_runtime_yaml_with_custom_proxies(
            None,
            &MihomoConfig::default(),
            true,
            24000,
            "pass",
            24001,
            "sec",
            None,
            &bindings,
            &custom_proxies,
        )
        .unwrap();
        assert!(built_skeleton.stale_rule_ids.is_empty());
        assert!(built_skeleton.target_ports.contains_key(&socks_name));

        let parsed: Value = serde_yaml::from_str(&built_skeleton.yaml).unwrap();
        let proxies_seq = parsed["proxies"].as_sequence().unwrap();
        assert_eq!(proxies_seq.len(), 2);
        assert_eq!(proxies_seq[0]["name"].as_str(), Some(socks_name.as_str()));
        assert_eq!(proxies_seq[0]["type"].as_str(), Some("socks5"));
        assert_eq!(proxies_seq[0]["server"].as_str(), Some("::1"));
        assert_eq!(proxies_seq[0]["port"].as_u64(), Some(1080));
        assert_eq!(proxies_seq[0]["udp"].as_bool(), Some(true));
        assert_eq!(proxies_seq[0]["username"].as_str(), Some("alice"));
        assert_eq!(proxies_seq[0]["password"].as_str(), Some("s3cr3t"));

        assert_eq!(proxies_seq[1]["name"].as_str(), Some(http_name.as_str()));
        assert_eq!(proxies_seq[1]["type"].as_str(), Some("http"));
        assert_eq!(proxies_seq[1]["server"].as_str(), Some("10.0.0.2"));
        assert!(proxies_seq[1].get("udp").is_none());

        let expected_lname = mihomo_target_listener_name(&socks_name);
        let listeners_seq = parsed["listeners"].as_sequence().unwrap();
        assert_eq!(listeners_seq[1]["name"].as_str(), Some(expected_lname.as_str()));
        assert_eq!(listeners_seq[1]["proxy"].as_str(), Some(socks_name.as_str()));
        assert!(listeners_seq[0].get("proxy").is_none());

        let rules_seq = parsed["rules"].as_sequence().unwrap();
        assert_eq!(
            rules_seq[0].as_str(),
            Some(format!("IN-NAME,{expected_lname},{socks_name}").as_str())
        );

        // Orphan password without username must not be emitted
        let orphan_pass_proxy = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "NoUser".into(),
            protocol: ProxyProtocol::Socks5,
            host: "10.0.0.9".into(),
            port: 1080,
            username: Some("   ".into()),
            password: Some("orphan-secret".into()),
            udp_enabled: true,
            probe_target: None,
        };
        let mapped_orphan = build_custom_proxy_mapping(&orphan_pass_proxy);
        assert!(!mapped_orphan.contains_key(Value::String("username".into())));
        assert!(!mapped_orphan.contains_key(Value::String("password".into())));

        // 2. Untrusted subscription YAML cannot spoof antlane-custom-* names and preserves real nodes
        let sub_yaml = format!(
            "proxies:\n  - name: \"HK-01\"\n    type: ss\n    server: 1.2.3.4\n    port: 443\n  - name: \"{socks_name}\"\n    type: direct\n  - name: \"ANTLANE-CUSTOM-FAKE\"\n    type: direct\nrules:\n  - MATCH,DIRECT\n"
        );
        assert_eq!(extract_yaml_bindable_nodes(&sub_yaml), vec!["HK-01".to_string()]);

        let built_sub = build_runtime_yaml_with_custom_proxies(
            Some(&sub_yaml),
            &MihomoConfig::default(),
            true,
            24000,
            "pass",
            24001,
            "sec",
            None,
            &bindings,
            &custom_proxies,
        )
        .unwrap();
        let parsed_sub: Value = serde_yaml::from_str(&built_sub.yaml).unwrap();
        let sub_proxies = parsed_sub["proxies"].as_sequence().unwrap();
        assert_eq!(sub_proxies.len(), 3);
        assert_eq!(sub_proxies[0]["name"].as_str(), Some("HK-01"));
        assert_eq!(sub_proxies[1]["type"].as_str(), Some("socks5"));
        assert_eq!(sub_proxies[2]["name"].as_str(), Some(http_name.as_str()));
    }

    #[tokio::test]
    async fn bidirectional_loopback_port_conflict_checks() {
        let dir = std::env::temp_dir().join(format!("antlane-mihomo-port-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let loopback_proxy = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "LocalProxy".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 17897,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
        };
        let extra_proxy = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "RemoteProxy".into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.2".into(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
        };

        // Case 1: Existing loopback custom proxy blocks enabling mixed_port on the same port
        manager
            .set_custom_proxies(vec![loopback_proxy.clone(), extra_proxy.clone()], true)
            .await
            .unwrap();

        let mut conflict_mixed = manager.config();
        conflict_mixed.enabled = false;
        conflict_mixed.mixed_port_enabled = true;
        conflict_mixed.mixed_port = 17897;
        let err = manager
            .save_config(conflict_mixed, true, false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("端口冲突"));

        // Removing custom proxy frees port 17897 so mixed_port can be enabled there
        manager.set_custom_proxies(vec![], true).await.unwrap();
        let mut enabled_mixed = manager.config();
        enabled_mixed.enabled = false;
        enabled_mixed.mixed_port_enabled = true;
        enabled_mixed.mixed_port = 17897;
        manager
            .save_config(enabled_mixed, true, false)
            .await
            .unwrap();

        // Case 2: Active mixed_port blocks adding a new loopback proxy on 17897,
        // while pre-existing ones (simulated) would still allow unrelated deletions.
        let err2 = manager
            .set_custom_proxies(vec![loopback_proxy.clone(), extra_proxy], true)
            .await
            .unwrap_err();
        assert!(err2.to_string().contains("17897"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_rules_response_handles_more_than_20k_rules_and_rejects_errors() {
        assert!(parse_rules_response(500, b"internal error").is_err());

        let rules_json: Vec<serde_json::Value> = (0..25_000)
            .map(|i| {
                serde_json::json!({
                    "type": "DOMAIN-SUFFIX",
                    "payload": format!("site-{i}.example.com"),
                    "proxy": "Proxy"
                })
            })
            .collect();
        let body = serde_json::to_vec(&serde_json::json!({ "rules": rules_json })).unwrap();
        let parsed = parse_rules_response(200, &body).unwrap();
        assert_eq!(parsed.len(), 25_000);
        assert_eq!(parsed[24_999].rule_type, "DOMAIN-SUFFIX");
        assert_eq!(parsed[24_999].payload, "site-24999.example.com");
        assert_eq!(parsed[24_999].proxy, "Proxy");
    }

    #[tokio::test]
    async fn custom_rules_enforce_referential_integrity_with_custom_proxies() {
        let dir = std::env::temp_dir().join(format!("antlane-mihomo-ref-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let custom_id = Uuid::new_v4();
        let target_name = custom_proxy_mihomo_name(custom_id);
        let custom_proxy = ProxyServerConfig {
            id: custom_id,
            name: "DedicatedVPS".into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.3".into(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
        };

        // Reject saving a custom rule referencing a nonexistent antlane-custom-* server
        let mut missing_ref_cfg = manager.config();
        missing_ref_cfg.enabled = false;
        missing_ref_cfg.custom_rules = vec![format!("DOMAIN-SUFFIX,openai.com,{target_name}")];
        let err = manager
            .save_config(missing_ref_cfg, true, false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("不存在"));

        // Register custom proxy, then save custom rule targeting it
        manager
            .set_custom_proxies(vec![custom_proxy.clone()], true)
            .await
            .unwrap();
        let mut linked_cfg = manager.config();
        linked_cfg.enabled = false;
        linked_cfg.custom_rules = vec![format!("IP-CIDR,1.1.1.0/24,{target_name},no-resolve")];
        manager.save_config(linked_cfg, true, false).await.unwrap();

        // Removing the referenced custom proxy must fail while the custom rule references it
        let err2 = manager.set_custom_proxies(vec![], true).await.unwrap_err();
        assert!(err2.to_string().contains("正在引用"));

        // Clear the custom rule first -> custom proxy removal succeeds
        let mut cleared_cfg = manager.config();
        cleared_cfg.enabled = false;
        cleared_cfg.custom_rules.clear();
        manager
            .save_config(cleared_cfg, true, false)
            .await
            .unwrap();
        manager.set_custom_proxies(vec![], true).await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn export_backup_snapshot_aborts_on_missing_yaml_or_registry_error() {
        let dir = std::env::temp_dir().join(format!("antlane-mihomo-export-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let missing_id = Uuid::new_v4();
        {
            let mut reg = manager.profiles.write().unwrap();
            reg.profiles.push(MihomoProfile {
                id: missing_id,
                name: "MissingYamlSub".to_string(),
                source_type: ProfileSourceType::Local,
                url: None,
                user_agent: None,
                update_interval_minutes: 0,
                use_proxy_for_update: false,
                updated_at_ms: 1_700_000_000_000,
                subscription_info: None,
                home_page: None,
                last_error: None,
            });
            reg.active_profile_id = Some(missing_id);
        }

        // Plaintext export skips profiles and still succeeds
        let (_, omitted) = manager.export_backup_snapshot(false).await.unwrap();
        assert!(omitted.is_none());

        // Full export fails when a registered profile's YAML file is missing
        let err_missing = manager.export_backup_snapshot(true).await.unwrap_err();
        assert!(err_missing.to_string().contains("MissingYamlSub"));

        // Write the missing YAML -> full export succeeds
        write_profile_yaml(&manager.home_dir, missing_id, "proxies: []\n").unwrap();
        let (_, snap_opt) = manager.export_backup_snapshot(true).await.unwrap();
        let (reg_snap, yamls_snap) = snap_opt.unwrap();
        assert_eq!(reg_snap.profiles.len(), 1);
        assert!(yamls_snap.contains_key(&missing_id));

        // Corrupt registry error blocks full export
        *manager.registry_error.write().unwrap() = Some("profiles.json parse failed".to_string());
        let err_reg = manager.export_backup_snapshot(true).await.unwrap_err();
        assert!(err_reg.to_string().contains("订阅索引损坏"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn align_dns_strategy_marks_pending_on_controller_error_and_clears_when_off() {
        let dir = std::env::temp_dir().join(format!("antlane-mihomo-align-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let mut cfg = manager.config();
        cfg.dns.scope = DnsProxyScope::SystemTransparent;
        let unused_port = allocate_loopback_tcp_udp_port(&HashSet::new()).unwrap();
        let bin = dir.join("mihomo.exe");

        let changed = manager
            .align_dns_strategy_from_controller_locked(
                &bin,
                &cfg,
                true,
                RuntimeEndpointParams {
                    internal_socks_port: 19080,
                    internal_socks_pass: "pass",
                    controller_port: unused_port,
                    controller_secret: "secret",
                    internal_dns_port: Some(19053),
                },
                &HashMap::new(),
                &Some(DnsOutboundStrategy::DirectOnly),
                Duration::from_millis(200),
            )
            .await;
        assert!(!changed);
        assert!(manager.dns_alignment_pending.load(Ordering::Acquire));

        cfg.dns.scope = DnsProxyScope::Off;
        let changed_off = manager
            .align_dns_strategy_from_controller_locked(
                &bin,
                &cfg,
                true,
                RuntimeEndpointParams {
                    internal_socks_port: 19080,
                    internal_socks_pass: "pass",
                    controller_port: unused_port,
                    controller_secret: "secret",
                    internal_dns_port: None,
                },
                &HashMap::new(),
                &None,
                Duration::from_millis(200),
            )
            .await;
        assert!(!changed_off);
        assert!(!manager.dns_alignment_pending.load(Ordering::Acquire));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn align_dns_strategy_marks_pending_on_controller_timeout_without_groups() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-mihomo-align-timeout-nogrp-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let mut cfg = manager.config();
        cfg.mode = MihomoMode::Rule;
        cfg.dns.scope = DnsProxyScope::SystemTransparent;
        let bin = dir.join("mihomo.exe");

        let mock = MockControllerServerGuard::spawn(move |_sock| {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
            });
        });

        let changed = manager
            .align_dns_strategy_from_controller_locked(
                &bin,
                &cfg,
                true,
                RuntimeEndpointParams {
                    internal_socks_port: 19080,
                    internal_socks_pass: "pass",
                    controller_port: mock.port,
                    controller_secret: "secret",
                    internal_dns_port: Some(19053),
                },
                &HashMap::new(),
                &Some(DnsOutboundStrategy::DirectOnly),
                Duration::from_millis(150),
            )
            .await;
        assert!(!changed);
        assert!(manager.dns_alignment_pending.load(Ordering::Acquire));
        assert!(!manager.prefer_per_group_dns_query.load(Ordering::Acquire));

        drop(mock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dns_strategy_follows_auto_selector_group_live_selection() {
        let mut cfg = MihomoConfig::default();
        cfg.mode = MihomoMode::Rule;
        cfg.dns.scope = DnsProxyScope::SystemTransparent;

        // 1) MATCH -> url-test ("Auto") where first item is DIRECT, live now is "HK-01"
        let auto_profile = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Auto
    type: url-test
    proxies:
      - DIRECT
      - HK-01
    url: http://www.gstatic.com/generate_204
    interval: 300
rules:
  - MATCH,Auto
"#;
        let built_auto = build_runtime_yaml_with_selections(
            Some(auto_profile),
            &cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::from_selected(HashMap::from([(
                "Auto".to_string(),
                "HK-01".to_string(),
            )])),
            false,
        )
        .unwrap();
        assert!(built_auto.has_auto_selector_groups);
        assert_eq!(
            built_auto.dns_strategy,
            Some(DnsOutboundStrategy::PinnedProxy("Auto".to_string()))
        );

        // 2) MATCH -> select ("Proxy") -> url-test ("Auto") -> "HK-01"
        let nested_auto_profile = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
      - Auto
  - name: Auto
    type: url-test
    proxies:
      - DIRECT
      - HK-01
    url: http://www.gstatic.com/generate_204
    interval: 300
rules:
  - MATCH,Proxy
"#;
        let built_nested = build_runtime_yaml_with_selections(
            Some(nested_auto_profile),
            &cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::from_selected(HashMap::from([
                ("Proxy".to_string(), "Auto".to_string()),
                ("Auto".to_string(), "HK-01".to_string()),
            ])),
            false,
        )
        .unwrap();
        assert!(built_nested.has_auto_selector_groups);
        assert_eq!(
            built_nested.dns_strategy,
            Some(DnsOutboundStrategy::PinnedProxy("Proxy".to_string()))
        );

        // 3) fallback group failing over from proxy to DIRECT -> DirectOnly
        let fallback_profile = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Fallback
    type: fallback
    proxies:
      - HK-01
      - DIRECT
    url: http://www.gstatic.com/generate_204
    interval: 300
rules:
  - MATCH,Fallback
"#;
        let built_fallback = build_runtime_yaml_with_selections(
            Some(fallback_profile),
            &cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::from_selected(HashMap::from([(
                "Fallback".to_string(),
                "DIRECT".to_string(),
            )])),
            false,
        )
        .unwrap();
        assert!(built_fallback.has_auto_selector_groups);
        assert_eq!(
            built_fallback.dns_strategy,
            Some(DnsOutboundStrategy::DirectOnly)
        );

        // 4) select-only profile does not mark has_auto_selector_groups
        let select_only_profile = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - HK-01
      - DIRECT
rules:
  - MATCH,Proxy
"#;
        let built_select = build_runtime_yaml_with_selections(
            Some(select_only_profile),
            &cfg,
            true,
            19080,
            "pass",
            19090,
            "secret",
            Some(19053),
            &[],
            &[],
            &LiveProxySelections::default(),
            false,
        )
        .unwrap();
        assert!(!built_select.has_auto_selector_groups);
    }

    #[tokio::test]
    async fn compute_dns_strategy_preserves_active_profile_read_error_instead_of_direct_fallback() {
        let dir = std::env::temp_dir().join(format!("antlane-mihomo-prof-err-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let mut cfg = manager.config();
        cfg.mode = MihomoMode::Rule;
        cfg.dns.scope = DnsProxyScope::SystemTransparent;

        // No active profile -> Ok(Some(DirectOnly))
        assert_eq!(
            manager
                .compute_dns_strategy_for(&cfg, &LiveProxySelections::default())
                .unwrap(),
            Some(DnsOutboundStrategy::DirectOnly)
        );

        // Active profile recorded in both registry and config, but YAML file missing on disk -> Err
        let missing_id = Uuid::new_v4();
        {
            let mut profs = manager.profiles.write().unwrap();
            profs.active_profile_id = Some(missing_id);
        }
        cfg.active_profile_id = Some(missing_id);
        *manager.config.write().unwrap() = cfg.clone();

        let err = manager
            .compute_dns_strategy_for(&cfg, &LiveProxySelections::default())
            .unwrap_err();
        assert!(err.to_string().contains("无法读取已激活的订阅配置文件"));

        let unused_port = allocate_loopback_tcp_udp_port(&HashSet::new()).unwrap();
        let bin = dir.join("mihomo.exe");
        let changed = manager
            .align_dns_strategy_from_controller_locked(
                &bin,
                &cfg,
                true,
                RuntimeEndpointParams {
                    internal_socks_port: 19080,
                    internal_socks_pass: "pass",
                    controller_port: unused_port,
                    controller_secret: "secret",
                    internal_dns_port: Some(19053),
                },
                &HashMap::new(),
                &Some(DnsOutboundStrategy::DirectOnly),
                Duration::from_millis(200),
            )
            .await;
        assert!(!changed);
        assert!(manager.dns_alignment_pending.load(Ordering::Acquire));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn select_proxy_sets_dns_alignment_pending_when_controller_response_is_lost() {
        use tokio::io::AsyncReadExt;

        let dir = std::env::temp_dir().join(format!("antlane-mihomo-lost-resp-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let saw_put = Arc::new(AtomicBool::new(false));
        let saw_put_srv = Arc::clone(&saw_put);
        let mock = MockControllerServerGuard::spawn(move |mut sock| {
            let saw_put_conn = Arc::clone(&saw_put_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if String::from_utf8_lossy(&buf[..n]).starts_with("PUT /proxies/Proxy ") {
                    saw_put_conn.store(true, Ordering::SeqCst);
                }
                drop(sock);
            });
        });

        {
            let mut cfg = manager.config.write().unwrap();
            cfg.enabled = true;
            cfg.mode = MihomoMode::Rule;
            cfg.dns.scope = DnsProxyScope::SystemTransparent;
        }
        *manager.published_controller.write().unwrap() = Some((mock.port, "secret".to_string()));
        manager
            .group_selections
            .write()
            .unwrap()
            .selected
            .insert("Proxy".to_string(), "DIRECT".to_string());
        assert!(!manager.dns_alignment_pending.load(Ordering::Acquire));

        let res = manager.select_proxy("Proxy", "HK-01", true).await;
        assert!(res.is_err());
        assert!(saw_put.load(Ordering::SeqCst));
        assert!(manager.dns_alignment_pending.load(Ordering::Acquire));

        drop(mock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn oversized_proxies_response_falls_back_to_per_group_dns_queries() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir =
            std::env::temp_dir().join(format!("antlane-mihomo-per-group-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let mut cfg = manager.config();
        cfg.mode = MihomoMode::Rule;
        cfg.dns.scope = DnsProxyScope::SystemTransparent;
        let profile_yaml = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
      - Auto
  - name: Auto
    type: url-test
    proxies:
      - DIRECT
      - HK-01
    url: http://www.gstatic.com/generate_204
    interval: 300
rules:
  - MATCH,Proxy
"#;
        let Value::Mapping(root) = serde_yaml::from_str::<Value>(profile_yaml).unwrap() else {
            panic!("expected mapping");
        };

        let full_hits = Arc::new(AtomicUsize::new(0));
        let full_hits_srv = Arc::clone(&full_hits);
        let group_hits = Arc::new(AtomicUsize::new(0));
        let group_hits_srv = Arc::clone(&group_hits);

        let mock = MockControllerServerGuard::spawn(move |mut sock| {
            let full_hits_conn = Arc::clone(&full_hits_srv);
            let group_hits_conn = Arc::clone(&group_hits_srv);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&chunk[..n]);
                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf);
                let path = req_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");

                if path == "/proxies" {
                    full_hits_conn.fetch_add(1, Ordering::SeqCst);
                    let huge_len = MAX_CONTROLLER_RESP_BYTES + 1024;
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {huge_len}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(header.as_bytes()).await;
                    let filler = vec![b' '; 32768];
                    let mut sent = 0usize;
                    while sent < huge_len {
                        let take = (huge_len - sent).min(filler.len());
                        if sock.write_all(&filler[..take]).await.is_err() {
                            break;
                        }
                        sent += take;
                    }
                    let _ = sock.shutdown().await;
                } else if path == "/proxies/Proxy" {
                    group_hits_conn.fetch_add(1, Ordering::SeqCst);
                    let body =
                        r#"{"name":"Proxy","type":"Selector","now":"Auto","all":["DIRECT","Auto"]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else if path == "/proxies/Auto" {
                    group_hits_conn.fetch_add(1, Ordering::SeqCst);
                    let body =
                        r#"{"name":"Auto","type":"URLTest","now":"HK-01","all":["DIRECT","HK-01"]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
        });

        let live1 = manager
            .fetch_live_proxy_selections_for_dns(
                mock.port,
                "secret",
                &cfg,
                &root,
                &[],
                &[],
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(manager.prefer_per_group_dns_query.load(Ordering::Acquire));
        assert_eq!(full_hits.load(Ordering::SeqCst), 1);
        assert_eq!(group_hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            determine_dns_outbound_strategy(&root, &cfg, &[], &[], &live1),
            DnsOutboundStrategy::PinnedProxy("Proxy".to_string())
        );

        let live2 = manager
            .fetch_live_proxy_selections_for_dns(
                mock.port,
                "secret",
                &cfg,
                &root,
                &[],
                &[],
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(full_hits.load(Ordering::SeqCst), 1);
        assert_eq!(group_hits.load(Ordering::SeqCst), 4);
        assert_eq!(
            determine_dns_outbound_strategy(&root, &cfg, &[], &[], &live2),
            DnsOutboundStrategy::PinnedProxy("Proxy".to_string())
        );

        drop(mock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn select_proxy_rejects_switch_before_controller_call_when_active_profile_unreadable() {
        use std::sync::atomic::AtomicUsize;

        let dir = std::env::temp_dir().join(format!(
            "antlane-mihomo-precheck-unreadable-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let mock = MockControllerServerGuard::spawn(move |_sock| {
            hits_srv.fetch_add(1, Ordering::SeqCst);
        });

        let missing_id = Uuid::new_v4();
        {
            let mut profs = manager.profiles.write().unwrap();
            profs.active_profile_id = Some(missing_id);
        }
        {
            let mut cfg = manager.config.write().unwrap();
            cfg.enabled = true;
            cfg.mode = MihomoMode::Rule;
            cfg.dns.scope = DnsProxyScope::SystemTransparent;
            cfg.active_profile_id = Some(missing_id);
        }
        *manager.published_controller.write().unwrap() = Some((mock.port, "secret".to_string()));
        manager
            .group_selections
            .write()
            .unwrap()
            .selected
            .insert("Proxy".to_string(), "DIRECT".to_string());

        let err = manager
            .select_proxy("Proxy", "HK-01", true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("无法读取已激活的订阅配置文件"));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert_eq!(
            manager
                .group_selections
                .read()
                .unwrap()
                .selected
                .get("Proxy")
                .map(String::as_str),
            Some("DIRECT")
        );

        drop(mock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn timed_out_proxies_response_falls_back_to_per_group_dns_queries() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir =
            std::env::temp_dir().join(format!("antlane-mihomo-timeout-per-grp-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let mut cfg = manager.config();
        cfg.mode = MihomoMode::Rule;
        cfg.dns.scope = DnsProxyScope::SystemTransparent;
        let profile_yaml = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
      - Auto
  - name: Auto
    type: url-test
    proxies:
      - DIRECT
      - HK-01
    url: http://www.gstatic.com/generate_204
    interval: 300
rules:
  - MATCH,Proxy
"#;
        let Value::Mapping(root) = serde_yaml::from_str::<Value>(profile_yaml).unwrap() else {
            panic!("expected mapping");
        };

        let full_hits = Arc::new(AtomicUsize::new(0));
        let full_hits_srv = Arc::clone(&full_hits);
        let group_hits = Arc::new(AtomicUsize::new(0));
        let group_hits_srv = Arc::clone(&group_hits);

        let mock = MockControllerServerGuard::spawn(move |mut sock| {
            let full_hits_conn = Arc::clone(&full_hits_srv);
            let group_hits_conn = Arc::clone(&group_hits_srv);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&chunk[..n]);
                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf);
                let path = req_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");

                if path == "/proxies" {
                    full_hits_conn.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(2)).await;
                } else if path == "/proxies/Proxy" {
                    group_hits_conn.fetch_add(1, Ordering::SeqCst);
                    let body =
                        r#"{"name":"Proxy","type":"Selector","now":"Auto","all":["DIRECT","Auto"]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else if path == "/proxies/Auto" {
                    group_hits_conn.fetch_add(1, Ordering::SeqCst);
                    let body =
                        r#"{"name":"Auto","type":"URLTest","now":"HK-01","all":["DIRECT","HK-01"]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
        });

        let live1 = manager
            .fetch_live_proxy_selections_for_dns(
                mock.port,
                "secret",
                &cfg,
                &root,
                &[],
                &[],
                Duration::from_millis(150),
            )
            .await
            .unwrap();
        assert!(manager.prefer_per_group_dns_query.load(Ordering::Acquire));
        assert_eq!(full_hits.load(Ordering::SeqCst), 1);
        assert_eq!(group_hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            determine_dns_outbound_strategy(&root, &cfg, &[], &[], &live1),
            DnsOutboundStrategy::PinnedProxy("Proxy".to_string())
        );

        let live2 = manager
            .fetch_live_proxy_selections_for_dns(
                mock.port,
                "secret",
                &cfg,
                &root,
                &[],
                &[],
                Duration::from_millis(150),
            )
            .await
            .unwrap();
        assert_eq!(full_hits.load(Ordering::SeqCst), 1);
        assert_eq!(group_hits.load(Ordering::SeqCst), 4);
        assert_eq!(
            determine_dns_outbound_strategy(&root, &cfg, &[], &[], &live2),
            DnsOutboundStrategy::PinnedProxy("Proxy".to_string())
        );

        drop(mock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hot_reload_failure_preserves_auto_group_flag_and_invalidates_cached_dns_strategy() {
        use std::sync::atomic::AtomicBool;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        if !bin.is_file() {
            println!("SKIP: bundled mihomo.exe not present");
            return;
        }

        let dir =
            std::env::temp_dir().join(format!("antlane-mihomo-reload-fail-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));
        let geoip_src = bin.parent().unwrap().join("geoip.metadb");
        if geoip_src.is_file() {
            let _ = std::fs::copy(&geoip_src, manager.home_dir().join("geoip.metadb"));
        }

        let select_only_profile = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
      - HK-01
rules:
  - MATCH,Proxy
"#;
        let profile_id = Uuid::new_v4();
        let profile_path = crate::mihomo_profiles::profile_file_path(manager.home_dir(), profile_id);
        std::fs::create_dir_all(profile_path.parent().unwrap()).unwrap();
        std::fs::write(&profile_path, select_only_profile).unwrap();
        {
            let mut profs = manager.profiles.write().unwrap();
            profs.active_profile_id = Some(profile_id);
        }

        let mut cfg = manager.config();
        cfg.mode = MihomoMode::Rule;
        cfg.dns.scope = DnsProxyScope::SystemTransparent;
        cfg.active_profile_id = Some(profile_id);
        *manager.config.write().unwrap() = cfg.clone();

        // Simulate previously running auto-group config whose cached strategy was DirectOnly
        manager
            .has_auto_selector_groups
            .store(true, Ordering::Release);
        *manager.last_dns_strategy.write().unwrap() = Some(DnsOutboundStrategy::DirectOnly);

        let fail_reload = Arc::new(AtomicBool::new(true));
        let fail_reload_srv = Arc::clone(&fail_reload);
        let mock = MockControllerServerGuard::spawn(move |mut sock| {
            let fail_conn = Arc::clone(&fail_reload_srv);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&chunk[..n]);
                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf);
                let first_line = req_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                if method == "GET" && path == "/proxies" {
                    let body = r#"{"proxies":{"Proxy":{"type":"Selector","now":"HK-01","all":["DIRECT","HK-01"]},"HK-01":{"type":"Shadowsocks"}}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else if method == "PUT" && path.starts_with("/configs") {
                    let resp = if fail_conn.load(Ordering::SeqCst) {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                    } else {
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
        });

        let current1 = manager.last_dns_strategy.read().unwrap().clone();
        let changed1 = manager
            .align_dns_strategy_from_controller_locked(
                &bin,
                &cfg,
                true,
                RuntimeEndpointParams {
                    internal_socks_port: 19080,
                    internal_socks_pass: "pass",
                    controller_port: mock.port,
                    controller_secret: "secret",
                    internal_dns_port: Some(19053),
                },
                &HashMap::new(),
                &current1,
                Duration::from_secs(2),
            )
            .await;
        assert!(!changed1);
        assert!(manager.has_auto_selector_groups.load(Ordering::Acquire));
        assert!(manager.last_dns_strategy.read().unwrap().is_none());
        assert!(manager.dns_alignment_pending.load(Ordering::Acquire));

        fail_reload.store(false, Ordering::SeqCst);
        let current2 = manager.last_dns_strategy.read().unwrap().clone();
        let changed2 = manager
            .align_dns_strategy_from_controller_locked(
                &bin,
                &cfg,
                true,
                RuntimeEndpointParams {
                    internal_socks_port: 19080,
                    internal_socks_pass: "pass",
                    controller_port: mock.port,
                    controller_secret: "secret",
                    internal_dns_port: Some(19053),
                },
                &HashMap::new(),
                &current2,
                Duration::from_secs(2),
            )
            .await;
        assert!(changed2);
        assert!(!manager.has_auto_selector_groups.load(Ordering::Acquire));
        assert_eq!(
            *manager.last_dns_strategy.read().unwrap(),
            Some(DnsOutboundStrategy::PinnedProxy("Proxy".to_string()))
        );
        assert!(!manager.dns_alignment_pending.load(Ordering::Acquire));

        drop(mock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn watchdog_dns_alignment_recovers_missing_dns_port_and_commits_mixed_port_and_clears_error()
    {
        use std::sync::atomic::AtomicBool;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        if !bin.is_file() {
            println!("SKIP: bundled mihomo.exe not present");
            return;
        }

        let dir =
            std::env::temp_dir().join(format!("antlane-mihomo-wd-recover-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));
        let geoip_src = bin.parent().unwrap().join("geoip.metadb");
        if geoip_src.is_file() {
            let _ = std::fs::copy(&geoip_src, manager.home_dir().join("geoip.metadb"));
        }

        let profile_yaml = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
      - HK-01
rules:
  - MATCH,Proxy
"#;
        let profile_id = Uuid::new_v4();
        let profile_path =
            crate::mihomo_profiles::profile_file_path(manager.home_dir(), profile_id);
        std::fs::create_dir_all(profile_path.parent().unwrap()).unwrap();
        std::fs::write(&profile_path, profile_yaml).unwrap();
        {
            let mut profs = manager.profiles.write().unwrap();
            profs.active_profile_id = Some(profile_id);
        }

        let fail_reload = Arc::new(AtomicBool::new(true));
        let fail_reload_srv = Arc::clone(&fail_reload);
        let mock = MockControllerServerGuard::spawn(move |mut sock| {
            let fail_conn = Arc::clone(&fail_reload_srv);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&chunk[..n]);
                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf);
                let first_line = req_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                if method == "GET" && path == "/proxies" {
                    let body = r#"{"proxies":{"Proxy":{"type":"Selector","now":"HK-01","all":["DIRECT","HK-01"]},"HK-01":{"type":"Shadowsocks"}}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else if method == "PUT" && path.starts_with("/configs") {
                    let resp = if fail_conn.load(Ordering::SeqCst) {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                    } else {
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
        });

        let mut cfg = manager.config();
        cfg.mode = MihomoMode::Rule;
        cfg.dns.scope = DnsProxyScope::SystemTransparent;
        cfg.mixed_port_enabled = true;
        cfg.mixed_port = 17899;
        cfg.active_profile_id = Some(profile_id);
        *manager.config.write().unwrap() = cfg.clone();
        *manager.published_dns_port.write().unwrap() = None;
        *manager.published_ports.write().unwrap() = (Some(19080), Some(mock.port), Some(17890));
        *manager.last_error.write().unwrap() = Some("previous hot reload failed".to_string());
        *manager.last_dns_strategy.write().unwrap() = None;
        manager.dns_alignment_pending.store(true, Ordering::Release);

        // Phase 1: hot reload fails with internal_dns_port = None -> stays pending
        let changed1 = manager
            .align_dns_strategy_from_controller_locked(
                &bin,
                &cfg,
                true,
                RuntimeEndpointParams {
                    internal_socks_port: 19080,
                    internal_socks_pass: "pass",
                    controller_port: mock.port,
                    controller_secret: "secret",
                    internal_dns_port: None,
                },
                &HashMap::new(),
                &None,
                Duration::from_secs(2),
            )
            .await;
        assert!(!changed1);
        assert!(manager.published_dns_port.read().unwrap().is_none());
        assert!(manager.dns_alignment_pending.load(Ordering::Acquire));

        // Phase 2: hot reload succeeds -> allocates DNS port, updates published_ports/mixed_port, clears last_error
        fail_reload.store(false, Ordering::SeqCst);
        let changed2 = manager
            .align_dns_strategy_from_controller_locked(
                &bin,
                &cfg,
                true,
                RuntimeEndpointParams {
                    internal_socks_port: 19080,
                    internal_socks_pass: "pass",
                    controller_port: mock.port,
                    controller_secret: "secret",
                    internal_dns_port: None,
                },
                &HashMap::new(),
                &None,
                Duration::from_secs(2),
            )
            .await;
        assert!(changed2);
        assert!(manager.published_dns_port.read().unwrap().is_some());
        assert_eq!(
            *manager.published_ports.read().unwrap(),
            (Some(19080), Some(mock.port), Some(17899))
        );
        assert!(manager.last_error.read().unwrap().is_none());
        assert_eq!(
            *manager.last_dns_strategy.read().unwrap(),
            Some(DnsOutboundStrategy::PinnedProxy("Proxy".to_string()))
        );
        assert!(!manager.dns_alignment_pending.load(Ordering::Acquire));

        drop(mock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn disabling_dns_reload_failure_retries_via_resave_and_watchdog() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        if !bin.is_file() {
            println!("SKIP: bundled mihomo.exe not present");
            return;
        }

        let dir =
            std::env::temp_dir().join(format!("antlane-mihomo-dns-off-retry-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));
        std::fs::create_dir_all(manager.home_dir()).unwrap();
        let staged_bin = manager.staged_custom_binary_path();
        std::fs::copy(&bin, &staged_bin).unwrap();
        let geoip_src = bin.parent().unwrap().join("geoip.metadb");
        if geoip_src.is_file() {
            let _ = std::fs::copy(&geoip_src, manager.home_dir().join("geoip.metadb"));
        }

        let profile_yaml = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
      - HK-01
rules:
  - MATCH,Proxy
"#;
        let profile_id = Uuid::new_v4();
        let profile_path =
            crate::mihomo_profiles::profile_file_path(manager.home_dir(), profile_id);
        std::fs::create_dir_all(profile_path.parent().unwrap()).unwrap();
        std::fs::write(&profile_path, profile_yaml).unwrap();
        {
            let mut profs = manager.profiles.write().unwrap();
            profs.active_profile_id = Some(profile_id);
        }

        let fail_reload = Arc::new(AtomicBool::new(true));
        let fail_reload_srv = Arc::clone(&fail_reload);
        let reload_hits = Arc::new(AtomicUsize::new(0));
        let reload_hits_srv = Arc::clone(&reload_hits);
        let mock = MockControllerServerGuard::spawn(move |mut sock| {
            let fail_conn = Arc::clone(&fail_reload_srv);
            let hits_conn = Arc::clone(&reload_hits_srv);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&chunk[..n]);
                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf);
                let first_line = req_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                if method == "GET" && path == "/proxies" {
                    let body = r#"{"proxies":{"Proxy":{"type":"Selector","now":"HK-01","all":["DIRECT","HK-01"]},"HK-01":{"type":"Shadowsocks"}}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else if method == "PUT" && path.starts_with("/configs") {
                    hits_conn.fetch_add(1, Ordering::SeqCst);
                    let resp = if fail_conn.load(Ordering::SeqCst) {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                    } else {
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
        });

        let mut base_cfg = manager.config();
        base_cfg.enabled = true;
        base_cfg.mode = MihomoMode::Rule;
        base_cfg.dns.scope = DnsProxyScope::SystemTransparent;
        base_cfg.active_profile_id = Some(profile_id);
        base_cfg.custom_binary_path = Some(staged_bin.to_string_lossy().into_owned());
        *manager.config.write().unwrap() = base_cfg.clone();

        let job = create_kill_on_close_job().unwrap();
        let child = Command::new("cmd")
            .args(["/c", "pause"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        assign_child_to_job(&job, &child).unwrap();
        let pid = child.id().unwrap_or(1);
        manager.published_pid.store(pid, Ordering::SeqCst);
        *manager.published_dns_port.write().unwrap() = Some(19053);
        *manager.published_controller.write().unwrap() = Some((mock.port, "secret".to_string()));
        *manager.published_ports.write().unwrap() = (Some(19080), Some(mock.port), None);
        *manager.last_dns_strategy.write().unwrap() =
            Some(DnsOutboundStrategy::PinnedProxy("Proxy".to_string()));
        *manager.runtime.lock().await = Some(MihomoRuntime {
            child,
            _job: job,
            pid,
            binary_path: staged_bin.clone(),
            controller_port: mock.port,
            controller_secret: "secret".to_string(),
            internal_socks_port: 19080,
            internal_socks_pass: "pass".to_string(),
            internal_dns_port: Some(19053),
            mixed_port: None,
            target_ports: HashMap::new(),
            system_updater_port: None,
        });

        let mut off_cfg = base_cfg.clone();
        off_cfg.dns.scope = DnsProxyScope::Off;

        // 1) Turning DNS off fails hot reload -> stays pending and preserves published DNS port
        assert!(manager
            .save_config(off_cfg.clone(), true, false)
            .await
            .is_err());
        assert_eq!(reload_hits.load(Ordering::SeqCst), 1);
        assert_eq!(*manager.published_dns_port.read().unwrap(), Some(19053));
        assert!(manager.dns_alignment_pending.load(Ordering::Acquire));

        // 2) Re-saving the identical config retries hot reload rather than returning Ok(()) early
        assert!(manager.save_config(off_cfg, true, false).await.is_err());
        assert_eq!(reload_hits.load(Ordering::SeqCst), 2);
        assert_eq!(*manager.published_dns_port.read().unwrap(), Some(19053));
        assert!(manager.dns_alignment_pending.load(Ordering::Acquire));

        // 3) Watchdog retries full reload and retires stale DNS listener once controller succeeds
        fail_reload.store(false, Ordering::SeqCst);
        assert!(manager.reconcile_watchdog(true).await);
        assert_eq!(reload_hits.load(Ordering::SeqCst), 3);
        assert_eq!(*manager.published_dns_port.read().unwrap(), None);
        assert!(manager
            .runtime
            .lock()
            .await
            .as_ref()
            .unwrap()
            .internal_dns_port
            .is_none());
        assert!(manager.last_error.read().unwrap().is_none());
        assert!(!manager.dns_alignment_pending.load(Ordering::Acquire));

        manager.stop().await;
        drop(mock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn interceptor_dns_flag_toggle_bypasses_reload_even_when_alignment_pending() {
        use std::sync::atomic::AtomicUsize;

        let dir =
            std::env::temp_dir().join(format!("antlane-mihomo-flag-escape-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let controller_hits = Arc::new(AtomicUsize::new(0));
        let controller_hits_srv = Arc::clone(&controller_hits);
        let mock = MockControllerServerGuard::spawn(move |_sock| {
            controller_hits_srv.fetch_add(1, Ordering::SeqCst);
        });

        let mut base_cfg = manager.config();
        base_cfg.enabled = true;
        base_cfg.dns.scope = DnsProxyScope::SystemTransparent;
        base_cfg.dns.fail_closed = true;
        base_cfg.dns.block_dot_853 = true;
        *manager.config.write().unwrap() = base_cfg.clone();

        let job = create_kill_on_close_job().unwrap();
        let child = Command::new("cmd")
            .args(["/c", "pause"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        assign_child_to_job(&job, &child).unwrap();
        let pid = child.id().unwrap_or(1);
        manager.published_pid.store(pid, Ordering::SeqCst);
        *manager.published_dns_port.write().unwrap() = Some(19053);
        *manager.published_controller.write().unwrap() = Some((mock.port, "secret".to_string()));
        manager.dns_alignment_pending.store(true, Ordering::Release);
        *manager.runtime.lock().await = Some(MihomoRuntime {
            child,
            _job: job,
            pid,
            binary_path: PathBuf::from("nonexistent-mihomo.exe"),
            controller_port: mock.port,
            controller_secret: "secret".to_string(),
            internal_socks_port: 19080,
            internal_socks_pass: "pass".to_string(),
            internal_dns_port: Some(19053),
            mixed_port: None,
            target_ports: HashMap::new(),
            system_updater_port: None,
        });

        let mut rescue_cfg = base_cfg;
        rescue_cfg.dns.fail_closed = false;
        manager
            .save_config(rescue_cfg, true, false)
            .await
            .expect("toggling interceptor DNS flags should stay fast even when alignment pending");
        assert!(!manager.config().dns.fail_closed);
        assert_eq!(controller_hits.load(Ordering::SeqCst), 0);
        assert!(manager.dns_alignment_pending.load(Ordering::Acquire));

        manager.stop().await;
        drop(mock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn disabling_dns_yaml_build_failure_still_retries_on_identical_resave() {
        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        if !bin.is_file() {
            println!("SKIP: bundled mihomo.exe not present");
            return;
        }

        let dir =
            std::env::temp_dir().join(format!("antlane-mihomo-off-yaml-fail-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));
        std::fs::create_dir_all(manager.home_dir()).unwrap();
        let staged_bin = manager.staged_custom_binary_path();
        std::fs::copy(&bin, &staged_bin).unwrap();

        // Point active_profile_id at a missing YAML file so generate_and_validate_runtime_yaml fails
        let missing_id = Uuid::new_v4();
        {
            let mut profs = manager.profiles.write().unwrap();
            profs.active_profile_id = Some(missing_id);
        }

        let mut base_cfg = manager.config();
        base_cfg.enabled = true;
        base_cfg.mode = MihomoMode::Rule;
        base_cfg.dns.scope = DnsProxyScope::SystemTransparent;
        base_cfg.active_profile_id = Some(missing_id);
        base_cfg.custom_binary_path = Some(staged_bin.to_string_lossy().into_owned());
        *manager.config.write().unwrap() = base_cfg.clone();

        let job = create_kill_on_close_job().unwrap();
        let child = Command::new("cmd")
            .args(["/c", "pause"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        assign_child_to_job(&job, &child).unwrap();
        let pid = child.id().unwrap_or(1);
        manager.published_pid.store(pid, Ordering::SeqCst);
        *manager.published_dns_port.write().unwrap() = Some(19053);
        *manager.runtime.lock().await = Some(MihomoRuntime {
            child,
            _job: job,
            pid,
            binary_path: staged_bin,
            controller_port: 19090,
            controller_secret: "secret".to_string(),
            internal_socks_port: 19080,
            internal_socks_pass: "pass".to_string(),
            internal_dns_port: Some(19053),
            mixed_port: None,
            target_ports: HashMap::new(),
            system_updater_port: None,
        });

        let mut off_cfg = base_cfg;
        off_cfg.dns.scope = DnsProxyScope::Off;

        // First save fails during YAML generation and sets dns_alignment_pending
        assert!(manager
            .save_config(off_cfg.clone(), true, false)
            .await
            .is_err());
        assert!(manager.dns_alignment_pending.load(Ordering::Acquire));
        assert_eq!(*manager.published_dns_port.read().unwrap(), Some(19053));

        // Even if pending were cleared, dns_port_mismatch ensures re-saving does not return Ok(())
        manager.dns_alignment_pending.store(false, Ordering::Release);
        assert!(manager.save_config(off_cfg, true, false).await.is_err());
        assert!(manager.dns_alignment_pending.load(Ordering::Acquire));

        manager.stop().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn watchdog_reloads_when_applied_dns_mode_drifts_despite_same_port_and_strategy() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        if !bin.is_file() {
            println!("SKIP: bundled mihomo.exe not present");
            return;
        }

        let dir =
            std::env::temp_dir().join(format!("antlane-mihomo-dns-drift-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));
        let geoip_src = bin.parent().unwrap().join("geoip.metadb");
        if geoip_src.is_file() {
            let _ = std::fs::copy(&geoip_src, manager.home_dir().join("geoip.metadb"));
        }

        let profile_yaml = r#"
proxies:
  - name: HK-01
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
      - HK-01
rules:
  - MATCH,Proxy
"#;
        let profile_id = Uuid::new_v4();
        let profile_path =
            crate::mihomo_profiles::profile_file_path(manager.home_dir(), profile_id);
        std::fs::create_dir_all(profile_path.parent().unwrap()).unwrap();
        std::fs::write(&profile_path, profile_yaml).unwrap();
        {
            let mut profs = manager.profiles.write().unwrap();
            profs.active_profile_id = Some(profile_id);
        }

        let reload_hits = Arc::new(AtomicUsize::new(0));
        let reload_hits_srv = Arc::clone(&reload_hits);
        let mock = MockControllerServerGuard::spawn(move |mut sock| {
            let hits_conn = Arc::clone(&reload_hits_srv);
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&chunk[..n]);
                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf);
                let first_line = req_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                if method == "GET" && path == "/proxies" {
                    let body = r#"{"proxies":{"Proxy":{"type":"Selector","now":"HK-01","all":["DIRECT","HK-01"]},"HK-01":{"type":"Shadowsocks"}}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else if method == "PUT" && path.starts_with("/configs") {
                    hits_conn.fetch_add(1, Ordering::SeqCst);
                    let resp =
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
        });

        let mut fake_ip_dns = MihomoDnsConfig::default();
        fake_ip_dns.scope = DnsProxyScope::SystemTransparent;
        fake_ip_dns.enhanced_mode = antlane_common::DnsEnhancedMode::FakeIp;

        let mut redir_host_dns = fake_ip_dns.clone();
        redir_host_dns.enhanced_mode = antlane_common::DnsEnhancedMode::RedirHost;

        let mut cfg = manager.config();
        cfg.mode = MihomoMode::Rule;
        cfg.dns = redir_host_dns.clone();
        cfg.active_profile_id = Some(profile_id);
        *manager.config.write().unwrap() = cfg.clone();

        // Controller still runs Fake-IP on port 19053 with unchanged PinnedProxy("Proxy") strategy
        *manager.applied_dns_config.write().unwrap() = Some((fake_ip_dns, true));
        let strategy = Some(DnsOutboundStrategy::PinnedProxy("Proxy".to_string()));
        *manager.last_dns_strategy.write().unwrap() = strategy.clone();
        manager.dns_alignment_pending.store(true, Ordering::Release);

        let changed = manager
            .align_dns_strategy_from_controller_locked(
                &bin,
                &cfg,
                true,
                RuntimeEndpointParams {
                    internal_socks_port: 19080,
                    internal_socks_pass: "pass",
                    controller_port: mock.port,
                    controller_secret: "secret",
                    internal_dns_port: Some(19053),
                },
                &HashMap::new(),
                &strategy,
                Duration::from_secs(2),
            )
            .await;

        assert!(changed);
        assert_eq!(reload_hits.load(Ordering::SeqCst), 1);
        assert_eq!(manager.applied_dns_config(), Some(redir_host_dns.clone()));
        assert_eq!(manager.applied_dns_state(), Some((redir_host_dns.clone(), true)));
        assert!(!manager.dns_alignment_pending.load(Ordering::Acquire));

        // Now block_ipv6_on_proxy flips true -> false while DNS port, strategy, and MihomoDnsConfig are identical:
        // watchdog must still reload rather than clearing pending.
        manager.dns_alignment_pending.store(true, Ordering::Release);
        let changed_ipv6 = manager
            .align_dns_strategy_from_controller_locked(
                &bin,
                &cfg,
                false,
                RuntimeEndpointParams {
                    internal_socks_port: 19080,
                    internal_socks_pass: "pass",
                    controller_port: mock.port,
                    controller_secret: "secret",
                    internal_dns_port: Some(19053),
                },
                &HashMap::new(),
                &strategy,
                Duration::from_secs(2),
            )
            .await;

        assert!(changed_ipv6);
        assert_eq!(reload_hits.load(Ordering::SeqCst), 2);
        assert_eq!(manager.applied_dns_state(), Some((redir_host_dns, false)));
        assert!(!manager.dns_alignment_pending.load(Ordering::Acquire));

        drop(mock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn determine_dns_outbound_strategy_checks_global_live_selection_and_providers() {
        let nested_profile = r#"
proxies:
  - name: "HK-01"
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - HK-01
      - DIRECT
"#;
        let root_nested: Mapping = serde_yaml::from_str(nested_profile).unwrap();
        let mut cfg = MihomoConfig::default();
        cfg.mode = MihomoMode::Global;
        cfg.dns.scope = DnsProxyScope::SystemTransparent;

        // Cold start without live GLOBAL selection keeps RespectRules
        assert_eq!(
            determine_dns_outbound_strategy(
                &root_nested,
                &cfg,
                &[],
                &[],
                &LiveProxySelections::default()
            ),
            DnsOutboundStrategy::RespectRules
        );

        // GLOBAL -> DIRECT falls back to DirectOnly
        let live_direct = LiveProxySelections::from_selected(HashMap::from([(
            "GLOBAL".to_string(),
            "DIRECT".to_string(),
        )]));
        assert_eq!(
            determine_dns_outbound_strategy(&root_nested, &cfg, &[], &[], &live_direct),
            DnsOutboundStrategy::DirectOnly
        );

        // GLOBAL -> HK-01 uses RespectRules
        let live_proxy = LiveProxySelections::from_selected(HashMap::from([(
            "GLOBAL".to_string(),
            "HK-01".to_string(),
        )]));
        assert_eq!(
            determine_dns_outbound_strategy(&root_nested, &cfg, &[], &[], &live_proxy),
            DnsOutboundStrategy::RespectRules
        );

        // GLOBAL -> Proxy (select) -> DIRECT resolves transitively to DirectOnly
        let live_nested_direct = LiveProxySelections::from_selected(HashMap::from([
            ("GLOBAL".to_string(), "Proxy".to_string()),
            ("Proxy".to_string(), "DIRECT".to_string()),
        ]));
        assert_eq!(
            determine_dns_outbound_strategy(&root_nested, &cfg, &[], &[], &live_nested_direct),
            DnsOutboundStrategy::DirectOnly
        );

        // GLOBAL -> Proxy -> HK-01 resolves transitively to RespectRules
        let live_nested_proxy = LiveProxySelections::from_selected(HashMap::from([
            ("GLOBAL".to_string(), "Proxy".to_string()),
            ("Proxy".to_string(), "HK-01".to_string()),
        ]));
        assert_eq!(
            determine_dns_outbound_strategy(&root_nested, &cfg, &[], &[], &live_nested_proxy),
            DnsOutboundStrategy::RespectRules
        );

        // Profile with only proxy-providers still recognizes provider nodes in Global mode
        let providers_only = r#"
proxy-providers:
  sub:
    type: http
    url: https://example.com/sub.yaml
    path: ./sub.yaml
"#;
        let root_providers: Mapping = serde_yaml::from_str(providers_only).unwrap();
        assert_eq!(
            determine_dns_outbound_strategy(
                &root_providers,
                &cfg,
                &[],
                &[],
                &LiveProxySelections::default()
            ),
            DnsOutboundStrategy::RespectRules
        );
        let live_provider_node = LiveProxySelections::from_selected(HashMap::from([(
            "GLOBAL".to_string(),
            "Provider-US-01".to_string(),
        )]));
        assert_eq!(
            determine_dns_outbound_strategy(&root_providers, &cfg, &[], &[], &live_provider_node),
            DnsOutboundStrategy::RespectRules
        );
        assert_eq!(
            determine_dns_outbound_strategy(&root_providers, &cfg, &[], &[], &live_direct),
            DnsOutboundStrategy::DirectOnly
        );
    }

    #[tokio::test]
    async fn fetch_live_proxy_selections_for_dns_falls_back_to_global_group_on_timeout() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-mihomo-global-per-group-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let profile_yaml = r#"
proxies:
  - name: "HK-01"
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - HK-01
      - DIRECT
"#;
        let root: Mapping = serde_yaml::from_str(profile_yaml).unwrap();
        let mut cfg = manager.config();
        cfg.mode = MihomoMode::Global;
        cfg.dns.scope = DnsProxyScope::SystemTransparent;

        let global_points_to_direct = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&global_points_to_direct);

        let mock = MockControllerServerGuard::spawn(move |mut sock| {
            let flag = Arc::clone(&flag);
            tokio::spawn(async move {
                let mut req_buf = [0u8; 4096];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("GET /proxies ") {
                    // Simulate slow /proxies dump so fallback to /proxies/GLOBAL triggers
                    tokio::time::sleep(Duration::from_millis(600)).await;
                } else if first_line.starts_with("GET /proxies/GLOBAL ") {
                    let body = serde_json::json!({
                        "name": "GLOBAL",
                        "type": "Selector",
                        "now": "Proxy",
                        "all": ["DIRECT", "Proxy", "HK-01"]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else if first_line.starts_with("GET /proxies/Proxy ") {
                    let now = if flag.load(Ordering::SeqCst) {
                        "DIRECT"
                    } else {
                        "HK-01"
                    };
                    let body = serde_json::json!({
                        "name": "Proxy",
                        "type": "Selector",
                        "now": now,
                        "all": ["HK-01", "DIRECT"]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
        });

        let live1 = manager
            .fetch_live_proxy_selections_for_dns(
                mock.port,
                "secret",
                &cfg,
                &root,
                &[],
                &[],
                Duration::from_millis(120),
            )
            .await
            .expect("Global mode per-group fallback should resolve GLOBAL -> Proxy -> DIRECT");
        assert_eq!(
            determine_dns_outbound_strategy(&root, &cfg, &[], &[], &live1),
            DnsOutboundStrategy::DirectOnly
        );

        global_points_to_direct.store(false, Ordering::SeqCst);
        let live2 = manager
            .fetch_live_proxy_selections_for_dns(
                mock.port,
                "secret",
                &cfg,
                &root,
                &[],
                &[],
                Duration::from_millis(120),
            )
            .await
            .expect("Global mode per-group fallback should resolve GLOBAL -> Proxy -> HK-01");
        assert_eq!(
            determine_dns_outbound_strategy(&root, &cfg, &[], &[], &live2),
            DnsOutboundStrategy::RespectRules
        );

        drop(mock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fetch_live_proxy_selections_for_dns_propagates_timeout_when_global_group_returns_404() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-mihomo-global-404-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let profile_yaml = r#"
proxies:
  - name: "HK-01"
    type: socks5
    server: 198.51.100.10
    port: 1080
"#;
        let root: Mapping = serde_yaml::from_str(profile_yaml).unwrap();
        let mut cfg = manager.config();
        cfg.mode = MihomoMode::Global;
        cfg.dns.scope = DnsProxyScope::SystemTransparent;

        let mock = MockControllerServerGuard::spawn(move |mut sock| {
            tokio::spawn(async move {
                let mut req_buf = [0u8; 4096];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("GET /proxies ") {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                } else {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
        });

        let res = manager
            .fetch_live_proxy_selections_for_dns(
                mock.port,
                "secret",
                &cfg,
                &root,
                &[],
                &[],
                Duration::from_millis(120),
            )
            .await;
        assert!(
            res.is_err(),
            "timeout must propagate when /proxies/GLOBAL returns 404"
        );
        assert!(
            !manager.prefer_per_group_dns_query.load(Ordering::Acquire),
            "404 on /proxies/GLOBAL must not latch prefer_per_group_dns_query"
        );

        drop(mock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn system_updater_fallback_proxy_switches_automatically_when_subscription_activates() {
        let p1_id = Uuid::new_v4();
        let p2_id = Uuid::new_v4();
        let custom_proxies = vec![
            ProxyServerConfig {
                id: p1_id,
                name: "P1".into(),
                protocol: ProxyProtocol::Socks5,
                host: "198.51.100.1".into(),
                port: 1080,
                username: None,
                password: None,
                udp_enabled: true,
                probe_target: None,
            },
            ProxyServerConfig {
                id: p2_id,
                name: "P2Fallback".into(),
                protocol: ProxyProtocol::Socks5,
                host: "198.51.100.2".into(),
                port: 1080,
                username: None,
                password: None,
                udp_enabled: true,
                probe_target: None,
            },
        ];
        let updater_cfg = SystemUpdaterProxyConfig {
            enabled: true,
            target_override: None,
            fallback_proxy_id: Some(p2_id),
            bypass_microsoft_update: true,
        };
        let cfg = MihomoConfig::default();

        // Without subscription, auto mode uses fallback_proxy_id (P2).
        let built_custom = build_runtime_yaml_with_selections_and_updater(
            None,
            &cfg,
            true,
            27898,
            "pass",
            27899,
            "secret",
            None,
            &[],
            &custom_proxies,
            &LiveProxySelections::default(),
            false,
            false,
            &updater_cfg,
            None,
        )
        .unwrap();
        assert!(built_custom
            .yaml
            .contains(&format!("IN-NAME,{SYSTEM_UPDATER_LISTENER_NAME},{}", custom_proxy_mihomo_name(p2_id))));

        // Once a subscription profile is active, the same auto-mode config switches to ProfileRules.
        let sample_profile = "proxies:\n  - name: \"HK-01\"\n    type: socks5\n    server: 198.51.100.10\n    port: 1080\nrules:\n  - MATCH,HK-01\n";
        let built_sub = build_runtime_yaml_with_selections_and_updater(
            Some(sample_profile),
            &cfg,
            true,
            27898,
            "pass",
            27899,
            "secret",
            None,
            &[],
            &custom_proxies,
            &LiveProxySelections::default(),
            false,
            false,
            &updater_cfg,
            None,
        )
        .unwrap();
        assert!(!built_sub
            .yaml
            .contains(&format!("IN-NAME,{SYSTEM_UPDATER_LISTENER_NAME},")));
    }

    #[test]
    fn compute_system_updater_runtime_route_tracks_pinned_subscription_node_and_mode_changes() {
        let sub_a_id = Uuid::new_v4();
        let sub_b_id = Uuid::new_v4();
        let yaml_a = "proxies:\n  - name: \"HK\"\n    type: socks5\n    server: 198.51.100.1\n    port: 1080\n";
        let yaml_b = "proxies:\n  - name: \"HK\"\n    type: socks5\n    server: 198.51.100.2\n    port: 1080\n";

        let pinned_hk = SystemUpdaterRoutingMode::PinnedTarget("HK".into());
        let no_custom_rules: Vec<String> = Vec::new();
        let no_proxies: Vec<ProxyServerConfig> = Vec::new();
        let route_a = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &pinned_hk,
            Some(sub_a_id),
            Some(yaml_a),
            &no_custom_rules,
            &no_proxies,
        );
        let route_b = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &pinned_hk,
            Some(sub_b_id),
            Some(yaml_b),
            &no_custom_rules,
            &no_proxies,
        );
        assert!(matches!(
            route_a,
            Some(SystemUpdaterRuntimeRoute::PinnedSubscriptionTarget(_))
        ));
        assert!(matches!(
            route_b,
            Some(SystemUpdaterRuntimeRoute::PinnedSubscriptionTarget(_))
        ));
        assert_ne!(
            route_a, route_b,
            "same pinned node name 'HK' across subscriptions with different servers must change route fingerprint"
        );

        // Switching Global <-> Rule with identical subscription must change ProfileRules & PinnedSubscriptionTarget route fingerprints.
        let profile_rule = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(yaml_a),
            &no_custom_rules,
            &no_proxies,
        );
        let profile_global = compute_system_updater_runtime_route(
            MihomoMode::Global,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(yaml_a),
            &no_custom_rules,
            &no_proxies,
        );
        assert!(matches!(
            profile_rule,
            Some(SystemUpdaterRuntimeRoute::ProfileRules(_))
        ));
        assert_ne!(profile_rule, profile_global);

        // Modifying or reordering custom_rules in Rule + ProfileRules changes the fingerprint;
        // whitespace/empty lines are normalized consistently, and Global / PinnedTarget ignore custom_rules.
        let rules_one = vec!["DOMAIN-SUFFIX,downloads.example,REJECT".to_string()];
        let rules_one_padded = vec!["  DOMAIN-SUFFIX,downloads.example,REJECT  ".to_string(), "".to_string()];
        let rules_two = vec![
            "DOMAIN-SUFFIX,downloads.example,REJECT".to_string(),
            "DOMAIN-SUFFIX,cdn.example,DIRECT".to_string(),
        ];
        let rules_two_reordered = vec![
            "DOMAIN-SUFFIX,cdn.example,DIRECT".to_string(),
            "DOMAIN-SUFFIX,downloads.example,REJECT".to_string(),
        ];
        let profile_rule_r1 = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(yaml_a),
            &rules_one,
            &no_proxies,
        );
        let profile_rule_r1_padded = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(yaml_a),
            &rules_one_padded,
            &no_proxies,
        );
        let profile_rule_r2 = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(yaml_a),
            &rules_two,
            &no_proxies,
        );
        let profile_rule_r2_reordered = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(yaml_a),
            &rules_two_reordered,
            &no_proxies,
        );
        assert_ne!(profile_rule, profile_rule_r1);
        assert_eq!(profile_rule_r1, profile_rule_r1_padded);
        assert_ne!(profile_rule_r1, profile_rule_r2);
        assert_ne!(profile_rule_r2, profile_rule_r2_reordered);

        // Editing the server/port of a custom proxy referenced by a custom_rule (with identical rule text and proxy ID)
        // must change the ProfileRules fingerprint, while renaming the proxy or editing an unreferenced proxy does not.
        let p_ref_id = Uuid::new_v4();
        let p_other_id = Uuid::new_v4();
        let custom_rule_ref = vec![format!(
            "DOMAIN-SUFFIX,downloads.example,{}",
            custom_proxy_mihomo_name(p_ref_id)
        )];
        let proxies_v1 = vec![
            ProxyServerConfig {
                id: p_ref_id,
                name: "RefProxy".into(),
                protocol: ProxyProtocol::Socks5,
                host: "198.51.100.10".into(),
                port: 1080,
                username: Some("u".into()),
                password: Some("p".into()),
                udp_enabled: true,
                probe_target: None,
            },
            ProxyServerConfig {
                id: p_other_id,
                name: "Unreferenced".into(),
                protocol: ProxyProtocol::Socks5,
                host: "198.51.100.20".into(),
                port: 2080,
                username: None,
                password: None,
                udp_enabled: true,
                probe_target: None,
            },
        ];
        let mut proxies_renamed_and_other_changed = proxies_v1.clone();
        proxies_renamed_and_other_changed[0].name = "RenamedRefProxy".into();
        proxies_renamed_and_other_changed[1].port = 2999;
        let mut proxies_port_changed = proxies_v1.clone();
        proxies_port_changed[0].port = 1081;

        let fp_ref_v1 = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(yaml_a),
            &custom_rule_ref,
            &proxies_v1,
        );
        let fp_ref_cosmetic = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(yaml_a),
            &custom_rule_ref,
            &proxies_renamed_and_other_changed,
        );
        let fp_ref_port_changed = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(yaml_a),
            &custom_rule_ref,
            &proxies_port_changed,
        );
        assert_eq!(fp_ref_v1, fp_ref_cosmetic);
        assert_ne!(
            fp_ref_v1, fp_ref_port_changed,
            "changing port of a custom proxy referenced by a custom_rule must update fingerprint"
        );

        // Rules with trailing `src` or `src,no-resolve` / `no-resolve,src` must still resolve target
        // and reflect port changes on the referenced custom proxy.
        let ref_name = custom_proxy_mihomo_name(p_ref_id);
        assert_eq!(
            extract_custom_rule_target(&format!("IP-CIDR,127.0.0.0/8,{ref_name},src")),
            Some(ref_name.as_str())
        );
        assert_eq!(
            extract_custom_rule_target(&format!("IP-CIDR,127.0.0.0/8,{ref_name},src,no-resolve")),
            Some(ref_name.as_str())
        );
        assert_eq!(
            extract_custom_rule_target(&format!("IP-CIDR,127.0.0.0/8,{ref_name},no-resolve,src")),
            Some(ref_name.as_str())
        );
        for suffix in [",src", ",src,no-resolve"] {
            let src_rules = vec![format!("IP-CIDR,127.0.0.0/8,{ref_name}{suffix}")];
            let fp_src_v1 = compute_system_updater_runtime_route(
                MihomoMode::Rule,
                &SystemUpdaterRoutingMode::ProfileRules,
                Some(sub_a_id),
                Some(yaml_a),
                &src_rules,
                &proxies_v1,
            );
            let fp_src_port_changed = compute_system_updater_runtime_route(
                MihomoMode::Rule,
                &SystemUpdaterRoutingMode::ProfileRules,
                Some(sub_a_id),
                Some(yaml_a),
                &src_rules,
                &proxies_port_changed,
            );
            assert_ne!(
                fp_src_v1, fp_src_port_changed,
                "changing custom proxy port referenced by rule ending with {suffix} must update fingerprint"
            );
        }

        // Subscription proxy-group (`Updates`) referencing a custom proxy member must include that
        // member's connection config for both PinnedSubscriptionTarget("Updates") and ProfileRules.
        let yaml_with_custom_group = format!(
            "proxy-groups:\n  - name: \"Updates\"\n    type: select\n    proxies:\n      - \"{ref_name}\"\nrules:\n  - MATCH,Updates\n"
        );
        let pinned_updates = SystemUpdaterRoutingMode::PinnedTarget("Updates".into());
        let fp_grp_v1 = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &pinned_updates,
            Some(sub_a_id),
            Some(&yaml_with_custom_group),
            &no_custom_rules,
            &proxies_v1,
        );
        let fp_grp_cosmetic = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &pinned_updates,
            Some(sub_a_id),
            Some(&yaml_with_custom_group),
            &no_custom_rules,
            &proxies_renamed_and_other_changed,
        );
        let fp_grp_port_changed = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &pinned_updates,
            Some(sub_a_id),
            Some(&yaml_with_custom_group),
            &no_custom_rules,
            &proxies_port_changed,
        );
        assert_eq!(fp_grp_v1, fp_grp_cosmetic);
        assert_ne!(
            fp_grp_v1, fp_grp_port_changed,
            "changing port of custom proxy referenced by group Updates must update PinnedTarget fingerprint"
        );

        let fp_auto_grp_v1 = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(&yaml_with_custom_group),
            &no_custom_rules,
            &proxies_v1,
        );
        let fp_auto_grp_port_changed = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(&yaml_with_custom_group),
            &no_custom_rules,
            &proxies_port_changed,
        );
        assert_ne!(
            fp_auto_grp_v1, fp_auto_grp_port_changed,
            "changing port of custom proxy referenced by profile group must update ProfileRules fingerprint"
        );

        // Dynamic `include-all-proxies: true` on a reachable group (`Updates`) must track custom
        // proxy edits even when the raw YAML never names `antlane-custom-*`.
        let yaml_include_all = "proxy-groups:\n  - name: \"Updates\"\n    type: select\n    include-all-proxies: true\nrules:\n  - MATCH,Updates\n";
        let fp_dyn_pinned_v1 = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &pinned_updates,
            Some(sub_a_id),
            Some(yaml_include_all),
            &no_custom_rules,
            &proxies_v1,
        );
        let fp_dyn_pinned_port_changed = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &pinned_updates,
            Some(sub_a_id),
            Some(yaml_include_all),
            &no_custom_rules,
            &proxies_port_changed,
        );
        assert_ne!(
            fp_dyn_pinned_v1, fp_dyn_pinned_port_changed,
            "include-all-proxies: true on Updates must track custom proxy port changes"
        );
        let fp_dyn_auto_v1 = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(yaml_include_all),
            &no_custom_rules,
            &proxies_v1,
        );
        let fp_dyn_auto_port_changed = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(yaml_include_all),
            &no_custom_rules,
            &proxies_port_changed,
        );
        assert_ne!(
            fp_dyn_auto_v1, fp_dyn_auto_port_changed,
            "ProfileRules reaching include-all-proxies group must track custom proxy port changes"
        );

        // Custom proxies only used by an unrelated group (`Other`) must not alter the fingerprint
        // when `Updates` only uses DIRECT and rules do not reach `Other`.
        let yaml_unrelated_other = format!(
            "proxy-groups:\n  - name: \"Updates\"\n    type: select\n    proxies:\n      - DIRECT\n  - name: \"Other\"\n    type: select\n    include-all-proxies: true\n    proxies:\n      - \"{ref_name}\"\nrules:\n  - MATCH,Updates\n"
        );
        let fp_isolated_pinned_v1 = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &pinned_updates,
            Some(sub_a_id),
            Some(&yaml_unrelated_other),
            &no_custom_rules,
            &proxies_v1,
        );
        let fp_isolated_pinned_port_changed = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &pinned_updates,
            Some(sub_a_id),
            Some(&yaml_unrelated_other),
            &no_custom_rules,
            &proxies_port_changed,
        );
        assert_eq!(
            fp_isolated_pinned_v1, fp_isolated_pinned_port_changed,
            "editing custom proxy only in unrelated group Other must not affect PinnedTarget(Updates)"
        );
        let fp_isolated_auto_v1 = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(&yaml_unrelated_other),
            &no_custom_rules,
            &proxies_v1,
        );
        let fp_isolated_auto_port_changed = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(&yaml_unrelated_other),
            &no_custom_rules,
            &proxies_port_changed,
        );
        assert_eq!(
            fp_isolated_auto_v1, fp_isolated_auto_port_changed,
            "editing custom proxy only in unrelated group Other must not affect ProfileRules when rules only reach Updates"
        );

        // Subscription proxy `Exit` chaining through `dialer-proxy: antlane-custom-*` must track
        // upstream custom proxy changes for both PinnedTarget("Exit") and ProfileRules.
        let yaml_with_dialer_proxy = format!(
            "proxies:\n  - name: \"Exit\"\n    type: ss\n    server: 198.51.100.30\n    port: 8388\n    cipher: aes-128-gcm\n    password: secret\n    dialer-proxy: \"{ref_name}\"\nrules:\n  - MATCH,Exit\n"
        );
        let pinned_exit = SystemUpdaterRoutingMode::PinnedTarget("Exit".into());
        let fp_dialer_pinned_v1 = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &pinned_exit,
            Some(sub_a_id),
            Some(&yaml_with_dialer_proxy),
            &no_custom_rules,
            &proxies_v1,
        );
        let fp_dialer_pinned_cosmetic = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &pinned_exit,
            Some(sub_a_id),
            Some(&yaml_with_dialer_proxy),
            &no_custom_rules,
            &proxies_renamed_and_other_changed,
        );
        let fp_dialer_pinned_port_changed = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &pinned_exit,
            Some(sub_a_id),
            Some(&yaml_with_dialer_proxy),
            &no_custom_rules,
            &proxies_port_changed,
        );
        assert_eq!(fp_dialer_pinned_v1, fp_dialer_pinned_cosmetic);
        assert_ne!(
            fp_dialer_pinned_v1, fp_dialer_pinned_port_changed,
            "changing port of custom proxy used as dialer-proxy on pinned Exit must update fingerprint"
        );
        let fp_dialer_auto_v1 = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(&yaml_with_dialer_proxy),
            &no_custom_rules,
            &proxies_v1,
        );
        let fp_dialer_auto_port_changed = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(&yaml_with_dialer_proxy),
            &no_custom_rules,
            &proxies_port_changed,
        );
        assert_ne!(
            fp_dialer_auto_v1, fp_dialer_auto_port_changed,
            "changing port of custom proxy used as dialer-proxy under ProfileRules must update fingerprint"
        );

        // `SUB-RULE` pointing into `sub-rules.UpdateRules` must traverse referenced custom proxies
        // while ignoring unreferenced `sub-rules.UnusedRules`.
        let other_name = custom_proxy_mihomo_name(p_other_id);
        let yaml_with_sub_rule = format!(
            "rules:\n  - \"SUB-RULE,(NETWORK,TCP),UpdateRules\"\n  - MATCH,DIRECT\nsub-rules:\n  UpdateRules:\n    - \"MATCH,{ref_name}\"\n  UnusedRules:\n    - \"MATCH,{other_name}\"\n"
        );
        let fp_subrule_v1 = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(&yaml_with_sub_rule),
            &no_custom_rules,
            &proxies_v1,
        );
        let fp_subrule_cosmetic_and_unused_changed = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(&yaml_with_sub_rule),
            &no_custom_rules,
            &proxies_renamed_and_other_changed,
        );
        let fp_subrule_port_changed = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(&yaml_with_sub_rule),
            &no_custom_rules,
            &proxies_port_changed,
        );
        assert_eq!(
            fp_subrule_v1, fp_subrule_cosmetic_and_unused_changed,
            "changing custom proxy only referenced in UnusedRules sub-rule block must not change fingerprint"
        );
        assert_ne!(
            fp_subrule_v1, fp_subrule_port_changed,
            "changing port of custom proxy referenced via SUB-RULE -> sub-rules must update fingerprint"
        );

        let profile_global_r1 = compute_system_updater_runtime_route(
            MihomoMode::Global,
            &SystemUpdaterRoutingMode::ProfileRules,
            Some(sub_a_id),
            Some(yaml_a),
            &rules_one,
            &no_proxies,
        );
        assert_eq!(profile_global, profile_global_r1);

        let hk_global = compute_system_updater_runtime_route(
            MihomoMode::Global,
            &pinned_hk,
            Some(sub_a_id),
            Some(yaml_a),
            &rules_one,
            &no_proxies,
        );
        assert_ne!(route_a, hk_global);

        // Pinned custom proxy is unaffected by subscription switch or custom_rules, but sensitive to mode switch.
        let custom_target =
            SystemUpdaterRoutingMode::PinnedTarget(custom_proxy_mihomo_name(Uuid::new_v4()));
        let custom_a = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &custom_target,
            Some(sub_a_id),
            Some(yaml_a),
            &rules_one,
            &no_proxies,
        );
        let custom_b = compute_system_updater_runtime_route(
            MihomoMode::Rule,
            &custom_target,
            Some(sub_b_id),
            Some(yaml_b),
            &rules_two,
            &no_proxies,
        );
        let custom_global = compute_system_updater_runtime_route(
            MihomoMode::Global,
            &custom_target,
            Some(sub_b_id),
            Some(yaml_b),
            &rules_two,
            &no_proxies,
        );
        assert!(matches!(
            custom_a,
            Some(SystemUpdaterRuntimeRoute::PinnedCustomProxy(_))
        ));
        assert_eq!(custom_a, custom_b);
        assert_ne!(custom_b, custom_global);
    }

    #[tokio::test]
    async fn set_system_updater_validates_against_active_profile_when_core_disabled() {
        let bundled_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("mihomo.exe");
        if !bundled_bin.is_file() {
            println!("SKIP: bundled mihomo.exe not present");
            return;
        }

        let dir = std::env::temp_dir().join(format!(
            "antlane-mihomo-disabled-updater-{}",
            Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let manager = MihomoManager::new(&config_path, Arc::new(AtomicU32::new(0)));

        let staged_bin = manager.staged_custom_binary_path();
        fs::copy(&bundled_bin, &staged_bin).unwrap();
        let profile_id = Uuid::new_v4();
        let profile_yaml = r#"
proxies:
  - name: "HK-01"
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: "WorkGroup"
    type: select
    proxies:
      - "HK-01"
rules:
  - MATCH,WorkGroup
"#;
        let profile_path = profile_file_path(&manager.home_dir, profile_id);
        fs::create_dir_all(profile_path.parent().unwrap()).unwrap();
        fs::write(&profile_path, profile_yaml).unwrap();
        {
            let mut reg = manager.profiles.write().unwrap();
            reg.active_profile_id = Some(profile_id);
            reg.profiles.push(MihomoProfile {
                id: profile_id,
                name: "WorkSub".into(),
                source_type: ProfileSourceType::Local,
                url: None,
                user_agent: None,
                update_interval_minutes: 0,
                use_proxy_for_update: false,
                updated_at_ms: 1,
                subscription_info: None,
                home_page: None,
                last_error: None,
            });
        }
        {
            let mut cfg = manager.config.write().unwrap();
            cfg.enabled = false;
            cfg.active_profile_id = Some(profile_id);
            cfg.active_profile_name = Some("WorkSub".into());
            cfg.custom_binary_path = Some(staged_bin.to_string_lossy().into_owned());
            cfg.custom_rules = vec!["DOMAIN-SUFFIX,example.com,WorkGroup".into()];
        }

        let reloaded = manager
            .set_system_updater(
                SystemUpdaterProxyConfig {
                    enabled: true,
                    target_override: None,
                    fallback_proxy_id: None,
                    bypass_microsoft_update: true,
                },
                None,
                true,
            )
            .await
            .expect("enabling system updater while core is disabled must validate custom_rules against active subscription");
        assert!(!reloaded);

        let _ = fs::remove_dir_all(&dir);
    }
}
