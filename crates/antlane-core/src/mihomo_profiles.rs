use crate::engine::{harden_program_data_dir, harden_program_data_path};
use antlane_common::{MihomoProfile, ProfileSourceType, SubscriptionUserInfo};
use anyhow::{anyhow, bail, Context, Result};
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::warn;
use uuid::Uuid;

pub const DEFAULT_SUBSCRIPTION_UA: &str = "clash.meta/v1.19.35";
pub const MAX_SUBSCRIPTION_YAML_BYTES: usize = 6 * 1024 * 1024;
pub const MAX_PROFILES: usize = 64;
pub const MAX_PROFILE_NAME_CHARS: usize = 120;
pub const MAX_PROFILE_URL_CHARS: usize = 4096;
pub const MAX_USER_AGENT_CHARS: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MihomoProfileRegistry {
    #[serde(default)]
    pub active_profile_id: Option<Uuid>,
    #[serde(default)]
    pub profiles: Vec<MihomoProfile>,
}

#[derive(Debug, Clone)]
pub struct FetchedSubscription {
    pub yaml_content: String,
    pub suggested_name: Option<String>,
    pub subscription_info: Option<SubscriptionUserInfo>,
    pub update_interval_minutes: Option<u32>,
    pub home_page: Option<String>,
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn registry_path(home_dir: &Path) -> PathBuf {
    home_dir.join("profiles.json")
}

pub fn profiles_dir(home_dir: &Path) -> PathBuf {
    home_dir.join("profiles")
}

pub fn profile_file_path(home_dir: &Path, id: Uuid) -> PathBuf {
    profiles_dir(home_dir).join(format!("{id}.yaml"))
}

pub fn read_profile_yaml_by_id(home_dir: &Path, id: Uuid) -> Option<String> {
    fs::read_to_string(profile_file_path(home_dir, id)).ok()
}

pub fn write_profile_yaml(home_dir: &Path, id: Uuid, yaml_content: &str) -> Result<()> {
    let dir = profiles_dir(home_dir);
    fs::create_dir_all(&dir)?;
    harden_program_data_dir(&dir);
    let target = profile_file_path(home_dir, id);
    let tmp = dir.join(format!("{id}.{}.yaml.tmp", Uuid::new_v4().simple()));
    fs::write(&tmp, yaml_content.as_bytes())?;
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    harden_program_data_path(&target);
    Ok(())
}

pub fn delete_profile_yaml_by_id(home_dir: &Path, id: Uuid) {
    let _ = fs::remove_file(profile_file_path(home_dir, id));
}

pub fn save_registry(home_dir: &Path, registry: &MihomoProfileRegistry) -> Result<()> {
    fs::create_dir_all(home_dir)?;
    harden_program_data_dir(home_dir);
    let mut disk_reg = registry.clone();
    for profile in &mut disk_reg.profiles {
        profile.last_error = None;
    }
    let target = registry_path(home_dir);
    let tmp = home_dir.join(format!("profiles.{}.json.tmp", Uuid::new_v4().simple()));
    let json = serde_json::to_string_pretty(&disk_reg)?;
    fs::write(&tmp, json.as_bytes())?;
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    harden_program_data_path(&target);
    Ok(())
}

pub fn load_or_migrate_registry(
    home_dir: &Path,
    legacy_profile_name: Option<&str>,
    allow_legacy_migration: bool,
) -> Result<MihomoProfileRegistry> {
    let reg_file = registry_path(home_dir);
    if reg_file.exists() {
        let text = fs::read_to_string(&reg_file).with_context(|| {
            format!("订阅索引 {} 损坏或无法读取", reg_file.display())
        })?;
        let mut reg: MihomoProfileRegistry = serde_json::from_str(&text).with_context(|| {
            format!("订阅索引 {} 解析失败", reg_file.display())
        })?;
        let mut cleared_legacy_errors = false;
        for profile in &mut reg.profiles {
            if profile.last_error.take().is_some() {
                cleared_legacy_errors = true;
            }
        }
        if cleared_legacy_errors {
            if let Err(e) = save_registry(home_dir, &reg) {
                warn!("Failed purging legacy errors in {}: {}", reg_file.display(), e);
            }
        }
        return Ok(reg);
    }

    if !allow_legacy_migration {
        return Ok(MihomoProfileRegistry::default());
    }

    // One-time migration from Stage 1 single `profile.yaml` (only on clean first migration)
    let legacy_yaml_path = home_dir.join("profile.yaml");
    if legacy_yaml_path.is_file() {
        if let Ok(yaml_content) = fs::read_to_string(&legacy_yaml_path) {
            if !yaml_content.trim().is_empty() {
                let id = Uuid::new_v4();
                let name = legacy_profile_name
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("profile.yaml")
                    .to_string();
                if write_profile_yaml(home_dir, id, &yaml_content).is_ok() {
                    let profile = MihomoProfile {
                        id,
                        name,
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
                    let reg = MihomoProfileRegistry {
                        active_profile_id: Some(id),
                        profiles: vec![profile],
                    };
                    if save_registry(home_dir, &reg).is_ok() {
                        let _ = fs::remove_file(&legacy_yaml_path);
                    }
                    return Ok(reg);
                }
            }
        }
    }

    Ok(MihomoProfileRegistry::default())
}

pub fn sanitize_profile_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("配置名称不能为空");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        bail!("配置名称不能包含控制字符");
    }
    Ok(trimmed.chars().take(MAX_PROFILE_NAME_CHARS).collect())
}

pub fn validate_user_agent(raw: Option<&str>) -> Result<Option<String>> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.chars().any(|c| c.is_control()) {
        bail!("User-Agent 不能包含控制字符");
    }
    if trimmed.chars().count() > MAX_USER_AGENT_CHARS {
        bail!("User-Agent 长度不能超过 {MAX_USER_AGENT_CHARS} 个字符");
    }
    Ok(Some(trimmed.to_string()))
}

fn parse_host_ip(url: &reqwest::Url) -> Option<std::net::IpAddr> {
    let host = url.host_str()?;
    let inner = host.trim_start_matches('[').trim_end_matches(']');
    inner.parse::<std::net::IpAddr>().ok()
}

pub fn is_forbidden_metadata_or_unspecified(url: &reqwest::Url) -> bool {
    let Some(ip) = parse_host_ip(url) else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_unspecified() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_unspecified() || mapped.is_link_local();
            }
            v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

pub fn is_loopback_host(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost")
        || host.to_ascii_lowercase().ends_with(".localhost")
    {
        return true;
    }
    match parse_host_ip(url) {
        Some(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Some(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().map(|m| m.is_loopback()).unwrap_or(false)
        }
        None => false,
    }
}

pub fn validate_http_url(raw: &str) -> Result<reqwest::Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("订阅 URL 不能为空");
    }
    if trimmed.chars().count() > MAX_PROFILE_URL_CHARS {
        bail!("订阅 URL 长度超过 {MAX_PROFILE_URL_CHARS} 字符限制");
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("订阅 URL 不能包含空白或控制字符");
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| anyhow!("订阅 URL 格式无效: {e}"))?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        bail!("出于安全限制，仅支持 http:// 或 https:// 订阅链接");
    }
    if parsed.host_str().map(|h| h.is_empty()).unwrap_or(true) {
        bail!("订阅 URL 缺少有效主机名");
    }
    if is_forbidden_metadata_or_unspecified(&parsed) {
        bail!("出于安全限制，禁止访问未指定地址或链路本地保留地址");
    }
    Ok(parsed)
}

pub fn redact_url_for_log(raw: &str) -> String {
    match reqwest::Url::parse(raw.trim()) {
        Ok(u) => format!(
            "{}://{}",
            u.scheme(),
            u.host_str().unwrap_or("unknown")
        ),
        Err(_) => "<invalid-url>".to_string(),
    }
}

pub fn redact_url_for_display(raw: &str) -> String {
    match reqwest::Url::parse(raw.trim()) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("unknown");
            let host_fmt = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host.to_string()
            };
            match u.port() {
                Some(p) => format!("{}://{host_fmt}:{p}/********", u.scheme()),
                None => format!("{}://{host_fmt}/********", u.scheme()),
            }
        }
        Err(_) => "<invalid-url>".to_string(),
    }
}

fn is_safe_origin_only_url(token: &str) -> bool {
    let Some((_, after_scheme)) = token.split_once("://") else {
        return false;
    };
    if after_scheme.contains(['?', '#', '@', '\\']) {
        return false;
    }
    let host_port = after_scheme.strip_suffix('/').unwrap_or(after_scheme);
    if host_port.is_empty() || host_port.contains('/') {
        return false;
    }

    let Ok(u) = reqwest::Url::parse(token) else {
        return false;
    };
    matches!(u.scheme(), "http" | "https")
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none()
        && (u.path().is_empty() || u.path() == "/")
}

fn contains_standalone_credential_pattern(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("bearer ") {
        return true;
    }
    let bytes = lower.as_bytes();
    const CRED_KEYS: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "apikey",
        "api_key",
        "access_token",
        "auth",
        "authorization",
        "private-key",
        "private_key",
    ];
    for key in CRED_KEYS {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(key) {
            let start = search_from + rel;
            let mut after = start + key.len();
            // Allow closing quote right after key name (e.g. "password": "...", "accessToken": "...")
            if after < bytes.len() && matches!(bytes[after], b'"' | b'\'') {
                after += 1;
            }
            while after < bytes.len() && matches!(bytes[after], b' ' | b'\t') {
                after += 1;
            }
            if after < bytes.len() && matches!(bytes[after], b':' | b'=') {
                return true;
            }
            search_from = start + 1;
        }
    }
    false
}

fn generic_redacted_error_message(known_url: Option<&str>) -> String {
    match known_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => format!(
            "订阅请求失败 ({}): 已隐藏可能包含敏感链接的历史错误详情，请重新刷新",
            redact_url_for_log(u)
        ),
        None => "订阅请求失败: 已隐藏可能包含敏感链接的历史错误详情，请重新刷新".to_string(),
    }
}

fn find_next_http_scheme_offset(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if !s.is_char_boundary(i) {
            continue;
        }
        let tail = &bytes[i..];
        if (tail.len() >= 8 && tail[..8].eq_ignore_ascii_case(b"https://"))
            || (tail.len() >= 7 && tail[..7].eq_ignore_ascii_case(b"http://"))
        {
            return Some(i);
        }
    }
    None
}

pub fn sanitize_error_message_urls(msg: &str, known_url: Option<&str>) -> String {
    if let Some(raw_known) = known_url.map(str::trim).filter(|s| !s.is_empty()) {
        if !is_safe_origin_only_url(raw_known) && msg.contains(raw_known) {
            return generic_redacted_error_message(known_url);
        }
    }

    let mut cursor = 0usize;
    while cursor < msg.len() {
        let rest = &msg[cursor..];
        let Some(rel_start) = find_next_http_scheme_offset(rest) else {
            break;
        };
        let abs_start = cursor + rel_start;
        let tail = &msg[abs_start..];
        let word_len = tail.find(char::is_whitespace).unwrap_or(tail.len());
        let raw_word = &tail[..word_len];
        let candidate = raw_word.trim_end_matches([')', '）', ':', '：', '.']);
        if !is_safe_origin_only_url(candidate) {
            return generic_redacted_error_message(known_url);
        }
        cursor = abs_start + word_len;
    }

    if contains_standalone_credential_pattern(msg) {
        return generic_redacted_error_message(known_url);
    }

    msg.to_string()
}

pub fn redact_profile_for_ipc(profile: &MihomoProfile) -> MihomoProfile {
    let mut out = profile.clone();
    out.last_error = out
        .last_error
        .as_deref()
        .map(|err| sanitize_error_message_urls(err, out.url.as_deref()));
    if let Some(ref u) = out.url {
        out.url = Some(redact_url_for_display(u));
    }
    out
}

pub fn format_reqwest_error_sanitized(
    context: &str,
    url: &str,
    err: reqwest::Error,
) -> anyhow::Error {
    let clean = err.without_url();
    anyhow!("{context} ({}): {clean}", redact_url_for_log(url))
}

fn parse_nonneg_u64(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = trimmed.parse::<u64>() {
        return Some(v);
    }
    if let Ok(f) = trimmed.parse::<f64>() {
        if f.is_finite() && f >= 0.0 && f <= (u64::MAX as f64) {
            return Some(f as u64);
        }
    }
    None
}

pub fn parse_subscription_userinfo(header: &str) -> Option<SubscriptionUserInfo> {
    let mut info = SubscriptionUserInfo::default();
    let mut any = false;
    for part in header.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let Some(num) = parse_nonneg_u64(v) else {
            continue;
        };
        match key.as_str() {
            "upload" => {
                info.upload = num;
                any = true;
            }
            "download" => {
                info.download = num;
                any = true;
            }
            "total" => {
                info.total = num;
                any = true;
            }
            "expire" => {
                if num > 0 {
                    info.expire = Some(num);
                }
                any = true;
            }
            _ => {}
        }
    }
    if any {
        Some(info)
    } else {
        None
    }
}

pub fn parse_profile_update_interval_minutes(header: &str) -> Option<u32> {
    let hours = header.trim().parse::<i64>().ok()?;
    if hours <= 0 {
        return None;
    }
    let clamped_hours = hours.clamp(1, 720) as u32;
    Some(clamped_hours.saturating_mul(60))
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn sanitize_profile_filename(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty() || base == "." || base == ".." {
        return None;
    }
    Some(base.chars().take(120).collect())
}

pub fn parse_content_disposition_filename(header: &str) -> Option<String> {
    // Prefer RFC 5987 `filename*=`
    for part in header.split(';') {
        let trimmed = part.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("filename*=") {
            let raw_val = &trimmed["filename*=".len()..];
            let encoded = if let Some((_, after)) = raw_val.split_once("''") {
                after
            } else {
                raw_val
            };
            let decoded = percent_decode_utf8(encoded.trim());
            if let Some(clean) = sanitize_profile_filename(&decoded) {
                return Some(clean);
            }
        }
    }
    for part in header.split(';') {
        let trimmed = part.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("filename=") {
            let raw_val = &trimmed["filename=".len()..];
            let decoded = percent_decode_utf8(raw_val);
            if let Some(clean) = sanitize_profile_filename(&decoded) {
                return Some(clean);
            }
        }
    }
    None
}

pub fn sanitize_home_page_url(header: &str) -> Option<String> {
    validate_http_url(header).ok().map(|u| u.to_string())
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn check_loopback_port_allowed(url: &reqwest::Url, blocked_ports: &[u16]) -> Result<()> {
    if is_loopback_host(url) {
        if let Some(port) = url.port_or_known_default() {
            if blocked_ports.contains(&port) {
                bail!("出于安全限制，禁止向 Antlane 内部受控端口 ({port}) 发起订阅请求");
            }
        }
    }
    Ok(())
}

pub(crate) fn is_clash_profile_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "proxies"
            | "proxy-providers"
            | "proxy-groups"
            | "rules"
            | "rule-providers"
            | "sub-rules"
            | "listeners"
            | "port"
            | "socks-port"
            | "redir-port"
            | "tproxy-port"
            | "mixed-port"
            | "allow-lan"
            | "bind-address"
            | "mode"
            | "log-level"
            | "ipv6"
            | "external-controller"
            | "dns"
            | "tun"
            | "hosts"
            | "sniffer"
            | "profile"
            | "geodata-mode"
            | "geo-auto-update"
            | "find-process-mode"
            | "unified-delay"
            | "tcp-concurrent"
            | "global-client-fingerprint"
            | "ntp"
            | "experimental"
            | "tunnels"
    )
}

pub(crate) fn is_error_code_int(n: i64) -> bool {
    !(n == 0 || (200..300).contains(&n))
}

pub(crate) fn is_error_code_text(raw: &str) -> bool {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return true;
    }
    if let Ok(n) = s.parse::<i64>() {
        return is_error_code_int(n);
    }
    !matches!(s.as_str(), "ok" | "success" | "succeeded")
}

pub(crate) fn is_falsy_bool_text(raw: &str) -> bool {
    !matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "ok"
    )
}

pub(crate) fn is_error_status_text(raw: &str) -> bool {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return true;
    }
    if let Ok(n) = s.parse::<i64>() {
        return is_error_code_int(n);
    }
    let lead_end = s
        .char_indices()
        .find(|&(i, c)| {
            c.is_whitespace()
                || matches!(c, ':' | ';')
                || (c == ',' && !s.as_bytes().get(i + 1).is_some_and(|b| b.is_ascii_digit()))
        })
        .map_or(s.len(), |(i, _)| i);
    if s[..lead_end]
        .parse::<i64>()
        .is_ok_and(|n| n < 0 || (400..600).contains(&n))
    {
        let next_word = s[lead_end..]
            .trim_start_matches(char::is_whitespace)
            .split(|c: char| !c.is_ascii_alphanumeric())
            .next()
            .unwrap_or("");
        if !matches!(
            next_word,
            "b" | "kb"
                | "mb"
                | "gb"
                | "tb"
                | "pb"
                | "kib"
                | "mib"
                | "gib"
                | "tib"
                | "day"
                | "days"
                | "hr"
                | "hrs"
                | "hour"
                | "hours"
                | "min"
                | "mins"
                | "ms"
        ) {
            return true;
        }
    }
    for tok in s.split(|c: char| !c.is_ascii_alphanumeric()) {
        if tok.is_empty() {
            continue;
        }
        if matches!(
            tok,
            "error"
                | "err"
                | "fail"
                | "failed"
                | "failure"
                | "expired"
                | "invalid"
                | "denied"
                | "forbidden"
                | "unauthorized"
                | "disabled"
                | "suspended"
                | "banned"
                | "blocked"
                | "rejected"
                | "unavailable"
                | "false"
                | "bad"
                | "timeout"
        ) {
            return true;
        }
    }
    const ZH_ERR_WORDS: &[&str] = &[
        "错误", "失败", "过期", "失效", "无效", "拒绝", "禁止", "未授权", "禁用", "封禁",
    ];
    ZH_ERR_WORDS.iter().any(|w| s.contains(w))
}

pub(crate) fn is_error_message_text(raw: &str) -> bool {
    let s = raw.trim().to_ascii_lowercase();
    let words: Vec<&str> = s
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    for (i, &tok) in words.iter().enumerate() {
        if matches!(
            tok,
            "error"
                | "err"
                | "fail"
                | "failed"
                | "failure"
                | "expired"
                | "invalid"
                | "unauthorized"
                | "forbidden"
                | "denied"
                | "unavailable"
                | "banned"
                | "suspended"
                | "blocked"
                | "rejected"
                | "exception"
                | "timeout"
        ) {
            return true;
        }
        if let Some(&next) = words.get(i + 1) {
            match (tok, next) {
                ("missing", "token") | ("token", "missing") => return true,
                ("no", "token") => {
                    if !matches!(words.get(i + 2).copied(), Some("required" | "needed")) {
                        return true;
                    }
                }
                ("token" | "auth" | "authentication" | "login", "required") => {
                    let prev = i.checked_sub(1).and_then(|idx| words.get(idx).copied());
                    if !matches!(prev, Some("no" | "not")) {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    const PHRASES: &[&str] = &[
        "not found",
        "bad request",
        "access denied",
        "错误",
        "失败",
        "过期",
        "失效",
        "无效",
        "拒绝",
        "禁止",
        "未授权",
        "不存在",
        "禁用",
        "封禁",
    ];
    PHRASES.iter().any(|p| s.contains(p))
}

fn mapping_indicates_api_error(map: &serde_yaml::Mapping) -> bool {
    map.iter().any(|(k, v)| {
        let Some(raw_key) = k.as_str() else {
            return false;
        };
        match raw_key.trim().to_ascii_lowercase().as_str() {
            "error" | "err" | "exception" | "failure" => match v {
                serde_yaml::Value::Null | serde_yaml::Value::Bool(false) => false,
                serde_yaml::Value::String(s) => !s.trim().is_empty(),
                _ => true,
            },
            "success" | "ok" => {
                v == &serde_yaml::Value::Bool(false)
                    || v.as_i64() == Some(0)
                    || v.as_str().is_some_and(is_falsy_bool_text)
            }
            "code" | "status_code" | "status-code" | "http_code" | "http-code" | "errcode"
            | "errno" | "retcode" => {
                v.as_i64().is_some_and(is_error_code_int)
                    || v.as_str().is_some_and(is_error_code_text)
            }
            "status" | "state" => {
                v == &serde_yaml::Value::Bool(false)
                    || v.as_i64().is_some_and(is_error_code_int)
                    || v.as_str().is_some_and(is_error_status_text)
            }
            "message" | "msg" | "detail" | "reason" => {
                v.as_str().is_some_and(is_error_message_text)
            }
            _ => false,
        }
    })
}

fn has_clash_subscription_section(map: &serde_yaml::Mapping) -> bool {
    map.iter().any(|(k, v)| {
        let Some(key) = k.as_str() else {
            return false;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "proxies" | "proxy-groups" | "rules" | "listeners" => {
                matches!(v, serde_yaml::Value::Sequence(seq) if !seq.is_empty())
            }
            "proxy-providers" | "rule-providers" | "sub-rules" => {
                matches!(v, serde_yaml::Value::Mapping(m) if !m.is_empty())
            }
            _ => false,
        }
    })
}

pub fn parse_remote_subscription_content(raw_body: &str) -> Result<String> {
    let normalized = raw_body.trim_start_matches('\u{feff}');
    if normalized.trim().is_empty() {
        bail!("订阅响应内容为空");
    }

    let mut yaml_result = serde_yaml::from_str::<serde_yaml::Value>(normalized);
    if let Ok(ref mut yaml_val) = yaml_result {
        let merged_map = crate::mihomo::apply_yaml_merge_recursive(yaml_val)
            .ok()
            .and_then(|()| yaml_val.as_mapping());
        if let Some(map) = merged_map {
            let has_uri_mapping_key = map.keys().any(|k| {
                k.as_str()
                    .map(crate::mihomo_uri::is_supported_share_uri_line)
                    .unwrap_or(false)
            });
            let has_clash_section = has_clash_subscription_section(map);
            if has_clash_section && !has_uri_mapping_key {
                if mapping_indicates_api_error(map) {
                    bail!("订阅服务器返回了错误响应，不是有效的 Clash/mihomo YAML 或节点列表");
                }
                return Ok(normalized.to_string());
            }
            let has_standalone_uri_lines = normalized
                .lines()
                .any(crate::mihomo_uri::is_supported_share_uri_line);
            if !has_standalone_uri_lines && mapping_indicates_api_error(map) {
                bail!("订阅服务器返回了错误响应，不是有效的 Clash/mihomo YAML 或节点列表");
            }
        }
    }

    match crate::mihomo_uri::parse_remote_share_links_to_yaml(normalized) {
        Ok((converted_yaml, _node_count)) => {
            if converted_yaml.len() > MAX_SUBSCRIPTION_YAML_BYTES {
                bail!("转换后的订阅配置体积超过 6 MB 安全上限");
            }
            Ok(converted_yaml)
        }
        Err(uri_err) => {
            let has_supported_uri_line = normalized
                .lines()
                .any(crate::mihomo_uri::is_supported_share_uri_line);
            if let Err(yaml_err) = yaml_result {
                if !has_supported_uri_line {
                    return Err(anyhow!(
                        "订阅内容既不是有效的 Clash/mihomo YAML，也不是有效的 Base64/分享链接节点列表（YAML 解析失败: {yaml_err}）"
                    ));
                }
            }
            Err(anyhow!(
                "订阅内容既不是有效的 Clash/mihomo YAML，也不是有效的 Base64/分享链接节点列表（{uri_err}）"
            ))
        }
    }
}

pub async fn fetch_remote_subscription(
    url: &str,
    user_agent: Option<&str>,
    proxy_url: Option<&str>,
    blocked_loopback_ports: &[u16],
) -> Result<FetchedSubscription> {
    let parsed_url = validate_http_url(url)?;
    check_loopback_port_allowed(&parsed_url, blocked_loopback_ports)?;
    let initial_was_loopback = is_loopback_host(&parsed_url);
    let validated_ua = validate_user_agent(user_agent)?;
    let ua = validated_ua.as_deref().unwrap_or(DEFAULT_SUBSCRIPTION_UA);

    let blocked_ports_owned: Vec<u16> = blocked_loopback_ports.to_vec();
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.stop();
        }
        let next = attempt.url();
        let scheme = next.scheme();
        if scheme != "http" && scheme != "https" {
            return attempt.error(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "redirect to non-http(s) scheme blocked",
            ));
        }
        if is_forbidden_metadata_or_unspecified(next) {
            return attempt.error(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "redirect to link-local or unspecified IP blocked",
            ));
        }
        let next_is_loopback = is_loopback_host(next);
        if next_is_loopback && !initial_was_loopback {
            return attempt.error(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "redirect from remote host to loopback blocked",
            ));
        }
        if next_is_loopback {
            if let Some(port) = next.port_or_known_default() {
                if blocked_ports_owned.contains(&port) {
                    return attempt.error(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "redirect to internal controlled port blocked",
                    ));
                }
            }
        }
        attempt.follow()
    });

    let mut builder = reqwest::Client::builder()
        .redirect(redirect_policy)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(25))
        .user_agent(ua);

    if let Some(px) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let proxy = reqwest::Proxy::all(px)
            .map_err(|e| anyhow!("构建订阅代理配置失败: {}", e.without_url()))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }

    let client = builder.build().context("创建订阅 HTTP 客户端失败")?;
    let mut resp = client
        .get(parsed_url.clone())
        .send()
        .await
        .map_err(|e| format_reqwest_error_sanitized("下载订阅失败", url, e))?;

    if !resp.status().is_success() {
        bail!(
            "订阅服务器返回异常状态 HTTP {} ({})",
            resp.status().as_u16(),
            redact_url_for_log(url)
        );
    }

    if let Some(len) = resp.content_length() {
        if len as usize > MAX_SUBSCRIPTION_YAML_BYTES {
            bail!("订阅配置体积 ({len} bytes) 超过 6 MB 安全上限");
        }
    }

    let headers = resp.headers().clone();
    let subscription_info = header_str(&headers, "subscription-userinfo")
        .and_then(parse_subscription_userinfo);
    let update_interval_minutes = header_str(&headers, "profile-update-interval")
        .and_then(parse_profile_update_interval_minutes);
    let home_page = header_str(&headers, "profile-web-page-url")
        .and_then(sanitize_home_page_url);
    let suggested_name = header_str(&headers, "content-disposition")
        .and_then(parse_content_disposition_filename);

    let mut buf = Vec::with_capacity(64 * 1024);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format_reqwest_error_sanitized("读取订阅响应体失败", url, e))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_YAML_BYTES {
            bail!("订阅配置体积超过 6 MB 安全上限");
        }
        buf.extend_from_slice(&chunk);
    }

    let raw_body =
        String::from_utf8(buf).map_err(|_| anyhow!("订阅响应内容不是有效的 UTF-8 文本"))?;
    let yaml_content = parse_remote_subscription_content(&raw_body)?;

    Ok(FetchedSubscription {
        yaml_content,
        suggested_name,
        subscription_info,
        update_interval_minutes,
        home_page,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_userinfo_parser_handles_standard_and_edge_cases() {
        let h1 = "upload=1048576; download=2147483648; total=107374182400; expire=1798761600";
        let p1 = parse_subscription_userinfo(h1).expect("should parse standard header");
        assert_eq!(p1.upload, 1_048_576);
        assert_eq!(p1.download, 2_147_483_648);
        assert_eq!(p1.total, 107_374_182_400);
        assert_eq!(p1.expire, Some(1_798_761_600));

        let h2 = "Upload=0; Download=500.5; Total=1e6; expire=0";
        let p2 = parse_subscription_userinfo(h2).expect("should parse floats & case");
        assert_eq!(p2.upload, 0);
        assert_eq!(p2.download, 500);
        assert_eq!(p2.total, 1_000_000);
        assert_eq!(p2.expire, None);

        assert!(parse_subscription_userinfo("invalid-header").is_none());
    }

    #[test]
    fn content_disposition_and_update_interval_parsers() {
        assert_eq!(
            parse_content_disposition_filename(r#"attachment; filename="My Airport.yaml""#).as_deref(),
            Some("My Airport.yaml")
        );
        assert_eq!(
            parse_content_disposition_filename(
                "attachment; filename=fallback.yaml; filename*=UTF-8''%E6%B5%8B%E8%AF%95%E8%AE%A2%E9%98%85.yaml"
            )
            .as_deref(),
            Some("测试订阅.yaml")
        );
        assert_eq!(
            parse_content_disposition_filename(r#"attachment; filename="../../evil.yaml""#)
                .as_deref(),
            Some("evil.yaml")
        );

        assert_eq!(parse_profile_update_interval_minutes("24"), Some(1440));
        assert_eq!(parse_profile_update_interval_minutes("2000"), Some(720 * 60));
        assert_eq!(parse_profile_update_interval_minutes("0"), None);
        assert_eq!(parse_profile_update_interval_minutes("-5"), None);
    }

    #[test]
    fn url_validation_and_redaction() {
        assert!(validate_http_url("https://sub.example.com/api/v1/client?token=secret123").is_ok());
        assert!(validate_http_url("http://192.168.1.2:8080/clash.yaml").is_ok());
        assert!(validate_http_url("file:///C:/Windows/win.ini").is_err());
        assert!(validate_http_url("ftp://example.com/a.yaml").is_err());
        assert!(validate_http_url("https://").is_err());
        assert!(validate_http_url("").is_err());
        // Metadata & unspecified IPs must be rejected
        assert!(validate_http_url("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_http_url("http://0.0.0.0:8080/sub.yaml").is_err());
        assert!(validate_http_url("http://[::]:8080/sub.yaml").is_err());
        assert!(validate_http_url("http://[fe80::1]/sub.yaml").is_err());
        // Overly long URL must be rejected
        let long_url = format!("https://example.com/{}", "a".repeat(MAX_PROFILE_URL_CHARS));
        assert!(validate_http_url(&long_url).is_err());
        // UA control characters must be rejected
        assert!(validate_user_agent(Some("clash\r\nX-Injected: 1")).is_err());
        assert!(validate_user_agent(Some("clash.meta/v1.19.35")).unwrap().as_deref() == Some("clash.meta/v1.19.35"));

        assert_eq!(
            redact_url_for_log("https://sub.example.com/api/v1/client?token=topsecret"),
            "https://sub.example.com"
        );
        assert_eq!(
            redact_url_for_display("https://user:pass@sub.example.com:8443/api/v1/client?token=topsecret"),
            "https://sub.example.com:8443/********"
        );
        let red_prof = redact_profile_for_ipc(&MihomoProfile {
            id: Uuid::new_v4(),
            name: "Sub".into(),
            source_type: ProfileSourceType::Remote,
            url: Some("https://sub.example.com/sub?token=topsecret".into()),
            user_agent: None,
            update_interval_minutes: 60,
            use_proxy_for_update: false,
            updated_at_ms: 0,
            subscription_info: None,
            home_page: None,
            last_error: None,
        });
        let masked = red_prof.url.unwrap();
        assert!(!masked.contains("topsecret"));
        assert!(masked.ends_with("/********"));
    }

    #[tokio::test]
    async fn reqwest_error_sanitizer_strips_secret_query_url() {
        let secret_url = "https://sub.example.com/api/sub?token=SUPER_SECRET_TOKEN";
        let err = reqwest::Client::new()
            .get("http://[")
            .send()
            .await
            .unwrap_err();
        let clean = format_reqwest_error_sanitized("下载订阅失败", secret_url, err);
        let msg = clean.to_string();
        assert!(msg.contains("https://sub.example.com"));
        assert!(!msg.contains("SUPER_SECRET_TOKEN"));
    }

    #[test]
    fn legacy_last_error_urls_are_sanitized_on_ipc_and_registry_load() {
        let id = Uuid::new_v4();
        let secret_url = "https://sub.example.com:8443/api/v1/client?token=LEGACY_TOP_SECRET";
        let raw_err = format!(
            "下载订阅失败: error sending request for url ({secret_url}): operation timed out; alt https://backup.example.org/sub?key=SECOND_SECRET."
        );
        let prof = MihomoProfile {
            id,
            name: "LegacySub".into(),
            source_type: ProfileSourceType::Remote,
            url: Some(secret_url.into()),
            user_agent: None,
            update_interval_minutes: 60,
            use_proxy_for_update: false,
            updated_at_ms: 1000,
            subscription_info: None,
            home_page: None,
            last_error: Some(raw_err.clone()),
        };

        let ipc_prof = redact_profile_for_ipc(&prof);
        let ipc_err = ipc_prof.last_error.as_deref().unwrap();
        assert!(!ipc_err.contains("LEGACY_TOP_SECRET"));
        assert!(!ipc_err.contains("SECOND_SECRET"));
        assert!(ipc_err.contains("https://sub.example.com"));
        // Redacted notice itself must be idempotent
        assert_eq!(sanitize_error_message_urls(ipc_err, Some(secret_url)), ipc_err);

        // Clean origin-only messages (including IDN HTTP origins) are preserved without panic
        let clean_err = "下载订阅失败 (https://sub.example.com): operation timed out";
        assert_eq!(sanitize_error_message_urls(clean_err, Some(secret_url)), clean_err);
        let clean_idn_err = "订阅服务器返回异常状态 HTTP 403 (http://中文.example)";
        assert_eq!(sanitize_error_message_urls(clean_idn_err, None), clean_idn_err);

        // Legacy HTTP Chinese IDN URL with path/query must never panic on UTF-8 boundary and must strip secret
        for cn_idn_err in [
            "http://中文.example/sub?sig=CN_SECRET_999",
            "下载订阅失败: http://中文.example/sub?sig=CN_SECRET_999",
        ] {
            let sanitized_cn = sanitize_error_message_urls(cn_idn_err, Some(secret_url));
            assert!(!sanitized_cn.contains("CN_SECRET_999"));
            assert!(!sanitized_cn.contains("中文.example"));
            assert!(sanitized_cn.contains("已隐藏可能包含敏感链接的历史错误详情"));
        }

        let dir = std::env::temp_dir().join(format!("antlane_profiles_legacy_err_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let reg = MihomoProfileRegistry {
            active_profile_id: Some(id),
            profiles: vec![prof.clone()],
        };
        // save_registry itself must never persist session refresh errors to profiles.json
        save_registry(&dir, &reg).unwrap();
        let saved_on_disk: MihomoProfileRegistry =
            serde_json::from_str(&fs::read_to_string(registry_path(&dir)).unwrap()).unwrap();
        assert_eq!(saved_on_disk.profiles[0].last_error, None);

        // Simulate legacy profiles.json on disk containing raw secret errors -> purged on load
        fs::write(
            registry_path(&dir),
            serde_json::to_string_pretty(&reg).unwrap(),
        )
        .unwrap();
        let raw_on_disk = fs::read_to_string(registry_path(&dir)).unwrap();
        assert!(raw_on_disk.contains("LEGACY_TOP_SECRET"));

        let loaded = load_or_migrate_registry(&dir, None, true).unwrap();
        assert_eq!(loaded.profiles[0].last_error, None);

        // Re-reading profiles.json on disk must also confirm legacy error was purged
        let cleaned_on_disk: MihomoProfileRegistry =
            serde_json::from_str(&fs::read_to_string(registry_path(&dir)).unwrap()).unwrap();
        assert_eq!(cleaned_on_disk.profiles[0].last_error, None);

        // IPv6 redirect URL with brackets & port must fail closed to URL-free generic message
        let ipv6_err = "重定向超时: error sending request for url (https://[2001:db8::1]:8443/redirect/sub?token=IPV6_REDIRECT_SECRET): timed out";
        let sanitized_ipv6 = sanitize_error_message_urls(ipv6_err, Some(secret_url));
        assert!(!sanitized_ipv6.contains("IPV6_REDIRECT_SECRET"));
        assert!(!sanitized_ipv6.contains("2001:db8::1"));

        // Redirected URL containing commas, semicolons, parentheses & arbitrary signature param must fall back cleanly
        let punct_redirect_err =
            "error sending request for url (https://cdn.example.org/v1/a,b;c)/sub?sig=SIG_XYZ_9876): timeout";
        let sanitized_punct = sanitize_error_message_urls(punct_redirect_err, Some(secret_url));
        assert!(!sanitized_punct.contains("SIG_XYZ_9876"));
        assert!(!sanitized_punct.contains("cdn.example.org"));

        // Ambiguously delimited or unbalanced URL must fall back to generic URL-free notice
        let unbalanced_err = "请求异常: https://[2001:db8::1/sub?token=UNBALANCED_SECRET";
        let sanitized_unbalanced = sanitize_error_message_urls(unbalanced_err, Some(secret_url));
        assert!(!sanitized_unbalanced.contains("UNBALANCED_SECRET"));
        assert!(!sanitized_unbalanced.contains("token="));

        let paren_err = "redirect (https://cdn.example.com/sub?a=1)&token=PAREN_SECRET)";
        let sanitized_paren = sanitize_error_message_urls(paren_err, Some(secret_url));
        assert!(!sanitized_paren.contains("PAREN_SECRET"));
        assert!(!sanitized_paren.contains("token="));

        // Dot-segment path normalization must NOT mask sensitive raw path segments
        for dot_err in [
            "下载订阅失败: https://sub.example.com/my-secret-path/..",
            "下载订阅失败: https://sub.example.com/my-secret-path/../",
        ] {
            let sanitized_dot = sanitize_error_message_urls(dot_err, Some(secret_url));
            assert!(!sanitized_dot.contains("my-secret-path"));
            assert!(sanitized_dot.contains("已隐藏可能包含敏感链接的历史错误详情"));
        }

        // Standalone credentials after origin-only URL or inside mihomo -t stderr must be stripped
        let origin_plus_tok =
            "下载订阅失败 (https://sub.example.com): upstream rejected token=DIAG_SECRET_123";
        let sanitized_origin_tok = sanitize_error_message_urls(origin_plus_tok, Some(secret_url));
        assert!(!sanitized_origin_tok.contains("DIAG_SECRET_123"));
        assert!(!sanitized_origin_tok.contains("token="));

        let stderr_cred = "mihomo -t 校验失败: proxy line invalid password: MY_YAML_PASSWORD";
        let sanitized_stderr_cred = sanitize_error_message_urls(stderr_cred, Some(secret_url));
        assert!(!sanitized_stderr_cred.contains("MY_YAML_PASSWORD"));
        assert!(!sanitized_stderr_cred.contains("password:"));

        // JSON/quoted credential fields without URLs must also be sanitized
        for quoted_cred in [
            r#"proxy failed: {"password": "JSON_SECRET_PASS"}"#,
            r#"config error: 'secret' : 'QUOTED_SECRET_123'"#,
            r#"config error: {"token": "JSON_TOK_456"}"#,
            r#"config error: {"private-key": "WG_PRIV_KEY"}"#,
        ] {
            let cleaned_quoted = sanitize_error_message_urls(quoted_cred, Some(secret_url));
            assert!(!cleaned_quoted.contains("JSON_SECRET_PASS"));
            assert!(!cleaned_quoted.contains("QUOTED_SECRET_123"));
            assert!(!cleaned_quoted.contains("JSON_TOK_456"));
            assert!(!cleaned_quoted.contains("WG_PRIV_KEY"));
            assert!(cleaned_quoted.contains("已隐藏可能包含敏感链接的历史错误详情"));
        }
        // Quoted historical last_error persisted on disk must be redacted over IPC and purged on load
        let quoted_id = Uuid::new_v4();
        let quoted_prof = MihomoProfile {
            id: quoted_id,
            name: "QuotedErrSub".into(),
            source_type: ProfileSourceType::Remote,
            url: Some(secret_url.into()),
            user_agent: None,
            update_interval_minutes: 60,
            use_proxy_for_update: false,
            updated_at_ms: 1000,
            subscription_info: None,
            home_page: None,
            last_error: Some(r#"mihomo -t: {"password": "DISK_JSON_PASS"}"#.into()),
        };
        assert!(!redact_profile_for_ipc(&quoted_prof)
            .last_error
            .unwrap()
            .contains("DISK_JSON_PASS"));
        fs::write(
            registry_path(&dir),
            serde_json::to_string_pretty(&MihomoProfileRegistry {
                active_profile_id: Some(quoted_id),
                profiles: vec![quoted_prof],
            })
            .unwrap(),
        )
        .unwrap();
        let reloaded_quoted = load_or_migrate_registry(&dir, None, true).unwrap();
        assert_eq!(reloaded_quoted.profiles[0].last_error, None);

        // CamelCase credential fields (without any URL) must also be redacted in memory, over IPC, and on disk load
        for camel_cred in [
            "oauth failed: accessToken=CAMEL_TOK_123",
            "oauth failed: clientSecret=CAMEL_SEC_456",
            r#"proxy error: {"accessToken": "JSON_CAMEL_TOK", "clientSecret": "JSON_CAMEL_SEC"}"#,
        ] {
            let cleaned_camel = sanitize_error_message_urls(camel_cred, Some(secret_url));
            assert!(!cleaned_camel.contains("CAMEL_TOK_123"));
            assert!(!cleaned_camel.contains("CAMEL_SEC_456"));
            assert!(!cleaned_camel.contains("JSON_CAMEL_TOK"));
            assert!(!cleaned_camel.contains("JSON_CAMEL_SEC"));
            assert!(cleaned_camel.contains("已隐藏可能包含敏感链接的历史错误详情"));
        }
        let camel_id = Uuid::new_v4();
        let camel_prof = MihomoProfile {
            id: camel_id,
            name: "CamelErrSub".into(),
            source_type: ProfileSourceType::Remote,
            url: None,
            user_agent: None,
            update_interval_minutes: 60,
            use_proxy_for_update: false,
            updated_at_ms: 1000,
            subscription_info: None,
            home_page: None,
            last_error: Some("auth rejected accessToken=DISK_CAMEL_TOK clientSecret=DISK_CAMEL_SEC".into()),
        };
        let camel_ipc_err = redact_profile_for_ipc(&camel_prof).last_error.unwrap();
        assert!(!camel_ipc_err.contains("DISK_CAMEL_TOK"));
        assert!(!camel_ipc_err.contains("DISK_CAMEL_SEC"));
        fs::write(
            registry_path(&dir),
            serde_json::to_string_pretty(&MihomoProfileRegistry {
                active_profile_id: Some(camel_id),
                profiles: vec![camel_prof],
            })
            .unwrap(),
        )
        .unwrap();
        let reloaded_camel = load_or_migrate_registry(&dir, None, true).unwrap();
        assert_eq!(reloaded_camel.profiles[0].last_error, None);

        // Corrupt profiles.json must fail closed with Err instead of silent empty registry
        fs::write(registry_path(&dir), "{broken json").unwrap();
        assert!(load_or_migrate_registry(&dir, None, true).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn registry_crud_and_legacy_profile_migration() {
        let dir = std::env::temp_dir().join(format!("antlane_profiles_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Create legacy Stage 1 profile.yaml
        let legacy_yaml = "proxies:\n  - name: p1\n    type: socks5\n    server: 1.1.1.1\n    port: 1080\n";
        fs::write(dir.join("profile.yaml"), legacy_yaml).unwrap();

        let reg = load_or_migrate_registry(&dir, Some("legacy.yaml"), true).unwrap();
        assert_eq!(reg.profiles.len(), 1);
        assert_eq!(reg.profiles[0].name, "legacy.yaml");
        assert_eq!(reg.profiles[0].source_type, ProfileSourceType::Local);
        assert_eq!(reg.active_profile_id, Some(reg.profiles[0].id));
        // Legacy profile.yaml must be removed after migration so deletion never resurrects it
        assert!(!dir.join("profile.yaml").exists());

        let migrated = read_profile_yaml_by_id(&dir, reg.profiles[0].id).unwrap();
        assert_eq!(migrated, legacy_yaml);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_subscription_parser_accepts_yaml_base64_and_plaintext_uri_lists() {
        use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
        use base64::Engine as _;

        // 1. Clash/mihomo YAML Mapping (with and without UTF-8 BOM)
        let yaml_plain = "proxies:\n  - name: p1\n    type: socks5\n    server: 1.1.1.1\n    port: 1080\n";
        assert_eq!(parse_remote_subscription_content(yaml_plain).unwrap(), yaml_plain);
        let yaml_bom = format!("\u{feff}{yaml_plain}");
        assert_eq!(parse_remote_subscription_content(&yaml_bom).unwrap(), yaml_plain);

        // 2. Base64-encoded multi-protocol node list (wrapped standard, URL-safe unpadded, and inner BOM)
        let ss_creds = B64_STD.encode(b"aes-256-gcm:secret-pass");
        let node_list = format!(
            "vless://11111111-1111-1111-1111-111111111111@vless.example.com:443?security=tls&sni=example.com#VLESS-1\n\
             ss://{ss_creds}@ss.example.com:8388#SS-1\n\
             trojan://tpass@trojan.example.com:443?sni=trojan.example.com#Trojan-1"
        );
        let std_b64 = B64_STD.encode(node_list.as_bytes());
        let wrapped_b64: String = std_b64
            .as_bytes()
            .chunks(40)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n");
        let converted_wrapped = parse_remote_subscription_content(&wrapped_b64).unwrap();
        let parsed_wrapped: serde_yaml::Value = serde_yaml::from_str(&converted_wrapped).unwrap();
        assert_eq!(
            parsed_wrapped.get("proxies").unwrap().as_sequence().unwrap().len(),
            3
        );
        assert_eq!(
            parsed_wrapped.get("proxy-groups").unwrap().as_sequence().unwrap().len(),
            2
        );
        assert!(parsed_wrapped.get("rules").unwrap().as_sequence().is_some());

        let url_safe_b64 = B64_URL.encode(format!("\u{feff}{node_list}").as_bytes());
        let converted_url_safe = parse_remote_subscription_content(&url_safe_b64).unwrap();
        let parsed_url_safe: serde_yaml::Value = serde_yaml::from_str(&converted_url_safe).unwrap();
        assert_eq!(
            parsed_url_safe.get("proxies").unwrap().as_sequence().unwrap().len(),
            3
        );

        // 3. Plaintext share-URI node list where `#name` contains `: ` (otherwise parsed as YAML Mapping)
        let tricky_uri = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls&sni=example.com#HK: Node 1";
        let yaml_probe: serde_yaml::Value = serde_yaml::from_str(tricky_uri).unwrap();
        assert!(
            matches!(yaml_probe, serde_yaml::Value::Mapping(_)),
            "test vector must parse as YAML Mapping to verify the guard"
        );
        let converted_tricky = parse_remote_subscription_content(tricky_uri).unwrap();
        let parsed_tricky: serde_yaml::Value = serde_yaml::from_str(&converted_tricky).unwrap();
        let tricky_proxies = parsed_tricky.get("proxies").unwrap().as_sequence().unwrap();
        assert_eq!(tricky_proxies.len(), 1);
        assert_eq!(
            tricky_proxies[0].get("name").and_then(|v| v.as_str()),
            Some("HK: Node 1")
        );

        // 4. Mixed valid nodes + unsupported/info line skips the unsupported line
        let mixed_list = format!(
            "unsupported://notice-line\n\
             {node_list}\n\
             # comment line"
        );
        let mixed_b64 = B64_STD.encode(mixed_list.as_bytes());
        let converted_mixed = parse_remote_subscription_content(&mixed_b64).unwrap();
        let parsed_mixed: serde_yaml::Value = serde_yaml::from_str(&converted_mixed).unwrap();
        assert_eq!(
            parsed_mixed.get("proxies").unwrap().as_sequence().unwrap().len(),
            3
        );

        // 5. Invalid inputs fail cleanly without outdated text or secret leakage
        let secret_uri_b64 = B64_STD.encode(b"trojan://TOP_SECRET_PASS");
        let invalid_cases = [
            "",
            "   \r\n\t ",
            "<html><body>404 Not Found</body></html>",
            "proxies: [unclosed",
            &B64_STD.encode(b"hello world, not a node list"),
            &secret_uri_b64,
        ];
        for bad in invalid_cases {
            let err = parse_remote_subscription_content(bad)
                .unwrap_err()
                .to_string();
            assert!(!err.contains("暂不支持纯 Base64"), "stale error message: {err}");
            assert!(!err.contains("TOP_SECRET_PASS"), "secret leaked in error: {err}");
        }
    }

    #[test]
    fn remote_subscription_rejects_error_pages_and_broken_yaml_with_embedded_uris() {
        use base64::engine::general_purpose::STANDARD as B64_STD;
        use base64::Engine as _;

        // P1: HTML error page containing a valid example URI must be rejected
        let html_with_uri = "<html>\n<pre>\nsocks5://example.org:1080#Demo\n</pre>\n</html>";
        assert!(
            parse_remote_subscription_content(html_with_uri).is_err(),
            "HTML error page with embedded URI must be rejected"
        );

        // P1: Base64-encoded HTML containing a valid URI must also be rejected
        let b64_html_with_uri = B64_STD.encode(html_with_uri.as_bytes());
        assert!(
            parse_remote_subscription_content(&b64_html_with_uri).is_err(),
            "Base64 HTML error page with embedded URI must be rejected"
        );

        // P1: Broken Clash YAML containing an embedded share URI must be rejected
        let broken_yaml_with_uri =
            "proxies:\n  - name: broken\n    server: [unclosed\nsocks5://example.org:1080#Demo";
        assert!(
            parse_remote_subscription_content(broken_yaml_with_uri).is_err(),
            "broken Clash YAML with embedded URI must be rejected"
        );

        // P1: Plaintext prose/error notice with many non-URI lines and 1 example link must be rejected
        let prose_with_uri = "Service temporarily unavailable.\n\
                              Please check your subscription token.\n\
                              If the problem persists, contact support.\n\
                              Example link format:\n\
                              Note: links must be imported separately.\n\
                              Error code: SUB-503\n\
                              socks5://example.org:1080#Demo";
        assert!(
            parse_remote_subscription_content(prose_with_uri).is_err(),
            "prose error response with example URI must be rejected"
        );

        // P1: JSON-like error payload with an embedded share URI must be rejected
        let json_with_uri = "{\n  \"error\": \"invalid token\",\n  socks5://example.org:1080#Demo\n}";
        assert!(
            parse_remote_subscription_content(json_with_uri).is_err(),
            "JSON error response with embedded URI must be rejected"
        );

        // P1: Valid JSON / non-Clash YAML error responses (with or without URI) must be rejected
        let valid_json_err_cases = [
            r#"{"error":"invalid token","example":"socks5://example.org:1080#Demo"}"#,
            r#"{"code":401,"message":"token expired"}"#,
            r#"{"error":"expired","rules":"please renew"}"#,
            "{}",
            "error: invalid token",
        ];
        for bad_json in valid_json_err_cases {
            assert!(
                parse_remote_subscription_content(bad_json).is_err(),
                "non-Clash JSON/YAML error response must be rejected: {bad_json}"
            );
        }

        // P2: Expiration prose header + URI must be rejected in BOTH plaintext and Base64 forms
        let expired_prose = "Subscription expired. Example:\nsocks5://example.org:1080#Demo";
        assert!(
            parse_remote_subscription_content(expired_prose).is_err(),
            "plaintext expiration prompt with URI must be rejected"
        );
        let expired_prose_b64 = B64_STD.encode(expired_prose.as_bytes());
        assert!(
            parse_remote_subscription_content(&expired_prose_b64).is_err(),
            "Base64 expiration prompt with URI must be rejected"
        );

        // P2: Error key header + URI must be rejected in BOTH plaintext and Base64 forms
        for err_hdr in [
            "error: token expired\nsocks5://example.org:1080#Demo",
            "ERROR=expired\nsocks5://example.org:1080#Demo",
            "STATUS=ERROR\nMESSAGE=Subscription expired\nsocks5://example.org:1080#Demo",
            "STATUS=403 Forbidden\nsocks5://example.org:1080#Demo",
            "STATUS=429: Too Many Requests\nsocks5://example.org:1080#Demo",
            "STATUS=429, Too Many Requests\nsocks5://example.org:1080#Demo",
            "STATUS=404: Not Found\nsocks5://example.org:1080#Demo",
            "STATUS=500 Internal Server Error\nsocks5://example.org:1080#Demo",
            "MESSAGE=Missing token\nsocks5://example.org:1080#Demo",
            "MESSAGE=Authentication required\nsocks5://example.org:1080#Demo",
            "code: 401\nmessage: token expired\nsocks5://example.org:1080#Demo",
            "success: false\nsocks5://example.org:1080#Demo",
        ] {
            assert!(
                parse_remote_subscription_content(err_hdr).is_err(),
                "plaintext error header with URI must be rejected: {err_hdr}"
            );
            assert!(
                parse_remote_subscription_content(&B64_STD.encode(err_hdr.as_bytes())).is_err(),
                "Base64 error header with URI must be rejected: {err_hdr}"
            );
        }

        // P2: Structured metadata lines (STATUS=OK / REMARKS= / traffic & expiry) + URI must succeed in BOTH forms
        for meta_plain in [
            "STATUS=OK\nREMARKS=TestSub\nsocks5://example.org:1080#Valid1",
            "STATUS=🚀 剩余流量: 100GB\nsocks5://example.org:1080#Valid1",
            "STATUS=🚀 剩余流量: 100 GB\nsocks5://example.org:1080#Valid1",
            "STATUS=剩余流量: 100.5GB\nsocks5://example.org:1080#Valid1",
            "STATUS=到期时间: 2027-01-30\nsocks5://example.org:1080#Valid1",
            "STATUS=512,5 GB remaining\nsocks5://example.org:1080#Valid1",
            "STATUS=500,000 MB remaining\nsocks5://example.org:1080#Valid1",
            "STATUS=500 GB remaining\nsocks5://example.org:1080#Valid1",
            "STATUS=450 days left\nsocks5://example.org:1080#Valid1",
            "MESSAGE=No token required\nsocks5://example.org:1080#Valid1",
            "MESSAGE=Public subscription - no login required\nsocks5://example.org:1080#Valid1",
        ] {
            for meta_input in [
                meta_plain.to_string(),
                B64_STD.encode(meta_plain.as_bytes()),
            ] {
                let converted = parse_remote_subscription_content(&meta_input)
                    .expect("structured metadata node list should succeed");
                let parsed: serde_yaml::Value = serde_yaml::from_str(&converted).unwrap();
                let proxies = parsed.get("proxies").unwrap().as_sequence().unwrap();
                assert_eq!(proxies.len(), 1);
                assert_eq!(
                    proxies[0].get("name").and_then(|v| v.as_str()),
                    Some("Valid1")
                );
            }
        }

        // P2: Clash YAML with harmless "Token" reminder or negated auth notice must pass through unchanged
        let token_notice_yaml =
            "message: 请勿泄露订阅 Token\nproxies:\n  - {name: Demo, type: socks5, server: example.org, port: 1080}\n";
        assert_eq!(
            parse_remote_subscription_content(token_notice_yaml).unwrap(),
            token_notice_yaml
        );
        let no_auth_yaml =
            "message: No authentication required\nproxies:\n  - {name: Demo, type: socks5, server: example.org, port: 1080}\n";
        assert_eq!(
            parse_remote_subscription_content(no_auth_yaml).unwrap(),
            no_auth_yaml
        );

        // P2: Node name containing "Disabled" after `status: OK` must not taint status validation
        let disabled_node_uri_list =
            "status: OK\n  socks5://example.org:1080#HK-UDP-Disabled";
        for input in [
            disabled_node_uri_list.to_string(),
            B64_STD.encode(disabled_node_uri_list.as_bytes()),
        ] {
            let converted = parse_remote_subscription_content(&input)
                .expect("status: OK with #HK-UDP-Disabled node must succeed");
            let parsed: serde_yaml::Value = serde_yaml::from_str(&converted).unwrap();
            let proxies = parsed.get("proxies").unwrap().as_sequence().unwrap();
            assert_eq!(proxies.len(), 1);
            assert_eq!(
                proxies[0].get("name").and_then(|v| v.as_str()),
                Some("HK-UDP-Disabled")
            );
        }

        // P2: YAML merge keys (<<: *base) must be accepted and return original YAML unchanged
        let merge_yaml = "defaults: &base\n  proxies:\n    - {name: Example, type: socks5, server: example.org, port: 1080}\n  rules:\n    - MATCH,Example\n<<: *base\n";
        assert_eq!(
            parse_remote_subscription_content(merge_yaml).unwrap(),
            merge_yaml
        );

        // P2: API error payloads containing null or empty Clash fields must be rejected
        for empty_err_json in [
            r#"{"code":401,"message":"expired","proxies":null}"#,
            r#"{"error":"invalid token","proxies":[]}"#,
        ] {
            assert!(
                parse_remote_subscription_content(empty_err_json).is_err(),
                "API error JSON with empty/null Clash field must be rejected: {empty_err_json}"
            );
        }

        // Rules-only Clash YAML must still pass through unchanged
        let rules_only_yaml = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n";
        assert_eq!(
            parse_remote_subscription_content(rules_only_yaml).unwrap(),
            rules_only_yaml
        );

        // P2: Plaintext node list with non-Clash header and indented URIs must convert instead of passing through as YAML
        let notice_uri_list =
            "notice: valid for 30 days\n  socks5://example.org:1080#Demo\n  socks5://example.net:1080#Demo2";
        let yaml_probe: serde_yaml::Value = serde_yaml::from_str(notice_uri_list).unwrap();
        assert!(
            matches!(yaml_probe, serde_yaml::Value::Mapping(_)),
            "reproducer must parse as YAML Mapping to verify P2 guard"
        );
        for notice_input in [
            notice_uri_list.to_string(),
            B64_STD.encode(notice_uri_list.as_bytes()),
        ] {
            let converted_notice = parse_remote_subscription_content(&notice_input).unwrap();
            let parsed_notice: serde_yaml::Value = serde_yaml::from_str(&converted_notice).unwrap();
            let notice_proxies = parsed_notice.get("proxies").unwrap().as_sequence().unwrap();
            assert_eq!(notice_proxies.len(), 2);
            assert_eq!(
                notice_proxies[0].get("name").and_then(|v| v.as_str()),
                Some("Demo")
            );
            assert_eq!(
                notice_proxies[1].get("name").and_then(|v| v.as_str()),
                Some("Demo2")
            );
            assert_eq!(
                parsed_notice
                    .get("proxy-groups")
                    .unwrap()
                    .as_sequence()
                    .unwrap()
                    .len(),
                2
            );
            assert!(parsed_notice.get("rules").unwrap().as_sequence().is_some());
        }

        // Real Clash YAML using proxy-providers (without proxies) must still pass through unchanged
        let provider_yaml = "proxy-providers:\n  airport:\n    type: http\n    url: https://example.com/p.yaml\n    path: ./p.yaml\n";
        assert_eq!(
            parse_remote_subscription_content(provider_yaml).unwrap(),
            provider_yaml
        );

        // Base64 list with metadata lines, comments, and unsupported scheme still succeeds
        let meta_b64 = B64_STD.encode(
            "# Subscription comment\n\
             STATUS=OK\n\
             REMARKS=TestSub\n\
             ssr://unsupported-sample\n\
             socks5://example.org:1080#Valid1"
                .as_bytes(),
        );
        let converted_meta = parse_remote_subscription_content(&meta_b64).unwrap();
        let parsed_meta: serde_yaml::Value = serde_yaml::from_str(&converted_meta).unwrap();
        assert_eq!(
            parsed_meta.get("proxies").unwrap().as_sequence().unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn fetch_remote_subscription_converts_base64_and_preserves_headers() {
        use base64::engine::general_purpose::STANDARD as B64_STD;
        use base64::Engine as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let body_text = "socks5://127.0.0.1:1080#NodeA\ntrojan://pass@example.com:443?sni=example.com#NodeB";
        let body_b64 = B64_STD.encode(body_text.as_bytes());

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = socket.read(&mut req_buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/plain; charset=utf-8\r\n\
                 Content-Length: {}\r\n\
                 Subscription-Userinfo: upload=1024; download=2048; total=1048576; expire=1798761600\r\n\
                 Profile-Update-Interval: 12\r\n\
                 Content-Disposition: attachment; filename=\"Base64Sub.yaml\"\r\n\
                 Connection: close\r\n\
                 \r\n\
                 {}",
                body_b64.len(),
                body_b64
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });

        let url = format!("http://127.0.0.1:{}/sub", addr.port());
        let fetched = fetch_remote_subscription(&url, None, None, &[])
            .await
            .expect("Base64 remote subscription should succeed");
        server.await.unwrap();

        let parsed: serde_yaml::Value = serde_yaml::from_str(&fetched.yaml_content).unwrap();
        let proxies = parsed.get("proxies").unwrap().as_sequence().unwrap();
        assert_eq!(proxies.len(), 2);
        assert_eq!(proxies[0].get("name").and_then(|v| v.as_str()), Some("NodeA"));
        assert_eq!(proxies[1].get("name").and_then(|v| v.as_str()), Some("NodeB"));
        assert_eq!(fetched.suggested_name.as_deref(), Some("Base64Sub.yaml"));
        assert_eq!(fetched.update_interval_minutes, Some(720));
        let info = fetched.subscription_info.expect("should preserve subscription info");
        assert_eq!(info.upload, 1024);
        assert_eq!(info.download, 2048);
        assert_eq!(info.total, 1_048_576);
        assert_eq!(info.expire, Some(1_798_761_600));
    }
}
