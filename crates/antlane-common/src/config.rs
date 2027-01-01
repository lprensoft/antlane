use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

pub const BUILTIN_MIHOMO_PROXY_ID: Uuid =
    Uuid::from_u128(0x0000_0000_0000_4000_8000_6d69_686f_6d6f);

pub const SYSTEM_UPDATER_RULE_ID: Uuid =
    Uuid::from_u128(0x0000_0000_0000_4000_8000_7379_7375_7064);

pub const DEFAULT_POLICY_RULE_ID: Uuid =
    Uuid::from_u128(0x0000_0000_0000_4000_8000_6465_6670_6f6c);

pub const DEFAULT_PRESET_ID: Uuid =
    Uuid::from_u128(0x0000_0000_0000_4000_8000_6465_6670_7273);

pub const MAX_PRESETS: usize = 32;
pub const MAX_PRESET_NAME_CHARS: usize = 80;

const RUN_SESSION_UUID_PREFIX: u128 = 0x616e_7472_756e_4000_8000_0000_0000_0000;
const RUN_SESSION_UUID_MASK: u128 = 0xffff_ffff_ffff_f000_c000_0000_0000_0000;

/// Allocates a reserved-prefix UUID for an ephemeral `antlane run` session.
pub fn new_run_session_id() -> Uuid {
    let random = Uuid::new_v4().as_u128();
    Uuid::from_u128(RUN_SESSION_UUID_PREFIX | (random & !RUN_SESSION_UUID_MASK))
}

/// Returns whether `id` belongs to the reserved `antlane run` session UUID namespace.
pub fn is_run_session_id(id: Uuid) -> bool {
    (id.as_u128() & RUN_SESSION_UUID_MASK) == RUN_SESSION_UUID_PREFIX
}

const EXIT_GUARD_FAILOVER_UUID_PREFIX: u128 = 0x616e_6567_6662_4000_8000_0000_0000_0000;
const EXIT_GUARD_FAILOVER_UUID_MASK: u128 = 0xffff_ffff_ffff_f000_c000_0000_0000_0000;

/// Derives a deterministic reserved-prefix UUID for a rule's Exit Guard failover target binding.
/// Using a separate binding ID prevents a stale/blocked fallback target from poisoning the
/// primary rule's `direct_blocked_rules` or `stale_rule_bindings`, while still enabling strict
/// Kill Switch sanitization and zero-restart listener pre-mounting for the failover target.
pub fn exit_guard_failover_binding_id(rule_id: Uuid) -> Uuid {
    let raw = rule_id.as_u128();
    let mixed = raw
        ^ (raw >> 54)
        ^ raw
            .rotate_left(29)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    Uuid::from_u128(
        EXIT_GUARD_FAILOVER_UUID_PREFIX | (mixed & !EXIT_GUARD_FAILOVER_UUID_MASK),
    )
}

/// Returns whether `id` belongs to the reserved Exit Guard failover binding UUID namespace.
pub fn is_exit_guard_failover_binding_id(id: Uuid) -> bool {
    (id.as_u128() & EXIT_GUARD_FAILOVER_UUID_MASK) == EXIT_GUARD_FAILOVER_UUID_PREFIX
}

pub const SYSTEM_UPDATER_LISTENER_NAME: &str = "antlane-sys-updater";
pub const MIXED_PORT_LISTENER_NAME: &str = "antlane-mixed";
pub const WSL_PROXY_RULE_ID: Uuid = Uuid::from_u128(0x0000_0000_0000_4000_8000_7773_6c70_7278);
pub const WSL_PROXY_LISTENER_NAME: &str = "antlane-wsl";
pub const WSL_MIXED_LISTENER_PREFIX: &str = "antlane-wsl-mixed";
pub const TRAFFIC_MIXED_PORT_KEY: &str = "__mixed_port__";
pub const TRAFFIC_SYSTEM_UPDATER_KEY: &str = "__system_updater__";
pub const TRAFFIC_WSL_PROXY_KEY: &str = "__wsl_proxy__";
pub const TRAFFIC_APP_RULES_SUMMARY_KEY: &str = "__app_rules_summary__";
pub const TRAFFIC_RUN_SESSION_KEY: &str = "__cli_run__";
pub const TRAFFIC_DEFAULT_POLICY_KEY: &str = "__default_policy__";
pub const TRAFFIC_OTHER_DOMAINS_KEY: &str = "__other_domains__";
pub const TRAFFIC_UNRESOLVED_DOMAIN_KEY: &str = "__unresolved_domain__";

pub const KS_RULES_LISTENER_NAME: &str = "antlane-ks-rules";
pub const KS_SUBRULE_NAME: &str = "antlane-ks-subrules";
pub const KS_AUTO_GROUP_PREFIX: &str = "antlane-ks-g-";
pub const KS_PROXY_CLONE_PREFIX: &str = "antlane-ks-p-";
pub const KS_SUBRULE_PREFIX: &str = "antlane-ks-sub-";

pub const QUIC_RULES_LISTENER_NAME: &str = "antlane-quic-rules";
pub const QUIC_SUBRULE_NAME: &str = "antlane-quic-subrules";
pub const QUIC_SUBRULE_PREFIX: &str = "antlane-quic-sub-";
pub const KS_QUIC_RULES_LISTENER_NAME: &str = "antlane-ks-quic-rules";
pub const KS_QUIC_SUBRULE_NAME: &str = "antlane-ks-quic-subrules";
pub const KS_QUIC_SUBRULE_PREFIX: &str = "antlane-ks-quic-sub-";
pub const MAX_LAN_DIRECT_TARGETS: usize = 32;

pub const SPLIT_DIRECT_LISTENER_NAME: &str = "antlane-split-direct";
pub const MAX_BATCH_RULES: usize = 64;
pub const MAX_SPLIT_LANES_PER_RULE: usize = 16;
pub const MAX_SPLIT_LANE_PATTERNS: usize = 64;
pub const MAX_FLOW_IP_TARGETS: usize = 64;
pub const MAX_FLOW_PORTS: usize = 64;

pub const MAX_EXIT_GUARD_COUNTRIES: usize = 64;
pub const EXIT_GUARD_AI_SERVICES: &[&str] = &["chatgpt", "claude", "gemini"];
pub const EXIT_GUARD_ALLOWED_INTERVALS_MINUTES: &[u16] = &[5, 10, 15, 30];
pub const EXIT_GUARD_MIN_ERROR_THRESHOLD: u8 = 1;
pub const EXIT_GUARD_MAX_ERROR_THRESHOLD: u8 = 5;

pub const MAX_PROCESS_FILTER_PATTERNS: usize = 16;
pub const MAX_PROCESS_FILTER_PATTERN_CHARS: usize = 256;
pub const MAX_PROCESS_FILTER_CWD_PREFIXES: usize = 16;
pub const SHARED_RUNTIME_EXE_NAMES: &[&str] = &[
    "node.exe",
    "python.exe",
    "pythonw.exe",
    "bun.exe",
    "deno.exe",
    "uv.exe",
    "pwsh.exe",
    "powershell.exe",
    "cmd.exe",
    "java.exe",
];

pub fn is_shared_runtime_exe_name(name: &str) -> bool {
    let base = name
        .trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    SHARED_RUNTIME_EXE_NAMES.contains(&base.as_str())
}

pub const CUSTOM_PROXY_MIHOMO_PREFIX: &str = "antlane-custom-";
pub const CROSS_PROFILE_NODE_PREFIX: &str = "antlane-xp-";
pub const CROSS_PROFILE_NODE_KIND_PREFIX: &str = "antlane-xp-n-";
pub const CROSS_PROFILE_PROVIDER_KIND_PREFIX: &str = "antlane-xp-p-";
pub const CROSS_PROFILE_PROVIDER_NODE_PREFIX: &str = "antlane-xp-m-";
pub const MAX_CUSTOM_LISTENERS: usize = 16;
pub const CUSTOM_LISTENER_PREFIX: &str = "antlane-in-";
pub const TRAFFIC_CUSTOM_LISTENER_PREFIX: &str = "__inbound__:";
pub const PASSWORD_MASK: &str = "********";

pub const BUILTIN_TEMPLATE_CLASH_FILTER_ID: Uuid =
    Uuid::from_u128(0x0000_0000_0000_4000_8000_7470_6c66_696c);
pub const BUILTIN_TEMPLATE_CLASH_MINIMAL_ID: Uuid =
    Uuid::from_u128(0x0000_0000_0000_4000_8000_7470_6c6d_696e);

/// Deterministic outbound proxy node name injected into built-in mihomo's `runtime.yaml`
/// for a user-managed dedicated SOCKS5/HTTP server.
pub fn custom_proxy_mihomo_name(proxy_id: Uuid) -> String {
    format!("{CUSTOM_PROXY_MIHOMO_PREFIX}{}", proxy_id.simple())
}

/// Parses an injected dedicated server node name (`antlane-custom-<32-hex>`) back into its UUID.
pub fn parse_custom_proxy_mihomo_name(name: &str) -> Option<Uuid> {
    let trimmed = name.trim();
    let hex = trimmed.strip_prefix(CUSTOM_PROXY_MIHOMO_PREFIX)?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Uuid::parse_str(hex).ok()
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = (u32::from(input[i]) << 16)
            | (u32::from(input[i + 1]) << 8)
            | u32::from(input[i + 2]);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = u32::from(input[i]) << 16;
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
    } else if rem == 2 {
        let n = (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

fn b64url_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(b - b'0') + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn base64url_decode_nopad(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let a = b64url_val(bytes[i])?;
        let b = b64url_val(bytes[i + 1])?;
        let c = b64url_val(bytes[i + 2])?;
        let d = b64url_val(bytes[i + 3])?;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let a = b64url_val(bytes[i])?;
        let b = b64url_val(bytes[i + 1])?;
        if (b & 0x0f) != 0 {
            return None;
        }
        let n = (a << 18) | (b << 12);
        out.push(((n >> 16) & 0xff) as u8);
    } else if rem == 3 {
        let a = b64url_val(bytes[i])?;
        let b = b64url_val(bytes[i + 1])?;
        let c = b64url_val(bytes[i + 2])?;
        if (c & 0x03) != 0 {
            return None;
        }
        let n = (a << 18) | (b << 12) | (c << 6);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
    }
    // Enforce canonical encoding
    if base64url_encode_nopad(&out) != input {
        return None;
    }
    Some(out)
}

/// Returns whether `name` starts with the reserved cross-profile node prefix (`antlane-xp-`).
pub fn is_cross_profile_mihomo_name(name: &str) -> bool {
    name.trim()
        .to_ascii_lowercase()
        .starts_with(CROSS_PROFILE_NODE_PREFIX)
}

fn is_valid_cross_profile_raw_node_name(node_name: &str) -> bool {
    if node_name.trim().is_empty() || node_name.chars().any(|c| c.is_control()) {
        return false;
    }
    let lower = node_name.trim().to_ascii_lowercase();
    !lower.starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
        && !lower.starts_with(CROSS_PROFILE_NODE_PREFIX)
}

/// Deterministic internal proxy node name injected into built-in mihomo's `runtime.yaml`
/// for a static node referenced from another (or pinned) subscription profile.
pub fn cross_profile_node_mihomo_name(profile_id: Uuid, node_name: &str) -> Option<String> {
    if !is_valid_cross_profile_raw_node_name(node_name) {
        return None;
    }
    let encoded = base64url_encode_nopad(node_name.as_bytes());
    let candidate = format!(
        "{CROSS_PROFILE_NODE_KIND_PREFIX}{}-{encoded}",
        profile_id.simple()
    );
    if candidate.chars().count() > 512 {
        return None;
    }
    Some(candidate)
}

/// Parses an injected cross-profile static node name (`antlane-xp-n-<32-hex>-<base64url>`)
/// back into `(profile_id, node_name)`.
pub fn parse_cross_profile_node_mihomo_name(name: &str) -> Option<(Uuid, String)> {
    let trimmed = name.trim();
    if trimmed.chars().count() > 512 {
        return None;
    }
    let rest = trimmed.strip_prefix(CROSS_PROFILE_NODE_KIND_PREFIX)?;
    if rest.len() <= 33 {
        return None;
    }
    let (hex, tail) = rest.split_at_checked(32)?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let encoded = tail.strip_prefix('-')?;
    let profile_id = Uuid::parse_str(hex).ok()?;
    let decoded_bytes = base64url_decode_nopad(encoded)?;
    let node_name = String::from_utf8(decoded_bytes).ok()?;
    if !is_valid_cross_profile_raw_node_name(&node_name) {
        return None;
    }
    Some((profile_id, node_name))
}

fn is_valid_cross_profile_raw_provider_name(provider_name: &str) -> bool {
    if provider_name.trim().is_empty() || provider_name.chars().any(|c| c.is_control()) {
        return false;
    }
    let lower = provider_name.trim().to_ascii_lowercase();
    !lower.starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
        && !lower.starts_with(CROSS_PROFILE_NODE_PREFIX)
        && !lower.starts_with("antlane-ks-")
}

/// Deterministic internal proxy-provider name injected into built-in mihomo's `runtime.yaml`
/// for a `proxy-providers` entry referenced from a pinned subscription profile.
pub fn cross_profile_provider_mihomo_name(profile_id: Uuid, provider_name: &str) -> Option<String> {
    if !is_valid_cross_profile_raw_provider_name(provider_name) {
        return None;
    }
    let encoded = base64url_encode_nopad(provider_name.as_bytes());
    let candidate = format!(
        "{CROSS_PROFILE_PROVIDER_KIND_PREFIX}{}-{encoded}",
        profile_id.simple()
    );
    if candidate.chars().count() > 512 {
        return None;
    }
    Some(candidate)
}

/// Parses an injected cross-profile provider name (`antlane-xp-p-<32-hex>-<base64url>`)
/// back into `(profile_id, provider_name)`.
pub fn parse_cross_profile_provider_mihomo_name(name: &str) -> Option<(Uuid, String)> {
    let trimmed = name.trim();
    if trimmed.chars().count() > 512 {
        return None;
    }
    let rest = trimmed.strip_prefix(CROSS_PROFILE_PROVIDER_KIND_PREFIX)?;
    if rest.len() <= 33 {
        return None;
    }
    let (hex, tail) = rest.split_at_checked(32)?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let encoded = tail.strip_prefix('-')?;
    let profile_id = Uuid::parse_str(hex).ok()?;
    let decoded_bytes = base64url_decode_nopad(encoded)?;
    let provider_name = String::from_utf8(decoded_bytes).ok()?;
    if !is_valid_cross_profile_raw_provider_name(&provider_name) {
        return None;
    }
    Some((profile_id, provider_name))
}

/// Prefix injected via `override.additional-prefix` onto nodes loaded from a pinned profile's
/// `proxy-providers`, isolating them from active-profile nodes and other pinned profiles.
pub fn cross_profile_provider_node_prefix(profile_id: Uuid) -> String {
    format!("{CROSS_PROFILE_PROVIDER_NODE_PREFIX}{}-", profile_id.simple())
}

/// Parses an injected cross-profile provider node name (`antlane-xp-m-<32-hex>-<raw-name>`)
/// back into `(profile_id, raw_name)`.
pub fn parse_cross_profile_provider_node_mihomo_name(name: &str) -> Option<(Uuid, &str)> {
    let trimmed = name.trim();
    let rest = trimmed.strip_prefix(CROSS_PROFILE_PROVIDER_NODE_PREFIX)?;
    if rest.len() <= 33 {
        return None;
    }
    let (hex, tail) = rest.split_at_checked(32)?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let raw_name = tail.strip_prefix('-')?;
    if raw_name.is_empty() || raw_name.chars().any(|c| c.is_control()) {
        return None;
    }
    let profile_id = Uuid::parse_str(hex).ok()?;
    Some((profile_id, raw_name))
}

/// Deterministic listener name injected into built-in mihomo's `runtime.yaml`
/// for a user-managed custom inbound listener.
pub fn custom_listener_mihomo_name(id: Uuid) -> String {
    format!("{CUSTOM_LISTENER_PREFIX}{}", id.simple())
}

/// Parses an injected custom inbound listener name (`antlane-in-<32-hex>`) back into its UUID.
pub fn parse_custom_listener_mihomo_name(name: &str) -> Option<Uuid> {
    let trimmed = name.trim();
    let hex = trimmed.strip_prefix(CUSTOM_LISTENER_PREFIX)?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Uuid::parse_str(hex).ok()
}

/// Deterministic traffic statistics bucket key for a managed custom inbound listener.
pub fn traffic_custom_listener_key(id: Uuid) -> String {
    format!("{TRAFFIC_CUSTOM_LISTENER_PREFIX}{}", id.simple())
}

/// Parses a custom inbound listener traffic key (`__inbound__:<32-hex>`) back into its UUID.
pub fn parse_traffic_custom_listener_key(key: &str) -> Option<Uuid> {
    let trimmed = key.trim();
    let hex = trimmed.strip_prefix(TRAFFIC_CUSTOM_LISTENER_PREFIX)?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Uuid::parse_str(hex).ok()
}

/// Deterministic internal SOCKS5 username identifying traffic matched to a specific `AppRule`
/// so built-in mihomo can route that application via `IN-USER,<username>,<target>`.
pub fn mihomo_rule_username(rule_id: Uuid) -> String {
    format!("antlane-r-{}", rule_id.simple())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MihomoMode {
    #[default]
    Rule,
    Global,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MihomoLogLevel {
    Silent,
    Error,
    Warning,
    #[default]
    Info,
    Debug,
}

impl MihomoLogLevel {
    pub fn as_mihomo_str(self) -> &'static str {
        match self {
            Self::Silent => "silent",
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MixedDefaultPolicy {
    #[default]
    Rule,
    Direct,
    Proxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsProxyScope {
    #[default]
    Off,
    ControlledApps,
    SystemTransparent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsEnhancedMode {
    #[default]
    RedirHost,
    FakeIp,
}

pub fn default_dns_default_nameservers() -> Vec<String> {
    vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
}

pub fn default_dns_nameservers() -> Vec<String> {
    vec![
        "https://doh.pub/dns-query".to_string(),
        "https://dns.alidns.com/dns-query".to_string(),
    ]
}

pub fn default_dns_fallback() -> Vec<String> {
    vec![
        "https://1.1.1.1/dns-query".to_string(),
        "https://8.8.8.8/dns-query".to_string(),
    ]
}

pub fn default_dns_fake_ip_filter() -> Vec<String> {
    vec![
        "*.lan".to_string(),
        "*.local".to_string(),
        "*.localhost".to_string(),
        "*.home.arpa".to_string(),
        "localhost.ptlogin2.qq.com".to_string(),
        "dns.msftncsi.com".to_string(),
        "www.msftncsi.com".to_string(),
        "www.msftconnecttest.com".to_string(),
        "time.*.com".to_string(),
        "time.*.gov".to_string(),
        "time.*.edu.cn".to_string(),
        "time.*.apple.com".to_string(),
        "time1.*.com".to_string(),
        "ntp.*.com".to_string(),
        "stun.*.*".to_string(),
        "stun.*.*.*".to_string(),
        "+.stun.*.*".to_string(),
        "+.stun.*.*.*".to_string(),
        "*.mcdn.bilivideo.cn".to_string(),
        "WORKGROUP".to_string(),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsNameserverPolicyEntry {
    pub pattern: String,
    pub servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoDnsConfig {
    #[serde(default)]
    pub scope: DnsProxyScope,
    #[serde(default)]
    pub enhanced_mode: DnsEnhancedMode,
    #[serde(default = "default_true")]
    pub block_dot_853: bool,
    #[serde(default)]
    pub fail_closed: bool,
    #[serde(default = "default_dns_default_nameservers")]
    pub default_nameservers: Vec<String>,
    #[serde(default = "default_dns_nameservers")]
    pub nameservers: Vec<String>,
    #[serde(default = "default_dns_fallback")]
    pub fallback: Vec<String>,
    #[serde(default = "default_dns_fake_ip_filter")]
    pub fake_ip_filter: Vec<String>,
    #[serde(default)]
    pub nameserver_policy: Vec<DnsNameserverPolicyEntry>,
    #[serde(default)]
    pub sync_windows_nrpt: bool,
}

impl Default for MihomoDnsConfig {
    fn default() -> Self {
        Self {
            scope: DnsProxyScope::Off,
            enhanced_mode: DnsEnhancedMode::RedirHost,
            block_dot_853: true,
            fail_closed: false,
            default_nameservers: default_dns_default_nameservers(),
            nameservers: default_dns_nameservers(),
            fallback: default_dns_fallback(),
            fake_ip_filter: default_dns_fake_ip_filter(),
            nameserver_policy: Vec::new(),
            sync_windows_nrpt: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileSourceType {
    Remote,
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SubscriptionUserInfo {
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub expire: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoProfile {
    pub id: Uuid,
    pub name: String,
    pub source_type: ProfileSourceType,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub update_interval_minutes: u32,
    #[serde(default)]
    pub use_proxy_for_update: bool,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub subscription_info: Option<SubscriptionUserInfo>,
    #[serde(default)]
    pub home_page: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingTemplateKind {
    Builtin,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingTemplate {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub kind: RoutingTemplateKind,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub group_count: usize,
    #[serde(default)]
    pub rule_provider_count: usize,
    #[serde(default)]
    pub rule_count: usize,
    #[serde(default)]
    pub has_sniffer: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingTemplateDetail {
    pub template: RoutingTemplate,
    pub yaml_content: String,
    #[serde(default)]
    pub redacted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionRoutingState {
    Available,
    #[default]
    NoRouting,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionRoutingUnavailableReason {
    EmptyProfile,
    TooLarge,
    InvalidYaml,
    InvalidRouting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct SubscriptionRoutingSummary {
    #[serde(default)]
    pub state: SubscriptionRoutingState,
    #[serde(default)]
    pub has_routing: bool,
    #[serde(default)]
    pub extractable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<SubscriptionRoutingUnavailableReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default)]
    pub group_count: usize,
    #[serde(default)]
    pub rule_provider_count: usize,
    #[serde(default)]
    pub rule_count: usize,
    #[serde(default)]
    pub has_sniffer: bool,
}

impl<'de> Deserialize<'de> for SubscriptionRoutingSummary {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct SubscriptionRoutingSummaryWire {
            #[serde(default)]
            state: Option<SubscriptionRoutingState>,
            #[serde(default)]
            has_routing: bool,
            #[serde(default)]
            extractable: Option<bool>,
            #[serde(default)]
            error_code: Option<SubscriptionRoutingUnavailableReason>,
            #[serde(default)]
            error_message: Option<String>,
            #[serde(default)]
            group_count: usize,
            #[serde(default)]
            rule_provider_count: usize,
            #[serde(default)]
            rule_count: usize,
            #[serde(default)]
            has_sniffer: bool,
        }

        let wire = SubscriptionRoutingSummaryWire::deserialize(deserializer)?;
        let state = wire.state.unwrap_or(if wire.has_routing {
            SubscriptionRoutingState::Available
        } else {
            SubscriptionRoutingState::NoRouting
        });
        let extractable = wire
            .extractable
            .unwrap_or_else(|| matches!(state, SubscriptionRoutingState::Available));

        Ok(Self {
            state,
            has_routing: wire.has_routing,
            extractable,
            error_code: wire.error_code,
            error_message: wire.error_message,
            group_count: wire.group_count,
            rule_provider_count: wire.rule_provider_count,
            rule_count: wire.rule_count,
            has_sniffer: wire.has_sniffer,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub custom_binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundled_binary_name: Option<String>,
    #[serde(default)]
    pub mode: MihomoMode,
    #[serde(default)]
    pub log_level: MihomoLogLevel,
    #[serde(default)]
    pub mixed_port_enabled: bool,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default)]
    pub mixed_allow_lan: bool,
    #[serde(default)]
    pub mixed_default_policy: MixedDefaultPolicy,
    #[serde(default)]
    pub active_profile_id: Option<Uuid>,
    #[serde(default)]
    pub active_profile_name: Option<String>,
    #[serde(default)]
    pub active_routing_template_id: Option<Uuid>,
    #[serde(default)]
    pub active_routing_template_name: Option<String>,
    #[serde(default = "default_delay_test_url")]
    pub delay_test_url: String,
    #[serde(default = "default_delay_test_timeout_ms")]
    pub delay_test_timeout_ms: u32,
    #[serde(default = "default_true")]
    pub unified_delay: bool,
    #[serde(default)]
    pub dns: MihomoDnsConfig,
    #[serde(default)]
    pub custom_rules: Vec<String>,
}

impl Default for MihomoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            custom_binary_path: None,
            bundled_binary_name: None,
            mode: MihomoMode::Rule,
            log_level: MihomoLogLevel::Info,
            mixed_port_enabled: false,
            mixed_port: default_mixed_port(),
            mixed_allow_lan: false,
            mixed_default_policy: MixedDefaultPolicy::Rule,
            active_profile_id: None,
            active_profile_name: None,
            active_routing_template_id: None,
            active_routing_template_name: None,
            delay_test_url: default_delay_test_url(),
            delay_test_timeout_ms: default_delay_test_timeout_ms(),
            unified_delay: true,
            dns: MihomoDnsConfig::default(),
            custom_rules: Vec::new(),
        }
    }
}

fn default_mixed_port() -> u16 {
    7897
}

fn default_delay_test_url() -> String {
    "https://www.gstatic.com/generate_204".to_string()
}

fn default_delay_test_timeout_ms() -> u32 {
    5000
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    Socks5,
    Http,
    MihomoNode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyServerConfig {
    pub id: Uuid,
    pub name: String,
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default = "default_true")]
    pub udp_enabled: bool,
    #[serde(default)]
    pub probe_target: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_node_yaml: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_node_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<String>,
}

impl ProxyServerConfig {
    pub fn is_mihomo_node(&self) -> bool {
        self.protocol == ProxyProtocol::MihomoNode
    }

    pub fn has_dialer_proxy(&self) -> bool {
        self.dialer_proxy
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    }

    pub fn requires_mihomo_core(&self) -> bool {
        self.is_mihomo_node() || self.has_dialer_proxy()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    ExecutablePath,
    DirectoryPrefix,
    ProcessName,
    PackageFamily,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemUpdaterProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_proxy_id: Option<Uuid>,
    #[serde(default = "default_true")]
    pub bypass_microsoft_update: bool,
}

impl Default for SystemUpdaterProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            target_override: None,
            fallback_proxy_id: None,
            bypass_microsoft_update: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WslProxyMode {
    Auto,
    Transparent,
    #[default]
    Port,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: WslProxyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_proxy_id: Option<Uuid>,
    #[serde(default = "default_true")]
    pub proxy_dns: bool,
    #[serde(default = "default_true")]
    pub bypass_lan: bool,
    #[serde(default = "default_true")]
    pub port_enabled: bool,
    #[serde(default = "default_wsl_proxy_port")]
    pub port: u16,
}

fn default_wsl_proxy_port() -> u16 {
    7898
}

impl Default for WslProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: WslProxyMode::Port,
            target_override: None,
            fallback_proxy_id: None,
            proxy_dns: true,
            bypass_lan: true,
            port_enabled: true,
            port: default_wsl_proxy_port(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InboundListenerProtocol {
    #[default]
    Mixed,
    Socks5,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InboundListenScope {
    #[default]
    Loopback,
    Lan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomListenerConfig {
    pub id: Uuid,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: InboundListenerProtocol,
    pub port: u16,
    #[serde(default)]
    pub listen_scope: InboundListenScope,
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_override: Option<String>,
    #[serde(default = "default_true")]
    pub bypass_lan: bool,
    #[serde(default)]
    pub fail_closed: bool,
}

impl CustomListenerConfig {
    /// Returns a deterministic non-secret fingerprint of this listener's runtime-effective configuration.
    pub fn runtime_fingerprint(&self) -> String {
        let has_user = self
            .username
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_pass = self.password.as_deref().is_some_and(|s| !s.is_empty());
        custom_listener_config_fingerprint(
            self.protocol,
            self.port,
            self.listen_scope,
            self.udp,
            has_user && has_pass,
            self.target_override.as_deref(),
            self.bypass_lan,
            self.fail_closed,
        )
    }

    /// Converts this listener config into a credential-redacted summary safe for standard users.
    pub fn to_redacted(&self) -> RedactedCustomListenerInfo {
        let has_user = self
            .username
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_pass = self.password.as_deref().is_some_and(|s| !s.is_empty());
        let has_auth = has_user && has_pass;
        RedactedCustomListenerInfo {
            id: self.id,
            name: self.name.clone(),
            enabled: self.enabled,
            protocol: self.protocol,
            port: self.port,
            listen_scope: self.listen_scope,
            udp: self.udp,
            has_auth,
            target_override: self.target_override.clone(),
            bypass_lan: self.bypass_lan,
            fail_closed: self.fail_closed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CustomListenerRuntimeStatus {
    pub id: Uuid,
    #[serde(default)]
    pub listening: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<InboundListenerProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_fingerprint: Option<String>,
    #[serde(default)]
    pub target_stale: bool,
    #[serde(default)]
    pub blocked_by_fail_closed: bool,
    #[serde(default)]
    pub firewall_rule_synced: bool,
    #[serde(default)]
    pub lan_suppressed_by_guard: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Computes a deterministic 64-bit FNV-1a non-secret fingerprint (16 lowercase hex chars)
/// for a custom inbound listener's runtime-effective configuration.
///
/// Never includes raw credentials (`username`/`password`) — only the boolean `has_auth`.
#[allow(clippy::too_many_arguments)]
pub fn custom_listener_config_fingerprint(
    protocol: InboundListenerProtocol,
    port: u16,
    listen_scope: InboundListenScope,
    udp: bool,
    has_auth: bool,
    target_override: Option<&str>,
    bypass_lan: bool,
    fail_closed: bool,
) -> String {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut hash = FNV_OFFSET_BASIS;
    let feed = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(FNV_PRIME);
        }
    };

    let proto_byte = match protocol {
        InboundListenerProtocol::Mixed => 0u8,
        InboundListenerProtocol::Socks5 => 1u8,
        InboundListenerProtocol::Http => 2u8,
    };
    let scope_byte = match listen_scope {
        InboundListenScope::Loopback => 0u8,
        InboundListenScope::Lan => 1u8,
    };
    let effective_udp = protocol != InboundListenerProtocol::Http && udp;
    let target = target_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("");

    feed(&mut hash, &[proto_byte]);
    feed(&mut hash, &port.to_le_bytes());
    feed(&mut hash, &[scope_byte]);
    feed(&mut hash, &[u8::from(effective_udp)]);
    feed(&mut hash, &[u8::from(has_auth)]);
    feed(&mut hash, &(target.len() as u64).to_le_bytes());
    feed(&mut hash, target.as_bytes());
    feed(&mut hash, &[u8::from(bypass_lan)]);
    feed(&mut hash, &[u8::from(fail_closed)]);

    format!("{hash:016x}")
}

/// Returns whether a runtime status entry is actively listening on the exact configured
/// protocol, scope, port, and (when both sides report one) non-secret config fingerprint.
pub fn custom_listener_runtime_matches_config(
    protocol: InboundListenerProtocol,
    listen_scope: InboundListenScope,
    port: u16,
    expected_fingerprint: Option<&str>,
    rt: &CustomListenerRuntimeStatus,
) -> bool {
    if port == 0 || !rt.listening {
        return false;
    }
    let expected_ip = match listen_scope {
        InboundListenScope::Loopback => "127.0.0.1",
        InboundListenScope::Lan if rt.lan_suppressed_by_guard => "127.0.0.1",
        InboundListenScope::Lan => "0.0.0.0",
    };
    let expected_addr = format!("{expected_ip}:{port}");
    if rt.listen_addr.as_deref().map(str::trim) != Some(expected_addr.as_str()) {
        return false;
    }
    if let Some(actual_proto) = rt.protocol {
        if actual_proto != protocol {
            return false;
        }
    }
    if let (Some(actual_fp), Some(exp_fp)) = (rt.config_fingerprint.as_deref(), expected_fingerprint)
    {
        if actual_fp != exp_fp {
            return false;
        }
    }
    true
}

/// Credential-redacted custom inbound listener summary exposed to standard-user sessions.
/// Never contains `username` or `password`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedCustomListenerInfo {
    pub id: Uuid,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: InboundListenerProtocol,
    pub port: u16,
    #[serde(default)]
    pub listen_scope: InboundListenScope,
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default)]
    pub has_auth: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_override: Option<String>,
    #[serde(default = "default_true")]
    pub bypass_lan: bool,
    #[serde(default)]
    pub fail_closed: bool,
}

impl RedactedCustomListenerInfo {
    /// Returns the same deterministic non-secret fingerprint as `CustomListenerConfig::runtime_fingerprint`.
    pub fn runtime_fingerprint(&self) -> String {
        custom_listener_config_fingerprint(
            self.protocol,
            self.port,
            self.listen_scope,
            self.udp,
            self.has_auth,
            self.target_override.as_deref(),
            self.bypass_lan,
            self.fail_closed,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleAction {
    Proxy { proxy_id: Uuid },
    Direct,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectBypassConfig {
    #[serde(default)]
    pub lan_targets: Vec<String>,
    #[serde(default = "default_true")]
    pub exclude_default_gateway: bool,
    #[serde(default)]
    pub allow_during_kill_switch: bool,
}

impl Default for DirectBypassConfig {
    fn default() -> Self {
        Self {
            lan_targets: Vec::new(),
            exclude_default_gateway: true,
            allow_during_kill_switch: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SplitLaneCombineMode {
    #[default]
    Any,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SplitLaneTarget {
    #[default]
    BuiltinAuto,
    Proxy {
        mihomo_target: String,
    },
    Direct,
    Block,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowTargetCriteria {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_presets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
}

fn parse_ipv4_trailing_wildcard_cidr(s: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    if !s.contains('*') || s.contains('/') || s.contains('-') {
        return None;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if !(2..=4).contains(&parts.len()) {
        return None;
    }
    let mut octets = [0u8; 4];
    let mut leading_count = 0usize;
    let mut seen_wildcard = false;
    for part in parts {
        if part == "*" {
            seen_wildcard = true;
            continue;
        }
        if seen_wildcard || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        let val: u8 = part.parse().ok()?;
        octets[leading_count] = val;
        leading_count += 1;
    }
    if leading_count == 0 || !seen_wildcard {
        return None;
    }
    let prefix = (leading_count * 8) as u8;
    Some((std::net::Ipv4Addr::from(octets), prefix))
}

fn mask_ipv4(ip: std::net::Ipv4Addr, prefix: u8) -> std::net::Ipv4Addr {
    let mask = if prefix == 0 {
        0u32
    } else if prefix >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix)
    };
    std::net::Ipv4Addr::from(u32::from(ip) & mask)
}

fn mask_ipv6(ip: std::net::Ipv6Addr, prefix: u8) -> std::net::Ipv6Addr {
    let mask = if prefix == 0 {
        0u128
    } else if prefix >= 128 {
        u128::MAX
    } else {
        !0u128 << (128 - prefix)
    };
    std::net::Ipv6Addr::from(u128::from(ip) & mask)
}

/// Normalizes and validates a flow IP target specification.
/// Supported forms:
/// - Single IPv4 or IPv6 address (canonical string)
/// - CIDR (`ip/prefix`, rejecting `/0`, canonicalized to masked network address)
/// - Same-family IP range (`start-end`, `start <= end`, collapsing `ip-ip` to `ip`)
/// - Proxifier-style IPv4 trailing wildcard (`192.168.1.*` -> `192.168.1.0/24`, `10.*` -> `10.0.0.0/8`)
pub fn normalize_flow_ip_target(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > 128
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    if let Some((addr_s, prefix_s)) = trimmed.split_once('/') {
        if prefix_s.is_empty()
            || prefix_s.contains('/')
            || !prefix_s.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let prefix: u8 = prefix_s.parse().ok()?;
        if prefix == 0 {
            return None;
        }
        let addr: std::net::IpAddr = addr_s.parse().ok()?;
        return match addr {
            std::net::IpAddr::V4(v4) if prefix <= 32 => {
                Some(format!("{}/{}", mask_ipv4(v4, prefix), prefix))
            }
            std::net::IpAddr::V6(v6) if prefix <= 128 => {
                Some(format!("{}/{}", mask_ipv6(v6, prefix), prefix))
            }
            _ => None,
        };
    }
    if let Some((start_s, end_s)) = trimmed.split_once('-') {
        if start_s.is_empty() || end_s.is_empty() || end_s.contains('-') {
            return None;
        }
        let start: std::net::IpAddr = start_s.parse().ok()?;
        let end: std::net::IpAddr = end_s.parse().ok()?;
        return match (start, end) {
            (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => {
                let (au, bu) = (u32::from(a), u32::from(b));
                if au > bu {
                    return None;
                }
                if au == bu {
                    Some(a.to_string())
                } else {
                    Some(format!("{a}-{b}"))
                }
            }
            (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
                let (au, bu) = (u128::from(a), u128::from(b));
                if au > bu {
                    return None;
                }
                if au == bu {
                    Some(a.to_string())
                } else {
                    Some(format!("{a}-{b}"))
                }
            }
            _ => None,
        };
    }
    if let Some((net, prefix)) = parse_ipv4_trailing_wildcard_cidr(trimmed) {
        return Some(format!("{net}/{prefix}"));
    }
    if trimmed.contains('*') {
        return None;
    }
    let ip: std::net::IpAddr = trimmed.parse().ok()?;
    Some(ip.to_string())
}

/// Matches a normalized or raw flow IP target specification against `ip`.
pub fn match_flow_ip_target(spec: &str, ip: std::net::IpAddr) -> bool {
    let s = spec.trim();
    if s.is_empty() {
        return false;
    }
    if let Some((addr_s, prefix_s)) = s.split_once('/') {
        if prefix_s.is_empty()
            || prefix_s.contains('/')
            || !prefix_s.bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
        let Ok(prefix) = prefix_s.parse::<u8>() else {
            return false;
        };
        if prefix == 0 {
            return false;
        }
        let Ok(net) = addr_s.parse::<std::net::IpAddr>() else {
            return false;
        };
        return match (net, ip) {
            (std::net::IpAddr::V4(n), std::net::IpAddr::V4(t)) if prefix <= 32 => {
                mask_ipv4(n, prefix) == mask_ipv4(t, prefix)
            }
            (std::net::IpAddr::V6(n), std::net::IpAddr::V6(t)) if prefix <= 128 => {
                mask_ipv6(n, prefix) == mask_ipv6(t, prefix)
            }
            _ => false,
        };
    }
    if let Some((start_s, end_s)) = s.split_once('-') {
        if start_s.is_empty() || end_s.is_empty() || end_s.contains('-') {
            return false;
        }
        let (Ok(start), Ok(end)) = (
            start_s.parse::<std::net::IpAddr>(),
            end_s.parse::<std::net::IpAddr>(),
        ) else {
            return false;
        };
        return match (start, end, ip) {
            (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b), std::net::IpAddr::V4(t)) => {
                let (au, bu, tu) = (u32::from(a), u32::from(b), u32::from(t));
                au <= bu && au <= tu && tu <= bu
            }
            (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b), std::net::IpAddr::V6(t)) => {
                let (au, bu, tu) = (u128::from(a), u128::from(b), u128::from(t));
                au <= bu && au <= tu && tu <= bu
            }
            _ => false,
        };
    }
    if let Some((net, prefix)) = parse_ipv4_trailing_wildcard_cidr(s) {
        return match ip {
            std::net::IpAddr::V4(t) => mask_ipv4(net, prefix) == mask_ipv4(t, prefix),
            std::net::IpAddr::V6(_) => false,
        };
    }
    s.parse::<std::net::IpAddr>().ok() == Some(ip)
}

/// Normalizes and validates a port or port range (`1..=65535`).
pub fn normalize_flow_port_spec(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if let Some((start_s, end_s)) = trimmed.split_once('-') {
        if start_s.is_empty()
            || end_s.is_empty()
            || end_s.contains('-')
            || !start_s.bytes().all(|b| b.is_ascii_digit())
            || !end_s.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let start: u16 = start_s.parse().ok()?;
        let end: u16 = end_s.parse().ok()?;
        if start == 0 || end == 0 || start > end {
            return None;
        }
        if start == end {
            Some(start.to_string())
        } else {
            Some(format!("{start}-{end}"))
        }
    } else {
        if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u16 = trimmed.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some(port.to_string())
    }
}

/// Matches a normalized or raw port specification against `port`.
pub fn match_flow_port_spec(spec: &str, port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let s = spec.trim();
    if s.is_empty() {
        return false;
    }
    if let Some((start_s, end_s)) = s.split_once('-') {
        if !start_s.bytes().all(|b| b.is_ascii_digit())
            || !end_s.bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
        let (Ok(start), Ok(end)) = (start_s.parse::<u16>(), end_s.parse::<u16>()) else {
            return false;
        };
        start >= 1 && start <= end && start <= port && port <= end
    } else if s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse::<u16>().ok() == Some(port)
    } else {
        false
    }
}

impl FlowTargetCriteria {
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
            && self.domain_presets.is_empty()
            && self.ip_targets.is_empty()
            && self.ports.is_empty()
    }

    pub fn has_host_criteria(&self) -> bool {
        !self.domains.is_empty() || !self.domain_presets.is_empty() || !self.ip_targets.is_empty()
    }

    pub fn has_domain_criteria(&self) -> bool {
        !self.domains.is_empty() || !self.domain_presets.is_empty()
    }

    pub fn matches_port(&self, port: u16) -> bool {
        self.ports.is_empty() || self.ports.iter().any(|p| match_flow_port_spec(p, port))
    }

    pub fn matches_ip(&self, ip: std::net::IpAddr) -> bool {
        self.ip_targets
            .iter()
            .any(|spec| match_flow_ip_target(spec, ip))
    }

    pub fn matches_domain(&self, domain: &str) -> bool {
        if self
            .domains
            .iter()
            .any(|p| match_split_lane_domain_pattern(p, domain))
        {
            return true;
        }
        for preset_id in &self.domain_presets {
            if let Some(preset) = find_split_lane_domain_preset(preset_id) {
                if preset
                    .patterns
                    .iter()
                    .any(|p| match_split_lane_domain_pattern(p, domain))
                {
                    return true;
                }
            }
        }
        false
    }

    pub fn matches_flow(
        &self,
        dst_ip: std::net::IpAddr,
        dst_port: u16,
        domain: Option<&str>,
    ) -> bool {
        if self.is_empty() {
            return false;
        }
        if !self.ports.is_empty() && !self.matches_port(dst_port) {
            return false;
        }
        if !self.has_host_criteria() {
            return true;
        }
        self.matches_ip(dst_ip) || domain.is_some_and(|d| self.matches_domain(d))
    }
}

pub fn normalize_and_validate_flow_target_criteria(
    criteria: &FlowTargetCriteria,
) -> Result<Option<FlowTargetCriteria>, String> {
    let mut domains = Vec::new();
    let mut seen_domains = std::collections::HashSet::new();
    for raw_dom in &criteria.domains {
        let norm = normalize_split_lane_domain_pattern(raw_dom)?;
        if seen_domains.insert(norm.clone()) {
            domains.push(norm);
        }
    }
    if domains.len() > MAX_SPLIT_LANE_PATTERNS {
        return Err(format!(
            "目标域名数量不能超过 {MAX_SPLIT_LANE_PATTERNS} 条"
        ));
    }

    let mut domain_presets = Vec::new();
    let mut seen_presets = std::collections::HashSet::new();
    for raw_preset in &criteria.domain_presets {
        let Some(def) = find_split_lane_domain_preset(raw_preset) else {
            return Err(format!("引用了未知的域名预设「{}」", raw_preset.trim()));
        };
        if seen_presets.insert(def.id) {
            domain_presets.push(def.id.to_string());
        }
    }

    let mut ip_targets = Vec::new();
    let mut seen_ips = std::collections::HashSet::new();
    for raw_ip in &criteria.ip_targets {
        let trimmed = raw_ip.trim();
        let Some(norm) = normalize_flow_ip_target(trimmed) else {
            return Err(format!(
                "目标 IP / 网段 / 范围「{trimmed}」格式无效（支持 IPv4/IPv6、CIDR（不含 /0）、IP 范围及 192.168.1.* 通配符）"
            ));
        };
        if seen_ips.insert(norm.clone()) {
            ip_targets.push(norm);
        }
    }
    if ip_targets.len() > MAX_FLOW_IP_TARGETS {
        return Err(format!(
            "目标 IP / 网段数量不能超过 {MAX_FLOW_IP_TARGETS} 条"
        ));
    }

    let mut ports = Vec::new();
    let mut seen_ports = std::collections::HashSet::new();
    for raw_port in &criteria.ports {
        let trimmed = raw_port.trim();
        let Some(norm) = normalize_flow_port_spec(trimmed) else {
            return Err(format!(
                "目标端口「{trimmed}」格式无效（支持 1–65535 单个端口或范围，如 80、8000-8080）"
            ));
        };
        if seen_ports.insert(norm.clone()) {
            ports.push(norm);
        }
    }
    if ports.len() > MAX_FLOW_PORTS {
        return Err(format!("目标端口规则数量不能超过 {MAX_FLOW_PORTS} 条"));
    }

    let normalized = FlowTargetCriteria {
        domains,
        domain_presets,
        ip_targets,
        ports,
    };
    if normalized.is_empty() {
        Ok(None)
    } else {
        Ok(Some(normalized))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SplitLaneMatchCriteria {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_processes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_presets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    #[serde(default)]
    pub combine_mode: SplitLaneCombineMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSplitLaneRule {
    pub id: Uuid,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub criteria: SplitLaneMatchCriteria,
    #[serde(default)]
    pub target: SplitLaneTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitLaneDomainPresetDef {
    pub id: &'static str,
    pub patterns: &'static [&'static str],
}

pub const SPLIT_LANE_DOMAIN_PRESETS: &[SplitLaneDomainPresetDef] = &[
    SplitLaneDomainPresetDef {
        id: "dev_packages",
        patterns: &[
            "+.crates.io",
            "+.static.crates.io",
            "+.index.crates.io",
            "+.pypi.org",
            "+.files.pythonhosted.org",
            "+.npmjs.org",
            "+.registry.npmjs.org",
            "+.yarnpkg.com",
            "+.proxy.golang.org",
            "+.sum.golang.org",
            "+.pkg.go.dev",
            "+.rubygems.org",
            "+.repo.maven.apache.org",
            "+.nuget.org",
            "+.api.nuget.org",
            "+.packagist.org",
            "+.docker.io",
            "+.registry-1.docker.io",
            "+.production.cloudflare.docker.com",
            "+.gcr.io",
            "+.ghcr.io",
        ],
    },
    SplitLaneDomainPresetDef {
        id: "github_assets",
        patterns: &[
            "+.objects.githubusercontent.com",
            "+.release-assets.githubusercontent.com",
            "+.codeload.github.com",
            "+.raw.githubusercontent.com",
            "+.github-releases.githubusercontent.com",
            "+.pkg.github.com",
            "+.ghcr.io",
            "+.lfs.github.com",
        ],
    },
    SplitLaneDomainPresetDef {
        id: "ai_model_hubs",
        patterns: &[
            "+.huggingface.co",
            "+.hf.co",
            "+.cdn-lfs.huggingface.co",
            "+.cdn-lfs-us-1.huggingface.co",
            "+.cdn-lfs-eu-1.huggingface.co",
            "+.cas-bridge.xethub.hf.co",
            "+.ollama.com",
            "+.registry.ollama.ai",
            "+.modelscope.cn",
            "+.civitai.com",
        ],
    },
    SplitLaneDomainPresetDef {
        id: "ide_extensions",
        patterns: &[
            "+.marketplace.visualstudio.com",
            "+.gallerycdn.vsassets.io",
            "+.vsassets.io",
            "+.open-vsx.org",
            "+.plugins.jetbrains.com",
            "+.download.jetbrains.com",
            "+.download-cdn.jetbrains.com",
            "+.update.code.visualstudio.com",
            "+.az764295.vo.msecnd.net",
            "+.vscode.download.prss.microsoft.com",
        ],
    },
];

pub fn find_split_lane_domain_preset(id: &str) -> Option<&'static SplitLaneDomainPresetDef> {
    let trimmed = id.trim();
    SPLIT_LANE_DOMAIN_PRESETS
        .iter()
        .find(|p| p.id.eq_ignore_ascii_case(trimmed))
}

pub fn is_valid_split_lane_domain_preset(id: &str) -> bool {
    find_split_lane_domain_preset(id).is_some()
}

pub fn normalize_split_lane_child_process(raw: &str) -> Result<String, String> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Err("子进程名不能为空".to_string());
    }
    if normalized.chars().count() > 128 {
        return Err(format!("子进程名「{normalized}」长度不能超过 128 个字符"));
    }
    if normalized.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("子进程名「{normalized}」不能包含空白或控制字符"));
    }
    if normalized.contains('\\')
        || normalized.contains('/')
        || normalized.contains("..")
        || normalized.contains('*')
        || normalized.contains('?')
        || normalized.contains(',')
    {
        return Err(format!(
            "子进程名「{normalized}」只能填写可执行文件名（如 git.exe），不能包含路径分隔符或通配符"
        ));
    }
    Ok(normalized)
}

fn is_valid_dns_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    let bytes = label.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_domain_host(host: &str, allow_wildcard_labels: bool) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    if allow_wildcard_labels && labels.contains(&"*") && labels.len() < 3 {
        return false;
    }
    // TLD cannot be wildcard or all digits (catches malformed IPv4 literals as well)
    let tld = labels[labels.len() - 1];
    if tld == "*" || !is_valid_dns_label(tld) || tld.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut non_wildcard_count = 1usize; // TLD
    for &label in &labels[..labels.len() - 1] {
        if allow_wildcard_labels && label == "*" {
            continue;
        }
        if !is_valid_dns_label(label) {
            return false;
        }
        non_wildcard_count += 1;
    }
    if allow_wildcard_labels && labels.contains(&"*") && non_wildcard_count < 2 {
        return false;
    }
    true
}

/// Normalizes and validates a split-lane domain pattern.
/// Supported forms:
/// - exact domain: `example.com`
/// - suffix domain (apex + any subdomain): `+.example.com`
/// - wildcard domain (`*` matches one label): `*.example.com`
pub fn normalize_split_lane_domain_pattern(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("域名匹配规则不能为空".to_string());
    }
    if trimmed.chars().count() > 255 {
        return Err(format!("域名规则「{trimmed}」长度超出限制"));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("域名规则「{trimmed}」不能包含空白或控制字符"));
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.contains(',')
    {
        return Err(format!(
            "域名规则「{trimmed}」包含无效字符（请仅填写域名，不含协议或端口）"
        ));
    }
    let cleaned = trimmed.trim_end_matches('.');
    if cleaned.is_empty() {
        return Err(format!("域名规则「{trimmed}」无效"));
    }
    if let Some(suffix) = cleaned.strip_prefix("+.") {
        if !is_valid_domain_host(suffix, false) {
            return Err(format!("域名后缀规则「{trimmed}」格式无效"));
        }
        return Ok(format!("+.{suffix}"));
    }
    if cleaned.contains('+') {
        return Err(format!("域名规则「{trimmed}」中的 '+' 仅允许作为 '+.' 前缀"));
    }
    if cleaned.contains('*') {
        if !is_valid_domain_host(cleaned, true) {
            return Err(format!("通配符域名规则「{trimmed}」格式无效"));
        }
        return Ok(cleaned.to_string());
    }
    if !is_valid_domain_host(cleaned, false) {
        return Err(format!(
            "域名规则「{trimmed}」格式无效（不支持 IP 字面量或非法主机名）"
        ));
    }
    Ok(cleaned.to_string())
}

/// Matches a normalized or raw split-lane domain pattern against a candidate domain string.
pub fn match_split_lane_domain_pattern(pattern: &str, domain: &str) -> bool {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if dom.is_empty() || dom.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix("+.") {
        if suffix.is_empty() {
            return false;
        }
        return dom == suffix
            || (dom.len() > suffix.len()
                && dom.ends_with(suffix)
                && dom.as_bytes()[dom.len() - suffix.len() - 1] == b'.');
    }
    if pat.contains('*') {
        let pat_labels: Vec<&str> = pat.split('.').collect();
        let dom_labels: Vec<&str> = dom.split('.').collect();
        if pat_labels.len() != dom_labels.len() {
            return false;
        }
        return pat_labels
            .iter()
            .zip(dom_labels.iter())
            .all(|(&p, &d)| p == "*" || p == d);
    }
    dom == pat
}

impl SplitLaneMatchCriteria {
    pub fn has_process_criteria(&self) -> bool {
        !self.child_processes.is_empty()
    }

    pub fn has_domain_criteria(&self) -> bool {
        !self.domains.is_empty() || !self.domain_presets.is_empty()
    }

    pub fn has_host_criteria(&self) -> bool {
        self.has_domain_criteria() || !self.ip_targets.is_empty()
    }

    pub fn has_port_criteria(&self) -> bool {
        !self.ports.is_empty()
    }

    pub fn has_target_criteria(&self) -> bool {
        self.has_host_criteria() || self.has_port_criteria()
    }

    pub fn is_empty(&self) -> bool {
        !self.has_process_criteria() && !self.has_target_criteria()
    }

    pub fn matches_domain(&self, domain: &str) -> bool {
        if self
            .domains
            .iter()
            .any(|p| match_split_lane_domain_pattern(p, domain))
        {
            return true;
        }
        for preset_id in &self.domain_presets {
            if let Some(preset) = find_split_lane_domain_preset(preset_id) {
                if preset
                    .patterns
                    .iter()
                    .any(|p| match_split_lane_domain_pattern(p, domain))
                {
                    return true;
                }
            }
        }
        false
    }

    /// Evaluates whether a flow matches this split lane's criteria.
    /// - `is_child_process`: must be `true` ONLY when `flow.root_process_name.is_some()`
    ///   (derivative child process), never for the root process itself.
    /// - Within target criteria: port AND host (Proxifier semantics).
    /// - Between process criteria and target criteria: applies `combine_mode` (`Any` or `All`).
    pub fn matches_flow(
        &self,
        process_name: &str,
        is_child_process: bool,
        dst_ip: Option<std::net::IpAddr>,
        dst_port: u16,
        domain: Option<&str>,
    ) -> bool {
        let has_proc = self.has_process_criteria();
        let has_host = self.has_host_criteria();
        let has_port = self.has_port_criteria();
        let has_target = has_host || has_port;
        if !has_proc && !has_target {
            return false;
        }
        let proc_matched = if has_proc {
            if !is_child_process {
                false
            } else {
                let proc_lower = process_name.trim().to_ascii_lowercase();
                !proc_lower.is_empty()
                    && self
                        .child_processes
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(&proc_lower))
            }
        } else {
            false
        };
        let target_matched = if has_target {
            if has_port && !self.ports.iter().any(|p| match_flow_port_spec(p, dst_port)) {
                false
            } else if !has_host {
                true
            } else {
                dst_ip.is_some_and(|ip| {
                    self.ip_targets
                        .iter()
                        .any(|spec| match_flow_ip_target(spec, ip))
                }) || domain.is_some_and(|d| self.matches_domain(d))
            }
        } else {
            false
        };
        match (has_proc, has_target) {
            (true, false) => proc_matched,
            (false, true) => target_matched,
            (true, true) => match self.combine_mode {
                SplitLaneCombineMode::Any => proc_matched || target_matched,
                SplitLaneCombineMode::All => proc_matched && target_matched,
            },
            (false, false) => false,
        }
    }

    /// Evaluates whether a flow matches this split lane's criteria without IP/port context.
    pub fn matches(
        &self,
        process_name: &str,
        is_child_process: bool,
        domain: Option<&str>,
    ) -> bool {
        self.matches_flow(process_name, is_child_process, None, 0, domain)
    }
}

pub fn is_reserved_split_lane_target_name(name: &str) -> bool {
    let trimmed = name.trim();
    let lower = trimmed.to_ascii_lowercase();
    trimmed.eq_ignore_ascii_case("PASS")
        || trimmed.eq_ignore_ascii_case("COMPATIBLE")
        || trimmed.eq_ignore_ascii_case(SPLIT_DIRECT_LISTENER_NAME)
        || trimmed.eq_ignore_ascii_case(SYSTEM_UPDATER_LISTENER_NAME)
        || trimmed.eq_ignore_ascii_case(WSL_PROXY_LISTENER_NAME)
        || trimmed.eq_ignore_ascii_case(MIXED_PORT_LISTENER_NAME)
        || trimmed.eq_ignore_ascii_case(KS_RULES_LISTENER_NAME)
        || trimmed.eq_ignore_ascii_case(QUIC_RULES_LISTENER_NAME)
        || trimmed.eq_ignore_ascii_case(KS_QUIC_RULES_LISTENER_NAME)
        || lower.starts_with(WSL_MIXED_LISTENER_PREFIX)
        || lower.starts_with(CUSTOM_LISTENER_PREFIX)
        || lower.starts_with("antlane-t-")
        || lower.starts_with("antlane-ks-")
        || lower.starts_with("antlane-quic-")
}

/// Normalizes and validates an application rule's `split_lanes` list.
/// Enforces maximum counts, unique non-nil IDs, valid criteria patterns/presets,
/// non-empty criteria, and safe target names.
pub fn normalize_and_validate_split_lanes(
    lanes: &[AppSplitLaneRule],
) -> Result<Vec<AppSplitLaneRule>, String> {
    if lanes.len() > MAX_SPLIT_LANES_PER_RULE {
        return Err(format!(
            "单条规则最多配置 {MAX_SPLIT_LANES_PER_RULE} 条副通道分流例外"
        ));
    }
    let mut seen_ids = std::collections::HashSet::with_capacity(lanes.len());
    let mut normalized = Vec::with_capacity(lanes.len());
    for lane in lanes {
        if lane.id.is_nil() {
            return Err("副通道分流规则 ID 不能为空 (nil UUID)".to_string());
        }
        if !seen_ids.insert(lane.id) {
            return Err(format!("副通道分流规则包含重复 ID: {}", lane.id));
        }
        let name = lane.name.trim().to_string();
        if name.is_empty() {
            return Err("副通道分流规则名称不能为空".to_string());
        }
        if name.chars().count() > 64 {
            return Err(format!("副通道分流规则「{name}」名称不能超过 64 个字符"));
        }
        if name.chars().any(|c| c.is_control()) {
            return Err(format!("副通道分流规则「{name}」名称不能包含控制字符"));
        }

        let mut child_processes = Vec::new();
        let mut seen_procs = std::collections::HashSet::new();
        for raw_proc in &lane.criteria.child_processes {
            let norm = normalize_split_lane_child_process(raw_proc)
                .map_err(|e| format!("副通道「{name}」: {e}"))?;
            if seen_procs.insert(norm.clone()) {
                child_processes.push(norm);
            }
        }

        let mut domains = Vec::new();
        let mut seen_domains = std::collections::HashSet::new();
        for raw_dom in &lane.criteria.domains {
            let norm = normalize_split_lane_domain_pattern(raw_dom)
                .map_err(|e| format!("副通道「{name}」: {e}"))?;
            if seen_domains.insert(norm.clone()) {
                domains.push(norm);
            }
        }

        if child_processes.len() + domains.len() > MAX_SPLIT_LANE_PATTERNS {
            return Err(format!(
                "副通道「{name}」的子进程与自定义域名总数不能超过 {MAX_SPLIT_LANE_PATTERNS} 条"
            ));
        }

        let mut domain_presets = Vec::new();
        let mut seen_presets = std::collections::HashSet::new();
        for raw_preset in &lane.criteria.domain_presets {
            let Some(def) = find_split_lane_domain_preset(raw_preset) else {
                return Err(format!(
                    "副通道「{name}」引用了未知的域名预设「{}」",
                    raw_preset.trim()
                ));
            };
            if seen_presets.insert(def.id) {
                domain_presets.push(def.id.to_string());
            }
        }

        let mut ip_targets = Vec::new();
        let mut seen_ips = std::collections::HashSet::new();
        for raw_ip in &lane.criteria.ip_targets {
            let trimmed = raw_ip.trim();
            let Some(norm) = normalize_flow_ip_target(trimmed) else {
                return Err(format!(
                    "副通道「{name}」：目标 IP / 网段 / 范围「{trimmed}」格式无效"
                ));
            };
            if seen_ips.insert(norm.clone()) {
                ip_targets.push(norm);
            }
        }
        if ip_targets.len() > MAX_FLOW_IP_TARGETS {
            return Err(format!(
                "副通道「{name}」的目标 IP / 网段数量不能超过 {MAX_FLOW_IP_TARGETS} 条"
            ));
        }

        let mut ports = Vec::new();
        let mut seen_ports = std::collections::HashSet::new();
        for raw_port in &lane.criteria.ports {
            let trimmed = raw_port.trim();
            let Some(norm) = normalize_flow_port_spec(trimmed) else {
                return Err(format!(
                    "副通道「{name}」：目标端口「{trimmed}」格式无效"
                ));
            };
            if seen_ports.insert(norm.clone()) {
                ports.push(norm);
            }
        }
        if ports.len() > MAX_FLOW_PORTS {
            return Err(format!(
                "副通道「{name}」的目标端口规则数量不能超过 {MAX_FLOW_PORTS} 条"
            ));
        }

        let criteria = SplitLaneMatchCriteria {
            child_processes,
            domains,
            domain_presets,
            ip_targets,
            ports,
            combine_mode: lane.criteria.combine_mode,
        };
        if criteria.is_empty() {
            return Err(format!(
                "副通道「{name}」至少需要配置一项子进程名、内置域名预设、自定义域名、目标 IP 或端口"
            ));
        }

        let target = match &lane.target {
            SplitLaneTarget::BuiltinAuto => SplitLaneTarget::BuiltinAuto,
            SplitLaneTarget::Direct => SplitLaneTarget::Direct,
            SplitLaneTarget::Block => SplitLaneTarget::Block,
            SplitLaneTarget::Proxy { mihomo_target } => {
                let trimmed = mihomo_target.trim();
                if trimmed.is_empty() {
                    return Err(format!("副通道「{name}」必须指定代理策略组或节点目标"));
                }
                if trimmed.chars().count() > 512
                    || trimmed.contains(',')
                    || trimmed.chars().any(|c| c.is_control())
                {
                    return Err(format!("副通道「{name}」指定的目标名称包含非法字符或超长"));
                }
                if is_reserved_split_lane_target_name(trimmed) {
                    return Err(format!(
                        "副通道「{name}」不能将系统保留名称「{trimmed}」设为代理出口"
                    ));
                }
                SplitLaneTarget::Proxy {
                    mihomo_target: trimmed.to_string(),
                }
            }
        };

        normalized.push(AppSplitLaneRule {
            id: lane.id,
            name,
            enabled: lane.enabled,
            criteria,
            target,
        });
    }
    Ok(normalized)
}

fn default_exit_guard_check_interval_minutes() -> u16 {
    10
}

fn default_exit_guard_probe_error_threshold() -> u8 {
    2
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExitDriftMode {
    #[default]
    Off,
    Country,
    ExactIp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExitGuardAction {
    #[default]
    AlertOnly,
    Block,
    Failover {
        fallback_target: String,
        #[serde(default = "default_true")]
        block_if_fallback_fails: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleExitGuardConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_countries: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_ai_services: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_risk_score: Option<u8>,
    #[serde(default)]
    pub reject_datacenter: bool,
    #[serde(default)]
    pub drift_mode: ExitDriftMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_country_code: Option<String>,
    #[serde(default = "default_exit_guard_check_interval_minutes")]
    pub check_interval_minutes: u16,
    #[serde(default = "default_exit_guard_probe_error_threshold")]
    pub probe_error_threshold: u8,
    #[serde(default)]
    pub block_until_verified: bool,
    #[serde(default)]
    pub action: ExitGuardAction,
}

impl Default for RuleExitGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_countries: Vec::new(),
            required_ai_services: Vec::new(),
            max_risk_score: None,
            reject_datacenter: false,
            drift_mode: ExitDriftMode::Off,
            pinned_ip: None,
            pinned_country_code: None,
            check_interval_minutes: default_exit_guard_check_interval_minutes(),
            probe_error_threshold: default_exit_guard_probe_error_threshold(),
            block_until_verified: false,
            action: ExitGuardAction::AlertOnly,
        }
    }
}

pub fn normalize_exit_guard_country_code(raw: &str) -> Result<String, String> {
    let code = raw.trim().to_ascii_uppercase();
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(format!(
            "国家/地区代码「{}」格式无效，必须为两位 ISO-3166 代码（如 US、JP、SG）",
            raw.trim()
        ));
    }
    Ok(code)
}

pub fn normalize_and_validate_exit_guard(
    cfg: &RuleExitGuardConfig,
) -> Result<RuleExitGuardConfig, String> {
    if cfg.allowed_countries.len() > MAX_EXIT_GUARD_COUNTRIES {
        return Err(format!(
            "允许的国家/地区列表最多配置 {MAX_EXIT_GUARD_COUNTRIES} 项"
        ));
    }
    let mut allowed_countries = Vec::with_capacity(cfg.allowed_countries.len());
    let mut seen_countries = std::collections::HashSet::with_capacity(cfg.allowed_countries.len());
    for raw in &cfg.allowed_countries {
        let norm = normalize_exit_guard_country_code(raw)?;
        if seen_countries.insert(norm.clone()) {
            allowed_countries.push(norm);
        }
    }
    if allowed_countries.len() > MAX_EXIT_GUARD_COUNTRIES {
        return Err(format!(
            "允许的国家/地区列表最多配置 {MAX_EXIT_GUARD_COUNTRIES} 项"
        ));
    }

    let mut required_ai_services = Vec::with_capacity(cfg.required_ai_services.len());
    let mut seen_ai = std::collections::HashSet::with_capacity(cfg.required_ai_services.len());
    for raw in &cfg.required_ai_services {
        let norm = raw.trim().to_ascii_lowercase();
        if !EXIT_GUARD_AI_SERVICES.contains(&norm.as_str()) {
            return Err(format!(
                "不支持的 AI 平台检测项「{}」（仅支持 chatgpt、claude、gemini）",
                raw.trim()
            ));
        }
        if seen_ai.insert(norm.clone()) {
            required_ai_services.push(norm);
        }
    }

    if let Some(score) = cfg.max_risk_score {
        if score > 100 {
            return Err(format!("风险分上限（{score}）必须在 0..=100 范围内"));
        }
    }

    let pinned_ip = match cfg.pinned_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_ip) => {
            let parsed: std::net::IpAddr = raw_ip
                .parse()
                .map_err(|_| format!("固定出口 IP 基线「{raw_ip}」不是有效的 IP 地址"))?;
            Some(parsed.to_string())
        }
        None => None,
    };

    let pinned_country_code = match cfg
        .pinned_country_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_cc) => Some(normalize_exit_guard_country_code(raw_cc)?),
        None => None,
    };

    if !EXIT_GUARD_ALLOWED_INTERVALS_MINUTES.contains(&cfg.check_interval_minutes) {
        return Err(format!(
            "巡检间隔（{} 分钟）无效，仅支持 5 / 10 / 15 / 30 分钟",
            cfg.check_interval_minutes
        ));
    }

    if !(EXIT_GUARD_MIN_ERROR_THRESHOLD..=EXIT_GUARD_MAX_ERROR_THRESHOLD)
        .contains(&cfg.probe_error_threshold)
    {
        return Err(format!(
            "探测异常容错阈值（{}）必须在 {EXIT_GUARD_MIN_ERROR_THRESHOLD}..={EXIT_GUARD_MAX_ERROR_THRESHOLD} 范围内",
            cfg.probe_error_threshold
        ));
    }

    let action = match &cfg.action {
        ExitGuardAction::AlertOnly => ExitGuardAction::AlertOnly,
        ExitGuardAction::Block => ExitGuardAction::Block,
        ExitGuardAction::Failover {
            fallback_target,
            block_if_fallback_fails,
        } => {
            let trimmed = fallback_target.trim();
            if trimmed.is_empty() {
                if cfg.enabled {
                    return Err("已启用「自动切换备用出口」时必须指定备用策略组或节点".to_string());
                }
                ExitGuardAction::Failover {
                    fallback_target: String::new(),
                    block_if_fallback_fails: *block_if_fallback_fails,
                }
            } else {
                if trimmed.chars().count() > 512
                    || trimmed.contains(',')
                    || trimmed.chars().any(|c| c.is_control())
                {
                    return Err("备用出口目标名称包含非法字符或超长".to_string());
                }
                if is_reserved_split_lane_target_name(trimmed) {
                    return Err(format!(
                        "不能将系统保留名称「{trimmed}」设为 Exit Guard 备用出口"
                    ));
                }
                ExitGuardAction::Failover {
                    fallback_target: trimmed.to_string(),
                    block_if_fallback_fails: *block_if_fallback_fails,
                }
            }
        }
    };

    Ok(RuleExitGuardConfig {
        enabled: cfg.enabled,
        allowed_countries,
        required_ai_services,
        max_risk_score: cfg.max_risk_score,
        reject_datacenter: cfg.reject_datacenter,
        drift_mode: cfg.drift_mode,
        pinned_ip,
        pinned_country_code,
        check_interval_minutes: cfg.check_interval_minutes,
        probe_error_threshold: cfg.probe_error_threshold,
        block_until_verified: cfg.block_until_verified,
        action,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProcessFilterCombineMode {
    #[default]
    All,
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProcessRuntimeFilter {
    #[serde(default)]
    pub cmdline_patterns: Vec<String>,
    #[serde(default)]
    pub cwd_prefixes: Vec<String>,
    #[serde(default)]
    pub combine_mode: ProcessFilterCombineMode,
}

impl ProcessRuntimeFilter {
    pub fn is_empty(&self) -> bool {
        self.cmdline_patterns.is_empty() && self.cwd_prefixes.is_empty()
    }

    pub fn matches(&self, cmdline: Option<&str>, cwd: Option<&str>) -> bool {
        let has_cmd = !self.cmdline_patterns.is_empty();
        let has_cwd = !self.cwd_prefixes.is_empty();
        if !has_cmd && !has_cwd {
            return true;
        }
        let cmd_ok = has_cmd
            && cmdline.is_some_and(|cl| {
                self.cmdline_patterns
                    .iter()
                    .any(|pat| match_cmdline_pattern(pat, cl))
            });
        let cwd_ok = has_cwd
            && cwd.is_some_and(|dir| {
                self.cwd_prefixes
                    .iter()
                    .any(|prefix| match_cwd_prefix(prefix, dir))
            });
        match (has_cmd, has_cwd) {
            (true, false) => cmd_ok,
            (false, true) => cwd_ok,
            (true, true) => match self.combine_mode {
                ProcessFilterCombineMode::All => cmd_ok && cwd_ok,
                ProcessFilterCombineMode::Any => cmd_ok || cwd_ok,
            },
            (false, false) => true,
        }
    }
}

/// Iterative `*`/`?` glob matcher with zero recursion, unanchored (matches anywhere in `text`).
fn wildcard_match_unanchored(pattern: &[char], text: &[char]) -> bool {
    // Skip leading '*' because matching is unanchored.
    let mut start = 0;
    while start < pattern.len() && pattern[start] == '*' {
        start += 1;
    }
    let mut end = pattern.len();
    while end > start && pattern[end - 1] == '*' {
        end -= 1;
    }
    let pat = &pattern[start..end];
    if pat.is_empty() {
        return true;
    }
    let mut p = 0usize;
    let mut t = 0usize;
    let mut star_idx: Option<usize> = Some(usize::MAX);
    let mut match_idx = 0usize;

    while t < text.len() {
        if p < pat.len() && (pat[p] == '?' || pat[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == '*' {
            star_idx = Some(p);
            match_idx = t;
            p += 1;
        } else if let Some(s) = star_idx {
            if s == usize::MAX {
                match_idx += 1;
                t = match_idx;
                p = 0;
            } else {
                p = s + 1;
                match_idx += 1;
                t = match_idx;
            }
        } else {
            return false;
        }
        if p == pat.len() {
            return true;
        }
    }
    while p < pat.len() && pat[p] == '*' {
        p += 1;
    }
    p == pat.len()
}

/// Matches a command-line filter pattern against a process command line.
/// Case-insensitive substring match when no `*`/`?` is present; otherwise
/// unanchored glob wildcard match (`*` = 0+ chars, `?` = 1 char).
pub fn match_cmdline_pattern(pattern: &str, cmdline: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return false;
    }
    let pat_lower = trimmed.to_lowercase();
    let cmd_lower = cmdline.to_lowercase();
    if !pat_lower.contains(['*', '?']) {
        return cmd_lower.contains(&pat_lower);
    }
    let pat_chars: Vec<char> = pat_lower.chars().collect();
    let cmd_chars: Vec<char> = cmd_lower.chars().collect();
    wildcard_match_unanchored(&pat_chars, &cmd_chars)
}

fn strip_win_verbatim_prefix(path: &str) -> String {
    if let Some(rest) = path
        .strip_prefix("\\\\?\\UNC\\")
        .or_else(|| path.strip_prefix("\\\\?\\unc\\"))
    {
        format!("\\\\{rest}")
    } else if let Some(rest) = path.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else {
        path.to_string()
    }
}

/// Validates and normalizes a Windows absolute directory prefix with a trailing `\`.
pub fn normalize_cwd_prefix(raw: &str) -> Result<String, String> {
    let mut s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s = s[1..s.len() - 1].trim();
    }
    if s.is_empty() {
        return Err("工作目录前缀不能为空".to_string());
    }
    if s.chars().any(|c| c.is_control()) {
        return Err("工作目录前缀不能包含控制字符".to_string());
    }
    let stripped = strip_win_verbatim_prefix(s).replace('/', "\\");
    let is_unc = stripped.starts_with("\\\\");
    let mut collapsed = String::with_capacity(stripped.len() + 1);
    let body = if is_unc {
        collapsed.push_str("\\\\");
        stripped.trim_start_matches('\\')
    } else {
        stripped.as_str()
    };
    let mut prev_slash = false;
    for ch in body.chars() {
        if ch == '\\' {
            if !prev_slash {
                collapsed.push('\\');
                prev_slash = true;
            }
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if collapsed.split('\\').any(|seg| seg == "..") {
        return Err(format!("工作目录前缀「{}」不能包含 '..' 路径穿越", raw.trim()));
    }
    let is_valid_abs = if is_unc {
        collapsed[2..].split('\\').filter(|p| !p.is_empty()).count() >= 2
    } else {
        let b = collapsed.as_bytes();
        b.len() >= 2
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b.len() == 2 || b[2] == b'\\')
    };
    if !is_valid_abs {
        return Err(format!(
            "工作目录前缀「{}」必须是绝对 Windows 目录路径（如 C:\\Users\\me\\project\\）",
            raw.trim()
        ));
    }
    if !collapsed.ends_with('\\') {
        collapsed.push('\\');
    }
    Ok(collapsed)
}

/// Case-insensitive Windows directory prefix match with trailing `\` boundary safety
/// so `C:\work\app\` matches `C:\work\app` and `C:\work\app\sub`, not `C:\work\app2`.
pub fn match_cwd_prefix(prefix: &str, cwd: &str) -> bool {
    let Ok(norm_prefix) = normalize_cwd_prefix(prefix) else {
        return false;
    };
    let Ok(norm_cwd) = normalize_cwd_prefix(cwd) else {
        return false;
    };
    norm_cwd
        .to_lowercase()
        .starts_with(&norm_prefix.to_lowercase())
}

/// Normalizes and validates a `ProcessRuntimeFilter`.
/// Returns `Ok(None)` when both pattern lists are empty after trimming.
pub fn normalize_and_validate_process_filter(
    filter: &ProcessRuntimeFilter,
) -> Result<Option<ProcessRuntimeFilter>, String> {
    let mut cmdline_patterns = Vec::new();
    let mut seen_cmd = std::collections::HashSet::new();
    for raw in &filter.cmdline_patterns {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.chars().any(|c| c.is_control()) {
            return Err("命令行匹配模式不能包含控制字符".to_string());
        }
        if trimmed.chars().count() > MAX_PROCESS_FILTER_PATTERN_CHARS {
            return Err(format!(
                "单条命令行匹配模式不能超过 {MAX_PROCESS_FILTER_PATTERN_CHARS} 个字符"
            ));
        }
        if seen_cmd.insert(trimmed.to_lowercase()) {
            cmdline_patterns.push(trimmed.to_string());
        }
    }
    if cmdline_patterns.len() > MAX_PROCESS_FILTER_PATTERNS {
        return Err(format!(
            "命令行匹配模式最多配置 {MAX_PROCESS_FILTER_PATTERNS} 条"
        ));
    }

    let mut cwd_prefixes = Vec::new();
    let mut seen_cwd = std::collections::HashSet::new();
    for raw in &filter.cwd_prefixes {
        if raw.trim().is_empty() {
            continue;
        }
        let norm = normalize_cwd_prefix(raw)?;
        if seen_cwd.insert(norm.to_lowercase()) {
            cwd_prefixes.push(norm);
        }
    }
    if cwd_prefixes.len() > MAX_PROCESS_FILTER_CWD_PREFIXES {
        return Err(format!(
            "工作目录前缀最多配置 {MAX_PROCESS_FILTER_CWD_PREFIXES} 条"
        ));
    }

    if cmdline_patterns.is_empty() && cwd_prefixes.is_empty() {
        return Ok(None);
    }
    Ok(Some(ProcessRuntimeFilter {
        cmdline_patterns,
        cwd_prefixes,
        combine_mode: filter.combine_mode,
    }))
}

fn is_secret_flag_name(flag: &str) -> bool {
    let lower = flag.to_ascii_lowercase();
    if lower == "-p" {
        return true;
    }
    let Some(name) = lower.strip_prefix("--") else {
        return false;
    };
    matches!(
        name,
        "api-key"
            | "apikey"
            | "api_key"
            | "token"
            | "access-token"
            | "access_token"
            | "auth-token"
            | "auth_token"
            | "refresh-token"
            | "refresh_token"
            | "bearer-token"
            | "bearer_token"
            | "password"
            | "passwd"
            | "pass"
            | "secret"
            | "client-secret"
            | "client_secret"
            | "api-secret"
            | "api_secret"
            | "private-key"
            | "private_key"
    ) || name.ends_with("-api-key")
        || name.ends_with("_api_key")
        || name.ends_with("-token")
        || name.ends_with("_token")
        || name.ends_with("-secret")
        || name.ends_with("_secret")
        || name.ends_with("-password")
        || name.ends_with("_password")
}

fn is_secret_env_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    let trimmed = lower.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    if trimmed.is_empty() {
        return false;
    }
    matches!(
        trimmed,
        "openai_api_key"
            | "anthropic_api_key"
            | "gemini_api_key"
            | "google_api_key"
            | "api_key"
            | "apikey"
            | "token"
            | "access_token"
            | "auth_token"
            | "refresh_token"
            | "gh_token"
            | "github_token"
            | "gitlab_token"
            | "password"
            | "passwd"
            | "secret"
            | "client_secret"
            | "private_key"
            | "aws_secret_access_key"
            | "aws_session_token"
    ) || trimmed.ends_with("_api_key")
        || trimmed.ends_with("_apikey")
        || trimmed.ends_with("_token")
        || trimmed.ends_with("_secret")
        || trimmed.ends_with("_password")
        || trimmed.ends_with("_passwd")
        || trimmed.ends_with("_private_key")
        || trimmed.ends_with("_auth_key")
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '/' | '=')
}

fn redact_known_secret_tokens_in_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let at_boundary = i == 0 || !chars[i - 1].is_ascii_alphanumeric();
        if at_boundary {
            // Check known credential prefixes
            let rest: String = chars[i..].iter().take(16).collect();
            let rest_lower = rest.to_ascii_lowercase();
            let matched_prefix: Option<(&str, usize)> = if rest.starts_with("sk-") {
                Some(("sk-", 12))
            } else if rest.starts_with("github_pat_") {
                Some(("github_pat_", 12))
            } else if rest.starts_with("ghp_")
                || rest.starts_with("gho_")
                || rest.starts_with("ghu_")
                || rest.starts_with("ghs_")
                || rest.starts_with("ghr_")
            {
                Some((&rest[..4], 12))
            } else if rest.starts_with("xoxb-") || rest.starts_with("xoxp-") {
                Some((&rest[..5], 12))
            } else if rest.starts_with("AIza") {
                Some(("AIza", 16))
            } else if rest.starts_with("AKIA") {
                Some(("AKIA", 16))
            } else if rest_lower.starts_with("bearer ") && rest.len() > 7 {
                // Handled by preserving the scheme prefix
                let mut k = i + 7;
                while k < chars.len() && chars[k].is_whitespace() {
                    k += 1;
                }
                let val_start = k;
                while k < chars.len() && !chars[k].is_whitespace() && chars[k] != '"' && chars[k] != '\'' {
                    k += 1;
                }
                if k > val_start {
                    for ch in &chars[i..val_start] {
                        out.push(*ch);
                    }
                    out.push_str("***");
                    i = k;
                    continue;
                }
                None
            } else if rest_lower.starts_with("basic ") && rest.len() > 6 {
                let mut k = i + 6;
                while k < chars.len() && chars[k].is_whitespace() {
                    k += 1;
                }
                let val_start = k;
                while k < chars.len() && !chars[k].is_whitespace() && chars[k] != '"' && chars[k] != '\'' {
                    k += 1;
                }
                if k - val_start >= 8 {
                    for ch in &chars[i..val_start] {
                        out.push(*ch);
                    }
                    out.push_str("***");
                    i = k;
                    continue;
                }
                None
            } else {
                None
            };

            if let Some((prefix, min_tail)) = matched_prefix {
                let plen = prefix.len();
                let mut k = i + plen;
                while k < chars.len() && is_token_char(chars[k]) {
                    k += 1;
                }
                if k - (i + plen) >= min_tail {
                    out.push_str(prefix);
                    out.push_str("***");
                    i = k;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    out
}

fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("://") {
        let authority_start = pos + 3;
        out.push_str(&rest[..authority_start]);
        let after = &rest[authority_start..];
        let auth_end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(after.len());
        let authority = &after[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if let Some(colon_pos) = userinfo.find(':') {
                out.push_str(&userinfo[..=colon_pos]);
                out.push_str("***");
                out.push_str(&authority[at_pos..]);
            } else {
                out.push_str(authority);
            }
        } else {
            out.push_str(authority);
        }
        rest = &after[auth_end..];
    }
    out.push_str(rest);
    out
}

/// Redacts credentials, tokens, API keys, passwords, and Authorization headers
/// from process command-line previews before exposing them in IPC or UI.
pub fn redact_cmdline_secrets(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    let mut redact_next_token = false;

    while i < chars.len() {
        if chars[i].is_whitespace() {
            out.push(chars[i]);
            i += 1;
            continue;
        }

        // Read one shell token while preserving original quotes/delimiters
        let tok_start = i;
        let quote = if chars[i] == '"' || chars[i] == '\'' {
            let q = chars[i];
            i += 1;
            while i < chars.len() {
                if chars[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            Some(q)
        } else {
            while i < chars.len() && !chars[i].is_whitespace() {
                if chars[i] == '"' || chars[i] == '\'' {
                    let q = chars[i];
                    i += 1;
                    while i < chars.len() {
                        if chars[i] == q {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            None
        };
        let tok: String = chars[tok_start..i].iter().collect();

        if redact_next_token {
            // Check if the next token is actually another flag rather than a value
            let unquoted = tok
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| tok.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(&tok);
            let is_long_flag = unquoted.starts_with("--") && unquoted.len() > 2;
            redact_next_token = false;
            if !is_long_flag {
                if let Some(q) = quote {
                    out.push(q);
                    out.push_str("***");
                    out.push(q);
                } else {
                    out.push_str("***");
                }
                continue;
            }
        }

        let unquoted = if quote.is_some() && tok.len() >= 2 {
            &tok[1..tok.len() - 1]
        } else {
            tok.as_str()
        };

        // Handle --flag=value or -p=value or ENV_KEY=value
        if let Some(eq_pos) = unquoted.find('=') {
            let key = &unquoted[..eq_pos];
            if is_secret_flag_name(key) || is_secret_env_key(key) {
                let val_part = &unquoted[eq_pos + 1..];
                let masked_val = if val_part.starts_with('"') && val_part.ends_with('"') && val_part.len() >= 2 {
                    "\"***\""
                } else if val_part.starts_with('\'') && val_part.ends_with('\'') && val_part.len() >= 2 {
                    "'***'"
                } else {
                    "***"
                };
                if let Some(q) = quote {
                    out.push(q);
                    out.push_str(key);
                    out.push('=');
                    out.push_str(masked_val);
                    out.push(q);
                } else {
                    out.push_str(key);
                    out.push('=');
                    out.push_str(masked_val);
                }
                continue;
            }
        }

        // Handle standalone -p<secret> without separator? Only skip if exact -p"secret" or -p'secret'
        if let Some(rest) = unquoted
            .strip_prefix("-p\"")
            .or_else(|| unquoted.strip_prefix("-p'"))
        {
            let _ = rest;
            let q = unquoted.chars().nth(2).unwrap_or('"');
            out.push_str("-p");
            out.push(q);
            out.push_str("***");
            out.push(q);
            continue;
        }

        // Handle --flag <next_token> or -p <next_token>
        if is_secret_flag_name(unquoted) {
            out.push_str(&tok);
            redact_next_token = true;
            continue;
        }

        out.push_str(&tok);
    }

    let after_url = redact_url_userinfo(&out);
    redact_known_secret_tokens_in_str(&after_url)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRule {
    pub id: Uuid,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub match_mode: MatchMode,
    pub pattern: String,
    #[serde(default = "default_true")]
    pub include_children: bool,
    #[serde(default = "default_true")]
    pub kill_switch: bool,
    pub action: RuleAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_target: Option<String>,
    #[serde(default)]
    pub allow_quic: bool,
    #[serde(default)]
    pub bypass_tailscale: bool,
    #[serde(default)]
    pub bypass_lan_direct: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub split_lanes: Vec<AppSplitLaneRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_guard: Option<RuleExitGuardConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_filter: Option<ProcessRuntimeFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_scope: Option<FlowTargetCriteria>,
}

impl AppRule {
    pub fn has_process_filter(&self) -> bool {
        self.process_filter
            .as_ref()
            .is_some_and(|f| !f.is_empty())
    }

    pub fn has_target_scope(&self) -> bool {
        self.target_scope
            .as_ref()
            .is_some_and(|s| !s.is_empty())
    }

    pub fn has_domain_target_scope(&self) -> bool {
        self.target_scope
            .as_ref()
            .is_some_and(|s| s.has_domain_criteria())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DefaultAppPolicy {
    #[default]
    Direct,
    Proxy {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mihomo_target: Option<String>,
        #[serde(default)]
        allow_quic: bool,
    },
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GroupSelectionsState {
    #[default]
    FreshBlank,
    LegacyMigratedPendingCapture,
    Snapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigPreset {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub default_app_policy: DefaultAppPolicy,
    #[serde(default)]
    pub rules: Vec<AppRule>,
    #[serde(default)]
    pub active_profile_id: Option<Uuid>,
    #[serde(default)]
    pub active_routing_template_id: Option<Uuid>,
    #[serde(default)]
    pub mihomo_mode: MihomoMode,
    #[serde(default)]
    pub group_selections: HashMap<String, String>,
    #[serde(default)]
    pub group_selections_state: GroupSelectionsState,
    #[serde(default)]
    pub allow_standard_user_switch: bool,
    #[serde(default)]
    pub pending_selection_caller_elevated: Option<bool>,
    #[serde(default)]
    pub pending_unverified_groups: Vec<String>,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
}

fn default_revision_one() -> u64 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetRegistry {
    pub active_preset_id: Uuid,
    #[serde(default = "default_revision_one")]
    pub revision: u64,
    #[serde(default)]
    pub presets: Vec<ConfigPreset>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AdapterMatchMode {
    #[default]
    Contains,
    Exact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProfileCategory {
    Public,
    Private,
    Domain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NetworkTriggerCondition {
    WifiSsid {
        ssid: String,
    },
    DefaultGateway {
        gateway: String,
    },
    LocalSubnet {
        cidr: String,
    },
    Adapter {
        name: String,
        #[serde(default)]
        match_mode: AdapterMatchMode,
    },
    DnsSuffix {
        suffix: String,
    },
    NetworkCategory {
        category: NetworkProfileCategory,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAutomationRule {
    pub id: Uuid,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub condition: NetworkTriggerCondition,
    pub target_preset_id: Uuid,
    #[serde(default)]
    pub trusted_for_lan: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AutomationFallback {
    #[default]
    KeepCurrent,
    SwitchToDefault,
    RestorePrevious,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LanGuardMode {
    #[default]
    PublicNetworkOnly,
    StrictTrustedOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LanGuardConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: LanGuardMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanGuardReason {
    Initializing,
    PublicNetwork,
    CategoryUnavailable,
    UntrustedNetwork,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiAutomationRule {
    pub id: Uuid,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub ssid: String,
    pub target_preset_id: Uuid,
}

fn convert_legacy_wifi_rule(rule: &WifiAutomationRule) -> NetworkAutomationRule {
    NetworkAutomationRule {
        id: rule.id,
        enabled: rule.enabled,
        name: None,
        condition: NetworkTriggerCondition::WifiSsid {
            ssid: rule.ssid.clone(),
        },
        target_preset_id: rule.target_preset_id,
        trusted_for_lan: false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AutomationConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub fallback: AutomationFallback,
    #[serde(default)]
    pub rules: Vec<NetworkAutomationRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wifi_rules: Vec<WifiAutomationRule>,
    #[serde(default)]
    pub lan_guard: LanGuardConfig,
}

impl AutomationConfig {
    pub fn migrate_legacy_wifi_rules(&mut self) -> bool {
        if self.rules.is_empty() && !self.wifi_rules.is_empty() {
            self.rules = self
                .wifi_rules
                .iter()
                .map(convert_legacy_wifi_rule)
                .collect();
            self.wifi_rules.clear();
            true
        } else {
            false
        }
    }

    pub fn effective_rules(&self) -> std::borrow::Cow<'_, [NetworkAutomationRule]> {
        if !self.rules.is_empty() || self.wifi_rules.is_empty() {
            std::borrow::Cow::Borrowed(&self.rules)
        } else {
            std::borrow::Cow::Owned(
                self.wifi_rules
                    .iter()
                    .map(convert_legacy_wifi_rule)
                    .collect(),
            )
        }
    }

    pub fn has_enabled_wifi_rules(&self) -> bool {
        self.effective_rules().iter().any(|r| {
            r.enabled && matches!(r.condition, NetworkTriggerCondition::WifiSsid { .. })
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WlanProbeState {
    Connected { ssids: Vec<String> },
    Disconnected,
    Unavailable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveNetworkAdapter {
    pub friendly_name: String,
    pub description: String,
    pub if_type: u32,
    #[serde(default)]
    pub is_vpn_like: bool,
    #[serde(default)]
    pub ipv4_cidrs: Vec<String>,
    #[serde(default)]
    pub ipv6_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_suffix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedNetworkProfile {
    pub name: String,
    pub category: NetworkProfileCategory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NetworkCategoryProbeState {
    Resolved {
        categories: Vec<NetworkProfileCategory>,
        #[serde(default)]
        profiles: Vec<ConnectedNetworkProfile>,
    },
    NoConnectedNetwork,
    Unavailable {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkContextSnapshot {
    #[serde(default)]
    pub wlan_supported: bool,
    pub wlan_state: WlanProbeState,
    #[serde(default)]
    pub gateways_v4: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateways_error: Option<String>,
    #[serde(default)]
    pub adapters: Vec<ActiveNetworkAdapter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapters_error: Option<String>,
    pub category_state: NetworkCategoryProbeState,
}

impl Default for NetworkContextSnapshot {
    fn default() -> Self {
        Self {
            wlan_supported: false,
            wlan_state: WlanProbeState::Disconnected,
            gateways_v4: Vec::new(),
            gateways_error: None,
            adapters: Vec::new(),
            adapters_error: None,
            category_state: NetworkCategoryProbeState::NoConnectedNetwork,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AutomationRuntimeStatus {
    #[serde(default)]
    pub wlan_supported: bool,
    #[serde(default)]
    pub wlan_state: Option<WlanProbeState>,
    #[serde(default)]
    pub current_ssids: Vec<String>,
    #[serde(default)]
    pub current_ssid: Option<String>,
    #[serde(default)]
    pub last_matched_rule_id: Option<Uuid>,
    #[serde(default)]
    pub last_switched_preset_id: Option<Uuid>,
    #[serde(default)]
    pub last_switch_at_ms: Option<u64>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkContextSnapshot>,
    #[serde(default)]
    pub lan_guard_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_guard_reason: Option<LanGuardReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_guard_apply_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_automation_preset_id: Option<Uuid>,
    #[serde(default)]
    pub has_enabled_wifi_rules: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AutomationRuntimeSummary {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wlan_state: Option<WlanProbeState>,
    #[serde(default)]
    pub current_ssids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_triggered_rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub lan_guard_enabled: bool,
    #[serde(default)]
    pub lan_guard_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_guard_reason: Option<LanGuardReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_guard_apply_error: Option<String>,
    #[serde(default)]
    pub has_enabled_wifi_rules: bool,
    #[serde(default)]
    pub network_categories: Vec<NetworkProfileCategory>,
    #[serde(default)]
    pub network_context_revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CustomProxyGroupType {
    #[default]
    Select,
    Fallback,
    UrlTest,
    LoadBalance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalanceStrategy {
    #[default]
    ConsistentHashing,
    RoundRobin,
    StickySessions,
}

impl LoadBalanceStrategy {
    pub fn as_mihomo_str(self) -> &'static str {
        match self {
            Self::ConsistentHashing => "consistent-hashing",
            Self::RoundRobin => "round-robin",
            Self::StickySessions => "sticky-sessions",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomProxyGroupSource {
    /// `None` = follow current active profile; `Some(uuid)` = pin specific subscription profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<Uuid>,
    /// Optional RE2-compatible regex matching node names (empty/None = all static nodes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_filter: Option<String>,
    /// Optional RE2-compatible regex excluding matched node names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_filter: Option<String>,
    /// Whether to also include matching `proxy-providers` from this source profile.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub include_providers: bool,
}

impl Default for CustomProxyGroupSource {
    fn default() -> Self {
        Self {
            profile_id: None,
            include_filter: None,
            exclude_filter: None,
            include_providers: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomProxyGroupConfig {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub group_type: CustomProxyGroupType,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<CustomProxyGroupSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tolerance_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<LoadBalanceStrategy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_true")]
    pub engine_enabled: bool,
    #[serde(default)]
    pub default_proxy_id: Option<Uuid>,
    #[serde(default)]
    pub default_app_policy: DefaultAppPolicy,
    #[serde(default)]
    pub proxies: Vec<ProxyServerConfig>,
    #[serde(default)]
    pub custom_proxy_groups: Vec<CustomProxyGroupConfig>,
    #[serde(default)]
    pub rules: Vec<AppRule>,
    #[serde(default = "default_true")]
    pub block_ipv6_on_proxy: bool,
    #[serde(default = "default_true")]
    pub scan_app_dir_for_kill_switch: bool,
    #[serde(default)]
    pub system_updater: SystemUpdaterProxyConfig,
    #[serde(default)]
    pub wsl_proxy: WslProxyConfig,
    #[serde(default)]
    pub direct_bypass: DirectBypassConfig,
    #[serde(default)]
    pub custom_listeners: Vec<CustomListenerConfig>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            engine_enabled: true,
            default_proxy_id: None,
            default_app_policy: DefaultAppPolicy::default(),
            proxies: Vec::new(),
            custom_proxy_groups: Vec::new(),
            rules: Vec::new(),
            block_ipv6_on_proxy: true,
            scan_app_dir_for_kill_switch: true,
            system_updater: SystemUpdaterProxyConfig::default(),
            wsl_proxy: WslProxyConfig::default(),
            direct_bypass: DirectBypassConfig::default(),
            custom_listeners: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn normalize_pattern(mode: MatchMode, pattern: &str) -> String {
        match mode {
            MatchMode::DirectoryPrefix => {
                let lowered = pattern.trim().replace('/', "\\").to_ascii_lowercase();
                if lowered.ends_with('\\') || lowered.is_empty() {
                    lowered
                } else {
                    format!("{lowered}\\")
                }
            }
            MatchMode::PackageFamily => pattern.trim().to_ascii_lowercase(),
            MatchMode::ExecutablePath | MatchMode::ProcessName => {
                pattern.trim().replace('/', "\\").to_ascii_lowercase()
            }
        }
    }

    pub fn find_proxy(&self, id: Uuid) -> Option<&ProxyServerConfig> {
        self.proxies.iter().find(|p| p.id == id)
    }

    pub fn find_custom_proxy_group(&self, id: Uuid) -> Option<&CustomProxyGroupConfig> {
        self.custom_proxy_groups.iter().find(|g| g.id == id)
    }

    pub fn find_custom_proxy_group_by_name(&self, name: &str) -> Option<&CustomProxyGroupConfig> {
        self.custom_proxy_groups.iter().find(|g| g.name == name)
    }
}

pub fn extract_package_family_from_folder_name(folder: &str) -> Option<String> {
    let trimmed = folder.trim();
    let parts: Vec<&str> = trimmed.split('_').collect();
    if parts.len() < 5 {
        return None;
    }
    let publisher_id = parts[parts.len() - 1];
    let arch = parts[parts.len() - 3];
    let version = parts[parts.len() - 4];
    let name = parts[..parts.len() - 4].join("_");
    if name.is_empty()
        || publisher_id.len() != 13
        || !publisher_id.bytes().all(|b| b.is_ascii_alphanumeric())
        || !matches!(
            arch.to_ascii_lowercase().as_str(),
            "x86" | "x64" | "arm" | "arm64" | "neutral"
        )
        || !version.contains('.')
        || !version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return None;
    }
    let candidate = format!("{}_{}", name, publisher_id).to_ascii_lowercase();
    if is_valid_package_family_name(&candidate) {
        Some(candidate)
    } else {
        None
    }
}

pub fn extract_package_family_from_windowsapps_path(path: &str) -> Option<String> {
    let mut raw = path.trim().replace('/', "\\").to_ascii_lowercase();
    if let Some(rest) = raw.strip_prefix("\\\\?\\") {
        raw = rest.to_string();
    } else if let Some(rest) = raw.strip_prefix("\\\\.\\") {
        raw = rest.to_string();
    }
    let (_, rest) = raw.split_once(':')?;
    let after_wa = rest
        .strip_prefix("\\program files\\windowsapps\\")
        .or_else(|| rest.strip_prefix("\\windowsapps\\"))?;
    let folder = after_wa.split('\\').next()?;
    extract_package_family_from_folder_name(folder)
}

pub fn is_valid_package_family_name(pfn: &str) -> bool {
    let trimmed = pfn.trim();
    if trimmed.len() < 15
        || trimmed.len() > 80
        || trimmed.contains('\\')
        || trimmed.contains('/')
        || trimmed.contains("..")
        || trimmed.chars().any(|c| c.is_control())
    {
        return false;
    }
    let Some((name, pub_id)) = trimmed.rsplit_once('_') else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && pub_id.len() == 13
        && pub_id.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mihomo_config_defaults_legacy_log_level_to_info_and_round_trips() {
        let legacy: MihomoConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.log_level, MihomoLogLevel::Info);
        assert_eq!(legacy.bundled_binary_name, None);

        for (level, expected_str) in [
            (MihomoLogLevel::Silent, "silent"),
            (MihomoLogLevel::Error, "error"),
            (MihomoLogLevel::Warning, "warning"),
            (MihomoLogLevel::Info, "info"),
            (MihomoLogLevel::Debug, "debug"),
        ] {
            assert_eq!(level.as_mihomo_str(), expected_str);
            let mut cfg = MihomoConfig::default();
            cfg.log_level = level;
            let json = serde_json::to_string(&cfg).unwrap();
            let parsed: MihomoConfig = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed.log_level, level);
        }

        let mut renamed = MihomoConfig::default();
        assert!(!serde_json::to_string(&renamed)
            .unwrap()
            .contains("bundled_binary_name"));
        renamed.bundled_binary_name = Some("abc.exe".to_string());
        let encoded = serde_json::to_string(&renamed).unwrap();
        let decoded: MihomoConfig = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.bundled_binary_name.as_deref(), Some("abc.exe"));
    }

    #[test]
    fn custom_proxy_mihomo_name_round_trips_and_rejects_invalid_inputs() {
        let id = Uuid::new_v4();
        let encoded = custom_proxy_mihomo_name(id);
        assert!(encoded.starts_with(CUSTOM_PROXY_MIHOMO_PREFIX));
        assert_eq!(parse_custom_proxy_mihomo_name(&encoded), Some(id));
        assert_eq!(parse_custom_proxy_mihomo_name(&format!("  {encoded}  ")), Some(id));

        assert_eq!(parse_custom_proxy_mihomo_name(""), None);
        assert_eq!(parse_custom_proxy_mihomo_name("antlane-custom-"), None);
        assert_eq!(parse_custom_proxy_mihomo_name("antlane-custom-nothex"), None);
        assert_eq!(
            parse_custom_proxy_mihomo_name(&format!("antlane-custom-{id}")),
            None
        );
        assert_eq!(parse_custom_proxy_mihomo_name("ProxyGroup"), None);
    }

    #[test]
    fn mihomo_dns_config_defaults_legacy_fail_closed_and_round_trips() {
        let legacy: MihomoDnsConfig = serde_json::from_str("{}").unwrap();
        assert!(!legacy.fail_closed);
        assert!(legacy.nameserver_policy.is_empty());
        assert!(!legacy.sync_windows_nrpt);
        assert_eq!(
            legacy.fallback,
            vec!["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]
        );

        let mut cfg = MihomoDnsConfig::default();
        cfg.fail_closed = true;
        cfg.sync_windows_nrpt = true;
        cfg.nameserver_policy = vec![DnsNameserverPolicyEntry {
            pattern: "+.corp.example.com".to_string(),
            servers: vec!["10.0.0.53".to_string()],
        }];
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: MihomoDnsConfig = serde_json::from_str(&json).unwrap();
        assert!(parsed.fail_closed);
        assert!(parsed.sync_windows_nrpt);
        assert_eq!(parsed.nameserver_policy, cfg.nameserver_policy);
    }

    #[test]
    fn app_config_defaults_legacy_system_updater_and_normalizes_package_family() {
        let legacy: AppConfig = serde_json::from_str("{}").unwrap();
        assert!(!legacy.system_updater.enabled);
        assert_eq!(legacy.system_updater.target_override, None);
        assert!(legacy.system_updater.bypass_microsoft_update);

        let mode_json = serde_json::to_string(&MatchMode::PackageFamily).unwrap();
        assert_eq!(mode_json, "\"package_family\"");
        let parsed_mode: MatchMode = serde_json::from_str(&mode_json).unwrap();
        assert_eq!(parsed_mode, MatchMode::PackageFamily);

        assert_eq!(
            AppConfig::normalize_pattern(MatchMode::PackageFamily, "  Claude_pzs8sxrjxfjjc  "),
            "claude_pzs8sxrjxfjjc"
        );
    }

    #[test]
    fn legacy_app_config_defaults_wsl_proxy_and_round_trips() {
        let legacy: AppConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.wsl_proxy, WslProxyConfig::default());
        assert!(!legacy.wsl_proxy.enabled);
        assert_eq!(legacy.wsl_proxy.mode, WslProxyMode::Port);
        assert_eq!(legacy.wsl_proxy.target_override, None);
        assert_eq!(legacy.wsl_proxy.fallback_proxy_id, None);
        assert!(legacy.wsl_proxy.proxy_dns);
        assert!(legacy.wsl_proxy.bypass_lan);
        assert!(legacy.wsl_proxy.port_enabled);
        assert_eq!(legacy.wsl_proxy.port, 7898);

        let custom = WslProxyConfig {
            enabled: true,
            mode: WslProxyMode::Transparent,
            target_override: Some("HK Auto".to_string()),
            fallback_proxy_id: Some(Uuid::new_v4()),
            proxy_dns: false,
            bypass_lan: false,
            port_enabled: true,
            port: 17898,
        };
        let encoded = serde_json::to_string(&custom).unwrap();
        let decoded: WslProxyConfig = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, custom);

        let mut app = AppConfig::default();
        app.wsl_proxy = custom;
        let encoded_app = serde_json::to_string(&app).unwrap();
        let decoded_app: AppConfig = serde_json::from_str(&encoded_app).unwrap();
        assert_eq!(decoded_app.wsl_proxy, app.wsl_proxy);
    }

    #[test]
    fn extract_package_family_enforces_valid_family_name_invariant() {
        assert_eq!(
            extract_package_family_from_folder_name("Claude_1.1.799.0_x64__pzs8sxrjxfjjc")
                .as_deref(),
            Some("claude_pzs8sxrjxfjjc")
        );
        assert_eq!(
            extract_package_family_from_folder_name(
                "Microsoft.DesktopAppInstaller_1.24.25200.0_x64__8wekyb3d8bbwe"
            )
            .as_deref(),
            Some("microsoft.desktopappinstaller_8wekyb3d8bbwe")
        );
        // Underscore in package name or illegal chars must be rejected consistently with is_valid_package_family_name
        assert_eq!(
            extract_package_family_from_folder_name("evil_pkg_1.0.0.0_x64__8wekyb3d8bbwe"),
            None
        );
        assert_eq!(
            extract_package_family_from_folder_name("evil pkg_1.0.0.0_x64__8wekyb3d8bbwe"),
            None
        );
        assert_eq!(
            extract_package_family_from_windowsapps_path(
                r"D:\WindowsApps\Claude_1.1.799.0_x64__pzs8sxrjxfjjc\app\Claude.exe"
            )
            .as_deref(),
            Some("claude_pzs8sxrjxfjjc")
        );
    }

    #[test]
    fn proxy_server_config_defaults_legacy_tls_fields_and_roundtrips() {
        let id = Uuid::new_v4();
        let legacy_json = format!(
            r#"{{
                "id": "{id}",
                "name": "legacy-socks",
                "protocol": "socks5",
                "host": "proxy.example.com",
                "port": 1080
            }}"#
        );
        let parsed: ProxyServerConfig = serde_json::from_str(&legacy_json).unwrap();
        assert!(!parsed.tls);
        assert_eq!(parsed.tls_server_name, None);
        assert!(parsed.udp_enabled);

        let tls_proxy = ProxyServerConfig {
            id,
            name: "tls-socks".into(),
            protocol: ProxyProtocol::Socks5,
            host: "203.0.113.10".into(),
            port: 443,
            username: Some("alice".into()),
            password: Some("secret".into()),
            udp_enabled: true,
            probe_target: None,
            tls: true,
            tls_server_name: Some("proxy.example.com".into()),
            mihomo_type: None,
            mihomo_node_yaml: None,
            mihomo_node_summary: None,
            dialer_proxy: None,
        };
        let encoded = serde_json::to_string(&tls_proxy).unwrap();
        let roundtrip: ProxyServerConfig = serde_json::from_str(&encoded).unwrap();
        assert_eq!(roundtrip, tls_proxy);
    }

    #[test]
    fn legacy_app_rule_and_app_config_default_direct_bypass_and_quic_fields() {
        let rule_id = Uuid::new_v4();
        let legacy_rule_json = format!(
            r#"{{
                "id": "{rule_id}",
                "name": "chrome.exe",
                "match_mode": "process_name",
                "pattern": "chrome.exe",
                "action": {{ "type": "proxy", "proxy_id": "{BUILTIN_MIHOMO_PROXY_ID}" }}
            }}"#
        );
        let parsed_rule: AppRule = serde_json::from_str(&legacy_rule_json).unwrap();
        assert!(!parsed_rule.allow_quic);
        assert!(!parsed_rule.bypass_tailscale);
        assert!(!parsed_rule.bypass_lan_direct);

        let mut updated_rule = parsed_rule;
        updated_rule.allow_quic = true;
        updated_rule.bypass_tailscale = true;
        updated_rule.bypass_lan_direct = true;
        let encoded_rule = serde_json::to_string(&updated_rule).unwrap();
        let roundtrip_rule: AppRule = serde_json::from_str(&encoded_rule).unwrap();
        assert_eq!(roundtrip_rule, updated_rule);

        let legacy_cfg: AppConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy_cfg.direct_bypass, DirectBypassConfig::default());
        assert!(legacy_cfg.direct_bypass.lan_targets.is_empty());
        assert!(legacy_cfg.direct_bypass.exclude_default_gateway);
        assert!(!legacy_cfg.direct_bypass.allow_during_kill_switch);

        let legacy_db: DirectBypassConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy_db, DirectBypassConfig::default());

        let mut custom_cfg = AppConfig::default();
        custom_cfg.direct_bypass = DirectBypassConfig {
            lan_targets: vec!["192.168.8.100:445".to_string(), "10.0.0.0/24".to_string()],
            exclude_default_gateway: false,
            allow_during_kill_switch: true,
        };
        let encoded_cfg = serde_json::to_string(&custom_cfg).unwrap();
        let roundtrip_cfg: AppConfig = serde_json::from_str(&encoded_cfg).unwrap();
        assert_eq!(roundtrip_cfg, custom_cfg);
    }

    #[test]
    fn legacy_subscription_routing_summary_derives_state_and_extractable() {
        let legacy_available: SubscriptionRoutingSummary = serde_json::from_str(
            r#"{"has_routing":true,"group_count":1,"rule_provider_count":0,"rule_count":1,"has_sniffer":false}"#,
        )
        .unwrap();
        assert_eq!(legacy_available.state, SubscriptionRoutingState::Available);
        assert!(legacy_available.extractable);
        assert!(legacy_available.error_code.is_none());

        let legacy_empty: SubscriptionRoutingSummary = serde_json::from_str(
            r#"{"has_routing":false,"group_count":0,"rule_provider_count":0,"rule_count":0,"has_sniffer":false}"#,
        )
        .unwrap();
        assert_eq!(legacy_empty.state, SubscriptionRoutingState::NoRouting);
        assert!(!legacy_empty.extractable);
    }

    #[test]
    fn run_session_uuid_namespace_is_unique_and_disjoint_from_reserved_ids() {
        let a = new_run_session_id();
        let b = new_run_session_id();
        assert_ne!(a, b);
        assert!(is_run_session_id(a));
        assert!(is_run_session_id(b));
        assert_eq!(a.get_version_num(), 4);
        assert!(!is_run_session_id(Uuid::nil()));
        assert!(!is_run_session_id(BUILTIN_MIHOMO_PROXY_ID));
        assert!(!is_run_session_id(SYSTEM_UPDATER_RULE_ID));
        assert!(!is_run_session_id(DEFAULT_POLICY_RULE_ID));
        assert!(!is_run_session_id(DEFAULT_PRESET_ID));
        assert!(!is_run_session_id(BUILTIN_TEMPLATE_CLASH_FILTER_ID));
        assert!(!is_run_session_id(BUILTIN_TEMPLATE_CLASH_MINIMAL_ID));
        for _ in 0..32 {
            assert!(!is_run_session_id(Uuid::new_v4()));
        }
    }

    #[test]
    fn legacy_app_config_defaults_default_app_policy_to_direct_and_round_trips() {
        let legacy: AppConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.default_app_policy, DefaultAppPolicy::Direct);

        let proxy_minimal: DefaultAppPolicy =
            serde_json::from_str(r#"{"type":"proxy"}"#).unwrap();
        assert_eq!(
            proxy_minimal,
            DefaultAppPolicy::Proxy {
                mihomo_target: None,
                allow_quic: false,
            }
        );

        let mut cfg = AppConfig::default();
        cfg.default_app_policy = DefaultAppPolicy::Proxy {
            mihomo_target: Some("HK Auto".to_string()),
            allow_quic: true,
        };
        let encoded = serde_json::to_string(&cfg).unwrap();
        let decoded: AppConfig = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.default_app_policy, cfg.default_app_policy);

        let block_json = serde_json::to_string(&DefaultAppPolicy::Block).unwrap();
        assert_eq!(block_json, r#"{"type":"block"}"#);
        let decoded_block: DefaultAppPolicy = serde_json::from_str(&block_json).unwrap();
        assert_eq!(decoded_block, DefaultAppPolicy::Block);
    }

    #[test]
    fn config_preset_and_registry_defaults_and_round_trips() {
        let legacy_preset_json = format!(
            r#"{{
                "id": "{DEFAULT_PRESET_ID}",
                "name": "Default"
            }}"#
        );
        let preset: ConfigPreset = serde_json::from_str(&legacy_preset_json).unwrap();
        assert_eq!(preset.id, DEFAULT_PRESET_ID);
        assert_eq!(preset.name, "Default");
        assert_eq!(preset.default_app_policy, DefaultAppPolicy::Direct);
        assert!(preset.rules.is_empty());
        assert_eq!(preset.active_profile_id, None);
        assert_eq!(preset.active_routing_template_id, None);
        assert_eq!(preset.mihomo_mode, MihomoMode::Rule);
        assert!(preset.group_selections.is_empty());
        assert_eq!(preset.group_selections_state, GroupSelectionsState::FreshBlank);
        assert!(!preset.allow_standard_user_switch);
        assert_eq!(preset.pending_selection_caller_elevated, None);
        assert!(preset.pending_unverified_groups.is_empty());
        assert_eq!(preset.created_at_ms, 0);
        assert_eq!(preset.updated_at_ms, 0);

        let legacy_registry_json = format!(
            r#"{{
                "active_preset_id": "{DEFAULT_PRESET_ID}",
                "presets": [{legacy_preset_json}]
            }}"#
        );
        let registry: PresetRegistry = serde_json::from_str(&legacy_registry_json).unwrap();
        assert_eq!(registry.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(registry.revision, 1);
        assert_eq!(registry.presets.len(), 1);
        assert!(!registry.presets[0].allow_standard_user_switch);

        let mut custom = preset;
        custom.default_app_policy = DefaultAppPolicy::Block;
        custom.group_selections.insert("Proxy".into(), "JP-01".into());
        custom.group_selections_state = GroupSelectionsState::Snapshot;
        custom.allow_standard_user_switch = true;
        custom.pending_selection_caller_elevated = Some(false);
        custom.pending_unverified_groups = vec!["AI".into()];
        let full_registry = PresetRegistry {
            active_preset_id: custom.id,
            revision: 7,
            presets: vec![custom],
        };
        let encoded = serde_json::to_string(&full_registry).unwrap();
        let decoded: PresetRegistry = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, full_registry);
    }

    #[test]
    fn automation_config_and_runtime_types_default_and_round_trip() {
        let cfg: AutomationConfig = serde_json::from_str("{}").unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.fallback, AutomationFallback::KeepCurrent);
        assert!(cfg.rules.is_empty());
        assert!(cfg.wifi_rules.is_empty());
        assert!(!cfg.lan_guard.enabled);
        assert_eq!(cfg.lan_guard.mode, LanGuardMode::PublicNetworkOnly);
        assert!(cfg.effective_rules().is_empty());
        assert!(!cfg.has_enabled_wifi_rules());

        let rule_id = Uuid::new_v4();
        let legacy_rule_json = format!(
            r#"{{
                "id": "{rule_id}",
                "ssid": "Office-5G",
                "target_preset_id": "{DEFAULT_PRESET_ID}"
            }}"#
        );
        let legacy_rule: WifiAutomationRule = serde_json::from_str(&legacy_rule_json).unwrap();
        assert!(legacy_rule.enabled);
        assert_eq!(legacy_rule.ssid, "Office-5G");
        assert_eq!(legacy_rule.target_preset_id, DEFAULT_PRESET_ID);

        // Legacy wifi_rules deserialization, effective_rules, and migration
        let legacy_cfg_json = format!(
            r#"{{
                "enabled": true,
                "fallback": "switch_to_default",
                "wifi_rules": [{legacy_rule_json}]
            }}"#
        );
        let mut legacy_cfg: AutomationConfig = serde_json::from_str(&legacy_cfg_json).unwrap();
        assert!(legacy_cfg.rules.is_empty());
        assert_eq!(legacy_cfg.wifi_rules.len(), 1);
        assert!(legacy_cfg.has_enabled_wifi_rules());
        let effective = legacy_cfg.effective_rules();
        assert_eq!(effective.len(), 1);
        assert_eq!(
            effective[0].condition,
            NetworkTriggerCondition::WifiSsid {
                ssid: "Office-5G".into()
            }
        );
        assert!(!effective[0].trusted_for_lan);
        assert_eq!(effective[0].name, None);
        drop(effective);

        assert!(legacy_cfg.migrate_legacy_wifi_rules());
        assert!(legacy_cfg.wifi_rules.is_empty());
        assert_eq!(legacy_cfg.rules.len(), 1);
        assert_eq!(legacy_cfg.rules[0].id, rule_id);
        assert!(!legacy_cfg.migrate_legacy_wifi_rules());
        let migrated_json = serde_json::to_string(&legacy_cfg).unwrap();
        assert!(!migrated_json.contains("wifi_rules"));

        // Migration does not drop existing rules when both are present
        let other_rule = NetworkAutomationRule {
            id: Uuid::new_v4(),
            enabled: true,
            name: Some("LAN".into()),
            condition: NetworkTriggerCondition::DefaultGateway {
                gateway: "192.168.1.1".into(),
            },
            target_preset_id: DEFAULT_PRESET_ID,
            trusted_for_lan: true,
        };
        let mut both_cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::RestorePrevious,
            rules: vec![other_rule.clone()],
            wifi_rules: vec![legacy_rule],
            lan_guard: LanGuardConfig {
                enabled: true,
                mode: LanGuardMode::StrictTrustedOnly,
            },
        };
        assert!(!both_cfg.migrate_legacy_wifi_rules());
        assert_eq!(both_cfg.rules, vec![other_rule.clone()]);
        assert_eq!(both_cfg.effective_rules().as_ref(), &[other_rule.clone()]);
        assert!(!both_cfg.has_enabled_wifi_rules());

        // All trigger condition variants & enums round-trip
        let conditions = [
            NetworkTriggerCondition::WifiSsid {
                ssid: "Corp".into(),
            },
            NetworkTriggerCondition::DefaultGateway {
                gateway: "10.0.0.1".into(),
            },
            NetworkTriggerCondition::LocalSubnet {
                cidr: "192.168.10.0/24".into(),
            },
            NetworkTriggerCondition::Adapter {
                name: "Ethernet".into(),
                match_mode: AdapterMatchMode::Exact,
            },
            NetworkTriggerCondition::DnsSuffix {
                suffix: "corp.local".into(),
            },
            NetworkTriggerCondition::NetworkCategory {
                category: NetworkProfileCategory::Domain,
            },
        ];
        for cond in conditions {
            let c_json = serde_json::to_string(&cond).unwrap();
            let c_dec: NetworkTriggerCondition = serde_json::from_str(&c_json).unwrap();
            assert_eq!(c_dec, cond);
        }

        // Adapter match_mode defaults to contains
        let adapter_minimal: NetworkTriggerCondition =
            serde_json::from_str(r#"{"type":"adapter","name":"Tailscale"}"#).unwrap();
        assert_eq!(
            adapter_minimal,
            NetworkTriggerCondition::Adapter {
                name: "Tailscale".into(),
                match_mode: AdapterMatchMode::Contains,
            }
        );

        for fb in [
            AutomationFallback::KeepCurrent,
            AutomationFallback::SwitchToDefault,
            AutomationFallback::RestorePrevious,
        ] {
            let fb_json = serde_json::to_string(&fb).unwrap();
            let fb_dec: AutomationFallback = serde_json::from_str(&fb_json).unwrap();
            assert_eq!(fb_dec, fb);
        }

        assert_eq!(
            serde_json::to_string(&LanGuardMode::PublicNetworkOnly).unwrap(),
            "\"public_network_only\""
        );
        assert_eq!(
            serde_json::to_string(&LanGuardMode::StrictTrustedOnly).unwrap(),
            "\"strict_trusted_only\""
        );
        for reason in [
            LanGuardReason::Initializing,
            LanGuardReason::PublicNetwork,
            LanGuardReason::CategoryUnavailable,
            LanGuardReason::UntrustedNetwork,
        ] {
            let r_json = serde_json::to_string(&reason).unwrap();
            let r_dec: LanGuardReason = serde_json::from_str(&r_json).unwrap();
            assert_eq!(r_dec, reason);
        }

        assert!(NetworkProfileCategory::Public < NetworkProfileCategory::Private);
        assert!(NetworkProfileCategory::Private < NetworkProfileCategory::Domain);

        let full_cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::RestorePrevious,
            rules: vec![other_rule],
            wifi_rules: Vec::new(),
            lan_guard: LanGuardConfig {
                enabled: true,
                mode: LanGuardMode::StrictTrustedOnly,
            },
        };
        let encoded = serde_json::to_string(&full_cfg).unwrap();
        let decoded: AutomationConfig = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, full_cfg);

        for state in [
            WlanProbeState::Connected {
                ssids: vec!["Office-5G".into()],
            },
            WlanProbeState::Disconnected,
            WlanProbeState::Unavailable {
                reason: "wifi_permission_required".into(),
            },
        ] {
            let s_json = serde_json::to_string(&state).unwrap();
            let s_dec: WlanProbeState = serde_json::from_str(&s_json).unwrap();
            assert_eq!(s_dec, state);
        }

        let snapshot = NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Connected {
                ssids: vec!["Home".into()],
            },
            gateways_v4: vec!["192.168.1.1".into()],
            gateways_error: None,
            adapters: vec![ActiveNetworkAdapter {
                friendly_name: "Wi-Fi".into(),
                description: "Intel AX210".into(),
                if_type: 71,
                is_vpn_like: false,
                ipv4_cidrs: vec!["192.168.1.42/24".into()],
                ipv6_cidrs: vec![],
                dns_suffix: Some("lan".into()),
            }],
            adapters_error: None,
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Private],
                profiles: vec![ConnectedNetworkProfile {
                    name: "Home".into(),
                    category: NetworkProfileCategory::Private,
                }],
            },
        };
        let snap_json = serde_json::to_string(&snapshot).unwrap();
        let snap_dec: NetworkContextSnapshot = serde_json::from_str(&snap_json).unwrap();
        assert_eq!(snap_dec, snapshot);
        assert_eq!(
            NetworkContextSnapshot::default().category_state,
            NetworkCategoryProbeState::NoConnectedNetwork
        );

        let rt: AutomationRuntimeStatus = serde_json::from_str("{}").unwrap();
        assert_eq!(rt.network, None);
        assert!(!rt.lan_guard_active);
        assert_eq!(rt.lan_guard_reason, None);
        assert_eq!(rt.lan_guard_apply_error, None);
        assert_eq!(rt.pre_automation_preset_id, None);
        assert!(!rt.has_enabled_wifi_rules);

        let rt_err = AutomationRuntimeStatus {
            lan_guard_apply_error: Some("reload failed".into()),
            ..AutomationRuntimeStatus::default()
        };
        let rt_err_json = serde_json::to_string(&rt_err).unwrap();
        let rt_err_dec: AutomationRuntimeStatus = serde_json::from_str(&rt_err_json).unwrap();
        assert_eq!(rt_err_dec.lan_guard_apply_error.as_deref(), Some("reload failed"));

        let summary: AutomationRuntimeSummary = serde_json::from_str("{}").unwrap();
        assert!(!summary.enabled);
        assert_eq!(summary.wlan_state, None);
        assert!(summary.current_ssids.is_empty());
        assert_eq!(summary.last_triggered_rule, None);
        assert_eq!(summary.last_error, None);
        assert!(!summary.lan_guard_enabled);
        assert!(!summary.lan_guard_active);
        assert_eq!(summary.lan_guard_reason, None);
        assert_eq!(summary.lan_guard_apply_error, None);
        assert!(!summary.has_enabled_wifi_rules);
        assert!(summary.network_categories.is_empty());
        assert_eq!(summary.network_context_revision, 0);

        let summary_full = AutomationRuntimeSummary {
            lan_guard_apply_error: Some("bind failed".into()),
            network_context_revision: 42,
            ..AutomationRuntimeSummary::default()
        };
        let summary_json = serde_json::to_string(&summary_full).unwrap();
        let summary_dec: AutomationRuntimeSummary = serde_json::from_str(&summary_json).unwrap();
        assert_eq!(summary_dec.lan_guard_apply_error.as_deref(), Some("bind failed"));
        assert_eq!(summary_dec.network_context_revision, 42);
    }

    #[test]
    fn custom_listener_name_and_traffic_key_round_trip_and_reject_invalid_inputs() {
        let id = Uuid::new_v4();
        let mihomo_name = custom_listener_mihomo_name(id);
        assert!(mihomo_name.starts_with(CUSTOM_LISTENER_PREFIX));
        assert_eq!(parse_custom_listener_mihomo_name(&mihomo_name), Some(id));
        assert_eq!(
            parse_custom_listener_mihomo_name(&format!("  {mihomo_name}  ")),
            Some(id)
        );

        let traffic_key = traffic_custom_listener_key(id);
        assert!(traffic_key.starts_with(TRAFFIC_CUSTOM_LISTENER_PREFIX));
        assert_eq!(parse_traffic_custom_listener_key(&traffic_key), Some(id));
        assert_eq!(
            parse_traffic_custom_listener_key(&format!("  {traffic_key}  ")),
            Some(id)
        );

        for bad in [
            "",
            "antlane-in-",
            "ANTLANE-IN-00000000000000000000000000000000",
            "antlane-in-nothex",
            "antlane-custom-00000000000000000000000000000000",
        ] {
            assert_eq!(parse_custom_listener_mihomo_name(bad), None);
        }
        assert_eq!(
            parse_custom_listener_mihomo_name(&format!("{CUSTOM_LISTENER_PREFIX}{id}")),
            None
        );

        for bad in [
            "",
            "__inbound__:",
            "__INBOUND__:00000000000000000000000000000000",
            "__inbound__:nothex",
            "__wsl_proxy__",
        ] {
            assert_eq!(parse_traffic_custom_listener_key(bad), None);
        }
        assert_eq!(
            parse_traffic_custom_listener_key(&format!("{TRAFFIC_CUSTOM_LISTENER_PREFIX}{id}")),
            None
        );
    }

    #[test]
    fn legacy_app_config_defaults_custom_listeners_and_round_trips() {
        let legacy: AppConfig = serde_json::from_str("{}").unwrap();
        assert!(legacy.custom_listeners.is_empty());

        let id = Uuid::new_v4();
        let minimal_json = format!(
            r#"{{
                "id": "{id}",
                "name": "Dev LAN",
                "port": 18080
            }}"#
        );
        let parsed: CustomListenerConfig = serde_json::from_str(&minimal_json).unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.protocol, InboundListenerProtocol::Mixed);
        assert_eq!(parsed.listen_scope, InboundListenScope::Loopback);
        assert!(parsed.udp);
        assert_eq!(parsed.username, None);
        assert_eq!(parsed.password, None);
        assert_eq!(parsed.target_override, None);
        assert!(parsed.bypass_lan);
        assert!(!parsed.fail_closed);
        assert!(!parsed.to_redacted().has_auth);

        let full = CustomListenerConfig {
            id,
            name: "Dev SOCKS".to_string(),
            enabled: false,
            protocol: InboundListenerProtocol::Socks5,
            port: 18081,
            listen_scope: InboundListenScope::Lan,
            udp: false,
            username: Some("alice".to_string()),
            password: Some("secret".to_string()),
            target_override: Some("HK Auto".to_string()),
            bypass_lan: false,
            fail_closed: true,
        };
        let encoded = serde_json::to_string(&full).unwrap();
        let decoded: CustomListenerConfig = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, full);

        let redacted = full.to_redacted();
        assert!(redacted.has_auth);
        let redacted_json = serde_json::to_string(&redacted).unwrap();
        assert!(!redacted_json.contains("alice"));
        assert!(!redacted_json.contains("secret"));

        let mut app = AppConfig::default();
        app.custom_listeners.push(full);
        let app_json = serde_json::to_string(&app).unwrap();
        let app_decoded: AppConfig = serde_json::from_str(&app_json).unwrap();
        assert_eq!(app_decoded.custom_listeners, app.custom_listeners);

        let empty_auth = CustomListenerConfig {
            username: Some(String::new()),
            password: Some(String::new()),
            ..parsed.clone()
        };
        assert!(!empty_auth.to_redacted().has_auth);

        let whitespace_user_with_pass = CustomListenerConfig {
            username: Some("   ".to_string()),
            password: Some("p".to_string()),
            ..parsed.clone()
        };
        assert!(!whitespace_user_with_pass.to_redacted().has_auth);

        let user_only = CustomListenerConfig {
            username: Some("u".to_string()),
            password: None,
            ..parsed.clone()
        };
        assert!(!user_only.to_redacted().has_auth);

        let pass_only = CustomListenerConfig {
            username: None,
            password: Some("p".to_string()),
            ..parsed.clone()
        };
        assert!(!pass_only.to_redacted().has_auth);

        let both_auth = CustomListenerConfig {
            username: Some("u".to_string()),
            password: Some("p".to_string()),
            ..parsed
        };
        assert!(both_auth.to_redacted().has_auth);
    }

    #[test]
    fn custom_listener_runtime_matches_config_checks_flag_scope_and_port() {
        let id = Uuid::new_v4();
        let make_rt = |listening: bool,
                       addr: Option<&str>,
                       protocol: Option<InboundListenerProtocol>,
                       config_fingerprint: Option<String>| {
            CustomListenerRuntimeStatus {
                id,
                listening,
                listen_addr: addr.map(str::to_string),
                protocol,
                config_fingerprint,
                ..CustomListenerRuntimeStatus::default()
            }
        };

        // Matching loopback & LAN (legacy runtime without protocol / fingerprint falls back to addr/port)
        assert!(custom_listener_runtime_matches_config(
            InboundListenerProtocol::Mixed,
            InboundListenScope::Loopback,
            18080,
            None,
            &make_rt(true, Some("127.0.0.1:18080"), None, None)
        ));
        assert!(custom_listener_runtime_matches_config(
            InboundListenerProtocol::Mixed,
            InboundListenScope::Loopback,
            18080,
            Some("0123456789abcdef"),
            &make_rt(true, Some("  127.0.0.1:18080  "), None, None)
        ));
        assert!(custom_listener_runtime_matches_config(
            InboundListenerProtocol::Mixed,
            InboundListenScope::Lan,
            18080,
            None,
            &make_rt(true, Some("0.0.0.0:18080"), None, None)
        ));

        // Legacy CustomListenerRuntimeStatus deserializes missing protocol & config_fingerprint as None
        let legacy_json = format!(r#"{{"id":"{id}","listening":true,"listen_addr":"127.0.0.1:18080"}}"#);
        let legacy_rt: CustomListenerRuntimeStatus = serde_json::from_str(&legacy_json).unwrap();
        assert_eq!(legacy_rt.protocol, None);
        assert_eq!(legacy_rt.config_fingerprint, None);
        assert!(custom_listener_runtime_matches_config(
            InboundListenerProtocol::Socks5,
            InboundListenScope::Loopback,
            18080,
            Some("deadbeefdeadbeef"),
            &legacy_rt
        ));

        // Mismatched port
        assert!(!custom_listener_runtime_matches_config(
            InboundListenerProtocol::Mixed,
            InboundListenScope::Loopback,
            28080,
            None,
            &make_rt(true, Some("127.0.0.1:18080"), None, None)
        ));

        // Mismatched scope
        assert!(!custom_listener_runtime_matches_config(
            InboundListenerProtocol::Mixed,
            InboundListenScope::Lan,
            7891,
            None,
            &make_rt(true, Some("127.0.0.1:7891"), None, None)
        ));

        // Same-port protocol change (Http -> Socks5) fails match
        assert!(!custom_listener_runtime_matches_config(
            InboundListenerProtocol::Socks5,
            InboundListenScope::Loopback,
            18080,
            None,
            &make_rt(
                true,
                Some("127.0.0.1:18080"),
                Some(InboundListenerProtocol::Http),
                None,
            )
        ));

        // Same-port auth / target_override / fail_closed fingerprint changes fail match
        let base = CustomListenerConfig {
            id,
            name: "Dev".to_string(),
            enabled: true,
            protocol: InboundListenerProtocol::Socks5,
            port: 18080,
            listen_scope: InboundListenScope::Loopback,
            udp: true,
            username: Some("alice".to_string()),
            password: Some("secret".to_string()),
            target_override: Some("HK Auto".to_string()),
            bypass_lan: true,
            fail_closed: false,
        };
        let base_fp = base.runtime_fingerprint();
        assert_eq!(base_fp.len(), 16);
        assert!(base_fp.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_eq!(base_fp, base.to_redacted().runtime_fingerprint());

        let base_rt = make_rt(
            true,
            Some("127.0.0.1:18080"),
            Some(InboundListenerProtocol::Socks5),
            Some(base_fp.clone()),
        );
        assert!(custom_listener_runtime_matches_config(
            base.protocol,
            base.listen_scope,
            base.port,
            Some(&base_fp),
            &base_rt
        ));

        let no_auth = CustomListenerConfig {
            username: None,
            password: None,
            ..base.clone()
        };
        assert_ne!(no_auth.runtime_fingerprint(), base_fp);
        assert!(!custom_listener_runtime_matches_config(
            no_auth.protocol,
            no_auth.listen_scope,
            no_auth.port,
            Some(&no_auth.runtime_fingerprint()),
            &base_rt
        ));

        let diff_target = CustomListenerConfig {
            target_override: Some("US Auto".to_string()),
            ..base.clone()
        };
        assert_ne!(diff_target.runtime_fingerprint(), base_fp);
        assert!(!custom_listener_runtime_matches_config(
            diff_target.protocol,
            diff_target.listen_scope,
            diff_target.port,
            Some(&diff_target.runtime_fingerprint()),
            &base_rt
        ));

        let diff_fail_closed = CustomListenerConfig {
            fail_closed: true,
            ..base.clone()
        };
        assert_ne!(diff_fail_closed.runtime_fingerprint(), base_fp);
        assert!(!custom_listener_runtime_matches_config(
            diff_fail_closed.protocol,
            diff_fail_closed.listen_scope,
            diff_fail_closed.port,
            Some(&diff_fail_closed.runtime_fingerprint()),
            &base_rt
        ));

        // Http ignores udp flag in fingerprint normalization
        let http_udp_true = CustomListenerConfig {
            protocol: InboundListenerProtocol::Http,
            udp: true,
            ..base.clone()
        };
        let http_udp_false = CustomListenerConfig {
            protocol: InboundListenerProtocol::Http,
            udp: false,
            ..base
        };
        assert_eq!(
            http_udp_true.runtime_fingerprint(),
            http_udp_false.runtime_fingerprint()
        );

        // Not listening, missing addr, or port 0
        assert!(!custom_listener_runtime_matches_config(
            InboundListenerProtocol::Mixed,
            InboundListenScope::Loopback,
            18080,
            None,
            &make_rt(false, Some("127.0.0.1:18080"), None, None)
        ));
        assert!(!custom_listener_runtime_matches_config(
            InboundListenerProtocol::Mixed,
            InboundListenScope::Loopback,
            18080,
            None,
            &make_rt(true, None, None, None)
        ));
        assert!(!custom_listener_runtime_matches_config(
            InboundListenerProtocol::Mixed,
            InboundListenScope::Loopback,
            0,
            None,
            &make_rt(true, Some("127.0.0.1:0"), None, None)
        ));

        // LAN Guard clamping: LAN-scoped listener expects 127.0.0.1 when lan_suppressed_by_guard is true
        let clamped_rt = CustomListenerRuntimeStatus {
            lan_suppressed_by_guard: true,
            ..make_rt(true, Some("127.0.0.1:18080"), None, None)
        };
        assert!(custom_listener_runtime_matches_config(
            InboundListenerProtocol::Mixed,
            InboundListenScope::Lan,
            18080,
            None,
            &clamped_rt
        ));
        let clamped_wrong_addr = CustomListenerRuntimeStatus {
            lan_suppressed_by_guard: true,
            ..make_rt(true, Some("0.0.0.0:18080"), None, None)
        };
        assert!(!custom_listener_runtime_matches_config(
            InboundListenerProtocol::Mixed,
            InboundListenScope::Lan,
            18080,
            None,
            &clamped_wrong_addr
        ));
    }

    #[test]
    fn cross_profile_node_mihomo_name_round_trips_and_rejects_invalid_inputs() {
        let pid = Uuid::new_v4();

        for raw in [
            "HK-01",
            "🇯🇵 东京 01",
            "Node, With, Commas & Spaces",
            " LeadingAndTrailing ",
            "a",
            "ab",
            "abc",
        ] {
            let encoded = cross_profile_node_mihomo_name(pid, raw)
                .unwrap_or_else(|| panic!("expected valid encoding for {raw:?}"));
            assert!(is_cross_profile_mihomo_name(&encoded));
            assert!(encoded.starts_with(CROSS_PROFILE_NODE_KIND_PREFIX));
            assert!(!encoded.contains(','));
            assert!(!encoded.contains('='));
            assert_eq!(
                parse_cross_profile_node_mihomo_name(&encoded),
                Some((pid, raw.to_string()))
            );
            assert_eq!(
                parse_cross_profile_node_mihomo_name(&format!("  {encoded}  ")),
                Some((pid, raw.to_string()))
            );
        }

        // Invalid raw names
        assert_eq!(cross_profile_node_mihomo_name(pid, ""), None);
        assert_eq!(cross_profile_node_mihomo_name(pid, "   "), None);
        assert_eq!(cross_profile_node_mihomo_name(pid, "bad\nname"), None);
        assert_eq!(
            cross_profile_node_mihomo_name(pid, "antlane-custom-123"),
            None
        );
        assert_eq!(cross_profile_node_mihomo_name(pid, "antlane-xp-n-123"), None);
        assert_eq!(cross_profile_node_mihomo_name(pid, &"x".repeat(400)), None);

        // Invalid encoded strings
        assert_eq!(parse_cross_profile_node_mihomo_name(""), None);
        assert_eq!(parse_cross_profile_node_mihomo_name("HK-01"), None);
        assert_eq!(
            parse_cross_profile_node_mihomo_name("antlane-xp-n-short-YQ"),
            None
        );
        assert_eq!(
            parse_cross_profile_node_mihomo_name(&format!(
                "{CROSS_PROFILE_NODE_KIND_PREFIX}{}",
                pid.simple()
            )),
            None
        );
        // Padding or non-canonical trailing bits must be rejected
        assert_eq!(
            parse_cross_profile_node_mihomo_name(&format!(
                "{CROSS_PROFILE_NODE_KIND_PREFIX}{}-YQ==",
                pid.simple()
            )),
            None
        );
        assert_eq!(
            parse_cross_profile_node_mihomo_name(&format!(
                "{CROSS_PROFILE_NODE_KIND_PREFIX}{}-YR",
                pid.simple()
            )),
            None
        );
        // Single trailing base64 char (len % 4 == 1)
        assert_eq!(
            parse_cross_profile_node_mihomo_name(&format!(
                "{CROSS_PROFILE_NODE_KIND_PREFIX}{}-Y",
                pid.simple()
            )),
            None
        );
        // Non-lowercase prefix rejected
        assert_eq!(
            parse_cross_profile_node_mihomo_name(&format!(
                "ANTLANE-XP-N-{}-YQ",
                pid.simple()
            )),
            None
        );
        assert!(is_cross_profile_mihomo_name(&format!(
            "ANTLANE-XP-N-{}-YQ",
            pid.simple()
        )));
        // Multi-byte UTF-8 straddling byte index 32 must return None without panicking
        let cjk_mid = format!("{CROSS_PROFILE_NODE_KIND_PREFIX}{}", "中文".repeat(20));
        assert_eq!(parse_cross_profile_node_mihomo_name(&cjk_mid), None);
        let cjk_offset = format!("{CROSS_PROFILE_NODE_KIND_PREFIX}a{}", "中".repeat(20));
        assert_eq!(parse_cross_profile_node_mihomo_name(&cjk_offset), None);
        let emoji_mid = format!("{CROSS_PROFILE_NODE_KIND_PREFIX}{}", "🏠".repeat(15));
        assert_eq!(parse_cross_profile_node_mihomo_name(&emoji_mid), None);
    }

    #[test]
    fn cross_profile_provider_and_provider_node_names_round_trip_and_reject_invalid() {
        let pid = Uuid::new_v4();
        for raw in ["sub1", "香港集合", "Provider A/B (EU) 🚀", "feed-01"] {
            let encoded = cross_profile_provider_mihomo_name(pid, raw)
                .unwrap_or_else(|| panic!("failed to encode provider {raw:?}"));
            assert!(is_cross_profile_mihomo_name(&encoded));
            assert!(encoded.starts_with(CROSS_PROFILE_PROVIDER_KIND_PREFIX));
            assert_eq!(
                parse_cross_profile_provider_mihomo_name(&encoded),
                Some((pid, raw.to_string()))
            );
            assert_eq!(
                parse_cross_profile_provider_mihomo_name(&format!("  {encoded}  ")),
                Some((pid, raw.to_string()))
            );
        }

        // Reject invalid provider names
        assert_eq!(cross_profile_provider_mihomo_name(pid, ""), None);
        assert_eq!(cross_profile_provider_mihomo_name(pid, "   "), None);
        assert_eq!(cross_profile_provider_mihomo_name(pid, "bad\nname"), None);
        assert_eq!(cross_profile_provider_mihomo_name(pid, "antlane-custom-1"), None);
        assert_eq!(cross_profile_provider_mihomo_name(pid, "antlane-xp-1"), None);
        assert_eq!(cross_profile_provider_mihomo_name(pid, "antlane-ks-1"), None);
        assert_eq!(cross_profile_provider_mihomo_name(pid, &"x".repeat(400)), None);

        // Reject malformed encoded provider names
        assert_eq!(parse_cross_profile_provider_mihomo_name(""), None);
        assert_eq!(parse_cross_profile_provider_mihomo_name("sub1"), None);
        assert_eq!(
            parse_cross_profile_provider_mihomo_name(&format!(
                "{CROSS_PROFILE_NODE_KIND_PREFIX}{}-c3ViMQ",
                pid.simple()
            )),
            None
        );
        assert_eq!(
            parse_cross_profile_provider_mihomo_name(&format!(
                "{CROSS_PROFILE_PROVIDER_KIND_PREFIX}{}-c3ViMQ==",
                pid.simple()
            )),
            None
        );
        assert_eq!(
            parse_cross_profile_provider_mihomo_name(&format!(
                "ANTLANE-XP-P-{}-YQ",
                pid.simple()
            )),
            None
        );
        let cjk_mid = format!("{CROSS_PROFILE_PROVIDER_KIND_PREFIX}{}", "中文".repeat(20));
        assert_eq!(parse_cross_profile_provider_mihomo_name(&cjk_mid), None);

        // Provider node prefix & parser
        let prefix = cross_profile_provider_node_prefix(pid);
        assert_eq!(
            prefix,
            format!("{CROSS_PROFILE_PROVIDER_NODE_PREFIX}{}-", pid.simple())
        );
        assert!(is_cross_profile_mihomo_name(&format!("{prefix}HK-01")));
        assert_eq!(
            parse_cross_profile_provider_node_mihomo_name(&format!("{prefix}HK-01")),
            Some((pid, "HK-01"))
        );
        assert_eq!(
            parse_cross_profile_provider_node_mihomo_name(&format!("{prefix}香港-01")),
            Some((pid, "香港-01"))
        );
        assert_eq!(parse_cross_profile_provider_node_mihomo_name(&prefix), None);
        assert_eq!(
            parse_cross_profile_provider_node_mihomo_name(&format!("{prefix}bad\nnode")),
            None
        );
        assert_eq!(
            parse_cross_profile_provider_node_mihomo_name(&format!(
                "ANTLANE-XP-M-{}-HK-01",
                pid.simple()
            )),
            None
        );
        let node_cjk_mid = format!("{CROSS_PROFILE_PROVIDER_NODE_PREFIX}{}", "中文".repeat(20));
        assert_eq!(parse_cross_profile_provider_node_mihomo_name(&node_cjk_mid), None);
    }

    #[test]
    fn custom_proxy_group_source_include_providers_serde_defaults() {
        let def = CustomProxyGroupSource::default();
        assert!(def.include_providers);

        let omitted: CustomProxyGroupSource = serde_json::from_str("{}").unwrap();
        assert!(omitted.include_providers);

        let serialized_true = serde_json::to_string(&omitted).unwrap();
        assert!(
            !serialized_true.contains("include_providers"),
            "default true should be skipped on serialize: {serialized_true}"
        );

        let false_src = CustomProxyGroupSource {
            profile_id: None,
            include_filter: Some("HK".into()),
            exclude_filter: None,
            include_providers: false,
        };
        let serialized_false = serde_json::to_string(&false_src).unwrap();
        assert!(serialized_false.contains("\"include_providers\":false"));
        let round_trip: CustomProxyGroupSource = serde_json::from_str(&serialized_false).unwrap();
        assert!(!round_trip.include_providers);
    }

    #[test]
    fn split_lane_serde_backward_compat_and_round_trip() {
        let rule_id = Uuid::new_v4();
        let legacy_json = format!(
            r#"{{
                "id": "{rule_id}",
                "name": "Cursor",
                "match_mode": "executable_path",
                "pattern": "c:\\cursor\\cursor.exe",
                "action": {{ "type": "proxy", "proxy_id": "{BUILTIN_MIHOMO_PROXY_ID}" }}
            }}"#
        );
        let parsed: AppRule = serde_json::from_str(&legacy_json).unwrap();
        assert!(parsed.split_lanes.is_empty());
        // Empty split_lanes must be skipped on serialization
        assert!(!serde_json::to_string(&parsed).unwrap().contains("split_lanes"));

        let lane_id = Uuid::new_v4();
        let mut with_lanes = parsed;
        with_lanes.split_lanes.push(AppSplitLaneRule {
            id: lane_id,
            name: "Heavy Packages".into(),
            enabled: true,
            criteria: SplitLaneMatchCriteria {
                child_processes: vec!["cargo.exe".into(), "uv.exe".into()],
                domains: vec!["+.crates.io".into(), "*.example.com".into()],
                domain_presets: vec!["dev_packages".into()],
                ip_targets: Vec::new(),
                ports: Vec::new(),
                combine_mode: SplitLaneCombineMode::Any,
            },
            target: SplitLaneTarget::Proxy {
                mihomo_target: "Download".into(),
            },
        });
        let encoded = serde_json::to_string(&with_lanes).unwrap();
        let decoded: AppRule = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, with_lanes);

        // Minimal split lane defaults
        let minimal_lane: AppSplitLaneRule = serde_json::from_str(&format!(
            r#"{{"id":"{lane_id}","name":"Minimal"}}"#
        ))
        .unwrap();
        assert!(minimal_lane.enabled);
        assert_eq!(minimal_lane.criteria.combine_mode, SplitLaneCombineMode::Any);
        assert_eq!(minimal_lane.target, SplitLaneTarget::BuiltinAuto);
    }

    #[test]
    fn split_lane_domain_and_process_validation_and_matching() {
        // Child process normalization
        assert_eq!(normalize_split_lane_child_process("  GIT.EXE ").unwrap(), "git.exe");
        assert!(normalize_split_lane_child_process("").is_err());
        assert!(normalize_split_lane_child_process("c:\\git.exe").is_err());
        assert!(normalize_split_lane_child_process("dir/git.exe").is_err());
        assert!(normalize_split_lane_child_process("git*.exe").is_err());
        assert!(normalize_split_lane_child_process("git\n.exe").is_err());

        // Domain pattern normalization
        assert_eq!(normalize_split_lane_domain_pattern("  Crates.IO. ").unwrap(), "crates.io");
        assert_eq!(normalize_split_lane_domain_pattern("+.GitHub.COM").unwrap(), "+.github.com");
        assert_eq!(normalize_split_lane_domain_pattern("*.UserContent.COM").unwrap(), "*.usercontent.com");
        for bad in [
            "",
            "   ",
            "1.2.3.4",
            "192.168.1.1",
            "[::1]",
            "2001:db8::1",
            "https://github.com",
            "github.com:443",
            "github.com/foo",
            "bad\ndomain.com",
            "localhost",
            "+.1.2.3.4",
            "*.com",
            "foo.*.123",
            "+.*example.com",
            "-bad.com",
            "bad-.com",
            "a..b.com",
        ] {
            assert!(
                normalize_split_lane_domain_pattern(bad).is_err(),
                "expected invalid domain pattern: {bad}"
            );
        }

        // Pattern matching
        assert!(match_split_lane_domain_pattern("crates.io", "CRATES.IO."));
        assert!(!match_split_lane_domain_pattern("crates.io", "static.crates.io"));
        assert!(match_split_lane_domain_pattern("+.crates.io", "crates.io"));
        assert!(match_split_lane_domain_pattern("+.crates.io", "static.crates.io"));
        assert!(match_split_lane_domain_pattern("+.crates.io", "a.b.crates.io"));
        assert!(!match_split_lane_domain_pattern("+.crates.io", "notcrates.io"));
        assert!(match_split_lane_domain_pattern("*.example.com", "cdn.example.com"));
        assert!(!match_split_lane_domain_pattern("*.example.com", "example.com"));
        assert!(!match_split_lane_domain_pattern("*.example.com", "a.b.example.com"));
        assert!(!match_split_lane_domain_pattern("+.example.com", "1.2.3.4"));

        // Criteria matching: child_processes ONLY matches derivative child processes
        let proc_only = SplitLaneMatchCriteria {
            child_processes: vec!["git.exe".into()],
            domains: vec![],
            domain_presets: vec![],
            ip_targets: vec![],
            ports: vec![],
            combine_mode: SplitLaneCombineMode::All, // single non-empty category ignores All
        };
        assert!(proc_only.matches("git.exe", true, None));
        assert!(proc_only.matches("GIT.EXE", true, None));
        assert!(!proc_only.matches("git.exe", false, None)); // root process MUST NOT match
        assert!(!proc_only.matches("node.exe", true, None));

        // Preset + domain matching
        let preset_only = SplitLaneMatchCriteria {
            child_processes: vec![],
            domains: vec![],
            domain_presets: vec!["github_assets".into()],
            ip_targets: vec![],
            ports: vec![],
            combine_mode: SplitLaneCombineMode::All,
        };
        assert!(preset_only.matches("cursor.exe", false, Some("release-assets.githubusercontent.com")));
        assert!(!preset_only.matches("cursor.exe", false, Some("api.github.com")));
        assert!(!preset_only.matches("cursor.exe", false, None));

        // Any vs All when both categories are non-empty
        let both_any = SplitLaneMatchCriteria {
            child_processes: vec!["cargo.exe".into()],
            domains: vec!["+.crates.io".into()],
            domain_presets: vec![],
            ip_targets: vec![],
            ports: vec![],
            combine_mode: SplitLaneCombineMode::Any,
        };
        assert!(both_any.matches("cargo.exe", true, Some("example.com")));
        assert!(both_any.matches("cursor.exe", false, Some("static.crates.io")));
        assert!(!both_any.matches("cursor.exe", false, Some("example.com")));

        let both_all = SplitLaneMatchCriteria {
            combine_mode: SplitLaneCombineMode::All,
            ..both_any
        };
        assert!(both_all.matches("cargo.exe", true, Some("static.crates.io")));
        assert!(!both_all.matches("cargo.exe", true, Some("example.com")));
        assert!(!both_all.matches("cargo.exe", false, Some("static.crates.io")));
        assert!(!both_all.matches("cursor.exe", true, Some("static.crates.io")));

        // Full lane normalization & limits
        assert!(normalize_and_validate_split_lanes(&[AppSplitLaneRule {
            id: Uuid::new_v4(),
            name: "Empty".into(),
            enabled: true,
            criteria: SplitLaneMatchCriteria::default(),
            target: SplitLaneTarget::Direct,
        }])
        .is_err());

        assert!(normalize_and_validate_split_lanes(&[AppSplitLaneRule {
            id: Uuid::new_v4(),
            name: "Reserved".into(),
            enabled: true,
            criteria: SplitLaneMatchCriteria {
                child_processes: vec!["git.exe".into()],
                ..Default::default()
            },
            target: SplitLaneTarget::Proxy {
                mihomo_target: SPLIT_DIRECT_LISTENER_NAME.into(),
            },
        }])
        .is_err());

        // Built-in presets all contain valid normalized patterns
        for preset in SPLIT_LANE_DOMAIN_PRESETS {
            assert!(!preset.patterns.is_empty());
            for pat in preset.patterns {
                assert_eq!(normalize_split_lane_domain_pattern(pat).unwrap(), *pat);
            }
        }
    }

    #[test]
    fn exit_guard_config_normalization_and_validation() {
        let valid = RuleExitGuardConfig {
            enabled: true,
            allowed_countries: vec![" us ".into(), "jp".into(), "US".into()],
            required_ai_services: vec!["ChatGPT".into(), "claude".into(), "chatgpt".into()],
            max_risk_score: Some(60),
            reject_datacenter: true,
            drift_mode: ExitDriftMode::Country,
            pinned_ip: Some(" 203.0.113.10 ".into()),
            pinned_country_code: Some("us".into()),
            check_interval_minutes: 15,
            probe_error_threshold: 3,
            block_until_verified: true,
            action: ExitGuardAction::Failover {
                fallback_target: " JP-Backup ".into(),
                block_if_fallback_fails: true,
            },
        };
        let norm = normalize_and_validate_exit_guard(&valid).unwrap();
        assert_eq!(norm.allowed_countries, vec!["US", "JP"]);
        assert_eq!(norm.required_ai_services, vec!["chatgpt", "claude"]);
        assert_eq!(norm.pinned_ip.as_deref(), Some("203.0.113.10"));
        assert_eq!(norm.pinned_country_code.as_deref(), Some("US"));
        assert_eq!(
            norm.action,
            ExitGuardAction::Failover {
                fallback_target: "JP-Backup".into(),
                block_if_fallback_fails: true,
            }
        );

        // Reject invalid country codes, AI service names, risk > 100, invalid interval/threshold, empty enabled failover
        let mut bad_cc = valid.clone();
        bad_cc.allowed_countries = vec!["USA".into()];
        assert!(normalize_and_validate_exit_guard(&bad_cc).is_err());

        let mut bad_ai = valid.clone();
        bad_ai.required_ai_services = vec!["grok".into()];
        assert!(normalize_and_validate_exit_guard(&bad_ai).is_err());

        let mut bad_risk = valid.clone();
        bad_risk.max_risk_score = Some(101);
        assert!(normalize_and_validate_exit_guard(&bad_risk).is_err());

        let mut bad_interval = valid.clone();
        bad_interval.check_interval_minutes = 7;
        assert!(normalize_and_validate_exit_guard(&bad_interval).is_err());

        let mut bad_thresh = valid.clone();
        bad_thresh.probe_error_threshold = 0;
        assert!(normalize_and_validate_exit_guard(&bad_thresh).is_err());

        let mut bad_ip = valid.clone();
        bad_ip.pinned_ip = Some("not-an-ip".into());
        assert!(normalize_and_validate_exit_guard(&bad_ip).is_err());

        let mut bad_failover = valid.clone();
        bad_failover.action = ExitGuardAction::Failover {
            fallback_target: "   ".into(),
            block_if_fallback_fails: true,
        };
        assert!(normalize_and_validate_exit_guard(&bad_failover).is_err());

        let mut bad_reserved = valid.clone();
        bad_reserved.action = ExitGuardAction::Failover {
            fallback_target: SPLIT_DIRECT_LISTENER_NAME.into(),
            block_if_fallback_fails: true,
        };
        assert!(normalize_and_validate_exit_guard(&bad_reserved).is_err());

        // Failover binding ID determinism & namespace check
        let rid = Uuid::new_v4();
        let fid = exit_guard_failover_binding_id(rid);
        assert!(is_exit_guard_failover_binding_id(fid));
        assert!(!is_exit_guard_failover_binding_id(rid));
        assert_eq!(fid, exit_guard_failover_binding_id(rid));
    }

    #[test]
    fn process_filter_validation_normalizes_and_enforces_limits() {
        let raw = ProcessRuntimeFilter {
            cmdline_patterns: vec![
                "  codex  ".into(),
                "CODEX".into(),
                "".into(),
                "mcp-server-*.js".into(),
            ],
            cwd_prefixes: vec![
                "  C:/Work/MyApp  ".into(),
                "c:\\work\\myapp\\".into(),
                "\"D:\\Projects\\Demo\"".into(),
            ],
            combine_mode: ProcessFilterCombineMode::All,
        };
        let norm = normalize_and_validate_process_filter(&raw)
            .unwrap()
            .expect("non-empty filter");
        assert_eq!(norm.cmdline_patterns, vec!["codex", "mcp-server-*.js"]);
        assert_eq!(
            norm.cwd_prefixes,
            vec!["C:\\Work\\MyApp\\", "D:\\Projects\\Demo\\"]
        );

        let empty = ProcessRuntimeFilter {
            cmdline_patterns: vec!["   ".into()],
            cwd_prefixes: vec![],
            combine_mode: ProcessFilterCombineMode::Any,
        };
        assert_eq!(normalize_and_validate_process_filter(&empty).unwrap(), None);

        // Relative path rejected
        let rel = ProcessRuntimeFilter {
            cwd_prefixes: vec!["work\\app".into()],
            ..Default::default()
        };
        assert!(normalize_and_validate_process_filter(&rel).is_err());

        // Path traversal rejected
        let trav = ProcessRuntimeFilter {
            cwd_prefixes: vec!["C:\\work\\..\\secret".into()],
            ..Default::default()
        };
        assert!(normalize_and_validate_process_filter(&trav).is_err());

        // Control char rejected
        let ctrl = ProcessRuntimeFilter {
            cmdline_patterns: vec!["foo\nbar".into()],
            ..Default::default()
        };
        assert!(normalize_and_validate_process_filter(&ctrl).is_err());

        // Too long pattern rejected
        let too_long = ProcessRuntimeFilter {
            cmdline_patterns: vec!["a".repeat(MAX_PROCESS_FILTER_PATTERN_CHARS + 1)],
            ..Default::default()
        };
        assert!(normalize_and_validate_process_filter(&too_long).is_err());

        // Too many patterns rejected
        let too_many = ProcessRuntimeFilter {
            cmdline_patterns: (0..=MAX_PROCESS_FILTER_PATTERNS)
                .map(|i| format!("pat-{i}"))
                .collect(),
            ..Default::default()
        };
        assert!(normalize_and_validate_process_filter(&too_many).is_err());
    }

    #[test]
    fn process_filter_matching_cmdline_and_cwd() {
        assert!(match_cmdline_pattern(
            "codex",
            r#""C:\Program Files\nodejs\node.exe" C:\tools\CODEX\cli.js"#
        ));
        assert!(match_cmdline_pattern(
            "mcp-server-*.js",
            r#"node.exe C:\apps\mcp-server-github.js --stdio"#
        ));
        assert!(match_cmdline_pattern(
            "foo?bar",
            r#"python.exe run.py --name fooxbar"#
        ));
        assert!(!match_cmdline_pattern(
            "foo?bar",
            r#"python.exe run.py --name foobar"#
        ));
        assert!(!match_cmdline_pattern(
            "foo*bar",
            r#"python.exe run.py bar foo"#
        ));

        assert!(match_cwd_prefix(r"C:\Work\App", r"C:\Work\App"));
        assert!(match_cwd_prefix(r"C:\Work\App", r"c:/work/app/sub"));
        assert!(!match_cwd_prefix(r"C:\Work\App", r"C:\Work\App2"));

        let filter_all = ProcessRuntimeFilter {
            cmdline_patterns: vec!["codex".into()],
            cwd_prefixes: vec![r"C:\Work\ProjA\".into()],
            combine_mode: ProcessFilterCombineMode::All,
        };
        assert!(filter_all.matches(Some("node codex.js"), Some(r"C:\Work\ProjA\sub")));
        assert!(!filter_all.matches(Some("node codex.js"), Some(r"C:\Work\ProjB")));
        assert!(!filter_all.matches(Some("node other.js"), Some(r"C:\Work\ProjA")));
        assert!(!filter_all.matches(Some("node codex.js"), None));

        let filter_any = ProcessRuntimeFilter {
            cmdline_patterns: vec!["codex".into()],
            cwd_prefixes: vec![r"C:\Work\ProjA\".into()],
            combine_mode: ProcessFilterCombineMode::Any,
        };
        assert!(filter_any.matches(Some("node codex.js"), None));
        assert!(filter_any.matches(None, Some(r"C:\Work\ProjA")));
        assert!(!filter_any.matches(Some("node other.js"), Some(r"C:\Work\ProjB")));
    }

    #[test]
    fn redact_cmdline_secrets_masks_flags_envs_headers_and_tokens() {
        let s1 = redact_cmdline_secrets(
            r#"node.exe cli.js --api-key sk-proj-1234567890abcdef --port 3000 -p "my pass" --token=tok_val"#,
        );
        assert!(s1.contains("--api-key ***"), "got: {s1}");
        assert!(s1.contains("--port 3000"), "got: {s1}");
        assert!(s1.contains("-p \"***\""), "got: {s1}");
        assert!(s1.contains("--token=***"), "got: {s1}");
        assert!(!s1.contains("sk-proj-1234567890abcdef"));
        assert!(!s1.contains("my pass"));
        assert!(!s1.contains("tok_val"));

        let s2 = redact_cmdline_secrets(
            r#"cmd.exe /c OPENAI_API_KEY=sk-1234567890123456 ANTHROPIC_API_KEY="sk-ant-abcdef1234567890" node app.js --header "Bearer eyJhbGciOiJIUzI1NiJ9.payload""#,
        );
        assert!(s2.contains("OPENAI_API_KEY=***"), "got: {s2}");
        assert!(s2.contains("ANTHROPIC_API_KEY=\"***\""), "got: {s2}");
        assert!(s2.contains("Bearer ***"), "got: {s2}");
        assert!(!s2.contains("sk-1234567890123456"));
        assert!(!s2.contains("sk-ant-abcdef1234567890"));
        assert!(!s2.contains("eyJhbGciOiJIUzI1NiJ9"));

        let s3 = redact_cmdline_secrets(
            r#"curl.exe https://user:supersecret@example.com/api --data ghp_abcdefghijklmnopqrstuvwxyz123456"#,
        );
        assert!(s3.contains("https://user:***@example.com/api"), "got: {s3}");
        assert!(s3.contains("ghp_***"), "got: {s3}");
        assert!(!s3.contains("supersecret"));
        assert!(!s3.contains("abcdefghijklmnopqrstuvwxyz"));

        let s4 = redact_cmdline_secrets(r#"node.exe C:\my-project\server.js --profile dev"#);
        assert_eq!(s4, r#"node.exe C:\my-project\server.js --profile dev"#);
    }

    #[test]
    fn app_rule_serde_omits_and_defaults_process_filter() {
        let legacy_json = r#"{
            "id": "00000000-0000-4000-8000-000000000001",
            "name": "Legacy",
            "match_mode": "process_name",
            "pattern": "node.exe",
            "action": { "type": "direct" }
        }"#;
        let rule: AppRule = serde_json::from_str(legacy_json).unwrap();
        assert!(!rule.has_process_filter());
        assert_eq!(rule.process_filter, None);
        let serialized = serde_json::to_string(&rule).unwrap();
        assert!(!serialized.contains("process_filter"));

        // Single-condition filters must always serialize both array keys.
        let cmd_only = ProcessRuntimeFilter {
            cmdline_patterns: vec!["codex".into()],
            cwd_prefixes: Vec::new(),
            combine_mode: ProcessFilterCombineMode::All,
        };
        let cmd_val: serde_json::Value = serde_json::to_value(&cmd_only).unwrap();
        assert_eq!(cmd_val["cmdline_patterns"], serde_json::json!(["codex"]));
        assert_eq!(cmd_val["cwd_prefixes"], serde_json::json!([]));

        let cwd_only = ProcessRuntimeFilter {
            cmdline_patterns: Vec::new(),
            cwd_prefixes: vec![r"C:\Work\".into()],
            combine_mode: ProcessFilterCombineMode::Any,
        };
        let cwd_val: serde_json::Value = serde_json::to_value(&cwd_only).unwrap();
        assert_eq!(cwd_val["cmdline_patterns"], serde_json::json!([]));
        assert_eq!(cwd_val["cwd_prefixes"], serde_json::json!([r"C:\Work\"]));

        // Legacy/partial JSON missing either key still deserializes cleanly.
        let partial: ProcessRuntimeFilter =
            serde_json::from_str(r#"{"cmdline_patterns":["mcp"]}"#).unwrap();
        assert_eq!(partial.cmdline_patterns, vec!["mcp"]);
        assert!(partial.cwd_prefixes.is_empty());
        assert_eq!(partial.combine_mode, ProcessFilterCombineMode::All);
    }

    #[test]
    fn flow_ip_target_and_port_normalization_and_matching() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        // Single IPv4 & IPv6
        assert_eq!(normalize_flow_ip_target(" 1.2.3.4 ").as_deref(), Some("1.2.3.4"));
        assert_eq!(normalize_flow_ip_target("2001:0db8::0001").as_deref(), Some("2001:db8::1"));
        assert!(match_flow_ip_target("1.2.3.4", IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert!(!match_flow_ip_target("1.2.3.4", IpAddr::V4(Ipv4Addr::new(1, 2, 3, 5))));
        assert!(match_flow_ip_target("2001:db8::1", IpAddr::V6("2001:db8::1".parse().unwrap())));

        // CIDR canonicalization and /0 rejection
        assert_eq!(
            normalize_flow_ip_target("192.168.1.55/24").as_deref(),
            Some("192.168.1.0/24")
        );
        assert_eq!(
            normalize_flow_ip_target("2001:db8:abcd:0012::99/64").as_deref(),
            Some("2001:db8:abcd:12::/64")
        );
        assert_eq!(normalize_flow_ip_target("0.0.0.0/0"), None);
        assert_eq!(normalize_flow_ip_target("::/0"), None);
        assert_eq!(normalize_flow_ip_target("10.0.0.1/33"), None);
        assert_eq!(normalize_flow_ip_target("2001:db8::1/129"), None);
        assert!(match_flow_ip_target("192.168.1.0/24", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 200))));
        assert!(!match_flow_ip_target("192.168.1.0/24", IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))));
        assert!(match_flow_ip_target(
            "2001:db8::/32",
            IpAddr::V6("2001:db8:ffff::1".parse::<Ipv6Addr>().unwrap())
        ));

        // IP ranges (collapse equal bounds, reject reversed or mixed family)
        assert_eq!(
            normalize_flow_ip_target("10.0.0.10-10.0.0.20").as_deref(),
            Some("10.0.0.10-10.0.0.20")
        );
        assert_eq!(
            normalize_flow_ip_target("10.0.0.10-10.0.0.10").as_deref(),
            Some("10.0.0.10")
        );
        assert_eq!(normalize_flow_ip_target("10.0.0.20-10.0.0.10"), None);
        assert_eq!(normalize_flow_ip_target("10.0.0.1-::1"), None);
        assert!(match_flow_ip_target("10.0.0.10-10.0.0.20", IpAddr::V4(Ipv4Addr::new(10, 0, 0, 15))));
        assert!(!match_flow_ip_target("10.0.0.10-10.0.0.20", IpAddr::V4(Ipv4Addr::new(10, 0, 0, 21))));
        assert!(match_flow_ip_target(
            "2001:db8::1-2001:db8::10",
            IpAddr::V6("2001:db8::a".parse().unwrap())
        ));

        // Proxifier-style IPv4 trailing wildcards
        assert_eq!(
            normalize_flow_ip_target("192.168.1.*").as_deref(),
            Some("192.168.1.0/24")
        );
        assert_eq!(
            normalize_flow_ip_target("192.168.*.*").as_deref(),
            Some("192.168.0.0/16")
        );
        assert_eq!(
            normalize_flow_ip_target("192.168.*").as_deref(),
            Some("192.168.0.0/16")
        );
        assert_eq!(
            normalize_flow_ip_target("10.*.*.*").as_deref(),
            Some("10.0.0.0/8")
        );
        assert_eq!(
            normalize_flow_ip_target("10.*").as_deref(),
            Some("10.0.0.0/8")
        );
        assert_eq!(normalize_flow_ip_target("*"), None);
        assert_eq!(normalize_flow_ip_target("*.*.*.*"), None);
        assert_eq!(normalize_flow_ip_target("192.168.*.1"), None);
        assert_eq!(normalize_flow_ip_target("300.*"), None);
        assert!(match_flow_ip_target("192.168.1.*", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9))));
        assert!(!match_flow_ip_target("192.168.1.*", IpAddr::V4(Ipv4Addr::new(192, 168, 2, 9))));

        // Ports & port ranges
        assert_eq!(normalize_flow_port_spec(" 443 ").as_deref(), Some("443"));
        assert_eq!(normalize_flow_port_spec("8000-8080").as_deref(), Some("8000-8080"));
        assert_eq!(normalize_flow_port_spec("8080-8080").as_deref(), Some("8080"));
        assert_eq!(normalize_flow_port_spec("0"), None);
        assert_eq!(normalize_flow_port_spec("0-80"), None);
        assert_eq!(normalize_flow_port_spec("8080-8000"), None);
        assert_eq!(normalize_flow_port_spec("65536"), None);
        assert!(match_flow_port_spec("8000-8080", 8042));
        assert!(!match_flow_port_spec("8000-8080", 8081));
        assert!(!match_flow_port_spec("443", 0));
    }

    #[test]
    fn flow_target_criteria_and_app_rule_target_scope_serde() {
        use std::net::{IpAddr, Ipv4Addr};

        let legacy_json = r#"{
            "id": "00000000-0000-4000-8000-000000000002",
            "name": "Legacy",
            "match_mode": "process_name",
            "pattern": "curl.exe",
            "action": { "type": "proxy", "proxy_id": "00000000-0000-4000-8000-6d69686f6d6f" }
        }"#;
        let legacy: AppRule = serde_json::from_str(legacy_json).unwrap();
        assert!(!legacy.has_target_scope());
        assert_eq!(legacy.target_scope, None);
        assert!(!serde_json::to_string(&legacy).unwrap().contains("target_scope"));

        // Normalization & dedup
        let raw = FlowTargetCriteria {
            domains: vec!["API.EXAMPLE.COM.".into(), "api.example.com".into()],
            domain_presets: vec!["dev_packages".into(), "DEV_PACKAGES".into()],
            ip_targets: vec!["192.168.1.*".into(), "192.168.1.55/24".into()],
            ports: vec!["443".into(), "443-443".into(), "8000-8080".into()],
        };
        let norm = normalize_and_validate_flow_target_criteria(&raw)
            .unwrap()
            .expect("non-empty scope");
        assert_eq!(norm.domains, vec!["api.example.com"]);
        assert_eq!(norm.domain_presets, vec!["dev_packages"]);
        assert_eq!(norm.ip_targets, vec!["192.168.1.0/24"]);
        assert_eq!(norm.ports, vec!["443", "8000-8080"]);

        // Port AND Host (Proxifier semantics)
        assert!(norm.matches_flow(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)), 443, None));
        assert!(norm.matches_flow(
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            8010,
            Some("api.example.com")
        ));
        assert!(!norm.matches_flow(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)), 80, None));
        assert!(!norm.matches_flow(
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            443,
            Some("other.example.com")
        ));

        // Port-only scope matches any host on matching ports
        let port_only = FlowTargetCriteria {
            ports: vec!["22".into(), "2222".into()],
            ..Default::default()
        };
        assert!(port_only.matches_flow(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 22, None));
        assert!(!port_only.matches_flow(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443, None));

        // Split-lane Block target + IP/port criteria validation & matching
        let block_lane = AppSplitLaneRule {
            id: Uuid::new_v4(),
            name: "Block Telemetry".into(),
            enabled: true,
            criteria: SplitLaneMatchCriteria {
                child_processes: Vec::new(),
                domains: Vec::new(),
                domain_presets: Vec::new(),
                ip_targets: vec!["10.20.*".into()],
                ports: vec!["443".into(), "8443-8445".into()],
                combine_mode: SplitLaneCombineMode::Any,
            },
            target: SplitLaneTarget::Block,
        };
        let validated = normalize_and_validate_split_lanes(&[block_lane]).unwrap();
        assert_eq!(validated[0].target, SplitLaneTarget::Block);
        assert_eq!(validated[0].criteria.ip_targets, vec!["10.20.0.0/16"]);
        let json = serde_json::to_string(&validated[0].target).unwrap();
        assert_eq!(json, r#"{"type":"block"}"#);
        assert!(validated[0].criteria.matches_flow(
            "app.exe",
            false,
            Some(IpAddr::V4(Ipv4Addr::new(10, 20, 3, 4))),
            8444,
            None
        ));
        assert!(!validated[0].criteria.matches_flow(
            "app.exe",
            false,
            Some(IpAddr::V4(Ipv4Addr::new(10, 20, 3, 4))),
            80,
            None
        ));
    }
}
