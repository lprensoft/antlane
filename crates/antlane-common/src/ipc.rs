use crate::config::{
    AppConfig, AppRule, DirectBypassConfig, DnsEnhancedMode, DnsProxyScope, MihomoConfig,
    MihomoDnsConfig, MihomoLogLevel, MihomoMode, MihomoProfile, MixedDefaultPolicy, ProxyProtocol,
    ProxyServerConfig, RoutingTemplate, RoutingTemplateDetail, SubscriptionRoutingSummary,
    SystemUpdaterProxyConfig, WslProxyConfig, WslProxyMode, PASSWORD_MASK,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\AntlaneControl";
pub const STATUS_PIPE_NAME: &str = r"\\.\pipe\AntlaneStatus";
pub const USER_PIPE_NAME: &str = r"\\.\pipe\AntlaneUser";

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyHealthStatus {
    pub proxy_id: Uuid,
    pub healthy: bool,
    pub latency_ms: Option<u64>,
    pub last_checked_ms: u64,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitIpNetworkType {
    Residential,
    Datacenter,
    Mobile,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiServiceProbeStatus {
    Available,
    Restricted,
    Unknown,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiServiceProbeResult {
    pub service: String,
    pub status: AiServiceProbeStatus,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub exit_ip: Option<String>,
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub region_inferred: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitIpInfo {
    pub ip: String,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub isp: Option<String>,
    #[serde(default)]
    pub asn: Option<u32>,
    #[serde(default)]
    pub organization: Option<String>,
    pub via_kind: String,
    pub via_label: String,
    #[serde(default)]
    pub mihomo_mode: Option<MihomoMode>,
    pub provider: String,
    pub latency_ms: u64,
    pub checked_at_ms: u64,
    #[serde(default)]
    pub risk_score: Option<u8>,
    #[serde(default)]
    pub risk_provider: Option<String>,
    #[serde(default)]
    pub network_type: Option<ExitIpNetworkType>,
    #[serde(default)]
    pub is_native: Option<bool>,
    #[serde(default)]
    pub ai_probes: Vec<AiServiceProbeResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionEvent {
    pub id: u64,
    pub timestamp_ms: u64,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    #[serde(default)]
    pub root_process_name: Option<String>,
    pub protocol: String,
    pub dst_ip: String,
    pub dst_port: u16,
    #[serde(default)]
    pub domain_sni: Option<String>,
    pub decision: String,
    #[serde(default)]
    pub rule_name: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsSnapshot {
    pub relay_port: u16,
    pub nat_entries: usize,
    pub udp_flows: usize,
    pub cached_processes: usize,
    pub active_jobs: usize,
    pub total_connections: u64,
    pub total_blocked: u64,
    pub total_proxied: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpFilterRecord {
    pub filter_id: u64,
    pub name: String,
    pub layer: String,
    pub action: String,
    pub persistent: bool,
    pub boottime: bool,
    pub dynamic: bool,
    #[serde(default)]
    pub weight: Option<u8>,
    #[serde(default)]
    pub legacy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningProcessInfo {
    pub pid: u32,
    #[serde(default)]
    pub pids: Vec<u32>,
    pub name: String,
    pub exe_path: String,
    pub instance_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MihomoProxyNode {
    pub name: String,
    pub proxy_type: String,
    #[serde(default)]
    pub udp: bool,
    #[serde(default)]
    pub delay_ms: Option<u64>,
    #[serde(default)]
    pub now: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MihomoProxyGroup {
    pub name: String,
    pub group_type: String,
    #[serde(default)]
    pub now: String,
    #[serde(default)]
    pub all: Vec<String>,
    #[serde(default)]
    pub udp: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub icon: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MihomoProxiesSnapshot {
    pub mode: MihomoMode,
    #[serde(default)]
    pub groups: Vec<MihomoProxyGroup>,
    #[serde(default)]
    pub nodes: HashMap<String, MihomoProxyNode>,
    #[serde(default)]
    pub bindable_nodes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MihomoTelemetry {
    #[serde(default)]
    pub up_bytes_per_sec: u64,
    #[serde(default)]
    pub down_bytes_per_sec: u64,
    #[serde(default)]
    pub memory_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MihomoCoreChannel {
    #[default]
    Stable,
    Alpha,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MihomoCoreSource {
    #[default]
    Bundled,
    Managed,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoManagedCoreInfo {
    pub version: String,
    pub channel: MihomoCoreChannel,
    pub asset_name: String,
    pub sha256: String,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoCoreUpdateTarget {
    pub tag: String,
    pub version: String,
    pub asset_name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoCoreUpdateCheckResult {
    pub channel: MihomoCoreChannel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_version: Option<String>,
    #[serde(default)]
    pub current_source: MihomoCoreSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundled_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_core: Option<MihomoManagedCoreInfo>,
    pub latest_version: String,
    pub latest_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default)]
    pub release_notes: String,
    pub html_url: String,
    pub asset_name: String,
    pub asset_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_sha256: Option<String>,
    pub has_update: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MihomoCoreUpdatePhase {
    #[default]
    Idle,
    Checking,
    Downloading,
    Verifying,
    TestingConfig,
    Swapping,
    Restarting,
    Done,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MihomoCoreUpdateProgress {
    pub active: bool,
    #[serde(default)]
    pub phase: MihomoCoreUpdatePhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<MihomoCoreChannel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(default)]
    pub downloaded_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoAssetInfo {
    pub name: String,
    pub exists: bool,
    pub size_bytes: u64,
    #[serde(default)]
    pub modified_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoRuleItem {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MihomoProviderSubscriptionInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MihomoProxyProviderInfo {
    pub name: String,
    pub vehicle_type: String,
    #[serde(default)]
    pub proxy_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_info: Option<MihomoProviderSubscriptionInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MihomoRuleProviderInfo {
    pub name: String,
    pub vehicle_type: String,
    #[serde(default)]
    pub behavior: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(default)]
    pub rule_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectBlockReason {
    DirectMode,
    TargetDirect,
    GroupSelectedDirect,
    GlobalSelectedDirect,
    StaleTarget,
    NoEffectiveProxy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleDirectBlockInfo {
    pub rule_id: Uuid,
    pub reason: DirectBlockReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MihomoStatus {
    pub enabled: bool,
    pub running: bool,
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub binary_path: Option<String>,
    pub binary_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundled_binary_exists: Option<bool>,
    pub has_profile: bool,
    #[serde(default)]
    pub active_profile_id: Option<Uuid>,
    pub active_profile_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile_updated_at_ms: Option<u64>,
    #[serde(default)]
    pub active_routing_template_id: Option<Uuid>,
    #[serde(default)]
    pub active_routing_template_name: Option<String>,
    #[serde(default)]
    pub runtime_config_generation: u64,
    #[serde(default)]
    pub profiles_count: usize,
    pub internal_socks_port: Option<u16>,
    #[serde(default)]
    pub internal_dns_port: Option<u16>,
    #[serde(default)]
    pub internal_dns_ready: bool,
    pub controller_port: Option<u16>,
    pub mixed_port: Option<u16>,
    pub last_error: Option<String>,
    #[serde(default)]
    pub stale_rule_bindings: Vec<Uuid>,
    #[serde(default)]
    pub direct_blocked_rules: Vec<RuleDirectBlockInfo>,
    #[serde(default)]
    pub system_updater_target_stale: bool,
    #[serde(default)]
    pub has_custom_binary: bool,
    #[serde(default)]
    pub core_source: MihomoCoreSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_core: Option<MihomoManagedCoreInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundled_version: Option<String>,
    #[serde(default)]
    pub core_recovery_pending: bool,
    #[serde(default)]
    pub telemetry: MihomoTelemetry,
    pub config: MihomoConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WslNetworkMode {
    #[default]
    NotDetected,
    Nat,
    Mirrored,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WslEffectiveMode {
    #[default]
    Disabled,
    TransparentNat,
    PortOnly,
    TransparentAndPort,
    WaitingForWsl,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslAdapterInfo {
    pub name: String,
    pub if_idx: u32,
    pub host_ip: String,
    pub subnet_cidr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WslRuntimeStatus {
    #[serde(default)]
    pub wsl_installed: bool,
    #[serde(default)]
    pub detected_network_mode: WslNetworkMode,
    #[serde(default)]
    pub effective_mode: WslEffectiveMode,
    #[serde(default)]
    pub adapters: Vec<WslAdapterInfo>,
    #[serde(default)]
    pub transparent_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_port: Option<u16>,
    #[serde(default)]
    pub active_listen_ips: Vec<String>,
    #[serde(default)]
    pub firewall_rule_synced: bool,
    #[serde(default)]
    pub target_stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStatus {
    pub service_running: bool,
    pub engine_enabled: bool,
    pub windivert_loaded: bool,
    #[serde(default)]
    pub windivert_error: Option<String>,
    #[serde(default)]
    pub config_error: Option<String>,
    pub wfp_active: bool,
    pub persistent_kill_switch_rules: usize,
    #[serde(default)]
    pub wfp_error: Option<String>,
    #[serde(default)]
    pub wfp_filters: Vec<WfpFilterRecord>,
    pub upstream_health: HashMap<Uuid, ProxyHealthStatus>,
    pub active_tracked_pids: usize,
    #[serde(default)]
    pub rules_count: Option<usize>,
    #[serde(default)]
    pub enabled_rules_count: Option<usize>,
    #[serde(default)]
    pub kill_switch_rules_count: Option<usize>,
    #[serde(default)]
    pub total_connections: Option<u64>,
    #[serde(default)]
    pub total_proxied: Option<u64>,
    #[serde(default)]
    pub total_blocked: Option<u64>,
    #[serde(default)]
    pub privileged_proxy_ids: Vec<Uuid>,
    #[serde(default)]
    pub user_scoped: bool,
    #[serde(default)]
    pub detected_default_gateways: Vec<String>,
    pub config: AppConfig,
    #[serde(default)]
    pub diagnostics: Option<DiagnosticsSnapshot>,
    #[serde(default)]
    pub started_at_ms: u64,
    #[serde(default)]
    pub mihomo: MihomoStatus,
    #[serde(default)]
    pub wsl_status: WslRuntimeStatus,
}

/// Standard-user partial patch for built-in Mihomo runtime preferences.
/// Admin-protected fields (`enabled`, `custom_binary_path`, `dns`, `log_level`) are omitted by construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UserMihomoConfigPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<MihomoMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mixed_port_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mixed_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mixed_default_policy: Option<MixedDefaultPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_test_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_test_timeout_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified_delay: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_rules: Option<Vec<String>>,
}

/// Scoped custom proxy descriptor exposed to standard-user sessions without credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProxyInfo {
    pub id: Uuid,
    pub name: String,
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub has_username: bool,
    #[serde(default)]
    pub has_password: bool,
    #[serde(default)]
    pub udp_enabled: bool,
    #[serde(default)]
    pub probe_target: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    #[serde(default)]
    pub privileged_bound: bool,
}

/// Scoped built-in core status exposed to standard-user sessions.
/// Omits process PID, filesystem paths, internal listener ports, stale rule IDs,
/// and custom DNS upstream / filter lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UserMihomoStatus {
    pub enabled: bool,
    pub running: bool,
    pub version: Option<String>,
    pub binary_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundled_binary_exists: Option<bool>,
    pub has_profile: bool,
    #[serde(default)]
    pub active_profile_id: Option<Uuid>,
    pub active_profile_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile_updated_at_ms: Option<u64>,
    #[serde(default)]
    pub active_routing_template_id: Option<Uuid>,
    #[serde(default)]
    pub active_routing_template_name: Option<String>,
    #[serde(default)]
    pub runtime_config_generation: u64,
    #[serde(default)]
    pub profiles_count: usize,
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub internal_dns_ready: bool,
    pub last_error: Option<String>,
    #[serde(default)]
    pub telemetry: MihomoTelemetry,
    pub mode: MihomoMode,
    pub mixed_port_enabled: bool,
    pub configured_mixed_port: u16,
    pub mixed_default_policy: MixedDefaultPolicy,
    pub delay_test_url: String,
    pub delay_test_timeout_ms: u32,
    pub unified_delay: bool,
    #[serde(default)]
    pub custom_rules: Vec<String>,
    pub dns_scope: DnsProxyScope,
    pub dns_enhanced_mode: DnsEnhancedMode,
    pub dns_block_dot_853: bool,
    pub dns_fail_closed: bool,
    pub has_custom_binary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundled_binary_name: Option<String>,
    #[serde(default)]
    pub core_source: MihomoCoreSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_core: Option<MihomoManagedCoreInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundled_version: Option<String>,
    #[serde(default)]
    pub core_recovery_pending: bool,
    pub log_level: MihomoLogLevel,
}

/// Least-privilege status snapshot returned on `GetUserStatus` over `AntlaneUser`.
/// Omits all `AppRule` entries/paths, proxy usernames/passwords, `WfpFilterRecord`s,
/// and raw `DiagnosticsSnapshot` internals (`relay_port`, `nat_entries`, `udp_flows`, `active_jobs`),
/// while exposing non-sensitive aggregate counts for dashboard/overview counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UserEngineStatus {
    pub service_running: bool,
    pub engine_enabled: bool,
    pub windivert_loaded: bool,
    #[serde(default)]
    pub windivert_error: Option<String>,
    #[serde(default)]
    pub config_error: Option<String>,
    pub wfp_active: bool,
    pub persistent_kill_switch_rules: usize,
    #[serde(default)]
    pub has_wfp_error: bool,
    pub block_ipv6_on_proxy: bool,
    pub system_updater_enabled: bool,
    pub rules_count: usize,
    #[serde(default)]
    pub enabled_rules_count: usize,
    #[serde(default)]
    pub kill_switch_rules_count: usize,
    #[serde(default)]
    pub active_tracked_pids: usize,
    #[serde(default)]
    pub total_connections: u64,
    #[serde(default)]
    pub total_proxied: u64,
    #[serde(default)]
    pub total_blocked: u64,
    #[serde(default)]
    pub default_proxy_id: Option<Uuid>,
    #[serde(default)]
    pub proxies: Vec<UserProxyInfo>,
    #[serde(default)]
    pub upstream_health: HashMap<Uuid, ProxyHealthStatus>,
    #[serde(default)]
    pub started_at_ms: u64,
    #[serde(default)]
    pub mihomo: UserMihomoStatus,
    #[serde(default)]
    pub wsl_proxy_enabled: bool,
    #[serde(default)]
    pub wsl_proxy_mode: WslProxyMode,
    #[serde(default)]
    pub wsl_proxy_port: u16,
    #[serde(default)]
    pub wsl_proxy_port_enabled: bool,
    #[serde(default = "default_true")]
    pub wsl_proxy_bypass_lan: bool,
    #[serde(default)]
    pub wsl_status: WslRuntimeStatus,
}

impl EngineStatus {
    pub fn from_user_status(u: UserEngineStatus) -> Self {
        let mut privileged_proxy_ids = Vec::new();
        let proxies = u
            .proxies
            .into_iter()
            .map(|p| {
                if p.privileged_bound {
                    privileged_proxy_ids.push(p.id);
                }
                ProxyServerConfig {
                    id: p.id,
                    name: p.name,
                    protocol: p.protocol,
                    host: p.host,
                    port: p.port,
                    username: if p.has_username {
                        Some(PASSWORD_MASK.to_string())
                    } else {
                        None
                    },
                    password: if p.has_password {
                        Some(PASSWORD_MASK.to_string())
                    } else {
                        None
                    },
                    udp_enabled: p.udp_enabled,
                    probe_target: p.probe_target,
                    tls: p.tls,
                    tls_server_name: p.tls_server_name,
                }
            })
            .collect();

        let mihomo = u.mihomo;
        Self {
            service_running: u.service_running,
            engine_enabled: u.engine_enabled,
            windivert_loaded: u.windivert_loaded,
            windivert_error: u.windivert_error,
            config_error: u.config_error,
            wfp_active: u.wfp_active,
            persistent_kill_switch_rules: u.persistent_kill_switch_rules,
            wfp_error: if u.has_wfp_error {
                Some("WFP 内核网络锁同步失败，请以管理员身份查看详情并重试".to_string())
            } else {
                None
            },
            wfp_filters: Vec::new(),
            upstream_health: u.upstream_health,
            active_tracked_pids: u.active_tracked_pids,
            rules_count: Some(u.rules_count),
            enabled_rules_count: Some(u.enabled_rules_count),
            kill_switch_rules_count: Some(u.kill_switch_rules_count),
            total_connections: Some(u.total_connections),
            total_proxied: Some(u.total_proxied),
            total_blocked: Some(u.total_blocked),
            privileged_proxy_ids,
            user_scoped: true,
            detected_default_gateways: Vec::new(),
            config: AppConfig {
                engine_enabled: u.engine_enabled,
                default_proxy_id: u.default_proxy_id,
                proxies,
                rules: Vec::new(),
                block_ipv6_on_proxy: u.block_ipv6_on_proxy,
                scan_app_dir_for_kill_switch: true,
                system_updater: SystemUpdaterProxyConfig {
                    enabled: u.system_updater_enabled,
                    target_override: None,
                    fallback_proxy_id: None,
                    bypass_microsoft_update: true,
                },
                wsl_proxy: WslProxyConfig {
                    enabled: u.wsl_proxy_enabled,
                    mode: u.wsl_proxy_mode,
                    target_override: None,
                    fallback_proxy_id: None,
                    proxy_dns: true,
                    bypass_lan: u.wsl_proxy_bypass_lan,
                    port_enabled: u.wsl_proxy_port_enabled,
                    port: u.wsl_proxy_port,
                },
                direct_bypass: DirectBypassConfig::default(),
            },
            diagnostics: None,
            started_at_ms: u.started_at_ms,
            wsl_status: u.wsl_status,
            mihomo: MihomoStatus {
                enabled: mihomo.enabled,
                running: mihomo.running,
                pid: None,
                version: mihomo.version,
                binary_path: None,
                binary_exists: mihomo.binary_exists,
                bundled_binary_exists: mihomo.bundled_binary_exists,
                has_profile: mihomo.has_profile,
                active_profile_id: mihomo.active_profile_id,
                active_profile_name: mihomo.active_profile_name.clone(),
                active_profile_updated_at_ms: mihomo.active_profile_updated_at_ms,
                active_routing_template_id: mihomo.active_routing_template_id,
                active_routing_template_name: mihomo.active_routing_template_name.clone(),
                runtime_config_generation: mihomo.runtime_config_generation,
                profiles_count: mihomo.profiles_count,
                internal_socks_port: None,
                internal_dns_port: None,
                internal_dns_ready: mihomo.internal_dns_ready,
                controller_port: None,
                mixed_port: mihomo.mixed_port,
                last_error: mihomo.last_error,
                stale_rule_bindings: Vec::new(),
                direct_blocked_rules: Vec::new(),
                system_updater_target_stale: false,
                has_custom_binary: mihomo.has_custom_binary,
                core_source: mihomo.core_source,
                managed_core: mihomo.managed_core,
                bundled_version: mihomo.bundled_version,
                core_recovery_pending: mihomo.core_recovery_pending,
                telemetry: mihomo.telemetry,
                config: MihomoConfig {
                    enabled: mihomo.enabled,
                    custom_binary_path: None,
                    bundled_binary_name: mihomo.bundled_binary_name,
                    mode: mihomo.mode,
                    log_level: mihomo.log_level,
                    mixed_port_enabled: mihomo.mixed_port_enabled,
                    mixed_port: mihomo.configured_mixed_port,
                    mixed_default_policy: mihomo.mixed_default_policy,
                    active_profile_id: mihomo.active_profile_id,
                    active_profile_name: mihomo.active_profile_name,
                    active_routing_template_id: mihomo.active_routing_template_id,
                    active_routing_template_name: mihomo.active_routing_template_name,
                    delay_test_url: mihomo.delay_test_url,
                    delay_test_timeout_ms: mihomo.delay_test_timeout_ms,
                    unified_delay: mihomo.unified_delay,
                    dns: MihomoDnsConfig {
                        scope: mihomo.dns_scope,
                        enhanced_mode: mihomo.dns_enhanced_mode,
                        block_dot_853: mihomo.dns_block_dot_853,
                        fail_closed: mihomo.dns_fail_closed,
                        default_nameservers: Vec::new(),
                        nameservers: Vec::new(),
                        fallback: Vec::new(),
                        fake_ip_filter: Vec::new(),
                    },
                    custom_rules: mihomo.custom_rules,
                },
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimalEngineStatus {
    pub service_running: bool,
    pub engine_enabled: bool,
    pub windivert_loaded: bool,
    pub wfp_active: bool,
    pub persistent_kill_switch_rules: usize,
    pub mihomo_enabled: bool,
    pub mihomo_running: bool,
    pub mihomo_mode: MihomoMode,
    pub mixed_port_enabled: bool,
    pub mixed_port: Option<u16>,
    pub started_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupUiPrefs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_check_update: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_prerelease: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lightweight_mode: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_groups_default_collapsed: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupWarning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupEnvelopeInfo {
    pub schema_version: u32,
    pub min_reader_schema: u32,
    pub app_version: String,
    pub exported_at_ms: u64,
    pub encrypted: bool,
    pub includes_secrets: bool,
    pub compatible: bool,
    #[serde(default)]
    pub newer_version: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incompatibility_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupPreview {
    pub envelope: BackupEnvelopeInfo,
    pub rules_count: usize,
    pub custom_proxies_count: usize,
    pub custom_rules_count: usize,
    pub includes_profiles: bool,
    pub profiles_count: usize,
    pub mihomo_enabled: bool,
    pub engine_enabled: bool,
    pub dns_scope: DnsProxyScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_prefs: Option<BackupUiPrefs>,
    #[serde(default)]
    pub warnings: Vec<BackupWarning>,
    #[serde(default)]
    pub unknown_fields: Vec<String>,
    #[serde(default)]
    pub skipped_items: Vec<String>,
    #[serde(default)]
    pub missing_local_paths: Vec<String>,
    #[serde(default)]
    pub proxies_missing_passwords: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupImportResult {
    pub rules_imported: usize,
    pub custom_proxies_imported: usize,
    pub custom_rules_imported: usize,
    pub profiles_imported: usize,
    pub profiles_preserved_existing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_prefs: Option<BackupUiPrefs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_backup_path: Option<String>,
    #[serde(default)]
    pub warnings: Vec<BackupWarning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficBucketWindow {
    pub start_hour_epoch: i64,
    pub end_hour_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TrafficBucketPoint {
    pub start_hour_epoch: i64,
    pub end_hour_epoch: i64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub connections: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TrafficAppStat {
    pub app_key: String,
    pub app_name: String,
    pub exe_path: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub connections: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TrafficRuleStat {
    pub rule_key: String,
    pub rule_name: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub connections: u64,
    #[serde(default)]
    pub apps: Vec<TrafficAppStat>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TrafficProxyStat {
    pub proxy_name: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub connections: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TrafficStatsSnapshot {
    pub total_upload_bytes: u64,
    pub total_download_bytes: u64,
    pub total_connections: u64,
    #[serde(default)]
    pub buckets: Vec<TrafficBucketPoint>,
    #[serde(default)]
    pub rules: Vec<TrafficRuleStat>,
    #[serde(default)]
    pub proxies: Vec<TrafficProxyStat>,
    #[serde(default)]
    pub apps: Vec<TrafficAppStat>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSessionPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_selector: Option<String>,
    #[serde(default = "default_true")]
    pub include_children: bool,
    #[serde(default)]
    pub fail_closed: bool,
    #[serde(default)]
    pub allow_quic: bool,
    #[serde(default)]
    pub bypass_tailscale: bool,
    #[serde(default)]
    pub bypass_lan_direct: bool,
}

impl Default for RunSessionPolicy {
    fn default() -> Self {
        Self {
            mihomo_target: None,
            proxy_selector: None,
            include_children: true,
            fail_closed: false,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    GetStatus,
    GetUserStatus,
    GetRecentEvents { since_id: u64, limit: usize },
    ClearEvents,
    SetEngineEnabled { enabled: bool },
    SaveProxy { proxy: ProxyServerConfig },
    SaveProxyV2 { proxy: ProxyServerConfig },
    DeleteProxy { proxy_id: Uuid },
    TestProxy { proxy: ProxyServerConfig },
    TestProxyV2 { proxy: ProxyServerConfig },
    SaveRule { rule: AppRule },
    SaveRuleV2 { rule: AppRule },
    DeleteRule { rule_id: Uuid },
    DeleteRuleV2 { rule_id: Uuid },
    SaveSystemUpdaterConfig { config: SystemUpdaterProxyConfig },
    SaveWslProxyConfig { config: WslProxyConfig },
    RefreshWslStatus,
    SaveDirectBypassConfig { config: DirectBypassConfig },
    EmergencyUnlock,
    SyncWfp,
    ReloadWinDivert,
    ListRunningProcesses,
    OpenGitHubProxyBridge { proxy_id: Uuid },
    SaveMihomoConfig {
        config: MihomoConfig,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        apply_bundled_binary_name: bool,
    },
    SaveUserMihomoConfig { patch: UserMihomoConfigPatch },
    ImportMihomoLocalYaml { name: String, yaml_content: String },
    ReloadMihomo,
    GetMihomoLogs { limit: usize },
    ClearMihomoLogs,
    SetMihomoLogLevel { log_level: MihomoLogLevel },
    SetMihomoBundledBinaryName {
        bundled_binary_name: Option<String>,
    },
    GetServiceLogs { limit: usize },
    ClearServiceLogs,
    ListMihomoProfiles,
    AddRemoteMihomoProfile {
        name: Option<String>,
        url: String,
        user_agent: Option<String>,
        update_interval_minutes: u32,
        use_proxy_for_update: bool,
        activate: bool,
    },
    UpdateMihomoProfileMeta {
        id: Uuid,
        name: String,
        url: Option<String>,
        user_agent: Option<String>,
        update_interval_minutes: u32,
        use_proxy_for_update: bool,
    },
    RefreshMihomoProfile { id: Uuid },
    ActivateMihomoProfile { id: Uuid },
    DeleteMihomoProfile { id: Uuid },
    ListRoutingTemplates,
    GetRoutingTemplate {
        id: Option<Uuid>,
    },
    PreviewExtractRoutingTemplate {
        yaml_content: String,
    },
    SaveRoutingTemplate {
        id: Option<Uuid>,
        name: String,
        description: String,
        yaml_content: String,
        apply: bool,
    },
    DuplicateRoutingTemplate {
        source_id: Option<Uuid>,
        name: Option<String>,
    },
    ApplyRoutingTemplate {
        id: Option<Uuid>,
    },
    DeleteRoutingTemplate {
        id: Uuid,
    },
    SetMihomoMode { mode: MihomoMode },
    GetMihomoProxies,
    SelectMihomoProxy { group: String, proxy: String },
    TestMihomoProxyDelay {
        proxy: String,
        url: Option<String>,
        timeout_ms: Option<u32>,
    },
    TestMihomoGroupDelay {
        group: String,
        url: Option<String>,
        timeout_ms: Option<u32>,
    },
    SetBlockIpv6OnProxy { enabled: bool },
    FlushDnsCache,
    ImportMihomoShareLinks {
        name: String,
        links_text: String,
        activate: bool,
    },
    GetMihomoRules,
    GetMihomoProxyProviders,
    UpdateMihomoProxyProvider {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_profile_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_runtime_config_generation: Option<u64>,
    },
    GetMihomoRuleProviders,
    UpdateMihomoRuleProvider {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_profile_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_runtime_config_generation: Option<u64>,
    },
    ListGeoAssets,
    UpdateGeoAsset {
        name: String,
        use_proxy: bool,
    },
    CheckMihomoCoreUpdate {
        channel: MihomoCoreChannel,
        use_proxy: bool,
    },
    GetMihomoCoreUpdateProgress,
    StartMihomoCoreUpdate {
        channel: MihomoCoreChannel,
        use_proxy: bool,
        #[serde(default)]
        expected_target: Option<MihomoCoreUpdateTarget>,
    },
    ResetMihomoManagedCore,
    ExportBackup {
        encrypted: bool,
        passphrase: Option<String>,
        ui_prefs: Option<BackupUiPrefs>,
    },
    InspectBackup {
        json_content: String,
    },
    PreviewBackup {
        json_content: String,
        passphrase: Option<String>,
    },
    ImportBackup {
        json_content: String,
        passphrase: Option<String>,
    },
    GetTrafficStats {
        buckets: Vec<TrafficBucketWindow>,
    },
    ClearTrafficStats,
    CheckExitIp,
    CheckAiExitProbes,
    RegisterRunSession {
        pid: u32,
        creation_time: u64,
        policy: RunSessionPolicy,
        #[serde(default)]
        detached: bool,
    },
    UnregisterRunSession {
        session_id: Uuid,
    },
    ValidateRunPolicy {
        policy: RunSessionPolicy,
    },
    Shutdown,
    Ping,
}

impl IpcRequest {
    /// Returns whether this request may be invoked by a standard (non-elevated) user over the
    /// restricted user pipe (`USER_PIPE_NAME`). Security-, privacy-, rule-, and system-critical
    /// operations return `false` and remain strictly restricted to `CONTROL_PIPE_NAME`.
    pub fn is_standard_user_allowed(&self) -> bool {
        match self {
            // Operational status (scoped summary omitting rules, credentials & machine internals)
            Self::Ping
            | Self::GetUserStatus
            // Subscriptions & Profiles
            | Self::ListMihomoProfiles
            | Self::AddRemoteMihomoProfile { .. }
            | Self::UpdateMihomoProfileMeta { .. }
            | Self::RefreshMihomoProfile { .. }
            | Self::ActivateMihomoProfile { .. }
            | Self::DeleteMihomoProfile { .. }
            | Self::ImportMihomoLocalYaml { .. }
            | Self::ImportMihomoShareLinks { .. }
            // Routing Templates
            | Self::ListRoutingTemplates
            | Self::GetRoutingTemplate { .. }
            | Self::PreviewExtractRoutingTemplate { .. }
            | Self::SaveRoutingTemplate { .. }
            | Self::DuplicateRoutingTemplate { .. }
            | Self::ApplyRoutingTemplate { .. }
            | Self::DeleteRoutingTemplate { .. }
            // Proxy nodes, mode switching, routing & health/IP checks
            | Self::GetMihomoProxies
            | Self::SelectMihomoProxy { .. }
            | Self::SetMihomoMode { .. }
            | Self::TestMihomoProxyDelay { .. }
            | Self::TestMihomoGroupDelay { .. }
            | Self::CheckExitIp
            | Self::CheckAiExitProbes
            | Self::ReloadMihomo
            | Self::GetMihomoRules
            | Self::GetMihomoProxyProviders
            | Self::UpdateMihomoProxyProvider { .. }
            | Self::GetMihomoRuleProviders
            | Self::UpdateMihomoRuleProvider { .. }
            | Self::ListGeoAssets
            | Self::UpdateGeoAsset { .. }
            | Self::CheckMihomoCoreUpdate { .. }
            | Self::GetMihomoCoreUpdateProgress
            | Self::FlushDnsCache
            // Custom standalone proxies (engine additionally guards rule-bound updates/deletes)
            | Self::SaveProxy { .. }
            | Self::SaveProxyV2 { .. }
            | Self::DeleteProxy { .. }
            | Self::TestProxy { .. }
            | Self::TestProxyV2 { .. }
            // Non-privileged mihomo settings patch (atomically merged inside lifecycle_lock)
            | Self::SaveUserMihomoConfig { .. }
            // Scoped read-only telemetry (engine restricts events to Mixed Port and redacts AppRule details in traffic stats)
            | Self::GetRecentEvents { .. }
            | Self::GetTrafficStats { .. }
            // Ephemeral CLI run sessions (scoped to caller PID tree & user SID; never mutates persistent rules/WFP)
            | Self::RegisterRunSession { .. }
            | Self::UnregisterRunSession { .. }
            | Self::ValidateRunPolicy { .. } => true,

            // Admin-only: Full Machine Status, App Rules, WFP/Kill Switch, Engine/Core Control, Privacy/Logs/Backups
            Self::GetStatus
            | Self::SaveMihomoConfig { .. }
            | Self::SaveRule { .. }
            | Self::SaveRuleV2 { .. }
            | Self::DeleteRule { .. }
            | Self::DeleteRuleV2 { .. }
            | Self::SetEngineEnabled { .. }
            | Self::Shutdown
            | Self::EmergencyUnlock
            | Self::SyncWfp
            | Self::ReloadWinDivert
            | Self::SetBlockIpv6OnProxy { .. }
            | Self::SaveSystemUpdaterConfig { .. }
            | Self::SaveWslProxyConfig { .. }
            | Self::RefreshWslStatus
            | Self::SaveDirectBypassConfig { .. }
            | Self::SetMihomoLogLevel { .. }
            | Self::SetMihomoBundledBinaryName { .. }
            | Self::StartMihomoCoreUpdate { .. }
            | Self::ResetMihomoManagedCore
            | Self::ClearEvents
            | Self::ClearTrafficStats
            | Self::GetServiceLogs { .. }
            | Self::ClearServiceLogs
            | Self::GetMihomoLogs { .. }
            | Self::ClearMihomoLogs
            | Self::ListRunningProcesses
            | Self::ExportBackup { .. }
            | Self::InspectBackup { .. }
            | Self::PreviewBackup { .. }
            | Self::ImportBackup { .. }
            | Self::OpenGitHubProxyBridge { .. } => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok,
    Pong,
    Status { data: Box<EngineStatus> },
    UserStatus { data: Box<UserEngineStatus> },
    Events { items: Vec<ConnectionEvent> },
    ProxyTested { result: ProxyHealthStatus },
    RunningProcesses { items: Vec<RunningProcessInfo> },
    GitHubProxyBridge { port: u16, token: String },
    MihomoLogs { lines: Vec<String> },
    ServiceLogs { lines: Vec<String> },
    MihomoProfiles {
        items: Vec<MihomoProfile>,
        active_profile_id: Option<Uuid>,
    },
    MihomoProfileSaved { profile: Box<MihomoProfile> },
    RoutingTemplates {
        items: Vec<RoutingTemplate>,
        active_template_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subscription_routing: Option<SubscriptionRoutingSummary>,
    },
    RoutingTemplateDetail {
        detail: Box<RoutingTemplateDetail>,
    },
    ExtractedRoutingTemplate {
        yaml_content: String,
        stripped_keys: Vec<String>,
    },
    RoutingTemplateSaved {
        template: Box<RoutingTemplate>,
        stripped_keys: Vec<String>,
    },
    MihomoProxies { data: Box<MihomoProxiesSnapshot> },
    MihomoRules { rules: Vec<MihomoRuleItem> },
    MihomoProxyProviders { items: Vec<MihomoProxyProviderInfo> },
    MihomoRuleProviders { items: Vec<MihomoRuleProviderInfo> },
    MihomoProviderUpdated { runtime_config_generation: u64 },
    GeoAssets { assets: Vec<GeoAssetInfo> },
    MihomoCoreUpdateChecked {
        result: Box<MihomoCoreUpdateCheckResult>,
    },
    MihomoCoreUpdateProgress {
        progress: Box<MihomoCoreUpdateProgress>,
    },
    MihomoDelayResult {
        name: String,
        delay_ms: Option<u64>,
        error: Option<String>,
    },
    MihomoGroupDelayResult {
        group: String,
        delays: HashMap<String, u64>,
    },
    BackupExported {
        json_content: String,
    },
    BackupInspected {
        info: BackupEnvelopeInfo,
    },
    BackupPreviewed {
        preview: Box<BackupPreview>,
    },
    BackupImported {
        result: Box<BackupImportResult>,
    },
    TrafficStats {
        data: Box<TrafficStatsSnapshot>,
    },
    ExitIp {
        data: Box<ExitIpInfo>,
    },
    AiExitProbes {
        items: Vec<AiServiceProbeResult>,
    },
    RunSessionRegistered {
        session_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        effective_target: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shadowed_by_rule: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        warning: Option<String>,
    },
    RunPolicyValidated {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        effective_target: Option<String>,
        mihomo_mode: MihomoMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        warning: Option<String>,
    },
    RuleSaved { result: Box<RuleSaveResult> },
    RuleDeleted { result: RuleDeleteResult },
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSaveResult {
    pub persisted: bool,
    pub rule: AppRule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleDeleteResult {
    pub persisted: bool,
    pub rule_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum StatusIpcRequest {
    Ping,
    GetMinimalStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum StatusIpcResponse {
    Pong,
    MinimalStatus { data: MinimalEngineStatus },
    Error { message: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppRule, MatchMode, ProxyProtocol, RuleAction};

    #[test]
    fn user_pipe_name_matches_expected_windows_pipe() {
        assert_eq!(USER_PIPE_NAME, r"\\.\pipe\AntlaneUser");
    }

    #[test]
    fn standard_user_allowlist_classifies_all_variants() {
        let dummy_id = Uuid::nil();
        let dummy_proxy = ProxyServerConfig {
            id: dummy_id,
            name: "p".to_string(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let dummy_rule = AppRule {
            id: dummy_id,
            name: "r".to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "app.exe".to_string(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        };

        let allowed = [
            IpcRequest::Ping,
            IpcRequest::GetUserStatus,
            IpcRequest::ListMihomoProfiles,
            IpcRequest::AddRemoteMihomoProfile {
                name: None,
                url: "https://example.com/sub".to_string(),
                user_agent: None,
                update_interval_minutes: 60,
                use_proxy_for_update: false,
                activate: true,
            },
            IpcRequest::UpdateMihomoProfileMeta {
                id: dummy_id,
                name: "sub".to_string(),
                url: None,
                user_agent: None,
                update_interval_minutes: 60,
                use_proxy_for_update: false,
            },
            IpcRequest::RefreshMihomoProfile { id: dummy_id },
            IpcRequest::ActivateMihomoProfile { id: dummy_id },
            IpcRequest::DeleteMihomoProfile { id: dummy_id },
            IpcRequest::ImportMihomoLocalYaml {
                name: "a.yaml".to_string(),
                yaml_content: "proxies: []".to_string(),
            },
            IpcRequest::ImportMihomoShareLinks {
                name: "links".to_string(),
                links_text: String::new(),
                activate: true,
            },
            IpcRequest::ListRoutingTemplates,
            IpcRequest::GetRoutingTemplate { id: None },
            IpcRequest::PreviewExtractRoutingTemplate {
                yaml_content: "rules:\n  - MATCH,DIRECT".to_string(),
            },
            IpcRequest::SaveRoutingTemplate {
                id: None,
                name: "tpl".to_string(),
                description: String::new(),
                yaml_content: "rules:\n  - MATCH,DIRECT".to_string(),
                apply: false,
            },
            IpcRequest::DuplicateRoutingTemplate {
                source_id: None,
                name: None,
            },
            IpcRequest::ApplyRoutingTemplate { id: Some(dummy_id) },
            IpcRequest::DeleteRoutingTemplate { id: dummy_id },
            IpcRequest::GetMihomoProxies,
            IpcRequest::SelectMihomoProxy {
                group: "Proxy".to_string(),
                proxy: "Node1".to_string(),
            },
            IpcRequest::SetMihomoMode {
                mode: MihomoMode::Rule,
            },
            IpcRequest::TestMihomoProxyDelay {
                proxy: "Node1".to_string(),
                url: None,
                timeout_ms: None,
            },
            IpcRequest::TestMihomoGroupDelay {
                group: "Proxy".to_string(),
                url: None,
                timeout_ms: None,
            },
            IpcRequest::CheckExitIp,
            IpcRequest::CheckAiExitProbes,
            IpcRequest::ReloadMihomo,
            IpcRequest::GetMihomoRules,
            IpcRequest::GetMihomoProxyProviders,
            IpcRequest::UpdateMihomoProxyProvider {
                name: "sub1".to_string(),
                expected_profile_id: None,
                expected_runtime_config_generation: None,
            },
            IpcRequest::GetMihomoRuleProviders,
            IpcRequest::UpdateMihomoRuleProvider {
                name: "direct".to_string(),
                expected_profile_id: None,
                expected_runtime_config_generation: None,
            },
            IpcRequest::ListGeoAssets,
            IpcRequest::UpdateGeoAsset {
                name: "geoip.dat".to_string(),
                use_proxy: false,
            },
            IpcRequest::FlushDnsCache,
            IpcRequest::SaveProxy {
                proxy: dummy_proxy.clone(),
            },
            IpcRequest::SaveProxyV2 {
                proxy: dummy_proxy.clone(),
            },
            IpcRequest::DeleteProxy { proxy_id: dummy_id },
            IpcRequest::TestProxy {
                proxy: dummy_proxy.clone(),
            },
            IpcRequest::TestProxyV2 { proxy: dummy_proxy },
            IpcRequest::SaveUserMihomoConfig {
                patch: UserMihomoConfigPatch::default(),
            },
            IpcRequest::GetRecentEvents {
                since_id: 0,
                limit: 10,
            },
            IpcRequest::GetTrafficStats { buckets: vec![] },
            IpcRequest::RegisterRunSession {
                pid: 1234,
                creation_time: 5678,
                policy: RunSessionPolicy::default(),
                detached: false,
            },
            IpcRequest::UnregisterRunSession {
                session_id: dummy_id,
            },
            IpcRequest::ValidateRunPolicy {
                policy: RunSessionPolicy::default(),
            },
        ];

        for req in &allowed {
            assert!(req.is_standard_user_allowed(), "expected allowed: {req:?}");
        }

        let admin_only = [
            IpcRequest::GetStatus,
            IpcRequest::SaveMihomoConfig {
                config: MihomoConfig::default(),
                apply_bundled_binary_name: false,
            },
            IpcRequest::SaveRule {
                rule: dummy_rule.clone(),
            },
            IpcRequest::SaveRuleV2 { rule: dummy_rule },
            IpcRequest::DeleteRule { rule_id: dummy_id },
            IpcRequest::DeleteRuleV2 { rule_id: dummy_id },
            IpcRequest::SetEngineEnabled { enabled: true },
            IpcRequest::Shutdown,
            IpcRequest::EmergencyUnlock,
            IpcRequest::SyncWfp,
            IpcRequest::ReloadWinDivert,
            IpcRequest::SetBlockIpv6OnProxy { enabled: true },
            IpcRequest::SaveSystemUpdaterConfig {
                config: SystemUpdaterProxyConfig::default(),
            },
            IpcRequest::SaveWslProxyConfig {
                config: WslProxyConfig::default(),
            },
            IpcRequest::RefreshWslStatus,
            IpcRequest::SaveDirectBypassConfig {
                config: DirectBypassConfig::default(),
            },
            IpcRequest::SetMihomoLogLevel {
                log_level: MihomoLogLevel::Info,
            },
            IpcRequest::SetMihomoBundledBinaryName {
                bundled_binary_name: Some("abc.exe".into()),
            },
            IpcRequest::ClearEvents,
            IpcRequest::ClearTrafficStats,
            IpcRequest::GetServiceLogs { limit: 50 },
            IpcRequest::ClearServiceLogs,
            IpcRequest::GetMihomoLogs { limit: 50 },
            IpcRequest::ClearMihomoLogs,
            IpcRequest::ListRunningProcesses,
            IpcRequest::ExportBackup {
                encrypted: false,
                passphrase: None,
                ui_prefs: None,
            },
            IpcRequest::InspectBackup {
                json_content: "{}".to_string(),
            },
            IpcRequest::PreviewBackup {
                json_content: "{}".to_string(),
                passphrase: None,
            },
            IpcRequest::ImportBackup {
                json_content: "{}".to_string(),
                passphrase: None,
            },
            IpcRequest::OpenGitHubProxyBridge { proxy_id: dummy_id },
        ];

        for req in &admin_only {
            assert!(
                !req.is_standard_user_allowed(),
                "expected admin-only: {req:?}"
            );
        }
    }

    #[test]
    fn user_status_maps_wsl_proxy_fields_without_credentials() {
        let mapped = EngineStatus::from_user_status(UserEngineStatus {
            wsl_proxy_enabled: true,
            wsl_proxy_mode: WslProxyMode::Transparent,
            wsl_proxy_port: 17898,
            wsl_proxy_port_enabled: true,
            wsl_proxy_bypass_lan: false,
            wsl_status: WslRuntimeStatus {
                wsl_installed: true,
                detected_network_mode: WslNetworkMode::Nat,
                effective_mode: WslEffectiveMode::TransparentNat,
                ..WslRuntimeStatus::default()
            },
            ..UserEngineStatus::default()
        });
        assert!(mapped.config.wsl_proxy.enabled);
        assert_eq!(mapped.config.wsl_proxy.mode, WslProxyMode::Transparent);
        assert_eq!(mapped.config.wsl_proxy.port, 17898);
        assert!(mapped.config.wsl_proxy.port_enabled);
        assert!(!mapped.config.wsl_proxy.bypass_lan);
        assert!(mapped.wsl_status.wsl_installed);
        assert_eq!(
            mapped.wsl_status.effective_mode,
            WslEffectiveMode::TransparentNat
        );
        assert!(mapped.user_scoped);

        let legacy_user: UserEngineStatus = serde_json::from_str(
            r#"{"service_running":true,"engine_enabled":true,"windivert_loaded":true,"wfp_active":false,"persistent_kill_switch_rules":0,"block_ipv6_on_proxy":true,"system_updater_enabled":false,"rules_count":0}"#,
        )
        .unwrap();
        assert!(legacy_user.wsl_proxy_bypass_lan);
        assert!(EngineStatus::from_user_status(legacy_user).config.wsl_proxy.bypass_lan);
    }

    #[test]
    fn legacy_mihomo_status_without_bundled_binary_exists_deserializes_as_none() {
        let legacy_user_json = r#"{
            "enabled": true,
            "running": true,
            "version": "1.19.0",
            "binary_exists": true,
            "has_profile": false,
            "active_profile_id": null,
            "active_profile_name": null,
            "mixed_port": null,
            "last_error": null,
            "mode": "rule",
            "mixed_port_enabled": false,
            "configured_mixed_port": 7890,
            "mixed_default_policy": "direct",
            "delay_test_url": "https://www.gstatic.com/generate_204",
            "delay_test_timeout_ms": 5000,
            "unified_delay": true,
            "dns_scope": "off",
            "dns_enhanced_mode": "fake_ip",
            "dns_block_dot_853": true,
            "dns_fail_closed": true,
            "has_custom_binary": false,
            "log_level": "info"
        }"#;
        let parsed_user: UserMihomoStatus = serde_json::from_str(legacy_user_json).unwrap();
        assert_eq!(parsed_user.bundled_binary_exists, None);
        assert!(!parsed_user.core_recovery_pending);

        let full_status = EngineStatus::from_user_status(UserEngineStatus {
            mihomo: parsed_user,
            ..Default::default()
        });
        assert!(full_status.mihomo.binary_exists);
        assert_eq!(full_status.mihomo.bundled_binary_exists, None);
        assert!(!full_status.mihomo.core_recovery_pending);

        for expected in [Some(true), Some(false)] {
            let mapped = EngineStatus::from_user_status(UserEngineStatus {
                mihomo: UserMihomoStatus {
                    binary_exists: true,
                    bundled_binary_exists: expected,
                    core_recovery_pending: expected == Some(true),
                    ..Default::default()
                },
                ..Default::default()
            });
            assert_eq!(mapped.mihomo.bundled_binary_exists, expected);
            assert_eq!(mapped.mihomo.core_recovery_pending, expected == Some(true));
        }

        let legacy_admin_json = r#"{
            "enabled": true,
            "running": false,
            "pid": null,
            "version": null,
            "binary_path": null,
            "binary_exists": true,
            "has_profile": false,
            "active_profile_id": null,
            "active_profile_name": null,
            "internal_socks_port": null,
            "controller_port": null,
            "mixed_port": null,
            "last_error": null,
            "telemetry": { "up_bytes_per_sec": 0, "down_bytes_per_sec": 0, "memory_bytes": 0 },
            "config": {}
        }"#;
        let parsed_admin: MihomoStatus = serde_json::from_str(legacy_admin_json).unwrap();
        assert!(parsed_admin.binary_exists);
        assert_eq!(parsed_admin.bundled_binary_exists, None);
        assert!(!parsed_admin.core_recovery_pending);
    }

    #[test]
    fn legacy_save_mihomo_config_without_bundled_binary_name_defaults_to_preserve_and_explicit_reset_sets_flag() {
        let legacy_json = r#"{
            "cmd": "save_mihomo_config",
            "config": {
                "enabled": true,
                "log_level": "debug"
            }
        }"#;
        let parsed: IpcRequest = serde_json::from_str(legacy_json).unwrap();
        match parsed {
            IpcRequest::SaveMihomoConfig {
                config,
                apply_bundled_binary_name,
            } => {
                assert!(config.enabled);
                assert_eq!(config.log_level, MihomoLogLevel::Debug);
                assert_eq!(config.bundled_binary_name, None);
                assert!(
                    !apply_bundled_binary_name,
                    "legacy SaveMihomoConfig without apply_bundled_binary_name must preserve server alias"
                );
            }
            other => panic!("unexpected parsed request: {other:?}"),
        }

        let explicit_reset = IpcRequest::SaveMihomoConfig {
            config: MihomoConfig::default(),
            apply_bundled_binary_name: true,
        };
        let encoded = serde_json::to_string(&explicit_reset).unwrap();
        let decoded: IpcRequest = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(
            decoded,
            IpcRequest::SaveMihomoConfig {
                config,
                apply_bundled_binary_name: true,
            } if config.bundled_binary_name.is_none()
        ));
    }

    #[test]
    fn save_direct_bypass_config_is_admin_only_and_user_status_hides_lan_topology() {
        let req = IpcRequest::SaveDirectBypassConfig {
            config: DirectBypassConfig {
                lan_targets: vec!["192.168.8.100:445".to_string()],
                exclude_default_gateway: true,
                allow_during_kill_switch: true,
            },
        };
        assert!(!req.is_standard_user_allowed());
        let encoded = serde_json::to_string(&req).unwrap();
        assert!(encoded.contains("\"cmd\":\"save_direct_bypass_config\""));
        let decoded: IpcRequest = serde_json::from_str(&encoded).unwrap();
        assert!(!decoded.is_standard_user_allowed());
        match decoded {
            IpcRequest::SaveDirectBypassConfig { config } => {
                assert_eq!(config.lan_targets, vec!["192.168.8.100:445"]);
                assert!(config.exclude_default_gateway);
                assert!(config.allow_during_kill_switch);
            }
            other => panic!("unexpected decoded request: {other:?}"),
        }

        let mapped = EngineStatus::from_user_status(UserEngineStatus::default());
        assert!(mapped.user_scoped);
        assert!(mapped.detected_default_gateways.is_empty());
        assert_eq!(mapped.config.direct_bypass, DirectBypassConfig::default());
    }

    #[test]
    fn legacy_exit_ip_info_without_purity_or_ai_fields_deserializes_with_defaults() {
        let legacy_json = r#"{
            "ip": "104.28.14.88",
            "country": "United States",
            "country_code": "US",
            "region": "California",
            "city": "Los Angeles",
            "isp": "Cloudflare",
            "asn": 13335,
            "organization": "Cloudflare, Inc.",
            "via_kind": "mihomo",
            "via_label": "",
            "mihomo_mode": "rule",
            "provider": "api.ip.sb",
            "latency_ms": 180,
            "checked_at_ms": 1700000000000
        }"#;
        let parsed: ExitIpInfo = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.ip, "104.28.14.88");
        assert_eq!(parsed.risk_score, None);
        assert_eq!(parsed.risk_provider, None);
        assert_eq!(parsed.network_type, None);
        assert_eq!(parsed.is_native, None);
        assert!(parsed.ai_probes.is_empty());

        let legacy_probe_json = r#"{
            "service": "chatgpt",
            "status": "available",
            "country_code": "US",
            "latency_ms": 50
        }"#;
        let parsed_probe: AiServiceProbeResult = serde_json::from_str(legacy_probe_json).unwrap();
        assert_eq!(parsed_probe.status, AiServiceProbeStatus::Available);
        assert!(!parsed_probe.region_inferred);
    }

    #[test]
    fn run_session_policy_and_ipc_variants_round_trip_with_defaults() {
        let default_policy: RunSessionPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(default_policy, RunSessionPolicy::default());
        assert!(default_policy.include_children);
        assert!(!default_policy.fail_closed);
        assert!(!default_policy.allow_quic);
        assert!(!default_policy.bypass_tailscale);
        assert!(!default_policy.bypass_lan_direct);

        let reg = IpcRequest::RegisterRunSession {
            pid: 4242,
            creation_time: 999_001,
            policy: RunSessionPolicy {
                mihomo_target: Some("Japan".to_string()),
                proxy_selector: None,
                include_children: false,
                fail_closed: true,
                allow_quic: true,
                bypass_tailscale: true,
                bypass_lan_direct: false,
            },
            detached: true,
        };
        assert!(reg.is_standard_user_allowed());
        let encoded = serde_json::to_string(&reg).unwrap();
        let decoded: IpcRequest = serde_json::from_str(&encoded).unwrap();
        match decoded {
            IpcRequest::RegisterRunSession {
                pid,
                creation_time,
                policy,
                detached,
            } => {
                assert_eq!(pid, 4242);
                assert_eq!(creation_time, 999_001);
                assert_eq!(policy.mihomo_target.as_deref(), Some("Japan"));
                assert!(!policy.include_children);
                assert!(policy.fail_closed);
                assert!(policy.allow_quic);
                assert!(policy.bypass_tailscale);
                assert!(!policy.bypass_lan_direct);
                assert!(detached);
            }
            other => panic!("unexpected decoded request: {other:?}"),
        }

        let resp = IpcResponse::RunSessionRegistered {
            session_id: Uuid::nil(),
            effective_target: Some("Japan".to_string()),
            shadowed_by_rule: None,
            warning: Some("note".to_string()),
        };
        let resp_json = serde_json::to_string(&resp).unwrap();
        assert!(!resp_json.contains("shadowed_by_rule"));
        let decoded_resp: IpcResponse = serde_json::from_str(&resp_json).unwrap();
        assert!(matches!(
            decoded_resp,
            IpcResponse::RunSessionRegistered {
                effective_target: Some(ref t),
                shadowed_by_rule: None,
                warning: Some(ref w),
                ..
            } if t == "Japan" && w == "note"
        ));
    }
}
