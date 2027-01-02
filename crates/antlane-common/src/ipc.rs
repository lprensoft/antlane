use crate::config::{
    AppConfig, AppRule, AutomationConfig, AutomationRuntimeStatus, AutomationRuntimeSummary,
    CustomListenerConfig, CustomListenerRuntimeStatus, CustomProxyGroupConfig,
    CustomProxyGroupSource, CustomProxyGroupType, DefaultAppPolicy, DirectBypassConfig,
    LoadBalanceStrategy,
    DnsEnhancedMode, DnsNameserverPolicyEntry, DnsProxyScope, GroupSelectionsState,
    InboundListenScope, InboundListenerProtocol, LanGuardReason, MihomoConfig, MihomoDnsConfig,
    MihomoLogLevel, MihomoMode,
    MihomoProfile, MixedDefaultPolicy, ProxyProtocol, ProxyServerConfig,
    RedactedCustomListenerInfo, RoutingTemplate, RoutingTemplateDetail,
    SubscriptionRoutingSummary, SystemUpdaterProxyConfig, WslProxyConfig, WslProxyMode,
    DEFAULT_PRESET_ID, PASSWORD_MASK,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\AntlaneControl";
pub const STATUS_PIPE_NAME: &str = r"\\.\pipe\AntlaneStatus";
pub const USER_PIPE_NAME: &str = r"\\.\pipe\AntlaneUser";

pub const PRESET_CHANGED_CONFLICT: &str = "PRESET_CHANGED_CONFLICT";
pub const PENDING_RECOVERY_REQUIRED: &str = "PENDING_RECOVERY_REQUIRED";
pub const WIFI_PERMISSION_REQUIRED: &str = "wifi_permission_required";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileBindableNode {
    pub name: String,
    #[serde(default)]
    pub proxy_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileBindableNodesEntry {
    pub profile_id: Uuid,
    pub profile_name: String,
    #[serde(default)]
    pub nodes: Vec<ProfileBindableNode>,
    #[serde(default)]
    pub provider_count: usize,
}

pub fn format_preset_changed_conflict(
    active_preset_name: &str,
    active_preset_id: Uuid,
    revision: u64,
) -> String {
    format!(
        "{PRESET_CHANGED_CONFLICT}: 当前激活方案已变更为「{active_preset_name}」(id={active_preset_id}, revision={revision})，请刷新页面后重试"
    )
}

pub fn is_preset_changed_conflict(message: &str) -> bool {
    message.contains(PRESET_CHANGED_CONFLICT)
}

pub fn format_pending_recovery_required(detail: &str) -> String {
    let trimmed = detail.trim();
    if trimmed.is_empty() {
        PENDING_RECOVERY_REQUIRED.to_string()
    } else {
        format!("{PENDING_RECOVERY_REQUIRED}: {trimmed}")
    }
}

pub fn is_pending_recovery_required(message: &str) -> bool {
    message.contains(PENDING_RECOVERY_REQUIRED)
}

pub fn is_wifi_permission_required(reason: &str) -> bool {
    reason.contains(WIFI_PERMISSION_REQUIRED)
}

pub fn extract_ipc_error_code(message: &str) -> Option<&'static str> {
    if is_preset_changed_conflict(message) {
        Some(PRESET_CHANGED_CONFLICT)
    } else if is_pending_recovery_required(message) {
        Some(PENDING_RECOVERY_REQUIRED)
    } else if is_wifi_permission_required(message) {
        Some(WIFI_PERMISSION_REQUIRED)
    } else {
        None
    }
}

fn default_true() -> bool {
    true
}

fn default_preset_id() -> Uuid {
    DEFAULT_PRESET_ID
}

fn default_preset_name() -> String {
    "Default".to_string()
}

fn default_revision_one() -> u64 {
    1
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleExitGuardPhase {
    #[default]
    Idle,
    Checking,
    Healthy,
    Alert,
    FailoverActive,
    TrippedBlock,
    Paused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleExitGuardStatus {
    pub rule_id: Uuid,
    #[serde(default)]
    pub phase: RuleExitGuardPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub consecutive_errors: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_until_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_probe: Option<ExitIpInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitGuardAlertKind {
    TrippedBlock,
    FailoverActive,
    Alert,
    Recovered,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitGuardAlertEvent {
    pub id: u64,
    pub rule_id: Uuid,
    pub rule_name: String,
    pub kind: ExitGuardAlertKind,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_target: Option<String>,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LineageInheritanceSource {
    DirectMatch,
    ParentChain,
    TombstoneBridge,
    NestedJobObject,
    CliRunSession,
    ShimSession,
    DefaultPolicy,
    #[default]
    Unmatched,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionDiagnosticCode {
    QuicFallbackDrop,
    UpstreamUdpUnsupported,
    Ipv6AntiLeakDrop,
    Ipv6DnsRedirectDrop,
    Ipv6StrictSessionDrop,
    KillSwitchCoreOffline,
    KillSwitchDirectBlocked,
    StaleCrossProfileTarget,
    ExitGuardTripped,
    UpstreamProxyError,
    DnsFailClosedDrop,
    UnmatchedDirect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessLineageTreeKind {
    AppRule,
    CliRunSession,
    ShimSession,
    DefaultPolicy,
    ActiveUnmatched,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessLineageNode {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe_path: String,
    pub alive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_redacted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub inheritance_source: LineageInheritanceSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_rule_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_rule_name: Option<String>,
    pub effective_action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shim_name: Option<String>,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub active_connections: usize,
    #[serde(default)]
    pub recent_blocked: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<ProcessLineageNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessLineageTree {
    pub id: String,
    pub kind: ProcessLineageTreeKind,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shim_name: Option<String>,
    pub effective_action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_target: Option<String>,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub total_live_processes: usize,
    #[serde(default)]
    pub total_active_connections: usize,
    #[serde(default)]
    pub total_recent_blocked: usize,
    #[serde(default)]
    pub roots: Vec<ProcessLineageNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessLineageSnapshot {
    pub generated_at_ms: u64,
    #[serde(default)]
    pub trees: Vec<ProcessLineageTree>,
    #[serde(default)]
    pub truncated: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_outbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_chains: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_process_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_lane_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_lane_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shim_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inheritance_source: Option<LineageInheritanceSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_code: Option<ConnectionDiagnosticCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_creation_time: Option<u64>,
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
pub struct RunningProcessInstance {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instances: Vec<RunningProcessInstance>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokenCustomProxyInfo {
    pub id: Uuid,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomProxyGroupRuntimeState {
    Healthy,
    Degraded,
    Broken,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomProxyGroupRuntimeStatus {
    pub id: Uuid,
    pub name: String,
    pub state: CustomProxyGroupRuntimeState,
    #[serde(default)]
    pub missing_members: Vec<String>,
    #[serde(default)]
    pub expanded_member_count: usize,
    #[serde(default)]
    pub expanded_provider_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomProxyGroupSourcePreviewEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<Uuid>,
    pub source_label: String,
    pub missing_profile: bool,
    pub matched_count: usize,
    #[serde(default)]
    pub matched_nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_error: Option<String>,
    #[serde(default)]
    pub include_providers: bool,
    #[serde(default)]
    pub provider_count: usize,
    #[serde(default)]
    pub provider_names: Vec<String>,
    #[serde(default)]
    pub provider_preview_matched_count: usize,
    #[serde(default)]
    pub provider_preview_nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provider_warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomProxyGroupSourcesPreview {
    #[serde(default)]
    pub per_source: Vec<CustomProxyGroupSourcePreviewEntry>,
    pub total_dynamic_count: usize,
    #[serde(default)]
    pub raw_dynamic_match_count: usize,
    pub total_combined_count: usize,
    #[serde(default)]
    pub total_provider_count: usize,
    #[serde(default)]
    pub total_provider_preview_count: usize,
    pub truncated: bool,
    #[serde(default)]
    pub members_truncated: bool,
    #[serde(default)]
    pub providers_truncated: bool,
    pub has_errors: bool,
    #[serde(default)]
    pub all_dynamic_nodes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedCustomProxyPreview {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_name: Option<String>,
    pub mihomo_type: String,
    pub host: String,
    pub port: u16,
    pub udp_enabled: bool,
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub normalized_yaml: String,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_rules_count: Option<usize>,
    #[serde(default)]
    pub profiles_count: usize,
    pub internal_socks_port: Option<u16>,
    #[serde(default)]
    pub internal_dns_port: Option<u16>,
    #[serde(default)]
    pub internal_dns_ready: bool,
    #[serde(default)]
    pub nrpt_synced_policies: Vec<DnsNameserverPolicyEntry>,
    pub controller_port: Option<u16>,
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub mixed_listen_addr: Option<String>,
    #[serde(default)]
    pub mixed_firewall_rule_synced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mixed_firewall_error: Option<String>,
    #[serde(default)]
    pub lan_guard_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_guard_reason: Option<LanGuardReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_guard_apply_error: Option<String>,
    pub last_error: Option<String>,
    #[serde(default)]
    pub stale_rule_bindings: Vec<Uuid>,
    #[serde(default)]
    pub broken_custom_proxies: Vec<BrokenCustomProxyInfo>,
    #[serde(default)]
    pub custom_proxy_group_statuses: Vec<CustomProxyGroupRuntimeStatus>,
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
    pub custom_listeners_runtime: Vec<CustomListenerRuntimeStatus>,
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

/// Actual outbound classification for a live dashboard lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveLaneOutboundKind {
    Proxy,
    Direct,
    Block,
    Unknown,
}

/// Aggregated live lane snapshot for the admin Dashboard lane map.
/// Deliberately omitted from `UserEngineStatus` so standard users cannot inspect
/// controlled application rules, paths, or active app identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveAppLane {
    pub id: String,
    pub rule_key: String,
    pub rule_name: String,
    pub app_name: String,
    #[serde(default)]
    pub exe_path: String,
    #[serde(default)]
    pub mihomo_target: Option<String>,
    #[serde(default)]
    pub kill_switch: bool,
    pub active_connections: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxied_connections: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_connections: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_connections: Option<usize>,
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub outbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_kind: Option<LiveLaneOutboundKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CustomProxyGroupReferenceSummary {
    #[serde(default)]
    pub total_count: usize,
    #[serde(default)]
    pub other_preset_count: usize,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub active_rule_ref_counts: HashMap<Uuid, usize>,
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
    pub active_connections: Option<usize>,
    #[serde(default)]
    pub active_apps: Option<usize>,
    #[serde(default)]
    pub live_apps: Vec<LiveAppLane>,
    #[serde(default)]
    pub rules_count: Option<usize>,
    #[serde(default)]
    pub enabled_rules_count: Option<usize>,
    #[serde(default)]
    pub kill_switch_rules_count: Option<usize>,
    #[serde(default)]
    pub builtin_proxy_kill_switch_rules_count: Option<usize>,
    #[serde(default)]
    pub total_connections: Option<u64>,
    #[serde(default)]
    pub total_proxied: Option<u64>,
    #[serde(default)]
    pub total_blocked: Option<u64>,
    #[serde(default)]
    pub privileged_proxy_ids: Vec<Uuid>,
    #[serde(default)]
    pub privileged_custom_proxy_group_ids: Vec<Uuid>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub custom_proxy_group_refs: HashMap<Uuid, CustomProxyGroupReferenceSummary>,
    #[serde(default)]
    pub custom_listener_auth_ids: Vec<Uuid>,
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
    #[serde(default = "default_preset_id")]
    pub active_preset_id: Uuid,
    #[serde(default = "default_preset_name")]
    pub active_preset_name: String,
    #[serde(default = "default_revision_one")]
    pub presets_revision: u64,
    #[serde(default)]
    pub active_default_policy: DefaultAppPolicy,
    #[serde(default)]
    pub presets_count: usize,
    #[serde(default)]
    pub automation: AutomationRuntimeSummary,
    #[serde(default)]
    pub exit_guard_statuses: Vec<RuleExitGuardStatus>,
    #[serde(default)]
    pub exit_guard_alerts: Vec<ExitGuardAlertEvent>,
}

/// Standard-user partial patch for built-in Mihomo runtime preferences.
/// Admin-protected fields (`enabled`, `custom_binary_path`, `mixed_allow_lan`, `dns`, `log_level`) are omitted by construction.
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_node_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<String>,
    #[serde(default)]
    pub privileged_bound: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserCustomProxyGroupInfo {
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
    #[serde(default)]
    pub privileged_bound: bool,
    #[serde(default)]
    pub reference_count: usize,
    #[serde(default)]
    pub other_preset_reference_count: usize,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_rules_count: Option<usize>,
    #[serde(default)]
    pub profiles_count: usize,
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub internal_dns_ready: bool,
    pub last_error: Option<String>,
    #[serde(default)]
    pub broken_custom_proxies: Vec<BrokenCustomProxyInfo>,
    #[serde(default)]
    pub custom_proxy_group_statuses: Vec<CustomProxyGroupRuntimeStatus>,
    #[serde(default)]
    pub telemetry: MihomoTelemetry,
    pub mode: MihomoMode,
    pub mixed_port_enabled: bool,
    pub configured_mixed_port: u16,
    #[serde(default)]
    pub mixed_allow_lan: bool,
    #[serde(default)]
    pub mixed_listen_addr: Option<String>,
    #[serde(default)]
    pub mixed_firewall_rule_synced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mixed_firewall_error: Option<String>,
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
    #[serde(default)]
    pub dns_sync_windows_nrpt: bool,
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
    #[serde(default)]
    pub custom_listeners_runtime: Vec<CustomListenerRuntimeStatus>,
    pub log_level: MihomoLogLevel,
}

/// Least-privilege status snapshot returned on `GetUserStatus` over `AntlaneUser`.
/// Omits all `AppRule` entries/paths, proxy usernames/passwords, `WfpFilterRecord`s,
/// and raw `DiagnosticsSnapshot` internals (`relay_port`, `nat_entries`, `udp_flows`, `active_jobs`),
/// while exposing non-sensitive aggregate counts for dashboard/overview counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    pub builtin_proxy_kill_switch_rules_count: usize,
    #[serde(default)]
    pub active_tracked_pids: usize,
    #[serde(default)]
    pub active_connections: Option<usize>,
    #[serde(default)]
    pub active_apps: Option<usize>,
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
    pub custom_proxy_groups: Vec<UserCustomProxyGroupInfo>,
    #[serde(default)]
    pub custom_listeners: Vec<RedactedCustomListenerInfo>,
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
    #[serde(default = "default_preset_id")]
    pub active_preset_id: Uuid,
    #[serde(default = "default_preset_name")]
    pub active_preset_name: String,
    #[serde(default = "default_revision_one")]
    pub presets_revision: u64,
    #[serde(default)]
    pub active_default_policy: DefaultAppPolicy,
    #[serde(default)]
    pub presets_count: usize,
    #[serde(default)]
    pub automation: AutomationRuntimeSummary,
}

impl Default for UserEngineStatus {
    fn default() -> Self {
        Self {
            service_running: false,
            engine_enabled: false,
            windivert_loaded: false,
            windivert_error: None,
            config_error: None,
            wfp_active: false,
            persistent_kill_switch_rules: 0,
            has_wfp_error: false,
            block_ipv6_on_proxy: false,
            system_updater_enabled: false,
            rules_count: 0,
            enabled_rules_count: 0,
            kill_switch_rules_count: 0,
            builtin_proxy_kill_switch_rules_count: 0,
            active_tracked_pids: 0,
            active_connections: None,
            active_apps: None,
            total_connections: 0,
            total_proxied: 0,
            total_blocked: 0,
            default_proxy_id: None,
            proxies: Vec::new(),
            custom_proxy_groups: Vec::new(),
            custom_listeners: Vec::new(),
            upstream_health: HashMap::new(),
            started_at_ms: 0,
            mihomo: UserMihomoStatus::default(),
            wsl_proxy_enabled: false,
            wsl_proxy_mode: WslProxyMode::default(),
            wsl_proxy_port: 0,
            wsl_proxy_port_enabled: false,
            wsl_proxy_bypass_lan: true,
            wsl_status: WslRuntimeStatus::default(),
            active_preset_id: default_preset_id(),
            active_preset_name: default_preset_name(),
            presets_revision: default_revision_one(),
            active_default_policy: DefaultAppPolicy::default(),
            presets_count: 0,
            automation: AutomationRuntimeSummary::default(),
        }
    }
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
                    mihomo_type: p.mihomo_type,
                    mihomo_node_yaml: if p.protocol == ProxyProtocol::MihomoNode {
                        Some(PASSWORD_MASK.to_string())
                    } else {
                        None
                    },
                    mihomo_node_summary: p.mihomo_node_summary,
                    dialer_proxy: p.dialer_proxy,
                }
            })
            .collect();

        let mut privileged_custom_proxy_group_ids = Vec::new();
        let mut custom_proxy_group_refs = HashMap::new();
        let custom_proxy_groups = u
            .custom_proxy_groups
            .into_iter()
            .map(|g| {
                if g.privileged_bound {
                    privileged_custom_proxy_group_ids.push(g.id);
                }
                custom_proxy_group_refs.insert(
                    g.id,
                    CustomProxyGroupReferenceSummary {
                        total_count: g.reference_count,
                        other_preset_count: g.other_preset_reference_count,
                        active_rule_ref_counts: HashMap::new(),
                    },
                );
                CustomProxyGroupConfig {
                    id: g.id,
                    name: g.name,
                    group_type: g.group_type,
                    members: g.members,
                    sources: g.sources,
                    interval_secs: g.interval_secs,
                    tolerance_ms: g.tolerance_ms,
                    strategy: g.strategy,
                }
            })
            .collect();

        let mut custom_listener_auth_ids = Vec::new();
        let custom_listeners = u
            .custom_listeners
            .into_iter()
            .map(|l| {
                if l.has_auth {
                    custom_listener_auth_ids.push(l.id);
                }
                CustomListenerConfig {
                    id: l.id,
                    name: l.name,
                    enabled: l.enabled,
                    protocol: l.protocol,
                    port: l.port,
                    listen_scope: l.listen_scope,
                    udp: l.udp,
                    username: None,
                    password: None,
                    target_override: l.target_override,
                    bypass_lan: l.bypass_lan,
                    fail_closed: l.fail_closed,
                }
            })
            .collect();

        let mihomo = u.mihomo;
        let lan_guard_active = u.automation.lan_guard_active;
        let lan_guard_reason = u.automation.lan_guard_reason;
        let lan_guard_apply_error = u.automation.lan_guard_apply_error.clone();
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
            active_connections: u.active_connections,
            active_apps: u.active_apps,
            live_apps: Vec::new(),
            rules_count: Some(u.rules_count),
            enabled_rules_count: Some(u.enabled_rules_count),
            kill_switch_rules_count: Some(u.kill_switch_rules_count),
            builtin_proxy_kill_switch_rules_count: Some(u.builtin_proxy_kill_switch_rules_count),
            total_connections: Some(u.total_connections),
            total_proxied: Some(u.total_proxied),
            total_blocked: Some(u.total_blocked),
            privileged_proxy_ids,
            privileged_custom_proxy_group_ids,
            custom_proxy_group_refs,
            custom_listener_auth_ids,
            user_scoped: true,
            detected_default_gateways: Vec::new(),
            config: AppConfig {
                engine_enabled: u.engine_enabled,
                default_proxy_id: u.default_proxy_id,
                default_app_policy: u.active_default_policy.clone(),
                proxies,
                custom_proxy_groups,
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
                custom_listeners,
            },
            diagnostics: None,
            started_at_ms: u.started_at_ms,
            wsl_status: u.wsl_status,
            active_preset_id: u.active_preset_id,
            active_preset_name: u.active_preset_name,
            presets_revision: u.presets_revision,
            active_default_policy: u.active_default_policy,
            presets_count: u.presets_count,
            automation: u.automation,
            exit_guard_statuses: Vec::new(),
            exit_guard_alerts: Vec::new(),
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
                active_rules_count: mihomo.active_rules_count,
                profiles_count: mihomo.profiles_count,
                internal_socks_port: None,
                internal_dns_port: None,
                internal_dns_ready: mihomo.internal_dns_ready,
                nrpt_synced_policies: Vec::new(),
                broken_custom_proxies: mihomo.broken_custom_proxies,
                custom_proxy_group_statuses: mihomo.custom_proxy_group_statuses,
                controller_port: None,
                mixed_port: mihomo.mixed_port,
                mixed_listen_addr: mihomo.mixed_listen_addr,
                mixed_firewall_rule_synced: mihomo.mixed_firewall_rule_synced,
                mixed_firewall_error: mihomo.mixed_firewall_error,
                lan_guard_active,
                lan_guard_reason,
                lan_guard_apply_error,
                last_error: mihomo.last_error,
                stale_rule_bindings: Vec::new(),
                direct_blocked_rules: Vec::new(),
                system_updater_target_stale: false,
                has_custom_binary: mihomo.has_custom_binary,
                core_source: mihomo.core_source,
                managed_core: mihomo.managed_core,
                bundled_version: mihomo.bundled_version,
                core_recovery_pending: mihomo.core_recovery_pending,
                custom_listeners_runtime: mihomo.custom_listeners_runtime,
                telemetry: mihomo.telemetry,
                config: MihomoConfig {
                    enabled: mihomo.enabled,
                    custom_binary_path: None,
                    bundled_binary_name: mihomo.bundled_binary_name,
                    mode: mihomo.mode,
                    log_level: mihomo.log_level,
                    mixed_port_enabled: mihomo.mixed_port_enabled,
                    mixed_port: mihomo.configured_mixed_port,
                    mixed_allow_lan: mihomo.mixed_allow_lan,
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
                        nameserver_policy: Vec::new(),
                        sync_windows_nrpt: mihomo.dns_sync_windows_nrpt,
                    },
                    custom_rules: mihomo.custom_rules,
                },
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimalPresetItem {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub allow_standard_user_switch: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimalCustomListenerItem {
    pub id: Uuid,
    pub name: String,
    pub protocol: InboundListenerProtocol,
    pub port: u16,
    pub listen_scope: InboundListenScope,
    pub enabled: bool,
    pub listening: bool,
    #[serde(default)]
    pub blocked_by_fail_closed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimalEngineStatus {
    pub service_running: bool,
    pub engine_enabled: bool,
    pub windivert_loaded: bool,
    pub wfp_active: bool,
    pub persistent_kill_switch_rules: usize,
    #[serde(default)]
    pub builtin_proxy_kill_switch_rules_count: usize,
    pub mihomo_enabled: bool,
    pub mihomo_running: bool,
    pub mihomo_mode: MihomoMode,
    pub mixed_port_enabled: bool,
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub mixed_allow_lan: bool,
    #[serde(default)]
    pub lan_guard_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_guard_reason: Option<LanGuardReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_guard_apply_error: Option<String>,
    pub started_at_ms: u64,
    #[serde(default = "default_preset_id")]
    pub active_preset_id: Uuid,
    #[serde(default = "default_preset_name")]
    pub active_preset_name: String,
    #[serde(default)]
    pub presets: Vec<MinimalPresetItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presets_revision: Option<u64>,
    #[serde(default)]
    pub custom_listeners: Vec<MinimalCustomListenerItem>,
}

impl Default for MinimalEngineStatus {
    fn default() -> Self {
        Self {
            service_running: false,
            engine_enabled: false,
            windivert_loaded: false,
            wfp_active: false,
            persistent_kill_switch_rules: 0,
            builtin_proxy_kill_switch_rules_count: 0,
            mihomo_enabled: false,
            mihomo_running: false,
            mihomo_mode: MihomoMode::default(),
            mixed_port_enabled: false,
            mixed_port: None,
            mixed_allow_lan: false,
            lan_guard_active: false,
            lan_guard_reason: None,
            lan_guard_apply_error: None,
            started_at_ms: 0,
            active_preset_id: default_preset_id(),
            active_preset_name: default_preset_name(),
            presets: Vec::new(),
            presets_revision: None,
            custom_listeners: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ConfigPresetInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    pub name: String,
    #[serde(default)]
    pub default_app_policy: DefaultAppPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_routing_template_id: Option<Uuid>,
    #[serde(default)]
    pub mihomo_mode: MihomoMode,
    #[serde(default)]
    pub allow_standard_user_switch: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetSummary {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub is_builtin: bool,
    #[serde(default)]
    pub is_active: bool,
    #[serde(default)]
    pub default_app_policy: DefaultAppPolicy,
    #[serde(default)]
    pub rules_count: usize,
    #[serde(default)]
    pub enabled_rules_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_routing_template_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_routing_template_name: Option<String>,
    #[serde(default)]
    pub mihomo_mode: MihomoMode,
    #[serde(default)]
    pub group_selections_count: usize,
    #[serde(default)]
    pub group_selections_state: GroupSelectionsState,
    #[serde(default)]
    pub allow_standard_user_switch: bool,
    #[serde(default = "default_true")]
    pub profile_valid: bool,
    #[serde(default = "default_true")]
    pub template_valid: bool,
    #[serde(default = "default_true")]
    pub proxies_valid: bool,
    #[serde(default)]
    pub reference_errors: Vec<String>,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetRegistrySnapshot {
    pub active_preset_id: Uuid,
    #[serde(default = "default_revision_one")]
    pub revision: u64,
    #[serde(default)]
    pub started_at_ms: u64,
    #[serde(default)]
    pub presets: Vec<PresetSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetSwitchResult {
    pub committed: bool,
    pub active_preset_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_error: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetSaveResult {
    pub persisted: bool,
    pub preset: PresetSummary,
    #[serde(default = "default_revision_one")]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AutomationStatusSnapshot {
    #[serde(default)]
    pub config: AutomationConfig,
    #[serde(default)]
    pub runtime: AutomationRuntimeStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupUiPrefs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_palette: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_check_update: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_prerelease: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_use_proxy: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lightweight_mode: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_groups_default_collapsed: Option<bool>,
    #[serde(default = "default_true")]
    pub desktop_notifications_enabled: bool,
}

impl Default for BackupUiPrefs {
    fn default() -> Self {
        Self {
            locale: None,
            theme_mode: None,
            theme_palette: None,
            auto_check_update: None,
            include_prerelease: None,
            update_use_proxy: None,
            lightweight_mode: None,
            proxy_groups_default_collapsed: None,
            desktop_notifications_enabled: true,
        }
    }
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
pub struct TrafficDomainStat {
    pub domain: String,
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
    #[serde(default)]
    pub domains: Vec<TrafficDomainStat>,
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
    #[serde(default)]
    pub domains: Vec<TrafficDomainStat>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shim_name: Option<String>,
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
            shim_name: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    GetStatus {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        include_dashboard_sockets: bool,
    },
    GetUserStatus,
    GetRecentEvents { since_id: u64, limit: usize },
    ClearEvents,
    SetEngineEnabled { enabled: bool },
    SaveProxy { proxy: ProxyServerConfig },
    SaveProxyV2 { proxy: ProxyServerConfig },
    SaveProxyV3 { proxy: ProxyServerConfig },
    DeleteProxy { proxy_id: Uuid },
    SaveCustomProxyGroup { group: CustomProxyGroupConfig },
    DeleteCustomProxyGroup { group_id: Uuid },
    ParseCustomProxyNode { input: String },
    PreviewCustomProxyGroupSources {
        #[serde(default)]
        members: Vec<String>,
        #[serde(default)]
        sources: Vec<CustomProxyGroupSource>,
    },
    TestProxy { proxy: ProxyServerConfig },
    TestProxyV2 { proxy: ProxyServerConfig },
    TestProxyV3 { proxy: ProxyServerConfig },
    SaveRule {
        rule: AppRule,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    SaveRuleV2 {
        rule: AppRule,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    SaveRulesBatch {
        rules: Vec<AppRule>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    DeleteRule {
        rule_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    DeleteRuleV2 {
        rule_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    SaveSystemUpdaterConfig { config: SystemUpdaterProxyConfig },
    SaveWslProxyConfig { config: WslProxyConfig },
    RefreshWslStatus,
    SaveDirectBypassConfig { config: DirectBypassConfig },
    SaveCustomListeners { listeners: Vec<CustomListenerConfig> },
    EmergencyUnlock,
    SyncWfp,
    ReloadWinDivert,
    ListRunningProcesses,
    GetProcessLineageSnapshot,
    OpenGitHubProxyBridge { proxy_id: Uuid },
    OpenUpdateGitHubProxyBridge,
    SaveMihomoConfig {
        config: MihomoConfig,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        apply_bundled_binary_name: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    SaveUserMihomoConfig {
        patch: UserMihomoConfigPatch,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    ImportMihomoLocalYaml {
        name: String,
        yaml_content: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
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
    ListProfileBindableNodes,
    AddRemoteMihomoProfile {
        name: Option<String>,
        url: String,
        user_agent: Option<String>,
        update_interval_minutes: u32,
        use_proxy_for_update: bool,
        activate: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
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
    ActivateMihomoProfile {
        id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    DeleteRoutingTemplate {
        id: Uuid,
    },
    SetMihomoMode {
        mode: MihomoMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    GetMihomoProxies,
    SelectMihomoProxy {
        group: String,
        proxy: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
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
    ProbeRuleExit {
        rule_id: Uuid,
    },
    AcceptRuleExitBaseline {
        rule_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    PauseRuleExitGuard {
        rule_id: Uuid,
        duration_minutes: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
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
    ListPresets,
    SwitchPreset {
        preset_id: Uuid,
    },
    SavePreset {
        preset: ConfigPresetInput,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        clone_from_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    DuplicatePreset {
        source_preset_id: Uuid,
        name: String,
    },
    DeletePreset {
        preset_id: Uuid,
    },
    SetDefaultAppPolicy {
        policy: DefaultAppPolicy,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_preset_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_revision: Option<u64>,
    },
    GetAutomationStatus,
    SaveAutomationConfig {
        config: AutomationConfig,
    },
    RefreshWifiStatus,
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
            | Self::ListProfileBindableNodes
            | Self::ParseCustomProxyNode { .. }
            | Self::PreviewCustomProxyGroupSources { .. }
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
            | Self::OpenUpdateGitHubProxyBridge
            | Self::FlushDnsCache
            // Custom standalone proxies (engine additionally guards rule-bound updates/deletes)
            | Self::SaveProxy { .. }
            | Self::SaveProxyV2 { .. }
            | Self::SaveProxyV3 { .. }
            | Self::DeleteProxy { .. }
            | Self::SaveCustomProxyGroup { .. }
            | Self::DeleteCustomProxyGroup { .. }
            | Self::TestProxy { .. }
            | Self::TestProxyV2 { .. }
            | Self::TestProxyV3 { .. }
            // Non-privileged mihomo settings patch (atomically merged inside lifecycle_lock)
            | Self::SaveUserMihomoConfig { .. }
            // Scoped read-only telemetry (engine restricts events to Mixed Port and redacts AppRule details in traffic stats)
            | Self::GetRecentEvents { .. }
            | Self::GetTrafficStats { .. }
            // Ephemeral CLI run sessions (scoped to caller PID tree & user SID; never mutates persistent rules/WFP)
            | Self::RegisterRunSession { .. }
            | Self::UnregisterRunSession { .. }
            | Self::ValidateRunPolicy { .. }
            // Config presets & Wi-Fi automation (SwitchPreset performs two-stage/deferred authorization server-side)
            | Self::ListPresets
            | Self::SwitchPreset { .. }
            | Self::GetAutomationStatus
            | Self::RefreshWifiStatus => true,

            // Admin-only: Full Machine Status, App Rules, Presets/Automation mutations, WFP/Kill Switch, Engine/Core Control, Privacy/Logs/Backups
            Self::GetStatus { .. }
            | Self::SavePreset { .. }
            | Self::DuplicatePreset { .. }
            | Self::DeletePreset { .. }
            | Self::SetDefaultAppPolicy { .. }
            | Self::SaveAutomationConfig { .. }
            | Self::SaveMihomoConfig { .. }
            | Self::SaveRule { .. }
            | Self::SaveRuleV2 { .. }
            | Self::SaveRulesBatch { .. }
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
            | Self::SaveCustomListeners { .. }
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
            | Self::GetProcessLineageSnapshot
            | Self::ExportBackup { .. }
            | Self::InspectBackup { .. }
            | Self::PreviewBackup { .. }
            | Self::ImportBackup { .. }
            | Self::OpenGitHubProxyBridge { .. }
            | Self::ProbeRuleExit { .. }
            | Self::AcceptRuleExitBaseline { .. }
            | Self::PauseRuleExitGuard { .. } => false,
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
    ParsedCustomProxyNode(ParsedCustomProxyPreview),
    CustomProxyGroupSourcesPreviewed {
        preview: CustomProxyGroupSourcesPreview,
    },
    ProxyTested { result: ProxyHealthStatus },
    RunningProcesses { items: Vec<RunningProcessInfo> },
    ProcessLineageSnapshot { snapshot: ProcessLineageSnapshot },
    GitHubProxyBridge { port: u16, token: String },
    UpdateGitHubProxyBridge {
        port: u16,
        token: String,
        proxy_name: String,
    },
    UpdateGitHubProxyUnavailable,
    MihomoLogs { lines: Vec<String> },
    ServiceLogs { lines: Vec<String> },
    MihomoProfiles {
        items: Vec<MihomoProfile>,
        active_profile_id: Option<Uuid>,
    },
    ProfileBindableNodes {
        items: Vec<ProfileBindableNodesEntry>,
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
    RuleExitGuardStatus {
        data: Box<RuleExitGuardStatus>,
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
    RulesBatchSaved { result: Box<RulesBatchSaveResult> },
    RuleDeleted { result: RuleDeleteResult },
    Presets { data: Box<PresetRegistrySnapshot> },
    PresetSwitched { result: PresetSwitchResult },
    PresetSaved { result: Box<PresetSaveResult> },
    PresetDeleted {
        preset_id: Uuid,
        #[serde(default = "default_revision_one")]
        revision: u64,
    },
    AutomationStatus { data: Box<AutomationStatusSnapshot> },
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
pub struct RulesBatchSaveResult {
    pub persisted: bool,
    pub rules: Vec<AppRule>,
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
    fn dashboard_status_opt_in_is_admin_only_and_legacy_safe() {
        let legacy = r#"{"cmd":"get_status"}"#;
        let request: IpcRequest = serde_json::from_str(legacy).unwrap();
        assert!(matches!(
            request,
            IpcRequest::GetStatus {
                include_dashboard_sockets: false
            }
        ));
        assert_eq!(serde_json::to_string(&request).unwrap(), legacy);
        let detailed = IpcRequest::GetStatus {
            include_dashboard_sockets: true,
        };
        assert!(!detailed.is_standard_user_allowed());
        let wire = serde_json::to_value(&detailed).unwrap();
        assert_eq!(wire["include_dashboard_sockets"], true);
        assert!(EngineStatus::from_user_status(UserEngineStatus::default())
            .live_apps
            .is_empty());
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
            mihomo_type: None,
            mihomo_node_yaml: None,
            mihomo_node_summary: None,
            dialer_proxy: None,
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
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let allowed = [
            IpcRequest::Ping,
            IpcRequest::GetUserStatus,
            IpcRequest::ListMihomoProfiles,
            IpcRequest::ListProfileBindableNodes,
            IpcRequest::PreviewCustomProxyGroupSources {
                members: Vec::new(),
                sources: Vec::new(),
            },
            IpcRequest::AddRemoteMihomoProfile {
                name: None,
                url: "https://example.com/sub".to_string(),
                user_agent: None,
                update_interval_minutes: 60,
                use_proxy_for_update: false,
                activate: true,
                expected_preset_id: None,
                expected_revision: None,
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
            IpcRequest::ActivateMihomoProfile {
                id: dummy_id,
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::DeleteMihomoProfile { id: dummy_id },
            IpcRequest::ImportMihomoLocalYaml {
                name: "a.yaml".to_string(),
                yaml_content: "proxies: []".to_string(),
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::ImportMihomoShareLinks {
                name: "links".to_string(),
                links_text: String::new(),
                activate: true,
                expected_preset_id: None,
                expected_revision: None,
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
            IpcRequest::ApplyRoutingTemplate {
                id: Some(dummy_id),
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::DeleteRoutingTemplate { id: dummy_id },
            IpcRequest::GetMihomoProxies,
            IpcRequest::SelectMihomoProxy {
                group: "Proxy".to_string(),
                proxy: "Node1".to_string(),
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SetMihomoMode {
                mode: MihomoMode::Rule,
                expected_preset_id: None,
                expected_revision: None,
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
            IpcRequest::OpenUpdateGitHubProxyBridge,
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
                expected_preset_id: None,
                expected_revision: None,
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
            IpcRequest::ListPresets,
            IpcRequest::SwitchPreset {
                preset_id: dummy_id,
            },
            IpcRequest::GetAutomationStatus,
            IpcRequest::RefreshWifiStatus,
        ];

        for req in &allowed {
            assert!(req.is_standard_user_allowed(), "expected allowed: {req:?}");
        }

        let admin_only = [
            IpcRequest::GetStatus {
                include_dashboard_sockets: false,
            },
            IpcRequest::SavePreset {
                preset: ConfigPresetInput {
                    id: None,
                    name: "Work".to_string(),
                    ..Default::default()
                },
                clone_from_id: None,
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::DuplicatePreset {
                source_preset_id: dummy_id,
                name: "Work Copy".to_string(),
            },
            IpcRequest::DeletePreset {
                preset_id: dummy_id,
            },
            IpcRequest::SetDefaultAppPolicy {
                policy: DefaultAppPolicy::Block,
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SaveAutomationConfig {
                config: AutomationConfig::default(),
            },
            IpcRequest::SaveMihomoConfig {
                config: MihomoConfig::default(),
                apply_bundled_binary_name: false,
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SaveRule {
                rule: dummy_rule.clone(),
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SaveRuleV2 {
                rule: dummy_rule.clone(),
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SaveRulesBatch {
                rules: vec![dummy_rule],
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::DeleteRule {
                rule_id: dummy_id,
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::DeleteRuleV2 {
                rule_id: dummy_id,
                expected_preset_id: None,
                expected_revision: None,
            },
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
            IpcRequest::SaveCustomListeners {
                listeners: Vec::new(),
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
            IpcRequest::GetProcessLineageSnapshot,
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
            IpcRequest::ProbeRuleExit { rule_id: dummy_id },
            IpcRequest::AcceptRuleExitBaseline {
                rule_id: dummy_id,
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::PauseRuleExitGuard {
                rule_id: dummy_id,
                duration_minutes: 30,
                expected_preset_id: None,
                expected_revision: None,
            },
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
            active_connections: Some(7),
            active_apps: Some(3),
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
        assert_eq!(mapped.active_connections, Some(7));
        assert_eq!(mapped.active_apps, Some(3));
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
        assert_eq!(legacy_user.active_connections, None);
        assert_eq!(legacy_user.active_apps, None);
        assert!(legacy_user.wsl_proxy_bypass_lan);
        let mapped_legacy = EngineStatus::from_user_status(legacy_user);
        assert_eq!(mapped_legacy.active_connections, None);
        assert_eq!(mapped_legacy.active_apps, None);
        assert!(mapped_legacy.config.wsl_proxy.bypass_lan);

        let partial = EngineStatus::from_user_status(UserEngineStatus {
            active_connections: None,
            active_apps: Some(2),
            ..UserEngineStatus::default()
        });
        assert_eq!(partial.active_connections, None);
        assert_eq!(partial.active_apps, Some(2));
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
        assert!(!parsed_user.mixed_allow_lan);
        assert_eq!(parsed_user.mixed_listen_addr, None);
        assert!(!parsed_user.mixed_firewall_rule_synced);
        assert_eq!(parsed_user.mixed_firewall_error, None);
        assert!(!parsed_user.dns_sync_windows_nrpt);

        let full_status = EngineStatus::from_user_status(UserEngineStatus {
            mihomo: parsed_user,
            ..Default::default()
        });
        assert!(full_status.mihomo.binary_exists);
        assert_eq!(full_status.mihomo.bundled_binary_exists, None);
        assert!(!full_status.mihomo.core_recovery_pending);
        assert!(!full_status.mihomo.config.mixed_allow_lan);
        assert_eq!(full_status.mihomo.mixed_listen_addr, None);
        assert!(!full_status.mihomo.mixed_firewall_rule_synced);
        assert_eq!(full_status.mihomo.mixed_firewall_error, None);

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
        assert!(!parsed_admin.config.mixed_allow_lan);
        assert_eq!(parsed_admin.mixed_listen_addr, None);
        assert!(!parsed_admin.mixed_firewall_rule_synced);
        assert_eq!(parsed_admin.mixed_firewall_error, None);
        assert!(!parsed_admin.lan_guard_active);
        assert_eq!(parsed_admin.lan_guard_reason, None);
        assert_eq!(parsed_admin.lan_guard_apply_error, None);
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
                expected_preset_id,
                expected_revision,
            } => {
                assert!(config.enabled);
                assert_eq!(config.log_level, MihomoLogLevel::Debug);
                assert_eq!(config.bundled_binary_name, None);
                assert_eq!(expected_preset_id, None);
                assert_eq!(expected_revision, None);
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
            expected_preset_id: None,
            expected_revision: None,
        };
        let encoded = serde_json::to_string(&explicit_reset).unwrap();
        let decoded: IpcRequest = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(
            decoded,
            IpcRequest::SaveMihomoConfig {
                config,
                apply_bundled_binary_name: true,
                expected_preset_id: None,
                expected_revision: None,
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
                shim_name: Some("claude".to_string()),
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

    #[test]
    fn legacy_active_preset_mutation_ipc_requests_deserialize_without_concurrency_tokens() {
        let id = Uuid::new_v4();
        let payloads = [
            format!(
                r#"{{"cmd":"save_rule","rule":{{"id":"{id}","name":"r","match_mode":"process_name","pattern":"a.exe","action":{{"type":"direct"}}}}}}"#
            ),
            format!(
                r#"{{"cmd":"save_rule_v2","rule":{{"id":"{id}","name":"r","match_mode":"process_name","pattern":"a.exe","action":{{"type":"block"}}}}}}"#
            ),
            format!(r#"{{"cmd":"delete_rule","rule_id":"{id}"}}"#),
            format!(r#"{{"cmd":"delete_rule_v2","rule_id":"{id}"}}"#),
            r#"{"cmd":"save_mihomo_config","config":{}}"#.to_string(),
            r#"{"cmd":"save_user_mihomo_config","patch":{"mode":"global"}}"#.to_string(),
            r#"{"cmd":"select_mihomo_proxy","group":"Proxy","proxy":"US-01"}"#.to_string(),
            r#"{"cmd":"set_mihomo_mode","mode":"rule"}"#.to_string(),
            format!(r#"{{"cmd":"activate_mihomo_profile","id":"{id}"}}"#),
            format!(r#"{{"cmd":"apply_routing_template","id":"{id}"}}"#),
            r#"{"cmd":"add_remote_mihomo_profile","name":null,"url":"https://example.com/sub","user_agent":null,"update_interval_minutes":60,"use_proxy_for_update":false,"activate":true}"#.to_string(),
            r#"{"cmd":"import_mihomo_local_yaml","name":"a.yaml","yaml_content":"proxies: []"}"#.to_string(),
            r#"{"cmd":"import_mihomo_share_links","name":"links","links_text":"ss://abc","activate":true}"#.to_string(),
        ];

        for json in &payloads {
            let req: IpcRequest = serde_json::from_str(json)
                .unwrap_or_else(|e| panic!("failed to parse legacy payload {json}: {e}"));
            match req {
                IpcRequest::SaveRule {
                    expected_preset_id,
                    expected_revision,
                    ..
                }
                | IpcRequest::SaveRuleV2 {
                    expected_preset_id,
                    expected_revision,
                    ..
                }
                | IpcRequest::DeleteRule {
                    expected_preset_id,
                    expected_revision,
                    ..
                }
                | IpcRequest::DeleteRuleV2 {
                    expected_preset_id,
                    expected_revision,
                    ..
                }
                | IpcRequest::SaveMihomoConfig {
                    expected_preset_id,
                    expected_revision,
                    ..
                }
                | IpcRequest::SaveUserMihomoConfig {
                    expected_preset_id,
                    expected_revision,
                    ..
                }
                | IpcRequest::SelectMihomoProxy {
                    expected_preset_id,
                    expected_revision,
                    ..
                }
                | IpcRequest::SetMihomoMode {
                    expected_preset_id,
                    expected_revision,
                    ..
                }
                | IpcRequest::ActivateMihomoProfile {
                    expected_preset_id,
                    expected_revision,
                    ..
                }
                | IpcRequest::ApplyRoutingTemplate {
                    expected_preset_id,
                    expected_revision,
                    ..
                }
                | IpcRequest::AddRemoteMihomoProfile {
                    expected_preset_id,
                    expected_revision,
                    ..
                }
                | IpcRequest::ImportMihomoLocalYaml {
                    expected_preset_id,
                    expected_revision,
                    ..
                }
                | IpcRequest::ImportMihomoShareLinks {
                    expected_preset_id,
                    expected_revision,
                    ..
                } => {
                    assert_eq!(expected_preset_id, None);
                    assert_eq!(expected_revision, None);
                }
                other => panic!("unexpected variant: {other:?}"),
            }
        }
    }

    #[test]
    fn preset_and_automation_ipc_types_round_trip_and_legacy_statuses_default() {
        let preset_id = Uuid::new_v4();
        let save_req = IpcRequest::SavePreset {
            preset: ConfigPresetInput {
                id: Some(preset_id),
                name: "Work".to_string(),
                default_app_policy: DefaultAppPolicy::Proxy {
                    mihomo_target: Some("US".to_string()),
                    allow_quic: false,
                },
                active_profile_id: Some(Uuid::new_v4()),
                active_routing_template_id: None,
                mihomo_mode: MihomoMode::Rule,
                allow_standard_user_switch: true,
            },
            clone_from_id: None,
            expected_preset_id: Some(DEFAULT_PRESET_ID),
            expected_revision: Some(3),
        };
        let encoded = serde_json::to_string(&save_req).unwrap();
        let decoded: IpcRequest = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(
            decoded,
            IpcRequest::SavePreset {
                expected_preset_id: Some(id),
                expected_revision: Some(3),
                ..
            } if id == DEFAULT_PRESET_ID
        ));

        let switch_json = format!(r#"{{"cmd":"switch_preset","preset_id":"{preset_id}"}}"#);
        let switch_req: IpcRequest = serde_json::from_str(&switch_json).unwrap();
        assert!(switch_req.is_standard_user_allowed());
        assert!(matches!(
            switch_req,
            IpcRequest::SwitchPreset { preset_id: id } if id == preset_id
        ));

        let legacy_minimal_json = r#"{
            "service_running": true,
            "engine_enabled": true,
            "windivert_loaded": true,
            "wfp_active": false,
            "persistent_kill_switch_rules": 0,
            "mihomo_enabled": true,
            "mihomo_running": true,
            "mihomo_mode": "rule",
            "mixed_port_enabled": false,
            "mixed_port": 7897,
            "started_at_ms": 123
        }"#;
        let minimal: MinimalEngineStatus = serde_json::from_str(legacy_minimal_json).unwrap();
        assert_eq!(minimal.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(minimal.active_preset_name, "Default");
        assert!(minimal.presets.is_empty());
        assert_eq!(minimal.presets_revision, None);
        assert!(!minimal.lan_guard_active);
        assert_eq!(minimal.lan_guard_reason, None);
        assert_eq!(minimal.lan_guard_apply_error, None);

        let minimal_err = MinimalEngineStatus {
            lan_guard_apply_error: Some("reload failed".into()),
            ..MinimalEngineStatus::default()
        };
        let minimal_err_json = serde_json::to_string(&minimal_err).unwrap();
        let minimal_err_dec: MinimalEngineStatus = serde_json::from_str(&minimal_err_json).unwrap();
        assert_eq!(
            minimal_err_dec.lan_guard_apply_error.as_deref(),
            Some("reload failed")
        );

        let legacy_user: UserEngineStatus = serde_json::from_str(
            r#"{"service_running":true,"engine_enabled":true,"windivert_loaded":true,"wfp_active":false,"persistent_kill_switch_rules":0,"block_ipv6_on_proxy":true,"system_updater_enabled":false,"rules_count":0}"#,
        )
        .unwrap();
        assert_eq!(legacy_user.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(legacy_user.active_preset_name, "Default");
        assert_eq!(legacy_user.presets_revision, 1);
        assert_eq!(legacy_user.active_default_policy, DefaultAppPolicy::Direct);
        assert_eq!(legacy_user.presets_count, 0);
        assert!(!legacy_user.automation.enabled);

        let mut custom_user = UserEngineStatus::default();
        custom_user.active_preset_id = preset_id;
        custom_user.active_preset_name = "Work".to_string();
        custom_user.presets_revision = 5;
        custom_user.active_default_policy = DefaultAppPolicy::Block;
        custom_user.presets_count = 2;
        custom_user.automation = AutomationRuntimeSummary {
            enabled: true,
            wlan_state: Some(crate::config::WlanProbeState::Connected {
                ssids: vec!["Office-5G".into()],
            }),
            current_ssids: vec!["Office-5G".into()],
            last_triggered_rule: Some("Office-5G".into()),
            last_error: None,
            lan_guard_enabled: true,
            lan_guard_active: true,
            lan_guard_reason: Some(LanGuardReason::PublicNetwork),
            lan_guard_apply_error: Some("mihomo reload timeout".into()),
            has_enabled_wifi_rules: true,
            network_categories: vec![crate::config::NetworkProfileCategory::Public],
            network_context_revision: 7,
        };
        let mapped = EngineStatus::from_user_status(custom_user);
        assert_eq!(mapped.active_preset_id, preset_id);
        assert_eq!(mapped.active_preset_name, "Work");
        assert_eq!(mapped.presets_revision, 5);
        assert_eq!(mapped.active_default_policy, DefaultAppPolicy::Block);
        assert_eq!(mapped.config.default_app_policy, DefaultAppPolicy::Block);
        assert_eq!(mapped.presets_count, 2);
        assert!(mapped.automation.enabled);
        assert_eq!(mapped.automation.current_ssids, vec!["Office-5G"]);
        assert!(mapped.automation.lan_guard_enabled);
        assert!(mapped.automation.lan_guard_active);
        assert_eq!(
            mapped.automation.lan_guard_reason,
            Some(LanGuardReason::PublicNetwork)
        );
        assert_eq!(
            mapped.automation.lan_guard_apply_error.as_deref(),
            Some("mihomo reload timeout")
        );
        assert!(mapped.automation.has_enabled_wifi_rules);
        assert_eq!(
            mapped.automation.network_categories,
            vec![crate::config::NetworkProfileCategory::Public]
        );
        assert_eq!(mapped.automation.network_context_revision, 7);
        assert!(mapped.mihomo.lan_guard_active);
        assert_eq!(
            mapped.mihomo.lan_guard_reason,
            Some(LanGuardReason::PublicNetwork)
        );
        assert_eq!(
            mapped.mihomo.lan_guard_apply_error.as_deref(),
            Some("mihomo reload timeout")
        );

        let legacy_engine_json = serde_json::to_string(&mapped).unwrap();
        let roundtrip_engine: EngineStatus = serde_json::from_str(&legacy_engine_json).unwrap();
        assert_eq!(roundtrip_engine.active_preset_id, preset_id);
        assert_eq!(roundtrip_engine.presets_revision, 5);

        // Verify EngineStatus deserialization when new fields are absent (legacy payload)
        let mut engine_val: serde_json::Value = serde_json::from_str(&legacy_engine_json).unwrap();
        let obj = engine_val.as_object_mut().unwrap();
        for key in [
            "active_preset_id",
            "active_preset_name",
            "presets_revision",
            "active_default_policy",
            "presets_count",
            "automation",
        ] {
            obj.remove(key);
        }
        let legacy_engine: EngineStatus = serde_json::from_value(engine_val).unwrap();
        assert_eq!(legacy_engine.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(legacy_engine.active_preset_name, "Default");
        assert_eq!(legacy_engine.presets_revision, 1);
        assert_eq!(legacy_engine.active_default_policy, DefaultAppPolicy::Direct);
        assert_eq!(legacy_engine.presets_count, 0);
        assert_eq!(legacy_engine.automation, AutomationRuntimeSummary::default());
    }

    #[test]
    fn error_code_constants_and_helpers_detect_and_format_codes() {
        let preset_id = Uuid::new_v4();
        let conflict_msg = format_preset_changed_conflict("Work", preset_id, 4);
        assert!(conflict_msg.contains(PRESET_CHANGED_CONFLICT));
        assert!(conflict_msg.contains("Work"));
        assert!(is_preset_changed_conflict(&conflict_msg));
        assert_eq!(
            extract_ipc_error_code(&conflict_msg),
            Some(PRESET_CHANGED_CONFLICT)
        );

        let recovery_msg = format_pending_recovery_required("journal incomplete");
        assert!(is_pending_recovery_required(&recovery_msg));
        assert_eq!(
            extract_ipc_error_code(&recovery_msg),
            Some(PENDING_RECOVERY_REQUIRED)
        );

        assert!(is_wifi_permission_required(WIFI_PERMISSION_REQUIRED));
        assert!(is_wifi_permission_required(
            "wifi_permission_required: ERROR_ACCESS_DENIED"
        ));
        assert_eq!(
            extract_ipc_error_code(WIFI_PERMISSION_REQUIRED),
            Some(WIFI_PERMISSION_REQUIRED)
        );
        assert_eq!(extract_ipc_error_code("unrelated error"), None);
    }

    #[test]
    fn save_custom_listeners_is_admin_only_and_user_status_redacts_credentials() {
        use crate::config::{InboundListenScope, InboundListenerProtocol};

        let listener_id = Uuid::new_v4();
        let req = IpcRequest::SaveCustomListeners {
            listeners: vec![CustomListenerConfig {
                id: listener_id,
                name: "Dev LAN".to_string(),
                enabled: true,
                protocol: InboundListenerProtocol::Mixed,
                port: 18080,
                listen_scope: InboundListenScope::Lan,
                udp: true,
                username: Some("alice".to_string()),
                password: Some("super-secret".to_string()),
                target_override: Some("HK Auto".to_string()),
                bypass_lan: true,
                fail_closed: true,
            }],
        };
        assert!(!req.is_standard_user_allowed());
        let encoded = serde_json::to_string(&req).unwrap();
        assert!(encoded.contains("\"cmd\":\"save_custom_listeners\""));
        let decoded: IpcRequest = serde_json::from_str(&encoded).unwrap();
        assert!(!decoded.is_standard_user_allowed());

        let redacted_listener = RedactedCustomListenerInfo {
            id: listener_id,
            name: "Dev LAN".to_string(),
            enabled: true,
            protocol: InboundListenerProtocol::Mixed,
            port: 18080,
            listen_scope: InboundListenScope::Lan,
            udp: true,
            has_auth: true,
            target_override: Some("HK Auto".to_string()),
            bypass_lan: true,
            fail_closed: true,
        };
        let rt_status = CustomListenerRuntimeStatus {
            id: listener_id,
            listening: true,
            listen_addr: Some("0.0.0.0:18080".to_string()),
            protocol: Some(InboundListenerProtocol::Mixed),
            config_fingerprint: None,
            target_stale: false,
            blocked_by_fail_closed: false,
            firewall_rule_synced: true,
            lan_suppressed_by_guard: false,
            last_error: None,
        };

        let user_status = UserEngineStatus {
            custom_listeners: vec![redacted_listener],
            mihomo: UserMihomoStatus {
                custom_listeners_runtime: vec![rt_status.clone()],
                ..Default::default()
            },
            ..Default::default()
        };
        let user_json = serde_json::to_string(&user_status).unwrap();
        assert!(!user_json.contains("super-secret"));
        assert!(!user_json.contains("alice"));

        let mapped = EngineStatus::from_user_status(user_status);
        assert!(mapped.user_scoped);
        assert_eq!(mapped.custom_listener_auth_ids, vec![listener_id]);
        assert_eq!(mapped.config.custom_listeners.len(), 1);
        assert_eq!(mapped.config.custom_listeners[0].username, None);
        assert_eq!(mapped.config.custom_listeners[0].password, None);
        assert_eq!(mapped.mihomo.custom_listeners_runtime, vec![rt_status]);

        let legacy_user: UserEngineStatus = serde_json::from_str(
            r#"{"service_running":true,"engine_enabled":true,"windivert_loaded":true,"wfp_active":false,"persistent_kill_switch_rules":0,"block_ipv6_on_proxy":true,"system_updater_enabled":false,"rules_count":0}"#,
        )
        .unwrap();
        assert!(legacy_user.custom_listeners.is_empty());
        assert!(legacy_user.mihomo.custom_listeners_runtime.is_empty());

        let mapped_legacy = EngineStatus::from_user_status(legacy_user);
        assert!(mapped_legacy.config.custom_listeners.is_empty());
        assert!(mapped_legacy.custom_listener_auth_ids.is_empty());
        assert!(mapped_legacy.mihomo.custom_listeners_runtime.is_empty());
    }

    #[test]
    fn minimal_engine_status_defaults_and_round_trips_custom_listeners_without_secrets() {
        let legacy_json = r#"{
            "service_running": true,
            "engine_enabled": true,
            "windivert_loaded": true,
            "wfp_active": false,
            "persistent_kill_switch_rules": 0,
            "mihomo_enabled": true,
            "mihomo_running": true,
            "mihomo_mode": "rule",
            "mixed_port_enabled": true,
            "mixed_port": 7897,
            "started_at_ms": 123
        }"#;
        let legacy: MinimalEngineStatus = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy.custom_listeners.is_empty());

        let item_id = Uuid::new_v4();
        let legacy_item_json = format!(
            r#"{{
                "id": "{item_id}",
                "name": "Legacy",
                "protocol": "mixed",
                "port": 18081,
                "listen_scope": "loopback",
                "enabled": true,
                "listening": false
            }}"#
        );
        let legacy_item: MinimalCustomListenerItem =
            serde_json::from_str(&legacy_item_json).unwrap();
        assert!(!legacy_item.blocked_by_fail_closed);

        let item = MinimalCustomListenerItem {
            id: item_id,
            name: "Dev SOCKS".to_string(),
            protocol: InboundListenerProtocol::Socks5,
            port: 18080,
            listen_scope: InboundListenScope::Lan,
            enabled: true,
            listening: true,
            blocked_by_fail_closed: true,
        };
        let status = MinimalEngineStatus {
            custom_listeners: vec![item.clone()],
            ..MinimalEngineStatus::default()
        };
        let encoded = serde_json::to_string(&status).unwrap();
        assert!(!encoded.contains("\"username\""));
        assert!(!encoded.contains("\"password\""));
        assert!(!encoded.contains("\"target_override\""));
        let decoded: MinimalEngineStatus = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.custom_listeners, vec![item]);
        assert!(decoded.custom_listeners[0].blocked_by_fail_closed);
    }

    #[test]
    fn lineage_snapshot_and_enriched_connection_event_serde_roundtrip() {
        // Legacy ConnectionEvent without new optional fields must deserialize cleanly.
        let legacy_ev_json = r#"{
            "id": 1,
            "timestamp_ms": 1700000000000,
            "pid": 4242,
            "process_name": "node.exe",
            "process_path": "C:\\Program Files\\nodejs\\node.exe",
            "protocol": "TCP",
            "dst_ip": "1.1.1.1",
            "dst_port": 443,
            "decision": "PROXY"
        }"#;
        let legacy_ev: ConnectionEvent = serde_json::from_str(legacy_ev_json).unwrap();
        assert_eq!(legacy_ev.rule_id, None);
        assert_eq!(legacy_ev.root_pid, None);
        assert_eq!(legacy_ev.root_process_path, None);
        assert_eq!(legacy_ev.split_lane_id, None);
        assert_eq!(legacy_ev.split_lane_name, None);
        assert_eq!(legacy_ev.shim_name, None);
        assert_eq!(legacy_ev.inheritance_source, None);
        assert_eq!(legacy_ev.diagnostic_code, None);

        // Optional empty fields stay omitted on serialization.
        let re_encoded = serde_json::to_string(&legacy_ev).unwrap();
        assert!(!re_encoded.contains("rule_id"));
        assert!(!re_encoded.contains("split_lane_id"));
        assert!(!re_encoded.contains("diagnostic_code"));
        assert!(!re_encoded.contains("shim_name"));

        // Enriched ConnectionEvent round-trips cleanly.
        let rule_id = Uuid::new_v4();
        let preset_id = Uuid::new_v4();
        let split_lane_id = Uuid::new_v4();
        let enriched = ConnectionEvent {
            rule_id: Some(rule_id),
            root_pid: Some(100),
            root_process_path: Some(r"C:\Apps\Code.exe".to_string()),
            split_lane_id: Some(split_lane_id),
            split_lane_name: Some("OpenAI".to_string()),
            shim_name: Some("git".to_string()),
            inheritance_source: Some(LineageInheritanceSource::TombstoneBridge),
            diagnostic_code: Some(ConnectionDiagnosticCode::StaleCrossProfileTarget),
            preset_id: Some(preset_id),
            process_creation_time: Some(133_000_000_000_000_000),
            ..legacy_ev
        };
        let encoded_ev = serde_json::to_string(&enriched).unwrap();
        let decoded_ev: ConnectionEvent = serde_json::from_str(&encoded_ev).unwrap();
        assert_eq!(decoded_ev, enriched);
        assert!(encoded_ev.contains("\"tombstone_bridge\""));
        assert!(encoded_ev.contains("\"stale_cross_profile_target\""));

        // ProcessLineageSnapshot round-trip.
        let snap = ProcessLineageSnapshot {
            generated_at_ms: 1700000000123,
            truncated: true,
            trees: vec![ProcessLineageTree {
                id: format!("rule:{rule_id}"),
                kind: ProcessLineageTreeKind::AppRule,
                label: "Code".to_string(),
                rule_id: Some(rule_id),
                shim_name: None,
                effective_action: "proxy".to_string(),
                effective_target: Some("HK".to_string()),
                kill_switch: true,
                total_live_processes: 1,
                total_active_connections: 3,
                total_recent_blocked: 1,
                roots: vec![ProcessLineageNode {
                    pid: 100,
                    ppid: 4,
                    name: "Code.exe".to_string(),
                    exe_path: r"C:\Apps\Code.exe".to_string(),
                    alive: false,
                    cmdline_redacted: Some("Code.exe --token=[REDACTED]".to_string()),
                    cwd: Some(r"C:\repo".to_string()),
                    inheritance_source: LineageInheritanceSource::DirectMatch,
                    effective_rule_id: Some(rule_id),
                    effective_rule_name: Some("Code".to_string()),
                    effective_action: "proxy".to_string(),
                    effective_target: Some("HK".to_string()),
                    shim_name: None,
                    kill_switch: true,
                    active_connections: 0,
                    recent_blocked: 0,
                    recent_domains: vec!["api.openai.com".to_string()],
                    children: vec![ProcessLineageNode {
                        pid: 4242,
                        ppid: 100,
                        name: "node.exe".to_string(),
                        exe_path: r"C:\Program Files\nodejs\node.exe".to_string(),
                        alive: true,
                        cmdline_redacted: None,
                        cwd: None,
                        inheritance_source: LineageInheritanceSource::TombstoneBridge,
                        effective_rule_id: Some(rule_id),
                        effective_rule_name: Some("Code".to_string()),
                        effective_action: "proxy".to_string(),
                        effective_target: Some("HK".to_string()),
                        shim_name: None,
                        kill_switch: true,
                        active_connections: 3,
                        recent_blocked: 1,
                        recent_domains: vec!["api.openai.com".to_string()],
                        children: Vec::new(),
                    }],
                }],
            }],
        };
        let encoded_snap = serde_json::to_string(&snap).unwrap();
        let decoded_snap: ProcessLineageSnapshot = serde_json::from_str(&encoded_snap).unwrap();
        assert_eq!(decoded_snap, snap);

        assert_eq!(
            serde_json::from_str::<IpcRequest>(&serde_json::to_string(
                &IpcRequest::AcceptRuleExitBaseline {
                    rule_id,
                    expected_preset_id: Some(preset_id),
                    expected_revision: Some(7),
                }
            )
            .unwrap())
            .is_ok(),
            true
        );
        // Legacy caller omitting expected_preset_id / expected_revision deserializes cleanly.
        let legacy_accept: IpcRequest = serde_json::from_str(&format!(
            r#"{{"cmd":"accept_rule_exit_baseline","rule_id":"{rule_id}"}}"#
        ))
        .unwrap();
        assert!(matches!(
            legacy_accept,
            IpcRequest::AcceptRuleExitBaseline {
                expected_preset_id: None,
                expected_revision: None,
                ..
            }
        ));
        let legacy_pause: IpcRequest = serde_json::from_str(&format!(
            r#"{{"cmd":"pause_rule_exit_guard","rule_id":"{rule_id}","duration_minutes":30}}"#
        ))
        .unwrap();
        assert!(matches!(
            legacy_pause,
            IpcRequest::PauseRuleExitGuard {
                expected_preset_id: None,
                expected_revision: None,
                ..
            }
        ));

        // Request/response admin-only contract.
        assert!(!IpcRequest::GetProcessLineageSnapshot.is_standard_user_allowed());
        let req_json = serde_json::to_string(&IpcRequest::GetProcessLineageSnapshot).unwrap();
        assert!(req_json.contains("get_process_lineage_snapshot"));
        let resp_json =
            serde_json::to_string(&IpcResponse::ProcessLineageSnapshot { snapshot: snap }).unwrap();
        assert!(resp_json.contains("process_lineage_snapshot"));
    }

    #[test]
    fn live_app_lane_legacy_serde_omits_split_fields_and_modern_preserves_zeros() {
        let legacy_json = r#"{
            "id": "r1",
            "rule_key": "r1",
            "rule_name": "LegacyApp",
            "app_name": "legacy.exe",
            "active_connections": 4,
            "outbound_kind": "direct"
        }"#;
        let legacy: LiveAppLane = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.proxied_connections, None);
        assert_eq!(legacy.direct_connections, None);
        assert_eq!(legacy.blocked_connections, None);

        let reencoded = serde_json::to_value(&legacy).unwrap();
        let obj = reencoded.as_object().unwrap();
        assert!(!obj.contains_key("proxied_connections"));
        assert!(!obj.contains_key("direct_connections"));
        assert!(!obj.contains_key("blocked_connections"));

        let modern = LiveAppLane {
            id: "r2".to_string(),
            rule_key: "r2".to_string(),
            rule_name: "ModernApp".to_string(),
            app_name: "modern.exe".to_string(),
            exe_path: String::new(),
            mihomo_target: None,
            kill_switch: false,
            active_connections: 2,
            proxied_connections: Some(0),
            direct_connections: Some(0),
            blocked_connections: Some(0),
            upload_bytes: 0,
            download_bytes: 0,
            outbound: None,
            outbound_kind: Some(LiveLaneOutboundKind::Unknown),
        };
        let modern_val = serde_json::to_value(&modern).unwrap();
        let modern_obj = modern_val.as_object().unwrap();
        assert_eq!(modern_obj.get("proxied_connections").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(modern_obj.get("direct_connections").and_then(|v| v.as_u64()), Some(0));
        assert_eq!(modern_obj.get("blocked_connections").and_then(|v| v.as_u64()), Some(0));

        let round_trip: LiveAppLane = serde_json::from_value(modern_val).unwrap();
        assert_eq!(round_trip.proxied_connections, Some(0));
        assert_eq!(round_trip.direct_connections, Some(0));
        assert_eq!(round_trip.blocked_connections, Some(0));
    }
}
