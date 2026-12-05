use crate::config::{
    AppConfig, AppRule, DnsProxyScope, MihomoConfig, MihomoLogLevel, MihomoMode, MihomoProfile,
    ProxyServerConfig, SystemUpdaterProxyConfig,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\AntlaneControl";
pub const STATUS_PIPE_NAME: &str = r"\\.\pipe\AntlaneStatus";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyHealthStatus {
    pub proxy_id: Uuid,
    pub healthy: bool,
    pub latency_ms: Option<u64>,
    pub last_checked_ms: u64,
    #[serde(default)]
    pub last_error: Option<String>,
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
    pub has_profile: bool,
    #[serde(default)]
    pub active_profile_id: Option<Uuid>,
    pub active_profile_name: Option<String>,
    #[serde(default)]
    pub runtime_config_generation: u64,
    #[serde(default)]
    pub profiles_count: usize,
    pub internal_socks_port: Option<u16>,
    #[serde(default)]
    pub internal_dns_port: Option<u16>,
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
    pub telemetry: MihomoTelemetry,
    pub config: MihomoConfig,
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
    pub config: AppConfig,
    #[serde(default)]
    pub diagnostics: Option<DiagnosticsSnapshot>,
    #[serde(default)]
    pub started_at_ms: u64,
    #[serde(default)]
    pub mihomo: MihomoStatus,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    GetStatus,
    GetRecentEvents { since_id: u64, limit: usize },
    ClearEvents,
    SetEngineEnabled { enabled: bool },
    SaveProxy { proxy: ProxyServerConfig },
    SaveProxyV2 { proxy: ProxyServerConfig },
    DeleteProxy { proxy_id: Uuid },
    TestProxy { proxy: ProxyServerConfig },
    TestProxyV2 { proxy: ProxyServerConfig },
    SaveRule { rule: AppRule },
    DeleteRule { rule_id: Uuid },
    SaveSystemUpdaterConfig { config: SystemUpdaterProxyConfig },
    EmergencyUnlock,
    SyncWfp,
    ListRunningProcesses,
    OpenGitHubProxyBridge { proxy_id: Uuid },
    SaveMihomoConfig { config: MihomoConfig },
    ImportMihomoLocalYaml { name: String, yaml_content: String },
    ReloadMihomo,
    GetMihomoLogs { limit: usize },
    ClearMihomoLogs,
    SetMihomoLogLevel { log_level: MihomoLogLevel },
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
    ListGeoAssets,
    UpdateGeoAsset {
        name: String,
        use_proxy: bool,
    },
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
    Shutdown,
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok,
    Pong,
    Status { data: Box<EngineStatus> },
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
    MihomoProxies { data: Box<MihomoProxiesSnapshot> },
    MihomoRules { rules: Vec<MihomoRuleItem> },
    GeoAssets { assets: Vec<GeoAssetInfo> },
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
    Error { message: String },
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
