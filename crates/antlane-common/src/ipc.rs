use crate::config::{
    AppConfig, AppRule, MihomoConfig, MihomoLogLevel, MihomoMode, MihomoProfile, ProxyServerConfig,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\AntlaneControl";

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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    GetStatus,
    GetRecentEvents { since_id: u64, limit: usize },
    ClearEvents,
    SetEngineEnabled { enabled: bool },
    SaveProxy { proxy: ProxyServerConfig },
    DeleteProxy { proxy_id: Uuid },
    TestProxy { proxy: ProxyServerConfig },
    SaveRule { rule: AppRule },
    DeleteRule { rule_id: Uuid },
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
    Error { message: String },
}
