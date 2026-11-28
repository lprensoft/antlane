use crate::config::{AppConfig, AppRule, MihomoConfig, ProxyServerConfig};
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
pub struct MihomoStatus {
    pub enabled: bool,
    pub running: bool,
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub binary_path: Option<String>,
    pub binary_exists: bool,
    pub has_profile: bool,
    pub active_profile_name: Option<String>,
    pub internal_socks_port: Option<u16>,
    pub controller_port: Option<u16>,
    pub mixed_port: Option<u16>,
    pub last_error: Option<String>,
    pub config: MihomoConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStatus {
    pub service_running: bool,
    pub engine_enabled: bool,
    pub windivert_loaded: bool,
    #[serde(default)]
    pub windivert_error: Option<String>,
    pub wfp_active: bool,
    pub persistent_kill_switch_rules: usize,
    #[serde(default)]
    pub wfp_filters: Vec<WfpFilterRecord>,
    pub upstream_health: HashMap<Uuid, ProxyHealthStatus>,
    pub active_tracked_pids: usize,
    pub config: AppConfig,
    #[serde(default)]
    pub diagnostics: Option<DiagnosticsSnapshot>,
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
    ListRunningProcesses,
    OpenGitHubProxyBridge { proxy_id: Uuid },
    SaveMihomoConfig { config: MihomoConfig },
    ImportMihomoLocalYaml { name: String, yaml_content: String },
    ReloadMihomo,
    GetMihomoLogs { limit: usize },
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
    Error { message: String },
}
