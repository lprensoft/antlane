use crate::automation_coordinator::AutomationCoordinator;
use antlane_common::{
    IpcRequest, IpcResponse, StatusIpcRequest, StatusIpcResponse, CONTROL_PIPE_NAME,
    STATUS_PIPE_NAME, USER_PIPE_NAME,
};
use antlane_core::automation::{
    evaluate_lan_guard, normalize_and_validate_automation_config, AutomationStateMachine,
};
use antlane_core::network_watcher::probe_network_context;
use antlane_core::AntlaneEngine;
use anyhow::{anyhow, Result};
use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tracing::{debug, error, info, warn};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, RevertToSelf, TokenElevation,
    WinBuiltinAdministratorsSid, WinLocalSystemSid, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

// Control pipe SDDL: Allow full control ONLY to SYSTEM (SY) and Built-in Admins (BA),
// and explicitly deny Network Logon (NU). Standard users (AU) are NOT granted access.
pub(crate) const CONTROL_PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(D;;GA;;;NU)";

// Read-only status pipe SDDL: Allow full control to SYSTEM (SY) and Built-in Admins (BA),
// grant local Authenticated Users (AU) only the specific access rights needed for client I/O
// (READ_CONTROL | SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_EA | FILE_WRITE_EA
// | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES = 0x0012019B), explicitly OMITTING bit 0x0004
// (FILE_CREATE_PIPE_INSTANCE / FILE_APPEND_DATA) so standard users cannot create server instances,
// and explicitly deny Network Logon (NU).
pub(crate) const STATUS_PIPE_SDDL: &str =
    "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;AU)(D;;GA;;;NU)";

// Restricted standard-user operation pipe SDDL: identical hardened AU DACL as STATUS_PIPE_SDDL
// (no FILE_CREATE_PIPE_INSTANCE bit 0x0004, denies Network Logon NU) paired with server-side
// controlled-PID rejection, request allowlist, and forced `client_elevated = false`.
pub(crate) const USER_PIPE_SDDL: &str = STATUS_PIPE_SDDL;

const MAX_IPC_LINE_BYTES: usize = 32 * 1024 * 1024;
const MAX_STATUS_IPC_LINE_BYTES: usize = 16 * 1024;
const MAX_USER_IPC_LINE_BYTES: usize = 16 * 1024 * 1024;
const CONTROL_PIPE_BUFFER_BYTES: u32 = 65536;
const STATUS_PIPE_BUFFER_BYTES: u32 = 4096;
const USER_PIPE_BUFFER_BYTES: u32 = CONTROL_PIPE_BUFFER_BYTES;
const CONTROL_PIPE_ACCEPT_POOL: usize = 8;
const USER_PIPE_ACCEPT_POOL: usize = 8;
const STATUS_PIPE_ACCEPT_POOL: usize = 4;
const MAX_CONCURRENT_STATUS_CLIENTS: usize = 32;
const MAX_CONCURRENT_USER_CLIENTS: usize = 32;
const STATUS_PIPE_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const USER_PIPE_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const MAX_STATUS_REQUESTS_PER_CONN: usize = 64;
const MAX_USER_REQUESTS_PER_CONN: usize = 128;
const PIPE_BUSY_MAX_ATTEMPTS: usize = 20;
const PIPE_BUSY_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

static PIPE_RETRY_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn pipe_busy_backoff_delay(attempt: usize, seed: u64) -> std::time::Duration {
    let base_ms = 10u64 << attempt.min(3);
    let jitter_ms = (seed.wrapping_mul(2654435761) ^ (attempt as u64).wrapping_mul(17)) % 17;
    std::time::Duration::from_millis(base_ms + jitter_ms)
}

pub trait RequestHandler: Send + Sync + 'static {
    fn handle<'a>(
        &'a self,
        req: IpcRequest,
        client_pid: u32,
        client_elevated: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PresetSwitchSource {
    ControlPipeAdmin,
    UserPipeStandard,
    #[allow(dead_code)]
    Automation,
}

impl PresetSwitchSource {
    fn from_caller(client_elevated: bool) -> Self {
        if client_elevated {
            Self::ControlPipeAdmin
        } else {
            Self::UserPipeStandard
        }
    }

    fn caller_elevated(self) -> bool {
        matches!(self, Self::ControlPipeAdmin | Self::Automation)
    }
}

pub struct ServiceIpcHandler {
    pub engine: Arc<AntlaneEngine>,
    pub shutdown_tx: tokio::sync::watch::Sender<bool>,
    pub require_elevation: bool,
    pub automation: Arc<AutomationCoordinator>,
}

impl RequestHandler for ServiceIpcHandler {
    fn handle<'a>(
        &'a self,
        req: IpcRequest,
        client_pid: u32,
        client_elevated: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>> {
        Box::pin(async move {
            if self.engine.is_pid_controlled(client_pid) {
                warn!("Blocked IPC request from controlled PID {}", client_pid);
                return IpcResponse::Error {
                    message: "拒绝访问：受控进程或其子进程无权访问 Antlane 控制通道".into(),
                };
            }
            if self.require_elevation && !client_elevated {
                warn!(
                    "Blocked non-elevated control IPC request from PID {}",
                    client_pid
                );
                return IpcResponse::Error {
                    message: "拒绝访问：Antlane 控制通道仅允许管理员权限访问".into(),
                };
            }
            if matches!(req, IpcRequest::Shutdown) {
                let _ = self.shutdown_tx.send(true);
                return IpcResponse::Ok;
            }
            match req {
                IpcRequest::GetServiceLogs { limit } => IpcResponse::ServiceLogs {
                    lines: crate::log_store::recent_service_logs(limit),
                },
                IpcRequest::ClearServiceLogs => {
                    crate::log_store::clear_service_logs();
                    IpcResponse::Ok
                }
                IpcRequest::StartMihomoCoreUpdate {
                    channel,
                    use_proxy,
                    expected_target,
                } => match self.engine.start_mihomo_core_update(
                    channel,
                    use_proxy,
                    expected_target,
                ) {
                    Ok(progress) => IpcResponse::MihomoCoreUpdateProgress {
                        progress: Box::new(progress),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::SwitchPreset { preset_id } => {
                    let source = PresetSwitchSource::from_caller(client_elevated);
                    match self
                        .automation
                        .manual_switch_preset_for_caller(preset_id, source.caller_elevated())
                        .await
                    {
                        Ok(result) => IpcResponse::PresetSwitched { result },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::GetAutomationStatus => IpcResponse::AutomationStatus {
                    data: Box::new(self.automation.get_status().await),
                },
                IpcRequest::SaveAutomationConfig { config } => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated SaveAutomationConfig IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：修改自动化配置需要管理员权限，请以管理员身份重启 Antlane"
                                .into(),
                        };
                    }
                    match self.automation.save_config(config).await {
                        Ok(snapshot) => IpcResponse::AutomationStatus {
                            data: Box::new(snapshot),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::RefreshWifiStatus => IpcResponse::AutomationStatus {
                    data: Box::new(self.automation.refresh_network_status().await),
                },
                IpcRequest::EmergencyUnlock => {
                    match self.automation.emergency_unlock().await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ImportBackup {
                    json_content,
                    passphrase,
                } => match self.automation.import_backup(json_content, passphrase).await {
                    Ok(result) => IpcResponse::BackupImported {
                        result: Box::new(result),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::ListProfileBindableNodes => {
                    let engine = Arc::clone(&self.engine);
                    match tokio::task::spawn_blocking(move || engine.list_profile_bindable_nodes())
                        .await
                    {
                        Ok(items) => IpcResponse::ProfileBindableNodes { items },
                        Err(e) => IpcResponse::Error {
                            message: format!("读取可绑定节点列表失败: {e}"),
                        },
                    }
                }
                IpcRequest::PreviewCustomProxyGroupSources { members, sources } => {
                    let engine = Arc::clone(&self.engine);
                    match tokio::task::spawn_blocking(move || {
                        engine.preview_custom_proxy_group_sources(&members, &sources)
                    })
                    .await
                    {
                        Ok(Ok(preview)) => {
                            IpcResponse::CustomProxyGroupSourcesPreviewed { preview }
                        }
                        Ok(Err(e)) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                        Err(e) => IpcResponse::Error {
                            message: format!("预览自定义代理组动态来源失败: {e}"),
                        },
                    }
                }
                IpcRequest::ListRoutingTemplates => {
                    let engine = Arc::clone(&self.engine);
                    match tokio::task::spawn_blocking(move || {
                        let (items, active_template_id) = engine.list_routing_templates();
                        let subscription_routing = engine.get_subscription_routing_summary();
                        (items, active_template_id, subscription_routing)
                    })
                    .await
                    {
                        Ok((items, active_template_id, subscription_routing)) => {
                            IpcResponse::RoutingTemplates {
                                items,
                                active_template_id,
                                subscription_routing,
                            }
                        }
                        Err(e) => IpcResponse::Error {
                            message: format!("读取分流规则模板失败: {e}"),
                        },
                    }
                }
                other => self.engine.handle(other, client_pid, client_elevated).await,
            }
        })
    }
}

pub trait StatusRequestHandler: Send + Sync + 'static {
    fn handle<'a>(
        &'a self,
        req: StatusIpcRequest,
        client_pid: u32,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = StatusIpcResponse> + Send + 'a>>;
}

pub struct ServiceStatusIpcHandler {
    pub engine: Arc<AntlaneEngine>,
}

impl StatusRequestHandler for ServiceStatusIpcHandler {
    fn handle<'a>(
        &'a self,
        req: StatusIpcRequest,
        client_pid: u32,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = StatusIpcResponse> + Send + 'a>> {
        Box::pin(async move {
            if self.engine.is_pid_controlled(client_pid) {
                warn!(
                    "Blocked status IPC request from controlled PID {}",
                    client_pid
                );
                return StatusIpcResponse::Error {
                    message: "拒绝访问：受控进程或其子进程无权访问 Antlane 状态通道".into(),
                };
            }
            match req {
                StatusIpcRequest::Ping => StatusIpcResponse::Pong,
                StatusIpcRequest::GetMinimalStatus => StatusIpcResponse::MinimalStatus {
                    data: self.engine.get_minimal_status().await,
                },
            }
        })
    }
}

fn authorize_standard_user_request(
    req: &IpcRequest,
    client_pid: u32,
    is_controlled: bool,
) -> std::result::Result<(), IpcResponse> {
    if is_controlled {
        warn!("Blocked user IPC request from controlled PID {}", client_pid);
        return Err(IpcResponse::Error {
            message: "拒绝访问：受控进程或其子进程无权访问 Antlane 服务".into(),
        });
    }
    if !req.is_standard_user_allowed() {
        warn!(
            "Blocked privileged IPC request on standard-user pipe from PID {}",
            client_pid
        );
        return Err(IpcResponse::Error {
            message: "拒绝访问：该操作需要管理员权限，请以管理员身份重启 Antlane".into(),
        });
    }
    Ok(())
}

pub struct ServiceUserIpcHandler {
    pub engine: Arc<AntlaneEngine>,
    pub automation: Arc<AutomationCoordinator>,
}

impl RequestHandler for ServiceUserIpcHandler {
    fn handle<'a>(
        &'a self,
        req: IpcRequest,
        client_pid: u32,
        _client_elevated: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>> {
        Box::pin(async move {
            if let Err(resp) = authorize_standard_user_request(
                &req,
                client_pid,
                self.engine.is_pid_controlled(client_pid),
            ) {
                return resp;
            }
            // Never elevate requests originating on the standard-user pipe.
            let source = PresetSwitchSource::UserPipeStandard;
            match req {
                IpcRequest::SwitchPreset { preset_id } => {
                    match self
                        .automation
                        .manual_switch_preset_for_caller(preset_id, source.caller_elevated())
                        .await
                    {
                        Ok(result) => IpcResponse::PresetSwitched { result },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::GetAutomationStatus => IpcResponse::AutomationStatus {
                    data: Box::new(self.automation.get_status().await),
                },
                IpcRequest::RefreshWifiStatus => IpcResponse::AutomationStatus {
                    data: Box::new(self.automation.refresh_network_status().await),
                },
                IpcRequest::ListProfileBindableNodes => {
                    let engine = Arc::clone(&self.engine);
                    match tokio::task::spawn_blocking(move || engine.list_profile_bindable_nodes())
                        .await
                    {
                        Ok(items) => IpcResponse::ProfileBindableNodes { items },
                        Err(e) => IpcResponse::Error {
                            message: format!("读取可绑定节点列表失败: {e}"),
                        },
                    }
                }
                IpcRequest::PreviewCustomProxyGroupSources { members, sources } => {
                    let engine = Arc::clone(&self.engine);
                    match tokio::task::spawn_blocking(move || {
                        engine.preview_custom_proxy_group_sources(&members, &sources)
                    })
                    .await
                    {
                        Ok(Ok(preview)) => {
                            IpcResponse::CustomProxyGroupSourcesPreviewed { preview }
                        }
                        Ok(Err(e)) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                        Err(e) => IpcResponse::Error {
                            message: format!("预览自定义代理组动态来源失败: {e}"),
                        },
                    }
                }
                IpcRequest::ListRoutingTemplates => {
                    let engine = Arc::clone(&self.engine);
                    match tokio::task::spawn_blocking(move || {
                        let (items, active_template_id) = engine.list_routing_templates();
                        let subscription_routing = engine.get_subscription_routing_summary();
                        (items, active_template_id, subscription_routing)
                    })
                    .await
                    {
                        Ok((items, active_template_id, subscription_routing)) => {
                            IpcResponse::RoutingTemplates {
                                items,
                                active_template_id,
                                subscription_routing,
                            }
                        }
                        Err(e) => IpcResponse::Error {
                            message: format!("读取分流规则模板失败: {e}"),
                        },
                    }
                }
                other => self.engine.handle(other, client_pid, false).await,
            }
        })
    }
}

impl RequestHandler for AntlaneEngine {
    fn handle<'a>(
        &'a self,
        req: IpcRequest,
        client_pid: u32,
        client_elevated: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>> {
        Box::pin(async move {
            if self.is_pid_controlled(client_pid) {
                warn!("Blocked IPC request from controlled PID {}", client_pid);
                return IpcResponse::Error {
                    message: "拒绝访问：受控进程或其子进程无权访问 Antlane 控制通道".into(),
                };
            }
            match req {
                IpcRequest::Ping => IpcResponse::Pong,
                IpcRequest::Shutdown => IpcResponse::Ok,
                IpcRequest::GetStatus {
                    include_dashboard_sockets,
                } => IpcResponse::Status {
                    data: Box::new(
                        self.get_status_with_dashboard(include_dashboard_sockets)
                            .await,
                    ),
                },
                IpcRequest::GetUserStatus => IpcResponse::UserStatus {
                    data: Box::new(self.get_user_status().await),
                },
                IpcRequest::GetRecentEvents { since_id, limit } => IpcResponse::Events {
                    items: self.get_recent_events_for_caller(since_id, limit, client_elevated),
                },
                IpcRequest::ClearEvents => {
                    self.clear_events();
                    IpcResponse::Ok
                }
                IpcRequest::SetEngineEnabled { enabled } => {
                    match self.set_engine_enabled(enabled).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveProxy { proxy } => {
                    match self
                        .save_proxy_with_ipc_version_for_caller(
                            proxy,
                            antlane_core::ProxyIpcVersion::V1Legacy,
                            client_elevated,
                        )
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ParseCustomProxyNode { input } => {
                    match AntlaneEngine::parse_custom_proxy_node(&input) {
                        Ok(preview) => IpcResponse::ParsedCustomProxyNode(preview),
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveProxyV2 { proxy } => {
                    match self
                        .save_proxy_with_ipc_version_for_caller(
                            proxy,
                            antlane_core::ProxyIpcVersion::V2Tls,
                            client_elevated,
                        )
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveProxyV3 { proxy } => {
                    match self
                        .save_proxy_with_ipc_version_for_caller(
                            proxy,
                            antlane_core::ProxyIpcVersion::V3MultiProtocol,
                            client_elevated,
                        )
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::DeleteProxy { proxy_id } => {
                    match self.delete_proxy_for_caller(proxy_id, client_elevated).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveCustomProxyGroup { group } => {
                    match self
                        .save_custom_proxy_group_for_caller(group, client_elevated)
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::DeleteCustomProxyGroup { group_id } => {
                    match self
                        .delete_custom_proxy_group_for_caller(group_id, client_elevated)
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::TestProxy { proxy } => {
                    match self
                        .test_proxy_with_ipc_version(&proxy, antlane_core::ProxyIpcVersion::V1Legacy)
                        .await
                    {
                        Ok(result) => IpcResponse::ProxyTested { result },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::TestProxyV2 { proxy } => {
                    match self
                        .test_proxy_with_ipc_version(&proxy, antlane_core::ProxyIpcVersion::V2Tls)
                        .await
                    {
                        Ok(result) => IpcResponse::ProxyTested { result },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::TestProxyV3 { proxy } => {
                    match self
                        .test_proxy_with_ipc_version(
                            &proxy,
                            antlane_core::ProxyIpcVersion::V3MultiProtocol,
                        )
                        .await
                    {
                        Ok(result) => IpcResponse::ProxyTested { result },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveRule {
                    rule,
                    expected_preset_id,
                    expected_revision,
                } => match self
                    .save_rule_with_result_expected(rule, expected_preset_id, expected_revision)
                    .await
                {
                    Ok(res) => {
                        if let Some(msg) = res.apply_error {
                            IpcResponse::Error { message: msg }
                        } else {
                            IpcResponse::Ok
                        }
                    }
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::SaveRuleV2 {
                    rule,
                    expected_preset_id,
                    expected_revision,
                } => match self
                    .save_rule_with_result_expected(rule, expected_preset_id, expected_revision)
                    .await
                {
                    Ok(result) => IpcResponse::RuleSaved {
                        result: Box::new(result),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::SaveRulesBatch {
                    rules,
                    expected_preset_id,
                    expected_revision,
                } => match self
                    .save_rules_batch_with_result_expected(
                        rules,
                        expected_preset_id,
                        expected_revision,
                    )
                    .await
                {
                    Ok(result) => IpcResponse::RulesBatchSaved {
                        result: Box::new(result),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::DeleteRule {
                    rule_id,
                    expected_preset_id,
                    expected_revision,
                } => match self
                    .delete_rule_with_result_expected(
                        rule_id,
                        expected_preset_id,
                        expected_revision,
                    )
                    .await
                {
                    Ok(res) => {
                        if let Some(msg) = res.apply_error {
                            IpcResponse::Error { message: msg }
                        } else {
                            IpcResponse::Ok
                        }
                    }
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::DeleteRuleV2 {
                    rule_id,
                    expected_preset_id,
                    expected_revision,
                } => match self
                    .delete_rule_with_result_expected(
                        rule_id,
                        expected_preset_id,
                        expected_revision,
                    )
                    .await
                {
                    Ok(result) => IpcResponse::RuleDeleted { result },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::SaveSystemUpdaterConfig { config } => {
                    match self.save_system_updater_config(config).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveWslProxyConfig { config } => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated SaveWslProxyConfig IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：修改 WSL 代理配置需要管理员权限，请以管理员身份重启 Antlane"
                                .into(),
                        };
                    }
                    match self.save_wsl_proxy_config(config).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveCustomListeners { listeners } => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated SaveCustomListeners IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：修改自定义入站监听器配置需要管理员权限，请以管理员身份重启 Antlane"
                                .into(),
                        };
                    }
                    match self.save_custom_listeners(listeners).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::RefreshWslStatus => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated RefreshWslStatus IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：刷新 WSL 代理状态需要管理员权限，请以管理员身份重启 Antlane"
                                .into(),
                        };
                    }
                    match self.refresh_wsl_status().await {
                        Ok(_) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveDirectBypassConfig { config } => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated SaveDirectBypassConfig IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：修改局域网直连白名单及 Kill Switch 直连策略需要管理员权限，请以管理员身份重启 Antlane"
                                .into(),
                        };
                    }
                    match self.save_direct_bypass_config(config).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::EmergencyUnlock => match self.emergency_unlock().await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::SyncWfp => match self.sync_wfp_state().await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::ReloadWinDivert => match self.reload_windivert().await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::ListRunningProcesses => IpcResponse::RunningProcesses {
                    items: self.list_running_processes().await,
                },
                IpcRequest::GetProcessLineageSnapshot => IpcResponse::ProcessLineageSnapshot {
                    snapshot: self.get_process_lineage_snapshot(),
                },
                IpcRequest::OpenGitHubProxyBridge { proxy_id } => {
                    match self.open_github_proxy_bridge(proxy_id).await {
                        Ok((port, token)) => IpcResponse::GitHubProxyBridge { port, token },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::OpenUpdateGitHubProxyBridge => {
                    match self.open_update_github_proxy_bridge().await {
                        Ok(Some((port, token, proxy_name))) => {
                            IpcResponse::UpdateGitHubProxyBridge {
                                port,
                                token,
                                proxy_name,
                            }
                        }
                        Ok(None) => IpcResponse::UpdateGitHubProxyUnavailable,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveMihomoConfig {
                    config,
                    apply_bundled_binary_name,
                    expected_preset_id,
                    expected_revision,
                } => {
                    match self
                        .save_mihomo_config_with_options_expected(
                            config,
                            client_elevated,
                            apply_bundled_binary_name,
                            expected_preset_id,
                            expected_revision,
                        )
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveUserMihomoConfig {
                    patch,
                    expected_preset_id,
                    expected_revision,
                } => {
                    match self
                        .save_user_mihomo_config_for_caller_expected(
                            patch,
                            client_elevated,
                            expected_preset_id,
                            expected_revision,
                        )
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ImportMihomoLocalYaml {
                    name,
                    yaml_content,
                    expected_preset_id,
                    expected_revision,
                } => {
                    match self
                        .import_mihomo_local_yaml_for_caller_expected(
                            name,
                            yaml_content,
                            client_elevated,
                            expected_preset_id,
                            expected_revision,
                        )
                        .await
                    {
                        Ok(profile) => IpcResponse::MihomoProfileSaved {
                            profile: Box::new(profile),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ReloadMihomo => match self.reload_mihomo().await {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::GetMihomoLogs { limit } => IpcResponse::MihomoLogs {
                    lines: self.get_mihomo_logs(limit),
                },
                IpcRequest::ClearMihomoLogs => {
                    self.clear_mihomo_logs();
                    IpcResponse::Ok
                }
                IpcRequest::SetMihomoLogLevel { log_level } => {
                    match self.set_mihomo_log_level(log_level).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SetMihomoBundledBinaryName {
                    bundled_binary_name,
                } => {
                    match self
                        .set_mihomo_bundled_binary_name(bundled_binary_name, client_elevated)
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::GetServiceLogs { .. } => IpcResponse::ServiceLogs {
                    lines: Vec::new(),
                },
                IpcRequest::ClearServiceLogs => IpcResponse::Ok,
                IpcRequest::ListMihomoProfiles => {
                    let (items, active_profile_id) = self.list_mihomo_profiles();
                    IpcResponse::MihomoProfiles {
                        items,
                        active_profile_id,
                    }
                }
                IpcRequest::ListProfileBindableNodes => IpcResponse::ProfileBindableNodes {
                    items: self.list_profile_bindable_nodes(),
                },
                IpcRequest::PreviewCustomProxyGroupSources { members, sources } => {
                    match self.preview_custom_proxy_group_sources(&members, &sources) {
                        Ok(preview) => IpcResponse::CustomProxyGroupSourcesPreviewed { preview },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::AddRemoteMihomoProfile {
                    name,
                    url,
                    user_agent,
                    update_interval_minutes,
                    use_proxy_for_update,
                    activate,
                    expected_preset_id,
                    expected_revision,
                } => match self
                    .add_remote_mihomo_profile_for_caller_expected(
                        name,
                        url,
                        user_agent,
                        update_interval_minutes,
                        use_proxy_for_update,
                        activate,
                        client_elevated,
                        expected_preset_id,
                        expected_revision,
                    )
                    .await
                {
                    Ok(profile) => IpcResponse::MihomoProfileSaved {
                        profile: Box::new(profile),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::UpdateMihomoProfileMeta {
                    id,
                    name,
                    url,
                    user_agent,
                    update_interval_minutes,
                    use_proxy_for_update,
                } => match self
                    .update_mihomo_profile_meta_for_caller(
                        id,
                        name,
                        url,
                        user_agent,
                        update_interval_minutes,
                        use_proxy_for_update,
                        client_elevated,
                    )
                    .await
                {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::RefreshMihomoProfile { id } => {
                    match self
                        .refresh_mihomo_profile_for_caller(id, client_elevated)
                        .await
                    {
                        Ok(profile) => IpcResponse::MihomoProfileSaved {
                            profile: Box::new(profile),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ActivateMihomoProfile {
                    id,
                    expected_preset_id,
                    expected_revision,
                } => {
                    match self
                        .activate_mihomo_profile_for_caller_expected(
                            id,
                            client_elevated,
                            expected_preset_id,
                            expected_revision,
                        )
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::DeleteMihomoProfile { id } => {
                    match self
                        .delete_mihomo_profile_for_caller(id, client_elevated)
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ListRoutingTemplates => {
                    let (items, active_template_id) = self.list_routing_templates();
                    let subscription_routing = self.get_subscription_routing_summary();
                    IpcResponse::RoutingTemplates {
                        items,
                        active_template_id,
                        subscription_routing,
                    }
                }
                IpcRequest::GetRoutingTemplate { id } => {
                    match self.get_routing_template_for_caller(id, client_elevated) {
                        Ok(detail) => IpcResponse::RoutingTemplateDetail {
                            detail: Box::new(detail),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::PreviewExtractRoutingTemplate { yaml_content } => {
                    match self.preview_extract_routing_template(&yaml_content) {
                        Ok((yaml_content, stripped_keys)) => IpcResponse::ExtractedRoutingTemplate {
                            yaml_content,
                            stripped_keys,
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SaveRoutingTemplate {
                    id,
                    name,
                    description,
                    yaml_content,
                    apply,
                } => {
                    match self
                        .save_routing_template_for_caller(
                            id,
                            name,
                            description,
                            yaml_content,
                            apply,
                            client_elevated,
                        )
                        .await
                    {
                        Ok((template, stripped_keys)) => IpcResponse::RoutingTemplateSaved {
                            template: Box::new(template),
                            stripped_keys,
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::DuplicateRoutingTemplate { source_id, name } => {
                    match self
                        .duplicate_routing_template_for_caller(source_id, name, client_elevated)
                        .await
                    {
                        Ok((template, stripped_keys)) => IpcResponse::RoutingTemplateSaved {
                            template: Box::new(template),
                            stripped_keys,
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ApplyRoutingTemplate {
                    id,
                    expected_preset_id,
                    expected_revision,
                } => {
                    match self
                        .apply_routing_template_for_caller_expected(
                            id,
                            client_elevated,
                            expected_preset_id,
                            expected_revision,
                        )
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::DeleteRoutingTemplate { id } => {
                    match self
                        .delete_routing_template_for_caller(id, client_elevated)
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SetMihomoMode {
                    mode,
                    expected_preset_id,
                    expected_revision,
                } => {
                    match self
                        .set_mihomo_mode_for_caller_expected(
                            mode,
                            client_elevated,
                            expected_preset_id,
                            expected_revision,
                        )
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::GetMihomoProxies => match self.get_mihomo_proxies().await {
                    Ok(data) => IpcResponse::MihomoProxies {
                        data: Box::new(data),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::SelectMihomoProxy {
                    group,
                    proxy,
                    expected_preset_id,
                    expected_revision,
                } => {
                    match self
                        .select_mihomo_proxy_for_caller_expected(
                            &group,
                            &proxy,
                            client_elevated,
                            expected_preset_id,
                            expected_revision,
                        )
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::TestMihomoProxyDelay {
                    proxy,
                    url,
                    timeout_ms,
                } => match self
                    .test_mihomo_proxy_delay(&proxy, url.as_deref(), timeout_ms)
                    .await
                {
                    Ok(ms) => IpcResponse::MihomoDelayResult {
                        name: proxy,
                        delay_ms: Some(ms),
                        error: None,
                    },
                    Err(e) => IpcResponse::MihomoDelayResult {
                        name: proxy,
                        delay_ms: None,
                        error: Some(e.to_string()),
                    },
                },
                IpcRequest::TestMihomoGroupDelay {
                    group,
                    url,
                    timeout_ms,
                } => match self
                    .test_mihomo_group_delay(&group, url.as_deref(), timeout_ms)
                    .await
                {
                    Ok(delays) => IpcResponse::MihomoGroupDelayResult { group, delays },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::SetBlockIpv6OnProxy { enabled } => {
                    match self.set_block_ipv6_on_proxy(enabled).await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::FlushDnsCache => match self.flush_dns_cache() {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::ImportMihomoShareLinks {
                    name,
                    links_text,
                    activate,
                    expected_preset_id,
                    expected_revision,
                } => match self
                    .import_mihomo_share_links_for_caller_expected(
                        name,
                        links_text,
                        activate,
                        client_elevated,
                        expected_preset_id,
                        expected_revision,
                    )
                    .await
                {
                    Ok(profile) => IpcResponse::MihomoProfileSaved {
                        profile: Box::new(profile),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::GetMihomoRules => match self.get_mihomo_rules().await {
                    Ok(rules) => IpcResponse::MihomoRules { rules },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::GetMihomoProxyProviders => {
                    match self.get_mihomo_proxy_providers().await {
                        Ok(items) => IpcResponse::MihomoProxyProviders { items },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::UpdateMihomoProxyProvider {
                    name,
                    expected_profile_id,
                    expected_runtime_config_generation,
                } => {
                    match self
                        .update_mihomo_proxy_provider_for_caller(
                            &name,
                            client_elevated,
                            expected_profile_id,
                            expected_runtime_config_generation,
                        )
                        .await
                    {
                        Ok(runtime_config_generation) => IpcResponse::MihomoProviderUpdated {
                            runtime_config_generation,
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::GetMihomoRuleProviders => {
                    match self.get_mihomo_rule_providers().await {
                        Ok(items) => IpcResponse::MihomoRuleProviders { items },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::UpdateMihomoRuleProvider {
                    name,
                    expected_profile_id,
                    expected_runtime_config_generation,
                } => {
                    match self
                        .update_mihomo_rule_provider_for_caller(
                            &name,
                            client_elevated,
                            expected_profile_id,
                            expected_runtime_config_generation,
                        )
                        .await
                    {
                        Ok(runtime_config_generation) => IpcResponse::MihomoProviderUpdated {
                            runtime_config_generation,
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ListGeoAssets => IpcResponse::GeoAssets {
                    assets: self.list_geo_assets(),
                },
                IpcRequest::UpdateGeoAsset { name, use_proxy } => {
                    match self.update_geo_asset(&name, use_proxy).await {
                        Ok(assets) => IpcResponse::GeoAssets { assets },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::CheckMihomoCoreUpdate { channel, use_proxy } => {
                    match self.check_mihomo_core_update(channel, use_proxy).await {
                        Ok(result) => IpcResponse::MihomoCoreUpdateChecked {
                            result: Box::new(result),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::GetMihomoCoreUpdateProgress => {
                    IpcResponse::MihomoCoreUpdateProgress {
                        progress: Box::new(self.get_mihomo_core_update_progress()),
                    }
                }
                IpcRequest::StartMihomoCoreUpdate { .. } => IpcResponse::Error {
                    message: "该操作仅允许通过 Antlane 服务控制通道调用".into(),
                },
                IpcRequest::ResetMihomoManagedCore => {
                    match self.reset_mihomo_managed_core().await {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ExportBackup {
                    encrypted,
                    passphrase,
                    ui_prefs,
                } => match self
                    .export_backup(encrypted, passphrase, ui_prefs, client_elevated)
                    .await
                {
                    Ok(json_content) => IpcResponse::BackupExported { json_content },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::InspectBackup { json_content } => {
                    match self.inspect_backup(&json_content) {
                        Ok(info) => IpcResponse::BackupInspected { info },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::PreviewBackup {
                    json_content,
                    passphrase,
                } => match self.preview_backup(json_content, passphrase).await {
                    Ok(preview) => IpcResponse::BackupPreviewed {
                        preview: Box::new(preview),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::ImportBackup {
                    json_content,
                    passphrase,
                } => match self.import_backup(json_content, passphrase).await {
                    Ok(result) => IpcResponse::BackupImported {
                        result: Box::new(result),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::GetTrafficStats { buckets } => {
                    match self.get_traffic_stats_for_caller(buckets, client_elevated) {
                        Ok(data) => IpcResponse::TrafficStats {
                            data: Box::new(data),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ClearTrafficStats => match self.clear_traffic_stats() {
                    Ok(()) => IpcResponse::Ok,
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::CheckExitIp => match self.check_exit_ip().await {
                    Ok(data) => IpcResponse::ExitIp {
                        data: Box::new(data),
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::CheckAiExitProbes => match self.check_ai_exit_probes().await {
                    Ok(items) => IpcResponse::AiExitProbes { items },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::ProbeRuleExit { rule_id } => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated ProbeRuleExit IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：探测应用规则出口需要管理员权限".into(),
                        };
                    }
                    match self.probe_rule_exit(rule_id).await {
                        Ok(data) => IpcResponse::RuleExitGuardStatus {
                            data: Box::new(data),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::AcceptRuleExitBaseline {
                    rule_id,
                    expected_preset_id,
                    expected_revision,
                } => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated AcceptRuleExitBaseline IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：采纳规则出口基线需要管理员权限".into(),
                        };
                    }
                    match self
                        .accept_rule_exit_baseline(rule_id, expected_preset_id, expected_revision)
                        .await
                    {
                        Ok(data) => IpcResponse::RuleExitGuardStatus {
                            data: Box::new(data),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::PauseRuleExitGuard {
                    rule_id,
                    duration_minutes,
                    expected_preset_id,
                    expected_revision,
                } => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated PauseRuleExitGuard IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：暂停或恢复 Exit Guard 需要管理员权限".into(),
                        };
                    }
                    match self
                        .pause_rule_exit_guard(
                            rule_id,
                            duration_minutes,
                            expected_preset_id,
                            expected_revision,
                        )
                        .await
                    {
                        Ok(data) => IpcResponse::RuleExitGuardStatus {
                            data: Box::new(data),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::RegisterRunSession {
                    pid,
                    creation_time,
                    policy,
                    detached,
                } => match self
                    .register_run_session(
                        client_pid,
                        client_elevated,
                        pid,
                        creation_time,
                        policy,
                        detached,
                    )
                    .await
                {
                    Ok(reg) => IpcResponse::RunSessionRegistered {
                        session_id: reg.session_id,
                        effective_target: reg.effective_target,
                        shadowed_by_rule: reg.shadowed_by_rule,
                        warning: reg.warning,
                    },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                },
                IpcRequest::UnregisterRunSession { session_id } => {
                    match self
                        .unregister_run_session(client_pid, client_elevated, session_id)
                        .await
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ValidateRunPolicy { policy } => {
                    match self.validate_run_policy(policy).await {
                        Ok((effective_target, mihomo_mode, warning)) => {
                            IpcResponse::RunPolicyValidated {
                                effective_target,
                                mihomo_mode,
                                warning,
                            }
                        }
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::ListPresets => IpcResponse::Presets {
                    data: Box::new(self.list_presets()),
                },
                IpcRequest::SwitchPreset { preset_id } => {
                    let source = PresetSwitchSource::from_caller(client_elevated);
                    match self
                        .switch_preset_for_caller(preset_id, source.caller_elevated(), None)
                        .await
                    {
                        Ok(result) => IpcResponse::PresetSwitched { result },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SavePreset {
                    preset,
                    clone_from_id,
                    expected_preset_id,
                    expected_revision,
                } => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated SavePreset IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：创建或修改配置方案需要管理员权限，请以管理员身份重启 Antlane"
                                .into(),
                        };
                    }
                    match self
                        .save_preset(preset, clone_from_id, expected_preset_id, expected_revision)
                        .await
                    {
                        Ok(result) => IpcResponse::PresetSaved {
                            result: Box::new(result),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::DuplicatePreset {
                    source_preset_id,
                    name,
                } => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated DuplicatePreset IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：复制配置方案需要管理员权限，请以管理员身份重启 Antlane"
                                .into(),
                        };
                    }
                    match self.duplicate_preset(source_preset_id, name).await {
                        Ok(result) => IpcResponse::PresetSaved {
                            result: Box::new(result),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::DeletePreset { preset_id } => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated DeletePreset IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：删除配置方案需要管理员权限，请以管理员身份重启 Antlane"
                                .into(),
                        };
                    }
                    match self.delete_preset(preset_id).await {
                        Ok(revision) => IpcResponse::PresetDeleted {
                            preset_id,
                            revision,
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::SetDefaultAppPolicy {
                    policy,
                    expected_preset_id,
                    expected_revision,
                } => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated SetDefaultAppPolicy IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：修改默认应用策略需要管理员权限，请以管理员身份重启 Antlane"
                                .into(),
                        };
                    }
                    match self
                        .set_default_app_policy(policy, expected_preset_id, expected_revision)
                        .await
                    {
                        Ok(result) => IpcResponse::PresetSaved {
                            result: Box::new(result),
                        },
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::GetAutomationStatus => {
                    let (config, load_err) = match self.load_automation_config() {
                        Ok(mut cfg) => {
                            let _ = cfg.migrate_legacy_wifi_rules();
                            (cfg, None)
                        }
                        Err(err) => {
                            let msg = format!(
                                "读取自动化配置失败，已启用安全保护（LAN 防护已收紧）：{err}"
                            );
                            warn!("{}", msg);
                            (
                                antlane_common::AutomationConfig {
                                    enabled: false,
                                    lan_guard: antlane_common::LanGuardConfig {
                                        enabled: true,
                                        mode: antlane_common::LanGuardMode::PublicNetworkOnly,
                                    },
                                    ..Default::default()
                                },
                                Some(msg),
                            )
                        }
                    };
                    let mut sm = AutomationStateMachine::new();
                    let ctx = tokio::task::spawn_blocking(probe_network_context)
                        .await
                        .ok();
                    if let Some(ref c) = ctx {
                        let active_id = self.list_presets().active_preset_id;
                        let _ = sm.evaluate_context(&config, active_id, c);
                    }
                    let (active, reason, apply_error) = self.get_lan_guard_runtime_state();
                    sm.set_config_load_error(load_err);
                    sm.apply_lan_guard_runtime_state(&config, active, reason, apply_error);
                    let mut snapshot = sm.status_snapshot(&config);
                    let summary = self.get_automation_runtime_summary();
                    if summary.last_error.is_some() && snapshot.runtime.last_error.is_none() {
                        snapshot.runtime.last_error = summary.last_error;
                    }
                    IpcResponse::AutomationStatus {
                        data: Box::new(snapshot),
                    }
                }
                IpcRequest::SaveAutomationConfig { config } => {
                    if !client_elevated {
                        warn!(
                            "Blocked non-elevated SaveAutomationConfig IPC request from PID {}",
                            client_pid
                        );
                        return IpcResponse::Error {
                            message: "拒绝访问：修改自动化配置需要管理员权限，请以管理员身份重启 Antlane"
                                .into(),
                        };
                    }
                    let normalized = match normalize_and_validate_automation_config(config) {
                        Ok(c) => c,
                        Err(e) => {
                            return IpcResponse::Error {
                                message: e.to_string(),
                            };
                        }
                    };
                    match self.save_automation_config(normalized).await {
                        Ok(saved) => {
                            let mut sm = AutomationStateMachine::new();
                            if let Ok(snapshot) =
                                tokio::task::spawn_blocking(probe_network_context).await
                            {
                                let lan_decision = evaluate_lan_guard(&saved, &snapshot);
                                let apply_res = self
                                    .set_lan_inbound_suppressed(
                                        lan_decision.suppressed,
                                        lan_decision.reason,
                                    )
                                    .await;
                                let (active, reason, engine_apply_error) =
                                    self.get_lan_guard_runtime_state();
                                let apply_err_msg = match (apply_res, engine_apply_error) {
                                    (Err(e), Some(err)) => {
                                        warn!("LAN Guard apply failed: {}", e);
                                        Some(err)
                                    }
                                    (Err(e), None) => {
                                        warn!("LAN Guard apply failed: {}", e);
                                        Some(e.to_string())
                                    }
                                    (Ok(()), err) => err,
                                };
                                sm.apply_lan_guard_runtime_state(
                                    &saved,
                                    active,
                                    reason,
                                    apply_err_msg,
                                );
                                let active_id = self.list_presets().active_preset_id;
                                let decision = sm.evaluate_context(&saved, active_id, &snapshot);
                                match decision {
                                    antlane_core::automation::AutomationDecision::SwitchPreset {
                                        preset_id,
                                        ..
                                    }
                                    | antlane_core::automation::AutomationDecision::FallbackToDefault {
                                        preset_id,
                                    }
                                    | antlane_core::automation::AutomationDecision::RestorePreviousPreset {
                                        preset_id,
                                    } => {
                                        let exists = self
                                            .list_presets()
                                            .presets
                                            .iter()
                                            .any(|p| p.id == preset_id);
                                        let (target_id, effective_decision) = if exists {
                                            (preset_id, decision)
                                        } else {
                                            (
                                                antlane_common::DEFAULT_PRESET_ID,
                                                antlane_core::automation::AutomationDecision::FallbackToDefault {
                                                    preset_id: antlane_common::DEFAULT_PRESET_ID,
                                                },
                                            )
                                        };
                                        match self.switch_preset_from_automation(target_id).await {
                                            Ok(res) => {
                                                let now_ms = std::time::SystemTime::now()
                                                    .duration_since(std::time::UNIX_EPOCH)
                                                    .unwrap_or_default()
                                                    .as_millis()
                                                    as u64;
                                                sm.record_switch_success(&effective_decision, &saved, now_ms);
                                                if let Some(err) = res.apply_error {
                                                    sm.record_switch_failure(&effective_decision, err);
                                                }
                                            }
                                            Err(e) => {
                                                sm.record_switch_failure(&effective_decision, e.to_string());
                                            }
                                        }
                                    }
                                    antlane_core::automation::AutomationDecision::Noop => {}
                                }
                            }
                            self.update_automation_runtime_summary(sm.runtime_summary(&saved));
                            IpcResponse::AutomationStatus {
                                data: Box::new(sm.status_snapshot(&saved)),
                            }
                        }
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    }
                }
                IpcRequest::RefreshWifiStatus => {
                    let (config, load_err) = match self.load_automation_config() {
                        Ok(mut cfg) => {
                            let _ = cfg.migrate_legacy_wifi_rules();
                            (cfg, None)
                        }
                        Err(err) => {
                            let msg = format!(
                                "读取自动化配置失败，已启用安全保护（LAN 防护已收紧）：{err}"
                            );
                            warn!("{}", msg);
                            (
                                antlane_common::AutomationConfig {
                                    enabled: false,
                                    lan_guard: antlane_common::LanGuardConfig {
                                        enabled: true,
                                        mode: antlane_common::LanGuardMode::PublicNetworkOnly,
                                    },
                                    ..Default::default()
                                },
                                Some(msg),
                            )
                        }
                    };
                    let mut sm = AutomationStateMachine::new();
                    if let Ok(snapshot) = tokio::task::spawn_blocking(probe_network_context).await {
                        let lan_decision = if load_err.is_some() {
                            antlane_core::automation::LanGuardDecision {
                                suppressed: true,
                                reason: Some(antlane_common::LanGuardReason::CategoryUnavailable),
                            }
                        } else {
                            evaluate_lan_guard(&config, &snapshot)
                        };
                        let apply_res = self
                            .set_lan_inbound_suppressed(
                                lan_decision.suppressed,
                                lan_decision.reason,
                            )
                            .await;
                        let (active, reason, engine_apply_error) =
                            self.get_lan_guard_runtime_state();
                        let apply_err_msg = match (apply_res, engine_apply_error) {
                            (Err(e), Some(err)) => {
                                warn!("LAN Guard apply failed: {}", e);
                                Some(err)
                            }
                            (Err(e), None) => {
                                warn!("LAN Guard apply failed: {}", e);
                                Some(e.to_string())
                            }
                            (Ok(()), err) => err,
                        };
                        sm.set_config_load_error(load_err);
                        sm.apply_lan_guard_runtime_state(
                            &config,
                            active,
                            reason,
                            apply_err_msg,
                        );
                        let active_id = self.list_presets().active_preset_id;
                        let decision = sm.refresh_evaluate_context(&config, active_id, &snapshot);
                        match decision {
                            antlane_core::automation::AutomationDecision::SwitchPreset {
                                preset_id,
                                ..
                            }
                            | antlane_core::automation::AutomationDecision::FallbackToDefault {
                                preset_id,
                            }
                            | antlane_core::automation::AutomationDecision::RestorePreviousPreset {
                                preset_id,
                            } => {
                                let exists = self
                                    .list_presets()
                                    .presets
                                    .iter()
                                    .any(|p| p.id == preset_id);
                                let (target_id, effective_decision) = if exists {
                                    (preset_id, decision)
                                } else {
                                    (
                                        antlane_common::DEFAULT_PRESET_ID,
                                        antlane_core::automation::AutomationDecision::FallbackToDefault {
                                            preset_id: antlane_common::DEFAULT_PRESET_ID,
                                        },
                                    )
                                };
                                match self.switch_preset_from_automation(target_id).await {
                                    Ok(res) => {
                                        let now_ms = std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH)
                                            .unwrap_or_default()
                                            .as_millis()
                                            as u64;
                                        sm.record_switch_success(&effective_decision, &config, now_ms);
                                        if let Some(err) = res.apply_error {
                                            sm.record_switch_failure(&effective_decision, err);
                                        }
                                    }
                                    Err(e) => {
                                        sm.record_switch_failure(&effective_decision, e.to_string());
                                    }
                                }
                            }
                            antlane_core::automation::AutomationDecision::Noop => {}
                        }
                    } else {
                        sm.set_config_load_error(load_err);
                    }
                    self.update_automation_runtime_summary(sm.runtime_summary(&config));
                    IpcResponse::AutomationStatus {
                        data: Box::new(sm.status_snapshot(&config)),
                    }
                }
            }
        })
    }
}

pub fn create_pipe_server(
    pipe_name: &str,
    sddl: Option<&str>,
    first_instance: bool,
) -> Result<NamedPipeServer> {
    create_pipe_server_with_buffers(pipe_name, sddl, first_instance, CONTROL_PIPE_BUFFER_BYTES)
}

pub fn create_status_pipe_server(
    pipe_name: &str,
    sddl: Option<&str>,
    first_instance: bool,
) -> Result<NamedPipeServer> {
    create_pipe_server_with_buffers(pipe_name, sddl, first_instance, STATUS_PIPE_BUFFER_BYTES)
}

pub fn create_user_pipe_server(
    pipe_name: &str,
    sddl: Option<&str>,
    first_instance: bool,
) -> Result<NamedPipeServer> {
    create_pipe_server_with_buffers(pipe_name, sddl, first_instance, USER_PIPE_BUFFER_BYTES)
}

struct OwnedSecurityDescriptor {
    ptr: Option<PSECURITY_DESCRIPTOR>,
}

// SAFETY: A security descriptor allocated by
// `ConvertStringSecurityDescriptorToSecurityDescriptorW` is immutable after creation
// and is only read by `CreateNamedPipeW` while `OwnedSecurityDescriptor` is alive.
unsafe impl Send for OwnedSecurityDescriptor {}
unsafe impl Sync for OwnedSecurityDescriptor {}

impl OwnedSecurityDescriptor {
    fn from_sddl(sddl: Option<&str>) -> Result<Self> {
        let Some(sddl_str) = sddl else {
            return Ok(Self { ptr: None });
        };
        let wide_sddl: Vec<u16> = sddl_str.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1, // SDDL_REVISION_1
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(anyhow!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                err
            ));
        }
        Ok(Self { ptr: Some(sd) })
    }

    fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.ptr.unwrap_or(std::ptr::null_mut())
    }
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if let Some(sd) = self.ptr.take() {
            if !sd.is_null() {
                unsafe {
                    LocalFree(sd as *mut c_void);
                }
            }
        }
    }
}

fn create_pipe_server_with_sd(
    pipe_name: &str,
    sd: &OwnedSecurityDescriptor,
    first_instance: bool,
    buf_size: u32,
) -> Result<NamedPipeServer> {
    let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    let sa_ptr = if sd.ptr.is_some() {
        &mut sa as *mut SECURITY_ATTRIBUTES
    } else {
        std::ptr::null_mut()
    };

    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }

    let handle: HANDLE = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            buf_size,
            buf_size,
            0,
            sa_ptr,
        )
    };

    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let err = unsafe { GetLastError() };
        return Err(anyhow!("CreateNamedPipeW({}) failed: {}", pipe_name, err));
    }

    let server = unsafe { NamedPipeServer::from_raw_handle(handle as RawHandle)? };
    Ok(server)
}

pub fn create_pipe_server_with_buffers(
    pipe_name: &str,
    sddl: Option<&str>,
    first_instance: bool,
    buf_size: u32,
) -> Result<NamedPipeServer> {
    let sd = OwnedSecurityDescriptor::from_sddl(sddl)?;
    create_pipe_server_with_sd(pipe_name, &sd, first_instance, buf_size)
}

pub async fn serve_ipc_server<H: RequestHandler>(
    handler: Arc<H>,
    server: NamedPipeServer,
    pipe_name: String,
    sddl: Option<&'static str>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    info!(
        "Named Pipe IPC listening on {} (pool={})",
        pipe_name, CONTROL_PIPE_ACCEPT_POOL
    );
    let sd = Arc::new(OwnedSecurityDescriptor::from_sddl(sddl)?);
    let mut listeners = Vec::with_capacity(CONTROL_PIPE_ACCEPT_POOL);
    listeners.push(server);
    for _ in 1..CONTROL_PIPE_ACCEPT_POOL {
        listeners.push(create_pipe_server_with_sd(
            &pipe_name,
            &sd,
            false,
            CONTROL_PIPE_BUFFER_BYTES,
        )?);
    }

    let mut acceptors = tokio::task::JoinSet::new();
    for mut listener in listeners {
        let h = Arc::clone(&handler);
        let pipe = pipe_name.clone();
        let sd_ref = Arc::clone(&sd);
        let mut rx = shutdown_rx.clone();
        acceptors.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                    res = listener.connect() => {
                        match res {
                            Ok(()) => {
                                let connected = listener;
                                listener = match create_pipe_server_with_sd(
                                    &pipe,
                                    &sd_ref,
                                    false,
                                    CONTROL_PIPE_BUFFER_BYTES,
                                ) {
                                    Ok(s) => s,
                                    Err(e) => {
                                        error!("Failed creating next pipe instance: {}", e);
                                        return Err(e);
                                    }
                                };
                                let client_handler = Arc::clone(&h);
                                tokio::spawn(async move {
                                    if let Err(e) = handle_pipe_client(connected, client_handler).await {
                                        debug!("IPC client disconnected: {}", e);
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("Named pipe connect error: {}", e);
                            }
                        }
                    }
                }
            }
            Ok(())
        });
    }

    while let Some(joined) = acceptors.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                acceptors.abort_all();
                return Err(e);
            }
            Err(e) => {
                acceptors.abort_all();
                return Err(anyhow!("IPC acceptor task failed: {e}"));
            }
        }
    }
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
pub async fn run_ipc_server<H: RequestHandler>(
    handler: Arc<H>,
    pipe_name: String,
    sddl: Option<&'static str>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let server = create_pipe_server(&pipe_name, sddl, true)?;
    serve_ipc_server(handler, server, pipe_name, sddl, shutdown_rx).await
}

#[allow(clippy::too_many_arguments)]
async fn serve_concurrent_pipe_server<F, Fut>(
    label: &str,
    server: NamedPipeServer,
    pipe_name: String,
    sddl: Option<&'static str>,
    buf_size: u32,
    pool_size: usize,
    max_clients: usize,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    on_client: F,
) -> Result<()>
where
    F: Fn(NamedPipeServer) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let effective_pool = pool_size.max(1);
    info!(
        "{} Named Pipe IPC listening on {} (pool={})",
        label, pipe_name, effective_pool
    );
    let sd = Arc::new(OwnedSecurityDescriptor::from_sddl(sddl)?);
    let mut listeners = Vec::with_capacity(effective_pool);
    listeners.push(server);
    for _ in 1..effective_pool {
        listeners.push(create_pipe_server_with_sd(
            &pipe_name,
            &sd,
            false,
            buf_size,
        )?);
    }
    let concurrency_limit = Arc::new(tokio::sync::Semaphore::new(max_clients));
    let on_client = Arc::new(on_client);

    let mut acceptors = tokio::task::JoinSet::new();
    for mut listener in listeners {
        let pipe = pipe_name.clone();
        let sd_ref = Arc::clone(&sd);
        let limit = Arc::clone(&concurrency_limit);
        let cb = Arc::clone(&on_client);
        let label_owned = label.to_string();
        let mut rx = shutdown_rx.clone();
        acceptors.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                    res = listener.connect() => {
                        match res {
                            Ok(()) => {
                                let connected = listener;
                                listener = match create_pipe_server_with_sd(
                                    &pipe,
                                    &sd_ref,
                                    false,
                                    buf_size,
                                ) {
                                    Ok(s) => s,
                                    Err(e) => {
                                        error!("Failed creating next {} pipe instance: {}", label_owned, e);
                                        return Err(e);
                                    }
                                };
                                let Ok(permit) = limit.clone().try_acquire_owned() else {
                                    warn!("{} IPC concurrency limit reached ({}); dropping client", label_owned, max_clients);
                                    drop(connected);
                                    continue;
                                };
                                let fut = cb(connected);
                                let task_label = label_owned.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = fut.await {
                                        debug!("{} IPC client disconnected: {}", task_label, e);
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("{} named pipe connect error: {}", label_owned, e);
                            }
                        }
                    }
                }
            }
            Ok(())
        });
    }

    while let Some(joined) = acceptors.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                acceptors.abort_all();
                return Err(e);
            }
            Err(e) => {
                acceptors.abort_all();
                return Err(anyhow!("{label} IPC acceptor task failed: {e}"));
            }
        }
    }
    Ok(())
}

pub async fn serve_status_ipc_server<H: StatusRequestHandler>(
    handler: Arc<H>,
    server: NamedPipeServer,
    pipe_name: String,
    sddl: Option<&'static str>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    serve_concurrent_pipe_server(
        "Read-only Status",
        server,
        pipe_name,
        sddl,
        STATUS_PIPE_BUFFER_BYTES,
        STATUS_PIPE_ACCEPT_POOL,
        MAX_CONCURRENT_STATUS_CLIENTS,
        shutdown_rx,
        move |stream| {
            let h = Arc::clone(&handler);
            handle_status_pipe_client(stream, h)
        },
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
pub async fn run_status_ipc_server<H: StatusRequestHandler>(
    handler: Arc<H>,
    pipe_name: String,
    sddl: Option<&'static str>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let server = create_status_pipe_server(&pipe_name, sddl, true)?;
    serve_status_ipc_server(handler, server, pipe_name, sddl, shutdown_rx).await
}

pub async fn serve_user_ipc_server<H: RequestHandler>(
    handler: Arc<H>,
    server: NamedPipeServer,
    pipe_name: String,
    sddl: Option<&'static str>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    serve_concurrent_pipe_server(
        "Standard-user",
        server,
        pipe_name,
        sddl,
        USER_PIPE_BUFFER_BYTES,
        USER_PIPE_ACCEPT_POOL,
        MAX_CONCURRENT_USER_CLIENTS,
        shutdown_rx,
        move |stream| {
            let h = Arc::clone(&handler);
            handle_user_pipe_client(stream, h)
        },
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
pub async fn run_user_ipc_server<H: RequestHandler>(
    handler: Arc<H>,
    pipe_name: String,
    sddl: Option<&'static str>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let server = create_user_pipe_server(&pipe_name, sddl, true)?;
    serve_user_ipc_server(handler, server, pipe_name, sddl, shutdown_rx).await
}

pub(crate) async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>> {
    let mut buf = Vec::with_capacity(512);
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(anyhow!("IPC request exceeded {} byte limit", max_bytes));
    }
    Ok(Some(String::from_utf8(buf)?))
}

struct PipeImpersonationGuard;

impl Drop for PipeImpersonationGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = RevertToSelf();
        }
    }
}

fn check_well_known_sid_membership(token: HANDLE, sid_type: i32) -> bool {
    let mut sid_buf = [0u8; 68];
    let mut sid_len = sid_buf.len() as u32;
    let ok_sid = unsafe {
        CreateWellKnownSid(
            sid_type,
            std::ptr::null_mut(),
            sid_buf.as_mut_ptr() as *mut c_void,
            &mut sid_len,
        )
    };
    if ok_sid == 0 {
        return false;
    }
    let mut is_member: i32 = 0;
    let ok_chk = unsafe {
        CheckTokenMembership(token, sid_buf.as_ptr() as *mut c_void, &mut is_member)
    };
    ok_chk != 0 && is_member != 0
}

/// Synchronously inspects the connected Named Pipe client's impersonated token
/// (without crossing any `.await` boundary) to determine if the caller is SYSTEM or an elevated Administrator.
fn is_pipe_client_elevated(pipe_handle: HANDLE) -> bool {
    unsafe {
        if ImpersonateNamedPipeClient(pipe_handle) == 0 {
            return false;
        }
        let _revert_guard = PipeImpersonationGuard;

        let mut token: HANDLE = std::ptr::null_mut();
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) == 0
            || token.is_null()
            || token == INVALID_HANDLE_VALUE
        {
            return false;
        }

        let is_system = check_well_known_sid_membership(token, WinLocalSystemSid);
        let is_admin = check_well_known_sid_membership(token, WinBuiltinAdministratorsSid);

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok_elev = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);

        is_system || (is_admin && ok_elev != 0 && elevation.TokenIsElevated != 0)
    }
}

async fn handle_pipe_client<H: RequestHandler>(
    stream: NamedPipeServer,
    handler: Arc<H>,
) -> Result<()> {
    let mut client_pid: u32 = 0;
    let raw_handle_val = stream.as_raw_handle() as isize;
    let ok = unsafe { GetNamedPipeClientProcessId(raw_handle_val as HANDLE, &mut client_pid) };
    if ok == 0 || client_pid == 0 {
        return Err(anyhow!("Failed resolving Named Pipe client PID"));
    }
    let (reader, mut writer) = tokio::io::split(stream);
    let mut buf_reader = BufReader::new(reader);

    while let Some(line) = read_bounded_line(&mut buf_reader, MAX_IPC_LINE_BYTES).await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Check elevation AFTER reading at least one message so Named Pipe impersonation
        // uses the security context of the latest message rather than failing before read.
        let client_elevated = is_pipe_client_elevated(raw_handle_val as HANDLE);
        let resp = match serde_json::from_str::<IpcRequest>(trimmed) {
            Ok(req) => handler.handle(req, client_pid, client_elevated).await,
            Err(e) => IpcResponse::Error {
                message: format!("Invalid IPC request: {e}"),
            },
        };
        let mut out = serde_json::to_string(&resp)?;
        out.push('\n');
        writer.write_all(out.as_bytes()).await?;
        writer.flush().await?;
    }
    Ok(())
}

async fn handle_status_pipe_client<H: StatusRequestHandler>(
    stream: NamedPipeServer,
    handler: Arc<H>,
) -> Result<()> {
    let mut client_pid: u32 = 0;
    let raw_handle_val = stream.as_raw_handle() as isize;
    let ok = unsafe { GetNamedPipeClientProcessId(raw_handle_val as HANDLE, &mut client_pid) };
    if ok == 0 || client_pid == 0 {
        return Err(anyhow!("Failed resolving Status Named Pipe client PID"));
    }
    let (reader, mut writer) = tokio::io::split(stream);
    let mut buf_reader = BufReader::new(reader);

    for _ in 0..MAX_STATUS_REQUESTS_PER_CONN {
        let Some(line) = tokio::time::timeout(
            STATUS_PIPE_IO_TIMEOUT,
            read_bounded_line(&mut buf_reader, MAX_STATUS_IPC_LINE_BYTES),
        )
        .await
        .map_err(|_| anyhow!("Status IPC client read timed out"))??
        else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<StatusIpcRequest>(trimmed) {
            Ok(req) => handler.handle(req, client_pid).await,
            Err(e) => StatusIpcResponse::Error {
                message: format!("Invalid status IPC request: {e}"),
            },
        };
        let mut out = serde_json::to_string(&resp)?;
        out.push('\n');
        tokio::time::timeout(STATUS_PIPE_IO_TIMEOUT, async {
            writer.write_all(out.as_bytes()).await?;
            writer.flush().await
        })
        .await
        .map_err(|_| anyhow!("Status IPC client write timed out"))??;
    }
    Ok(())
}

async fn handle_user_pipe_client<H: RequestHandler>(
    stream: NamedPipeServer,
    handler: Arc<H>,
) -> Result<()> {
    let mut client_pid: u32 = 0;
    let raw_handle_val = stream.as_raw_handle() as isize;
    let ok = unsafe { GetNamedPipeClientProcessId(raw_handle_val as HANDLE, &mut client_pid) };
    if ok == 0 || client_pid == 0 {
        return Err(anyhow!("Failed resolving Standard-user Named Pipe client PID"));
    }
    let (reader, mut writer) = tokio::io::split(stream);
    let mut buf_reader = BufReader::new(reader);

    for _ in 0..MAX_USER_REQUESTS_PER_CONN {
        let Some(line) = tokio::time::timeout(
            USER_PIPE_IO_TIMEOUT,
            read_bounded_line(&mut buf_reader, MAX_USER_IPC_LINE_BYTES),
        )
        .await
        .map_err(|_| anyhow!("User IPC client read timed out"))??
        else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<IpcRequest>(trimmed) {
            Ok(req) => handler.handle(req, client_pid, false).await,
            Err(e) => IpcResponse::Error {
                message: format!("Invalid user IPC request: {e}"),
            },
        };
        let mut out = serde_json::to_string(&resp)?;
        out.push('\n');
        tokio::time::timeout(USER_PIPE_IO_TIMEOUT, async {
            writer.write_all(out.as_bytes()).await?;
            writer.flush().await
        })
        .await
        .map_err(|_| anyhow!("User IPC client write timed out"))??;
    }
    Ok(())
}

pub async fn send_single_ipc_request(pipe_name: &str, req: &IpcRequest) -> Result<IpcResponse> {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    let seed = PIPE_RETRY_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let started = std::time::Instant::now();
    let mut attempts = 0usize;
    let client = loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(c) => break c,
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY)
                    && attempts < PIPE_BUSY_MAX_ATTEMPTS
                    && started.elapsed() < PIPE_BUSY_MAX_WAIT =>
            {
                let remaining = PIPE_BUSY_MAX_WAIT.saturating_sub(started.elapsed());
                let delay = pipe_busy_backoff_delay(attempts, seed).min(remaining);
                attempts += 1;
                tokio::time::sleep(delay).await;
            }
            Err(e) => return Err(e.into()),
        }
    };
    let (reader, mut writer) = tokio::io::split(client);
    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');
    writer.write_all(payload.as_bytes()).await?;
    writer.flush().await?;

    let mut buf_reader = BufReader::new(reader);
    let line = read_bounded_line(&mut buf_reader, MAX_IPC_LINE_BYTES)
        .await?
        .ok_or_else(|| anyhow!("Empty IPC response"))?;
    let resp: IpcResponse = serde_json::from_str(&line)?;
    Ok(resp)
}

#[allow(dead_code)]
pub fn default_pipe_name() -> &'static str {
    CONTROL_PIPE_NAME
}

#[allow(dead_code)]
pub fn default_status_pipe_name() -> &'static str {
    STATUS_PIPE_NAME
}

#[allow(dead_code)]
pub fn default_user_pipe_name() -> &'static str {
    USER_PIPE_NAME
}

#[cfg(test)]
fn open_pipe_client_narrow(pipe_name: &str) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::NamedPipeClient;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    };

    let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let desired_access =
        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
    let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
    let handle = unsafe {
        CreateFileW(
            wide_name.as_ptr(),
            desired_access,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    unsafe { NamedPipeClient::from_raw_handle(handle as RawHandle) }
}

#[cfg(test)]
async fn send_raw_pipe_line(pipe_name: &str, raw_json: &str) -> Result<String> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let seed = PIPE_RETRY_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let started = std::time::Instant::now();
    let mut attempts = 0usize;
    let client = loop {
        match open_pipe_client_narrow(pipe_name) {
            Ok(c) => break c,
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY)
                    && attempts < PIPE_BUSY_MAX_ATTEMPTS
                    && started.elapsed() < PIPE_BUSY_MAX_WAIT =>
            {
                let remaining = PIPE_BUSY_MAX_WAIT.saturating_sub(started.elapsed());
                let delay = pipe_busy_backoff_delay(attempts, seed).min(remaining);
                attempts += 1;
                tokio::time::sleep(delay).await;
            }
            Err(e) => return Err(e.into()),
        }
    };
    let (reader, mut writer) = tokio::io::split(client);
    let mut payload = raw_json.to_string();
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    writer.write_all(payload.as_bytes()).await?;
    writer.flush().await?;

    let mut buf_reader = BufReader::new(reader);
    let line = read_bounded_line(&mut buf_reader, MAX_STATUS_IPC_LINE_BYTES)
        .await?
        .ok_or_else(|| anyhow!("Empty IPC response"))?;
    Ok(line)
}

#[cfg(test)]
async fn send_single_status_ipc_request(
    pipe_name: &str,
    req: &StatusIpcRequest,
) -> Result<StatusIpcResponse> {
    let payload = serde_json::to_string(req)?;
    let line = send_raw_pipe_line(pipe_name, &payload).await?;
    let resp: StatusIpcResponse = serde_json::from_str(&line)?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockHandler {
        blocked_pid: u32,
    }
    impl RequestHandler for MockHandler {
        fn handle<'a>(
            &'a self,
            req: IpcRequest,
            client_pid: u32,
            _client_elevated: bool,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>>
        {
            Box::pin(async move {
                if client_pid == self.blocked_pid {
                    return IpcResponse::Error {
                        message: "blocked controlled pid".into(),
                    };
                }
                match req {
                    IpcRequest::Ping => IpcResponse::Pong,
                    _ => IpcResponse::Ok,
                }
            })
        }
    }

    #[tokio::test]
    async fn named_pipe_roundtrip_and_controlled_pid_rejection() {
        // 1. Uncontrolled client succeeds
        let pipe_ok = format!(r"\\.\pipe\AntlaneTestOk_{}", std::process::id());
        let (tx1, rx1) = tokio::sync::watch::channel(false);
        let p_ok = pipe_ok.clone();
        let h_ok = Arc::new(MockHandler {
            blocked_pid: u32::MAX,
        });
        let srv1 = tokio::spawn(async move {
            let _ = run_ipc_server(h_ok, p_ok, None, rx1).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let resp = send_single_ipc_request(&pipe_ok, &IpcRequest::Ping)
            .await
            .unwrap();
        assert!(matches!(resp, IpcResponse::Pong));

        // Large YAML payload (> 64 KiB, within 8 MiB limit) succeeds for uncontrolled client
        let large_yaml = "proxies:\n".to_string() + &"  - name: n\n".repeat(8000);
        assert!(large_yaml.len() > 65536);
        let resp_large = send_single_ipc_request(
            &pipe_ok,
            &IpcRequest::ImportMihomoLocalYaml {
                name: "large.yaml".into(),
                yaml_content: large_yaml,
                expected_preset_id: None,
                expected_revision: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(resp_large, IpcResponse::Ok));

        let _ = tx1.send(true);
        let _ = srv1.await;

        // 2. Controlled client is rejected across all IPC commands (read, log, probe, and mutating)
        let pipe_blk = format!(r"\\.\pipe\AntlaneTestBlk_{}", std::process::id());
        let (tx2, rx2) = tokio::sync::watch::channel(false);
        let p_blk = pipe_blk.clone();
        let h_blk = Arc::new(MockHandler {
            blocked_pid: std::process::id(),
        });
        let srv2 = tokio::spawn(async move {
            let _ = run_ipc_server(h_blk, p_blk, None, rx2).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        for req in [
            IpcRequest::Ping,
            IpcRequest::GetStatus {
                include_dashboard_sockets: false,
            },
            IpcRequest::ClearEvents,
            IpcRequest::EmergencyUnlock,
        ] {
            let blocked = send_single_ipc_request(&pipe_blk, &req).await.unwrap();
            assert!(matches!(blocked, IpcResponse::Error { .. }));
        }

        let _ = tx2.send(true);
        let _ = srv2.await;
    }

    #[test]
    fn elevation_probe_fails_safely_on_null_pipe_handle() {
        assert!(!is_pipe_client_elevated(std::ptr::null_mut()));
    }

    #[test]
    fn control_and_status_sddl_strings_parse_and_enforce_expected_principals() {
        for sddl in [CONTROL_PIPE_SDDL, STATUS_PIPE_SDDL, USER_PIPE_SDDL] {
            let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            assert_ne!(ok, 0, "Failed parsing SDDL: {sddl}");
            assert!(!sd.is_null());
            unsafe {
                LocalFree(sd as *mut c_void);
            }
        }

        assert!(CONTROL_PIPE_SDDL.contains("(A;;GA;;;SY)"));
        assert!(CONTROL_PIPE_SDDL.contains("(A;;GA;;;BA)"));
        assert!(CONTROL_PIPE_SDDL.contains("(D;;GA;;;NU)"));
        assert!(!CONTROL_PIPE_SDDL.contains(";;;AU)"));
        assert!(!CONTROL_PIPE_SDDL.contains(";;;WD)"));
        assert!(!CONTROL_PIPE_SDDL.contains(";;;BU)"));

        assert!(STATUS_PIPE_SDDL.contains("(A;;0x0012019b;;;AU)"));
        assert!(!STATUS_PIPE_SDDL.contains("GRGW"));
        assert!(STATUS_PIPE_SDDL.contains("(D;;GA;;;NU)"));

        assert!(USER_PIPE_SDDL.contains("(A;;0x0012019b;;;AU)"));
        assert!(!USER_PIPE_SDDL.contains("GRGW"));
        assert!(USER_PIPE_SDDL.contains("(D;;GA;;;NU)"));
    }

    struct ElevationGateHandler {
        require_elevation: bool,
        simulated_elevated: bool,
    }

    impl RequestHandler for ElevationGateHandler {
        fn handle<'a>(
            &'a self,
            req: IpcRequest,
            _client_pid: u32,
            client_elevated: bool,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>>
        {
            let effective_elevated = client_elevated && self.simulated_elevated;
            Box::pin(async move {
                if self.require_elevation && !effective_elevated {
                    return IpcResponse::Error {
                        message: "拒绝访问：Antlane 控制通道仅允许管理员权限访问".into(),
                    };
                }
                match req {
                    IpcRequest::Ping => IpcResponse::Pong,
                    _ => IpcResponse::Ok,
                }
            })
        }
    }

    struct MockStatusHandler {
        blocked_pid: u32,
    }

    impl StatusRequestHandler for MockStatusHandler {
        fn handle<'a>(
            &'a self,
            req: StatusIpcRequest,
            client_pid: u32,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = StatusIpcResponse> + Send + 'a>>
        {
            Box::pin(async move {
                if client_pid == self.blocked_pid {
                    return StatusIpcResponse::Error {
                        message: "blocked controlled pid".into(),
                    };
                }
                match req {
                    StatusIpcRequest::Ping => StatusIpcResponse::Pong,
                    StatusIpcRequest::GetMinimalStatus => StatusIpcResponse::MinimalStatus {
                        data: antlane_common::MinimalEngineStatus {
                            service_running: true,
                            engine_enabled: true,
                            windivert_loaded: true,
                            wfp_active: true,
                            persistent_kill_switch_rules: 2,
                            mihomo_enabled: true,
                            mihomo_running: true,
                            mihomo_mode: antlane_common::MihomoMode::Rule,
                            mixed_port_enabled: false,
                            mixed_port: Some(7897),
                            started_at_ms: 12345,
                            custom_listeners: Vec::new(),
                            ..Default::default()
                        },
                    },
                }
            })
        }
    }

    #[tokio::test]
    async fn control_pipe_elevation_gate_rejects_non_elevated_clients() {
        let pipe = format!(
            r"\\.\pipe\AntlaneTestElevGate_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let (tx, rx) = tokio::sync::watch::channel(false);
        let p = pipe.clone();
        let h = Arc::new(ElevationGateHandler {
            require_elevation: true,
            simulated_elevated: false,
        });
        let srv = tokio::spawn(async move {
            let _ = run_ipc_server(h, p, None, rx).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        for req in [
            IpcRequest::Ping,
            IpcRequest::Shutdown,
            IpcRequest::EmergencyUnlock,
            IpcRequest::SyncWfp,
            IpcRequest::ReloadWinDivert,
            IpcRequest::GetRecentEvents {
                since_id: 0,
                limit: 10,
            },
            IpcRequest::SetEngineEnabled { enabled: false },
            IpcRequest::DeleteRule {
                rule_id: uuid::Uuid::new_v4(),
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::DeleteRuleV2 {
                rule_id: uuid::Uuid::new_v4(),
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SaveRuleV2 {
                rule: antlane_common::AppRule {
                    id: uuid::Uuid::new_v4(),
                    name: "unpriv".into(),
                    enabled: true,
                    match_mode: antlane_common::MatchMode::ProcessName,
                    pattern: "unpriv.exe".into(),
                    include_children: false,
                    kill_switch: true,
                    action: antlane_common::RuleAction::Block,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                    split_lanes: Vec::new(),
                    exit_guard: None,
                    process_filter: None,
                    target_scope: None,
                },
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SaveRulesBatch {
                rules: vec![antlane_common::AppRule {
                    id: uuid::Uuid::new_v4(),
                    name: "unpriv-batch".into(),
                    enabled: true,
                    match_mode: antlane_common::MatchMode::ProcessName,
                    pattern: "unpriv-batch.exe".into(),
                    include_children: false,
                    kill_switch: false,
                    action: antlane_common::RuleAction::Direct,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                    split_lanes: Vec::new(),
                    exit_guard: None,
                    process_filter: None,
                    target_scope: None,
                }],
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SaveDirectBypassConfig {
                config: antlane_common::DirectBypassConfig::default(),
            },
        ] {
            let resp = send_single_ipc_request(&pipe, &req).await.unwrap();
            match resp {
                IpcResponse::Error { message } => {
                    assert!(message.contains("管理员权限"), "unexpected error: {message}");
                }
                other => panic!("expected Error for non-elevated client, got {other:?}"),
            }
        }

        let _ = tx.send(true);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn status_pipe_allows_minimal_queries_and_rejects_control_or_controlled_pid() {
        let pipe = format!(
            r"\\.\pipe\AntlaneTestStatus_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let (tx, rx) = tokio::sync::watch::channel(false);
        let p = pipe.clone();
        let h = Arc::new(MockStatusHandler {
            blocked_pid: u32::MAX,
        });
        let srv = tokio::spawn(async move {
            let _ = run_status_ipc_server(h, p, None, rx).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let pong = send_single_status_ipc_request(&pipe, &StatusIpcRequest::Ping)
            .await
            .unwrap();
        assert!(matches!(pong, StatusIpcResponse::Pong));

        let minimal = send_single_status_ipc_request(&pipe, &StatusIpcRequest::GetMinimalStatus)
            .await
            .unwrap();
        match minimal {
            StatusIpcResponse::MinimalStatus { data } => {
                assert!(data.service_running);
                assert!(data.engine_enabled);
                assert_eq!(data.persistent_kill_switch_rules, 2);
            }
            other => panic!("expected MinimalStatus, got {other:?}"),
        }

        for raw_cmd in [
            r#"{"cmd":"emergency_unlock"}"#,
            r#"{"cmd":"shutdown"}"#,
            r#"{"cmd":"get_recent_events","since_id":0,"limit":10}"#,
        ] {
            let line = send_raw_pipe_line(&pipe, raw_cmd).await.unwrap();
            let parsed: StatusIpcResponse = serde_json::from_str(&line).unwrap();
            assert!(
                matches!(parsed, StatusIpcResponse::Error { .. }),
                "expected Error for {raw_cmd}, got {parsed:?}"
            );
        }

        let _ = tx.send(true);
        let _ = srv.await;

        // Controlled PID is rejected on status pipe too
        let pipe_blk = format!(
            r"\\.\pipe\AntlaneTestStatusBlk_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let (tx2, rx2) = tokio::sync::watch::channel(false);
        let p2 = pipe_blk.clone();
        let h2 = Arc::new(MockStatusHandler {
            blocked_pid: std::process::id(),
        });
        let srv2 = tokio::spawn(async move {
            let _ = run_status_ipc_server(h2, p2, None, rx2).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let blk_resp = send_single_status_ipc_request(&pipe_blk, &StatusIpcRequest::GetMinimalStatus)
            .await
            .unwrap();
        assert!(matches!(blk_resp, StatusIpcResponse::Error { .. }));

        let _ = tx2.send(true);
        let _ = srv2.await;
    }

    #[tokio::test]
    async fn status_pipe_creation_with_sddl_and_reject_remote_clients_succeeds() {
        use windows_sys::Win32::Security::{
            AclSizeInformation, EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorDacl,
            WinAuthenticatedUserSid, ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION,
        };
        use windows_sys::Win32::Storage::FileSystem::{FILE_READ_DATA, FILE_WRITE_DATA};

        // 1. Inspect parsed STATUS_PIPE_SDDL to verify AU lacks FILE_CREATE_PIPE_INSTANCE (0x4) and GENERIC_WRITE
        let wide_sddl: Vec<u16> = STATUS_PIPE_SDDL
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok_sd = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok_sd, 0, "STATUS_PIPE_SDDL must parse");

        let mut dacl_present: i32 = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted: i32 = 0;
        let ok_dacl = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        assert!(ok_dacl != 0 && dacl_present != 0 && !dacl.is_null());

        let mut au_sid = [0u8; 68];
        let mut au_len = au_sid.len() as u32;
        assert_ne!(
            unsafe {
                CreateWellKnownSid(
                    WinAuthenticatedUserSid,
                    std::ptr::null_mut(),
                    au_sid.as_mut_ptr() as *mut c_void,
                    &mut au_len,
                )
            },
            0
        );

        let mut size_info = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        assert_ne!(
            unsafe {
                GetAclInformation(
                    dacl,
                    &mut size_info as *mut _ as *mut c_void,
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
            },
            0
        );

        let mut found_au_mask: Option<u32> = None;
        for idx in 0..size_info.AceCount {
            let mut ace_ptr: *mut c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, idx, &mut ace_ptr) } != 0 && !ace_ptr.is_null() {
                let ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
                if ace.Header.AceType == 0 {
                    let sid_ptr = (&ace.SidStart as *const u32) as *mut c_void;
                    if unsafe { EqualSid(sid_ptr, au_sid.as_mut_ptr() as *mut c_void) } != 0 {
                        found_au_mask = Some(ace.Mask);
                    }
                }
            }
        }
        unsafe { LocalFree(sd as *mut c_void) };

        let au_mask = found_au_mask.expect("AU ACE must be present in STATUS_PIPE_SDDL");
        const FILE_CREATE_PIPE_INSTANCE_BIT: u32 = 0x0004;
        const GENERIC_WRITE_BIT: u32 = 0x4000_0000;
        assert_eq!(
            au_mask & FILE_CREATE_PIPE_INSTANCE_BIT,
            0,
            "AU must NOT have FILE_CREATE_PIPE_INSTANCE (mask=0x{au_mask:08x})"
        );
        assert_eq!(
            au_mask & GENERIC_WRITE_BIT,
            0,
            "AU must NOT have GENERIC_WRITE (mask=0x{au_mask:08x})"
        );
        assert_eq!(
            au_mask & (FILE_READ_DATA | FILE_WRITE_DATA),
            FILE_READ_DATA | FILE_WRITE_DATA,
            "AU must have FILE_READ_DATA | FILE_WRITE_DATA"
        );

        // 2. Create a single SDDL-protected server instance, confirm narrow-access Ping/Pong succeeds,
        //    and (when non-elevated) verify creating a 2nd server instance or opening with GENERIC_WRITE fails.
        let pipe = format!(
            r"\\.\pipe\AntlaneTestStatusSddl_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let server = create_status_pipe_server(&pipe, Some(STATUS_PIPE_SDDL), true)
            .expect("initial status pipe creation with SDDL must succeed");

        let is_elevated = unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            let ok_tok = windows_sys::Win32::System::Threading::OpenProcessToken(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                TOKEN_QUERY,
                &mut token,
            );
            if ok_tok != 0 && !token.is_null() {
                let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
                let mut ret = 0u32;
                let ok_q = GetTokenInformation(
                    token,
                    TokenElevation,
                    &mut elev as *mut _ as *mut c_void,
                    std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                    &mut ret,
                );
                CloseHandle(token);
                ok_q != 0 && elev.TokenIsElevated != 0
            } else {
                false
            }
        };

        if !is_elevated {
            let second_err = create_status_pipe_server(&pipe, Some(STATUS_PIPE_SDDL), false)
                .err()
                .expect("non-elevated user must not be allowed to create 2nd status pipe instance");
            assert!(
                second_err.to_string().contains(" 5")
                    || second_err.to_string().contains("Access is denied"),
                "expected ERROR_ACCESS_DENIED creating 2nd pipe instance, got: {second_err}"
            );
        }

        let h = Arc::new(MockStatusHandler {
            blocked_pid: u32::MAX,
        });
        let srv = tokio::spawn(async move {
            server.connect().await.unwrap();
            let _ = handle_status_pipe_client(server, h).await;
        });

        let pong = send_single_status_ipc_request(&pipe, &StatusIpcRequest::Ping)
            .await
            .expect("narrow-access client should succeed against STATUS_PIPE_SDDL");
        assert!(matches!(pong, StatusIpcResponse::Pong));
        let _ = srv.await;
    }

    struct MockUserPipeHandler {
        blocked_pid: u32,
        saw_elevated: Arc<std::sync::atomic::AtomicBool>,
    }

    impl RequestHandler for MockUserPipeHandler {
        fn handle<'a>(
            &'a self,
            req: IpcRequest,
            client_pid: u32,
            client_elevated: bool,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + 'a>>
        {
            Box::pin(async move {
                if client_elevated {
                    self.saw_elevated.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                if let Err(resp) =
                    authorize_standard_user_request(&req, client_pid, client_pid == self.blocked_pid)
                {
                    return resp;
                }
                match req {
                    IpcRequest::Ping => IpcResponse::Pong,
                    IpcRequest::GetUserStatus => IpcResponse::UserStatus {
                        data: Box::new(antlane_common::UserEngineStatus {
                            service_running: true,
                            engine_enabled: true,
                            windivert_loaded: true,
                            windivert_error: None,
                            config_error: None,
                            wfp_active: false,
                            persistent_kill_switch_rules: 0,
                            has_wfp_error: false,
                            block_ipv6_on_proxy: true,
                            system_updater_enabled: false,
                            rules_count: 2,
                            enabled_rules_count: 1,
                            kill_switch_rules_count: 1,
                            active_tracked_pids: 3,
                            total_connections: 10,
                            total_proxied: 8,
                            total_blocked: 2,
                            default_proxy_id: None,
                            proxies: vec![],
                            upstream_health: std::collections::HashMap::new(),
                            started_at_ms: 1,
                            mihomo: Default::default(),
                            wsl_proxy_enabled: false,
                            wsl_proxy_mode: Default::default(),
                            wsl_proxy_port: 7898,
                            wsl_proxy_port_enabled: true,
                            wsl_proxy_bypass_lan: true,
                            wsl_status: Default::default(),
                            ..Default::default()
                        }),
                    },
                    IpcRequest::ListMihomoProfiles => IpcResponse::MihomoProfiles {
                        items: vec![],
                        active_profile_id: None,
                    },
                    IpcRequest::ListProfileBindableNodes => {
                        IpcResponse::ProfileBindableNodes { items: vec![] }
                    }
                    IpcRequest::PreviewCustomProxyGroupSources { .. } => {
                        IpcResponse::CustomProxyGroupSourcesPreviewed {
                            preview: antlane_common::CustomProxyGroupSourcesPreview {
                                per_source: vec![],
                                total_dynamic_count: 0,
                                raw_dynamic_match_count: 0,
                                total_combined_count: 0,
                                total_provider_count: 0,
                                total_provider_preview_count: 0,
                                truncated: false,
                                members_truncated: false,
                                providers_truncated: false,
                                has_errors: false,
                                all_dynamic_nodes: vec![],
                            },
                        }
                    }
                    IpcRequest::ListRoutingTemplates => IpcResponse::RoutingTemplates {
                        items: vec![],
                        active_template_id: None,
                        subscription_routing: None,
                    },
                    IpcRequest::GetRecentEvents { .. } => IpcResponse::Events { items: vec![] },
                    IpcRequest::GetTrafficStats { .. } => IpcResponse::TrafficStats {
                        data: Box::default(),
                    },
                    IpcRequest::GetMihomoCoreUpdateProgress => IpcResponse::MihomoCoreUpdateProgress {
                        progress: Box::default(),
                    },
                    _ => IpcResponse::Ok,
                }
            })
        }
    }

    #[tokio::test]
    async fn user_pipe_allows_standard_user_ops_forces_non_elevated_and_blocks_admin_and_controlled() {
        let pipe = format!(
            r"\\.\pipe\AntlaneTestUser_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let (tx, rx) = tokio::sync::watch::channel(false);
        let saw_elevated = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let h = Arc::new(MockUserPipeHandler {
            blocked_pid: u32::MAX,
            saw_elevated: Arc::clone(&saw_elevated),
        });
        let p = pipe.clone();
        let srv = tokio::spawn(async move {
            let _ = run_user_ipc_server(h, p, None, rx).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        assert!(matches!(
            send_single_ipc_request(&pipe, &IpcRequest::Ping).await.unwrap(),
            IpcResponse::Pong
        ));
        assert!(matches!(
            send_single_ipc_request(&pipe, &IpcRequest::GetUserStatus)
                .await
                .unwrap(),
            IpcResponse::UserStatus { .. }
        ));
        assert!(matches!(
            send_single_ipc_request(
                &pipe,
                &IpcRequest::SaveUserMihomoConfig {
                    patch: antlane_common::UserMihomoConfigPatch {
                        mode: Some(antlane_common::MihomoMode::Global),
                        ..Default::default()
                    },
                    expected_preset_id: None,
                    expected_revision: None,
                }
            )
            .await
            .unwrap(),
            IpcResponse::Ok
        ));
        assert!(matches!(
            send_single_ipc_request(&pipe, &IpcRequest::ListMihomoProfiles)
                .await
                .unwrap(),
            IpcResponse::MihomoProfiles { .. }
        ));
        assert!(matches!(
            send_single_ipc_request(&pipe, &IpcRequest::ListRoutingTemplates)
                .await
                .unwrap(),
            IpcResponse::RoutingTemplates { .. }
        ));
        assert!(matches!(
            send_single_ipc_request(
                &pipe,
                &IpcRequest::ApplyRoutingTemplate {
                    id: None,
                    expected_preset_id: None,
                    expected_revision: None,
                }
            )
            .await
            .unwrap(),
            IpcResponse::Ok
        ));
        assert!(matches!(
            send_single_ipc_request(
                &pipe,
                &IpcRequest::SelectMihomoProxy {
                    group: "Proxy".into(),
                    proxy: "NodeA".into(),
                    expected_preset_id: None,
                    expected_revision: None,
                }
            )
            .await
            .unwrap(),
            IpcResponse::Ok
        ));
        assert!(matches!(
            send_single_ipc_request(
                &pipe,
                &IpcRequest::GetRecentEvents {
                    since_id: 0,
                    limit: 10,
                }
            )
            .await
            .unwrap(),
            IpcResponse::Events { .. }
        ));
        assert!(matches!(
            send_single_ipc_request(&pipe, &IpcRequest::GetProcessLineageSnapshot)
                .await
                .unwrap(),
            IpcResponse::Error { .. }
        ));
        assert!(matches!(
            send_single_ipc_request(&pipe, &IpcRequest::GetTrafficStats { buckets: vec![] })
                .await
                .unwrap(),
            IpcResponse::TrafficStats { .. }
        ));
        assert!(matches!(
            send_single_ipc_request(&pipe, &IpcRequest::GetMihomoCoreUpdateProgress)
                .await
                .unwrap(),
            IpcResponse::MihomoCoreUpdateProgress { .. }
        ));

        for admin_req in [
            IpcRequest::GetStatus {
                include_dashboard_sockets: false,
            },
            IpcRequest::GetStatus {
                include_dashboard_sockets: true,
            },
            IpcRequest::SaveMihomoConfig {
                config: antlane_common::MihomoConfig::default(),
                apply_bundled_binary_name: false,
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SetMihomoBundledBinaryName {
                bundled_binary_name: Some("abc.exe".into()),
            },
            IpcRequest::StartMihomoCoreUpdate {
                channel: antlane_common::MihomoCoreChannel::Stable,
                use_proxy: true,
                expected_target: None,
            },
            IpcRequest::ResetMihomoManagedCore,
            IpcRequest::SaveRule {
                rule: antlane_common::AppRule {
                    id: uuid::Uuid::new_v4(),
                    name: "r".into(),
                    enabled: true,
                    match_mode: antlane_common::MatchMode::ProcessName,
                    pattern: "a.exe".into(),
                    include_children: false,
                    kill_switch: true,
                    action: antlane_common::RuleAction::Block,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                    split_lanes: Vec::new(),
                    exit_guard: None,
                    process_filter: None,
                    target_scope: None,
                },
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SaveRuleV2 {
                rule: antlane_common::AppRule {
                    id: uuid::Uuid::new_v4(),
                    name: "r2".into(),
                    enabled: true,
                    match_mode: antlane_common::MatchMode::ProcessName,
                    pattern: "b.exe".into(),
                    include_children: false,
                    kill_switch: true,
                    action: antlane_common::RuleAction::Block,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                    split_lanes: Vec::new(),
                    exit_guard: None,
                    process_filter: None,
                    target_scope: None,
                },
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::DeleteRule {
                rule_id: uuid::Uuid::new_v4(),
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::DeleteRuleV2 {
                rule_id: uuid::Uuid::new_v4(),
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SaveDirectBypassConfig {
                config: antlane_common::DirectBypassConfig::default(),
            },
            IpcRequest::SaveWslProxyConfig {
                config: antlane_common::WslProxyConfig::default(),
            },
            IpcRequest::SaveCustomListeners { listeners: vec![] },
            IpcRequest::RefreshWslStatus,
            IpcRequest::SetEngineEnabled { enabled: false },
            IpcRequest::Shutdown,
            IpcRequest::EmergencyUnlock,
            IpcRequest::SyncWfp,
            IpcRequest::ReloadWinDivert,
            IpcRequest::ClearEvents,
            IpcRequest::ClearTrafficStats,
            IpcRequest::GetServiceLogs { limit: 10 },
            IpcRequest::ImportBackup {
                json_content: "{}".into(),
                passphrase: None,
            },
        ] {
            match send_single_ipc_request(&pipe, &admin_req).await.unwrap() {
                IpcResponse::Error { message } => {
                    assert!(message.contains("管理员权限"), "unexpected msg: {message}");
                }
                other => panic!("expected admin rejection on user pipe, got {other:?}"),
            }
        }
        assert!(
            !saw_elevated.load(std::sync::atomic::Ordering::SeqCst),
            "user pipe must always pass client_elevated=false even when test runs elevated"
        );

        let _ = tx.send(true);
        let _ = srv.await;

        // Controlled PID is blocked even for standard-user commands
        let pipe_blk = format!(
            r"\\.\pipe\AntlaneTestUserBlk_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let (tx2, rx2) = tokio::sync::watch::channel(false);
        let h2 = Arc::new(MockUserPipeHandler {
            blocked_pid: std::process::id(),
            saw_elevated: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });
        let p2 = pipe_blk.clone();
        let srv2 = tokio::spawn(async move {
            let _ = run_user_ipc_server(h2, p2, None, rx2).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        for req in [IpcRequest::Ping, IpcRequest::ListMihomoProfiles] {
            match send_single_ipc_request(&pipe_blk, &req).await.unwrap() {
                IpcResponse::Error { message } => {
                    assert!(message.contains("受控进程"), "unexpected msg: {message}");
                }
                other => panic!("expected controlled rejection, got {other:?}"),
            }
        }

        let _ = tx2.send(true);
        let _ = srv2.await;

        // Also verify a single USER_PIPE_SDDL server instance works with narrow-access clients.
        let sddl_pipe = format!(
            r"\\.\pipe\AntlaneTestUserSddl_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let sddl_server = create_user_pipe_server(&sddl_pipe, Some(USER_PIPE_SDDL), true)
            .expect("initial user pipe creation with SDDL must succeed");
        let h_sddl = Arc::new(MockUserPipeHandler {
            blocked_pid: u32::MAX,
            saw_elevated: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });
        let srv_sddl = tokio::spawn(async move {
            sddl_server.connect().await.unwrap();
            let _ = handle_user_pipe_client(sddl_server, h_sddl).await;
        });
        let raw_pong = send_raw_pipe_line(&sddl_pipe, r#"{"cmd":"ping"}"#)
            .await
            .expect("narrow-access client should succeed against USER_PIPE_SDDL");
        let parsed_pong: IpcResponse = serde_json::from_str(&raw_pong).unwrap();
        assert!(matches!(parsed_pong, IpcResponse::Pong));
        let _ = srv_sddl.await;
    }

    #[tokio::test]
    async fn user_pipe_line_reader_rejects_oversized_payload() {
        let oversized = vec![b'a'; MAX_USER_IPC_LINE_BYTES + 8];
        let mut cursor = tokio::io::BufReader::new(std::io::Cursor::new(oversized));
        let err = read_bounded_line(&mut cursor, MAX_USER_IPC_LINE_BYTES)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("byte limit"));
    }

    #[tokio::test]
    async fn standard_user_handler_protects_system_updater_outbound_while_admin_handler_allows() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-ipc-updater-guard-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path);

        let yaml = r#"
proxies:
  - name: "US-01"
    type: ss
    server: 198.51.100.1
    port: 8388
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: "UpdaterGroup"
    type: select
    proxies: ["SubUpdaterGroup", "DIRECT"]
  - name: "SubUpdaterGroup"
    type: select
    proxies: ["US-01", "DIRECT"]
  - name: "DailyGroup"
    type: select
    proxies: ["US-01", "DIRECT"]
rules:
  - MATCH,UpdaterGroup
"#;
        engine
            .import_mihomo_local_yaml("sub".into(), yaml.into())
            .await
            .unwrap();
        engine
            .save_system_updater_config(antlane_common::SystemUpdaterProxyConfig {
                enabled: true,
                target_override: Some("UpdaterGroup".into()),
                fallback_proxy_id: None,
                bypass_microsoft_update: true,
            })
            .await
            .unwrap();

        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        let automation = Arc::new(AutomationCoordinator::new(Arc::clone(&engine)));
        let user_handler = ServiceUserIpcHandler {
            engine: Arc::clone(&engine),
            automation: Arc::clone(&automation),
        };
        let admin_handler = ServiceIpcHandler {
            engine: Arc::clone(&engine),
            shutdown_tx,
            require_elevation: true,
            automation,
        };
        let pid = std::process::id();

        // Standard user cannot select bound UpdaterGroup or its nested SubUpdaterGroup
        for grp in ["UpdaterGroup", "SubUpdaterGroup"] {
            match user_handler
                .handle(
                    IpcRequest::SelectMihomoProxy {
                        group: grp.into(),
                        proxy: "DIRECT".into(),
                        expected_preset_id: None,
                        expected_revision: None,
                    },
                    pid,
                    true, // ServiceUserIpcHandler must ignore claimed elevation and enforce false
                )
                .await
            {
                IpcResponse::Error { message } => {
                    assert!(message.contains("系统更新组件代理"), "got: {message}");
                }
                other => panic!("expected Error for {grp}, got {other:?}"),
            }
        }

        // Standard user CAN pass updater guard for unrelated DailyGroup (fails only on stopped controller)
        match user_handler
            .handle(
                IpcRequest::SelectMihomoProxy {
                    group: "DailyGroup".into(),
                    proxy: "US-01".into(),
                    expected_preset_id: None,
                    expected_revision: None,
                },
                pid,
                false,
            )
            .await
        {
            IpcResponse::Error { message } => {
                assert!(
                    !message.contains("系统更新组件代理"),
                    "DailyGroup should pass updater guard, got: {message}"
                );
            }
            IpcResponse::Ok => {}
            other => panic!("unexpected response for DailyGroup: {other:?}"),
        }

        // Standard user cannot change mode via SetMihomoMode or SaveUserMihomoConfig
        for req in [
            IpcRequest::SetMihomoMode {
                mode: antlane_common::MihomoMode::Direct,
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SaveUserMihomoConfig {
                patch: antlane_common::UserMihomoConfigPatch {
                    mode: Some(antlane_common::MihomoMode::Global),
                    ..Default::default()
                },
                expected_preset_id: None,
                expected_revision: None,
            },
        ] {
            match user_handler.handle(req, pid, false).await {
                IpcResponse::Error { message } => {
                    assert!(message.contains("内核代理模式"), "got: {message}");
                }
                other => panic!("expected mode error, got {other:?}"),
            }
        }

        // Elevated admin handler IS allowed to switch mode
        let admin_mode_resp = admin_handler
            .handle(
                IpcRequest::SetMihomoMode {
                    mode: antlane_common::MihomoMode::Global,
                    expected_preset_id: None,
                    expected_revision: None,
                },
                pid,
                true,
            )
            .await;
        assert!(matches!(admin_mode_resp, IpcResponse::Ok));

        // Least-privilege update GitHub proxy bridge is allowed for uncontrolled standard users,
        // blocked for controlled PIDs, while arbitrary proxy_id OpenGitHubProxyBridge stays admin-only.
        assert!(authorize_standard_user_request(
            &IpcRequest::OpenUpdateGitHubProxyBridge,
            pid,
            false
        )
        .is_ok());
        assert!(authorize_standard_user_request(
            &IpcRequest::OpenUpdateGitHubProxyBridge,
            pid,
            true
        )
        .is_err());
        assert!(authorize_standard_user_request(
            &IpcRequest::OpenGitHubProxyBridge {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID
            },
            pid,
            false
        )
        .is_err());

        // Switch system_updater to ProfileRules -> standard user blocked from modifying custom_rules
        engine
            .save_system_updater_config(antlane_common::SystemUpdaterProxyConfig {
                enabled: true,
                target_override: None,
                fallback_proxy_id: None,
                bypass_microsoft_update: true,
            })
            .await
            .unwrap();
        match user_handler
            .handle(
                IpcRequest::SaveUserMihomoConfig {
                    patch: antlane_common::UserMihomoConfigPatch {
                        custom_rules: Some(vec!["DOMAIN-SUFFIX,evil.example,REJECT".into()]),
                        ..Default::default()
                    },
                    expected_preset_id: None,
                    expected_revision: None,
                },
                pid,
                false,
            )
            .await
        {
            IpcResponse::Error { message } => {
                assert!(message.contains("自定义分流规则"), "got: {message}");
            }
            other => panic!("expected custom_rules error, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_direct_bypass_config_ipc_enforces_admin_only_on_user_and_engine_handlers() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-ipc-direct-bypass-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());

        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        let automation = Arc::new(AutomationCoordinator::new(Arc::clone(&engine)));
        let user_handler = ServiceUserIpcHandler {
            engine: Arc::clone(&engine),
            automation: Arc::clone(&automation),
        };
        let admin_handler = ServiceIpcHandler {
            engine: Arc::clone(&engine),
            shutdown_tx,
            require_elevation: true,
            automation,
        };
        let pid = std::process::id();
        let cfg = antlane_common::DirectBypassConfig {
            lan_targets: vec!["192.168.10.20:5000".into()],
            exclude_default_gateway: true,
            allow_during_kill_switch: true,
        };

        // 1. Standard-user pipe rejects SaveDirectBypassConfig even if claimed elevated.
        match user_handler
            .handle(
                IpcRequest::SaveDirectBypassConfig {
                    config: cfg.clone(),
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::Error { message } => {
                assert!(message.contains("管理员权限"), "got: {message}");
            }
            other => panic!("expected admin rejection on user handler, got {other:?}"),
        }

        // 2. Direct AntlaneEngine::handle also enforces client_elevated == true.
        match engine
            .handle(
                IpcRequest::SaveDirectBypassConfig {
                    config: cfg.clone(),
                },
                pid,
                false,
            )
            .await
        {
            IpcResponse::Error { message } => {
                assert!(message.contains("管理员权限"), "got: {message}");
            }
            other => panic!("expected admin rejection on engine handler, got {other:?}"),
        }

        // 3. Elevated admin handler accepts valid config (tolerating un-elevated test WFP error).
        match admin_handler
            .handle(
                IpcRequest::SaveDirectBypassConfig { config: cfg },
                pid,
                true,
            )
            .await
        {
            IpcResponse::Ok => {}
            IpcResponse::Error { message } => {
                assert!(message.contains("WFP"), "unexpected error: {message}");
            }
            other => panic!("unexpected response from admin handler: {other:?}"),
        }
        let status = engine.get_status().await;
        assert_eq!(
            status.config.direct_bypass.lan_targets,
            vec!["192.168.10.20:5000"]
        );
        assert!(status.config.direct_bypass.allow_during_kill_switch);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_custom_listeners_ipc_enforces_admin_only_on_user_and_engine_handlers() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_custom_listeners_ipc_test_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(dir.join("config.json"));
        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        let automation = Arc::new(AutomationCoordinator::new(Arc::clone(&engine)));
        let user_handler = ServiceUserIpcHandler {
            engine: Arc::clone(&engine),
            automation: Arc::clone(&automation),
        };
        let admin_handler = ServiceIpcHandler {
            engine: Arc::clone(&engine),
            shutdown_tx,
            require_elevation: true,
            automation,
        };
        let pid = std::process::id();
        let listeners = vec![antlane_common::CustomListenerConfig {
            id: uuid::Uuid::new_v4(),
            name: "IPC Test".into(),
            enabled: true,
            protocol: antlane_common::InboundListenerProtocol::Mixed,
            port: 18950,
            listen_scope: antlane_common::InboundListenScope::Loopback,
            udp: true,
            username: Some("u1".into()),
            password: Some("p1".into()),
            target_override: None,
            bypass_lan: true,
            fail_closed: false,
        }];

        // 1. Standard-user pipe rejects SaveCustomListeners even if claiming elevated.
        match user_handler
            .handle(
                IpcRequest::SaveCustomListeners {
                    listeners: listeners.clone(),
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::Error { message } => {
                assert!(message.contains("管理员权限"), "got: {message}");
            }
            other => panic!("expected admin rejection on user handler, got {other:?}"),
        }

        // 2. Direct AntlaneEngine::handle enforces client_elevated == true.
        match engine
            .handle(
                IpcRequest::SaveCustomListeners {
                    listeners: listeners.clone(),
                },
                pid,
                false,
            )
            .await
        {
            IpcResponse::Error { message } => {
                assert!(message.contains("管理员权限"), "got: {message}");
            }
            other => panic!("expected admin rejection on engine handler, got {other:?}"),
        }

        // 3. Elevated admin handler persists and redacts password in status.
        match admin_handler
            .handle(IpcRequest::SaveCustomListeners { listeners }, pid, true)
            .await
        {
            IpcResponse::Ok => {}
            other => panic!("expected Ok from admin handler, got {other:?}"),
        }
        let status = engine.get_status().await;
        assert_eq!(status.config.custom_listeners.len(), 1);
        assert_eq!(
            status.config.custom_listeners[0].password.as_deref(),
            Some(antlane_common::PASSWORD_MASK)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_user_mihomo_config_lan_mixed_enforces_privilege_and_preserves_concurrent_fields() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-ipc-mixed-lan-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path);

        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        let automation = Arc::new(AutomationCoordinator::new(Arc::clone(&engine)));
        let user_handler = ServiceUserIpcHandler {
            engine: Arc::clone(&engine),
            automation: Arc::clone(&automation),
        };
        let admin_handler = ServiceIpcHandler {
            engine: Arc::clone(&engine),
            shutdown_tx,
            require_elevation: true,
            automation,
        };
        let pid = std::process::id();

        let initial_cfg = antlane_common::MihomoConfig {
            mixed_port_enabled: false,
            mixed_port: 7897,
            mixed_allow_lan: true,
            mode: antlane_common::MihomoMode::Global,
            custom_rules: vec!["DOMAIN,example.com,DIRECT".into()],
            ..Default::default()
        };
        engine
            .save_mihomo_config(initial_cfg, true)
            .await
            .unwrap();

        // Standard user pipe MUST reject re-enabling LAN Mixed even if claiming elevated.
        match user_handler
            .handle(
                IpcRequest::SaveUserMihomoConfig {
                    patch: antlane_common::UserMihomoConfigPatch {
                        mixed_port_enabled: Some(true),
                        ..Default::default()
                    },
                    expected_preset_id: None,
                    expected_revision: None,
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::Error { message } => {
                assert!(message.contains("管理员权限"), "got: {message}");
            }
            other => panic!("expected rejection on user pipe, got {other:?}"),
        }

        // Standard user pipe MUST reject changing mixed_port while LAN is enabled.
        match user_handler
            .handle(
                IpcRequest::SaveUserMihomoConfig {
                    patch: antlane_common::UserMihomoConfigPatch {
                        mixed_port: Some(7999),
                        ..Default::default()
                    },
                    expected_preset_id: None,
                    expected_revision: None,
                },
                pid,
                false,
            )
            .await
        {
            IpcResponse::Error { message } => {
                assert!(message.contains("管理员权限"), "got: {message}");
            }
            other => panic!("expected port change rejection on user pipe, got {other:?}"),
        }

        // Admin pipe re-enables LAN Mixed with partial patch and preserves mode / custom_rules / mixed_allow_lan.
        match admin_handler
            .handle(
                IpcRequest::SaveUserMihomoConfig {
                    patch: antlane_common::UserMihomoConfigPatch {
                        mixed_port_enabled: Some(true),
                        ..Default::default()
                    },
                    expected_preset_id: None,
                    expected_revision: None,
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::Ok => {}
            other => panic!("expected Ok from admin handler, got {other:?}"),
        }
        let after_enable = engine.get_status().await.mihomo.config;
        assert!(after_enable.mixed_port_enabled);
        assert!(after_enable.mixed_allow_lan);
        assert_eq!(after_enable.mixed_port, 7897);
        assert_eq!(after_enable.mode, antlane_common::MihomoMode::Global);
        assert_eq!(
            after_enable.custom_rules,
            vec!["DOMAIN,example.com,DIRECT".to_string()]
        );

        // Standard user pipe CAN turn OFF LAN Mixed via partial patch.
        match user_handler
            .handle(
                IpcRequest::SaveUserMihomoConfig {
                    patch: antlane_common::UserMihomoConfigPatch {
                        mixed_port_enabled: Some(false),
                        ..Default::default()
                    },
                    expected_preset_id: None,
                    expected_revision: None,
                },
                pid,
                false,
            )
            .await
        {
            IpcResponse::Ok => {}
            other => panic!("expected Ok when standard user disables LAN mixed, got {other:?}"),
        }
        assert!(!engine.get_status().await.mihomo.config.mixed_port_enabled);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn standard_user_handler_allows_run_session_requests_and_rejects_controlled_pid() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_run_ipc_test_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(dir.join("config.json"));
        let automation = Arc::new(AutomationCoordinator::new(Arc::clone(&engine)));
        let user_handler = ServiceUserIpcHandler {
            engine: engine.clone(),
            automation,
        };

        // 1. ValidateRunPolicy is permitted on standard-user pipe (reaches engine readiness check).
        match user_handler
            .handle(
                IpcRequest::ValidateRunPolicy {
                    policy: antlane_common::RunSessionPolicy::default(),
                },
                std::process::id(),
                false,
            )
            .await
        {
            IpcResponse::Error { message } => {
                assert!(
                    !message.contains("拒绝访问"),
                    "standard user must not be denied ValidateRunPolicy: {message}"
                );
            }
            other => panic!("expected offline readiness error, got {other:?}"),
        }

        // 2. RegisterRunSession reaches engine readiness/validation for non-controlled standard user.
        match user_handler
            .handle(
                IpcRequest::RegisterRunSession {
                    pid: 999_999,
                    creation_time: 12345,
                    policy: antlane_common::RunSessionPolicy::default(),
                    detached: false,
                },
                std::process::id(),
                false,
            )
            .await
        {
            IpcResponse::Error { message } => {
                assert!(
                    !message.contains("拒绝访问"),
                    "standard user must not be denied RegisterRunSession: {message}"
                );
            }
            other => panic!("expected offline readiness error, got {other:?}"),
        }

        // 3. Controlled PID is rejected for ValidateRunPolicy and RegisterRunSession.
        let comspec = std::env::var_os("COMSPEC")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_file())
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let controlled_exe = dir.join("controlled_test_client.exe");
        std::fs::copy(&comspec, &controlled_exe).unwrap();
        let mut controlled_child = std::process::Command::new(&controlled_exe)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let controlled_pid = controlled_child.id();

        let rule = antlane_common::AppRule {
            id: uuid::Uuid::new_v4(),
            name: "BlockClient".into(),
            enabled: true,
            match_mode: antlane_common::MatchMode::ExecutablePath,
            pattern: controlled_exe.to_string_lossy().to_string(),
            include_children: true,
            kill_switch: false,
            action: antlane_common::RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        match engine.save_rule(rule).await {
            Ok(()) => {}
            Err(e) => assert!(
                e.to_string().contains("WFP"),
                "unexpected save_rule error: {e}"
            ),
        }
        assert!(
            engine.is_pid_controlled(controlled_pid),
            "expected controlled_pid to match saved rule even without WFP elevation"
        );

        for req in [
            IpcRequest::ValidateRunPolicy {
                policy: antlane_common::RunSessionPolicy::default(),
            },
            IpcRequest::RegisterRunSession {
                pid: controlled_pid,
                creation_time: 12345,
                policy: antlane_common::RunSessionPolicy::default(),
                detached: false,
            },
            IpcRequest::SwitchPreset {
                preset_id: antlane_common::DEFAULT_PRESET_ID,
            },
        ] {
            match user_handler.handle(req, controlled_pid, false).await {
                IpcResponse::Error { message } => {
                    assert!(message.contains("拒绝访问"), "got: {message}");
                }
                other => panic!("expected controlled PID rejection, got {other:?}"),
            }
        }

        let _ = controlled_child.kill();
        let _ = controlled_child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_rule_v2_and_delete_rule_v2_return_structured_persistence_results() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-ipc-rule-v2-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path);

        let rule_id = uuid::Uuid::new_v4();
        let rule = antlane_common::AppRule {
            id: rule_id,
            name: "V2Rule".into(),
            enabled: true,
            match_mode: antlane_common::MatchMode::ProcessName,
            pattern: "  V2Demo.exe ".into(),
            include_children: true,
            kill_switch: true,
            action: antlane_common::RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        // Case 1: Mock WFP sync succeeds -> persisted = true, apply_error = None.
        engine.set_mock_wfp_sync_error_for_test(None);
        match engine
            .handle(
                IpcRequest::SaveRuleV2 {
                    rule: rule.clone(),
                    expected_preset_id: None,
                    expected_revision: None,
                },
                std::process::id(),
                true,
            )
            .await
        {
            IpcResponse::RuleSaved { result } => {
                assert!(result.persisted);
                assert!(result.apply_error.is_none());
                assert_eq!(result.rule.id, rule_id);
                assert_eq!(result.rule.pattern, "v2demo.exe");
            }
            other => panic!("expected RuleSaved response, got {other:?}"),
        }
        assert_eq!(engine.get_status().await.config.rules.len(), 1);

        match engine
            .handle(
                IpcRequest::DeleteRuleV2 {
                    rule_id,
                    expected_preset_id: None,
                    expected_revision: None,
                },
                std::process::id(),
                true,
            )
            .await
        {
            IpcResponse::RuleDeleted { result } => {
                assert!(result.persisted);
                assert!(result.apply_error.is_none());
                assert_eq!(result.rule_id, rule_id);
            }
            other => panic!("expected RuleDeleted response, got {other:?}"),
        }
        assert!(engine.get_status().await.config.rules.is_empty());

        // Case 2: Mock WFP sync fails -> persisted = true and apply_error carries the error.
        engine.set_mock_wfp_sync_error_for_test(Some("mock wfp denied".into()));
        match engine
            .handle(
                IpcRequest::SaveRuleV2 {
                    rule,
                    expected_preset_id: None,
                    expected_revision: None,
                },
                std::process::id(),
                true,
            )
            .await
        {
            IpcResponse::RuleSaved { result } => {
                assert!(result.persisted);
                assert_eq!(result.rule.id, rule_id);
                let err = result
                    .apply_error
                    .as_deref()
                    .expect("expected apply_error when mock WFP fails");
                assert!(err.contains("mock wfp denied"), "unexpected apply_error: {err}");
            }
            other => panic!("expected RuleSaved response, got {other:?}"),
        }
        assert_eq!(engine.get_status().await.config.rules.len(), 1);

        match engine
            .handle(
                IpcRequest::DeleteRuleV2 {
                    rule_id,
                    expected_preset_id: None,
                    expected_revision: None,
                },
                std::process::id(),
                true,
            )
            .await
        {
            IpcResponse::RuleDeleted { result } => {
                assert!(result.persisted);
                assert_eq!(result.rule_id, rule_id);
                let err = result
                    .apply_error
                    .as_deref()
                    .expect("expected apply_error when mock WFP fails");
                assert!(err.contains("mock wfp denied"), "unexpected apply_error: {err}");
            }
            other => panic!("expected RuleDeleted response, got {other:?}"),
        }
        assert!(engine.get_status().await.config.rules.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_rules_batch_saves_atomically_validates_all_and_enforces_admin() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-ipc-rules-batch-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path);

        let make_rule = |name: &str, pattern: &str| antlane_common::AppRule {
            id: uuid::Uuid::new_v4(),
            name: name.into(),
            enabled: true,
            match_mode: antlane_common::MatchMode::ProcessName,
            pattern: pattern.into(),
            include_children: true,
            kill_switch: false,
            action: antlane_common::RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        // 1. Standard (non-elevated) callers are denied at the IPC permission gate.
        let unpriv_req = IpcRequest::SaveRulesBatch {
            rules: vec![make_rule("A", "a.exe")],
            expected_preset_id: None,
            expected_revision: None,
        };
        assert!(!unpriv_req.is_standard_user_allowed());
        assert!(engine.get_status().await.config.rules.is_empty());

        // 2. Invalid rule inside batch rejects entire batch without persisting any rule.
        let shared_lane_id = uuid::Uuid::new_v4();
        let make_proxy_with_lane = |name: &str, pattern: &str| antlane_common::AppRule {
            id: uuid::Uuid::new_v4(),
            name: name.into(),
            enabled: true,
            match_mode: antlane_common::MatchMode::ProcessName,
            pattern: pattern.into(),
            include_children: true,
            kill_switch: false,
            action: antlane_common::RuleAction::Proxy {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: vec![antlane_common::AppSplitLaneRule {
                id: shared_lane_id,
                name: "Shared".into(),
                enabled: true,
                criteria: antlane_common::SplitLaneMatchCriteria {
                    child_processes: vec!["git.exe".into()],
                    domains: Vec::new(),
                    domain_presets: Vec::new(),
                    ip_targets: Vec::new(),
                    ports: Vec::new(),
                    combine_mode: antlane_common::SplitLaneCombineMode::Any,
                },
                target: antlane_common::SplitLaneTarget::Direct,
            }],
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let collision_err = engine
            .handle(
                IpcRequest::SaveRulesBatch {
                    rules: vec![
                        make_proxy_with_lane("One", "one.exe"),
                        make_proxy_with_lane("Two", "two.exe"),
                    ],
                    expected_preset_id: None,
                    expected_revision: None,
                },
                std::process::id(),
                true,
            )
            .await;
        assert!(matches!(collision_err, IpcResponse::Error { .. }));
        assert!(engine.get_status().await.config.rules.is_empty());

        let empty_pat_err = engine
            .handle(
                IpcRequest::SaveRulesBatch {
                    rules: vec![make_rule("Good", "good.exe"), make_rule("Bad", "   ")],
                    expected_preset_id: None,
                    expected_revision: None,
                },
                std::process::id(),
                true,
            )
            .await;
        assert!(matches!(empty_pat_err, IpcResponse::Error { .. }));
        assert!(engine.get_status().await.config.rules.is_empty());

        // 3. Valid batch of 3 rules persists atomically in one call.
        engine.set_mock_wfp_sync_error_for_test(None);
        let batch = vec![
            make_rule("ChatGPT", "  ChatGPT.exe "),
            make_rule("Claude", "Claude.exe"),
            make_rule("Cursor", "Cursor.exe"),
        ];
        match engine
            .handle(
                IpcRequest::SaveRulesBatch {
                    rules: batch,
                    expected_preset_id: None,
                    expected_revision: None,
                },
                std::process::id(),
                true,
            )
            .await
        {
            IpcResponse::RulesBatchSaved { result } => {
                assert!(result.persisted);
                assert!(result.apply_error.is_none());
                assert_eq!(result.rules.len(), 3);
                assert_eq!(result.rules[0].pattern, "chatgpt.exe");
                assert_eq!(result.rules[1].pattern, "claude.exe");
                assert_eq!(result.rules[2].pattern, "cursor.exe");
            }
            other => panic!("expected RulesBatchSaved response, got {other:?}"),
        }
        assert_eq!(engine.get_status().await.config.rules.len(), 3);

        // 4. Exceeding MAX_BATCH_RULES (65 rules) fails atomically without adding any rule.
        let too_many: Vec<_> = (0..=antlane_common::MAX_BATCH_RULES)
            .map(|i| make_rule(&format!("TooMany{i}"), &format!("toomany{i}.exe")))
            .collect();
        let max_err = engine
            .handle(
                IpcRequest::SaveRulesBatch {
                    rules: too_many,
                    expected_preset_id: None,
                    expected_revision: None,
                },
                std::process::id(),
                true,
            )
            .await;
        assert!(matches!(max_err, IpcResponse::Error { .. }));
        assert_eq!(engine.get_status().await.config.rules.len(), 3);

        // 5. Stale expected_revision fails atomically without adding any rule.
        let stale_err = engine
            .handle(
                IpcRequest::SaveRulesBatch {
                    rules: vec![make_rule("StaleA", "stale-a.exe"), make_rule("StaleB", "stale-b.exe")],
                    expected_preset_id: None,
                    expected_revision: Some(u64::MAX),
                },
                std::process::id(),
                true,
            )
            .await;
        assert!(matches!(stale_err, IpcResponse::Error { .. }));
        assert_eq!(engine.get_status().await.config.rules.len(), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn preset_and_automation_ipc_enforces_permissions_concurrency_and_manual_override() {
        use antlane_common::{
            AutomationConfig, AutomationFallback, ConfigPresetInput, DefaultAppPolicy,
            NetworkAutomationRule, NetworkCategoryProbeState, NetworkContextSnapshot,
            NetworkTriggerCondition, WlanProbeState, DEFAULT_PRESET_ID, PRESET_CHANGED_CONFLICT,
        };

        let dir = std::env::temp_dir().join(format!(
            "antlane-ipc-presets-auto-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(dir.join("config.json"));
        engine.set_mock_wfp_sync_error_for_test(None);

        let shared_ssid = Arc::new(std::sync::Mutex::new(NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Connected {
                ssids: vec!["Office-5G".into()],
            },
            category_state: NetworkCategoryProbeState::NoConnectedNetwork,
            ..Default::default()
        }));
        let probe_reader = Arc::clone(&shared_ssid);
        let automation = Arc::new(AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(move || probe_reader.lock().unwrap().clone()),
        ));

        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        let user_handler = ServiceUserIpcHandler {
            engine: Arc::clone(&engine),
            automation: Arc::clone(&automation),
        };
        let admin_handler = ServiceIpcHandler {
            engine: Arc::clone(&engine),
            shutdown_tx,
            require_elevation: true,
            automation: Arc::clone(&automation),
        };
        let pid = std::process::id();

        // 1. Standard user cannot mutate presets or automation config (even if claimed elevated).
        for admin_only_req in [
            IpcRequest::SavePreset {
                preset: ConfigPresetInput {
                    id: None,
                    name: "Unauthorized".into(),
                    ..Default::default()
                },
                clone_from_id: None,
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::DuplicatePreset {
                source_preset_id: DEFAULT_PRESET_ID,
                name: "Copy".into(),
            },
            IpcRequest::DeletePreset {
                preset_id: uuid::Uuid::new_v4(),
            },
            IpcRequest::SetDefaultAppPolicy {
                policy: DefaultAppPolicy::Block,
                expected_preset_id: None,
                expected_revision: None,
            },
            IpcRequest::SaveAutomationConfig {
                config: AutomationConfig::default(),
            },
        ] {
            match user_handler.handle(admin_only_req, pid, true).await {
                IpcResponse::Error { message } => {
                    assert!(message.contains("管理员权限"), "unexpected msg: {message}");
                }
                other => panic!("expected admin rejection on user pipe, got {other:?}"),
            }
        }

        // 2. Admin creates an unauthorized preset (allow_standard_user_switch = false) and an authorized preset (true).
        let unauth_id = match admin_handler
            .handle(
                IpcRequest::SavePreset {
                    preset: ConfigPresetInput {
                        id: None,
                        name: "AdminOnly".into(),
                        allow_standard_user_switch: false,
                        ..Default::default()
                    },
                    clone_from_id: None,
                    expected_preset_id: None,
                    expected_revision: None,
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::PresetSaved { result } => result.preset.id,
            other => panic!("expected PresetSaved, got {other:?}"),
        };

        let auth_id = match admin_handler
            .handle(
                IpcRequest::SavePreset {
                    preset: ConfigPresetInput {
                        id: None,
                        name: "UserAllowed".into(),
                        allow_standard_user_switch: true,
                        default_app_policy: DefaultAppPolicy::Direct,
                        ..Default::default()
                    },
                    clone_from_id: None,
                    expected_preset_id: None,
                    expected_revision: None,
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::PresetSaved { result } => result.preset.id,
            other => panic!("expected PresetSaved, got {other:?}"),
        };

        // 3. Standard user cannot SwitchPreset to AdminOnly, even if caller passes client_elevated=true to user_handler.
        match user_handler
            .handle(
                IpcRequest::SwitchPreset {
                    preset_id: unauth_id,
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::Error { message } => {
                assert!(message.contains("未授权普通用户切换"), "got: {message}");
            }
            other => panic!("expected standard-user switch denial, got {other:?}"),
        }

        // 4. Standard user CAN SwitchPreset to UserAllowed; committed switch notifies manual override.
        match user_handler
            .handle(IpcRequest::SwitchPreset { preset_id: auth_id }, pid, false)
            .await
        {
            IpcResponse::PresetSwitched { result } => {
                assert!(result.committed);
                assert_eq!(result.active_preset_id, auth_id);
                assert!(result.apply_error.is_none());
            }
            other => panic!("expected PresetSwitched, got {other:?}"),
        }
        assert!(automation.is_manual_override_active().await);

        // 5. Status endpoints populate active preset and minimal preset summary fields.
        let full_status = engine.get_status().await;
        assert_eq!(full_status.active_preset_id, auth_id);
        assert_eq!(full_status.active_preset_name, "UserAllowed");
        assert_eq!(full_status.presets_count, 3);
        let user_status = engine.get_user_status().await;
        assert_eq!(user_status.active_preset_id, auth_id);
        let minimal_status = engine.get_minimal_status().await;
        assert_eq!(minimal_status.active_preset_id, auth_id);
        assert_eq!(minimal_status.presets.len(), 3);

        // 6. Optimistic concurrency conflict is enforced through IPC server handlers.
        match admin_handler
            .handle(
                IpcRequest::SetDefaultAppPolicy {
                    policy: DefaultAppPolicy::Block,
                    expected_preset_id: Some(DEFAULT_PRESET_ID),
                    expected_revision: Some(1),
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::Error { message } => {
                assert!(
                    message.contains(PRESET_CHANGED_CONFLICT),
                    "expected PRESET_CHANGED_CONFLICT, got: {message}"
                );
            }
            other => panic!("expected conflict error, got {other:?}"),
        }

        // 7. SaveAutomationConfig enables automation, clears manual override on enable,
        //    and immediately evaluates against current WLAN state (Office-5G -> AdminOnly).
        let rule_id = uuid::Uuid::new_v4();
        let auto_cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::SwitchToDefault,
            rules: vec![NetworkAutomationRule {
                id: rule_id,
                enabled: true,
                name: None,
                condition: NetworkTriggerCondition::WifiSsid {
                    ssid: "Office-5G".into(),
                },
                target_preset_id: unauth_id,
                trusted_for_lan: false,
            }],
            ..Default::default()
        };
        match admin_handler
            .handle(IpcRequest::SaveAutomationConfig { config: auto_cfg }, pid, true)
            .await
        {
            IpcResponse::AutomationStatus { data } => {
                assert!(data.config.enabled);
                assert_eq!(data.runtime.last_matched_rule_id, Some(rule_id));
                assert_eq!(data.runtime.last_switched_preset_id, Some(unauth_id));
                assert_eq!(data.runtime.current_ssids, vec!["Office-5G"]);
                assert!(data.runtime.last_error.is_none());
            }
            other => panic!("expected AutomationStatus, got {other:?}"),
        }
        assert!(!automation.is_manual_override_active().await);
        assert_eq!(engine.get_status().await.active_preset_id, unauth_id);
        assert!(engine.get_user_status().await.automation.enabled);

        // 8. Manual switch while on Office-5G sets manual_override_active; RefreshWifiStatus respects it.
        match user_handler
            .handle(IpcRequest::SwitchPreset { preset_id: auth_id }, pid, false)
            .await
        {
            IpcResponse::PresetSwitched { result } => assert!(result.committed),
            other => panic!("expected PresetSwitched, got {other:?}"),
        }
        assert!(automation.is_manual_override_active().await);
        match user_handler
            .handle(IpcRequest::RefreshWifiStatus, pid, false)
            .await
        {
            IpcResponse::AutomationStatus { data } => {
                assert_eq!(data.runtime.current_ssids, vec!["Office-5G"]);
            }
            other => panic!("expected AutomationStatus, got {other:?}"),
        }
        assert_eq!(engine.get_status().await.active_preset_id, auth_id);

        // 9. SSID edge (Disconnected) clears manual override and triggers FallbackToDefault.
        *shared_ssid.lock().unwrap() = NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Disconnected,
            category_state: NetworkCategoryProbeState::NoConnectedNetwork,
            ..Default::default()
        };
        let snap_after_disc = automation.evaluate_current_network().await;
        assert!(!automation.is_manual_override_active().await);
        assert_eq!(
            snap_after_disc.runtime.last_switched_preset_id,
            Some(DEFAULT_PRESET_ID)
        );
        assert_eq!(
            engine.get_status().await.active_preset_id,
            DEFAULT_PRESET_ID
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mihomo_profile_imports_forward_preset_concurrency_tokens() {
        use antlane_common::{is_preset_changed_conflict, ConfigPresetInput, DEFAULT_PRESET_ID};

        let dir = std::env::temp_dir().join(format!(
            "antlane-ipc-mihomo-concurrency-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(dir.join("config.json"));
        engine.set_mock_wfp_sync_error_for_test(None);

        let automation = Arc::new(AutomationCoordinator::new(Arc::clone(&engine)));
        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        let admin_handler = ServiceIpcHandler {
            engine: Arc::clone(&engine),
            shutdown_tx,
            require_elevation: true,
            automation,
        };
        let pid = std::process::id();

        let rev_before = engine.list_presets().revision;
        let work_id = match admin_handler
            .handle(
                IpcRequest::SavePreset {
                    preset: ConfigPresetInput {
                        id: None,
                        name: "Work".into(),
                        ..Default::default()
                    },
                    clone_from_id: None,
                    expected_preset_id: None,
                    expected_revision: None,
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::PresetSaved { result } => result.preset.id,
            other => panic!("expected PresetSaved, got {other:?}"),
        };
        match admin_handler
            .handle(IpcRequest::SwitchPreset { preset_id: work_id }, pid, true)
            .await
        {
            IpcResponse::PresetSwitched { result } => assert!(result.committed),
            other => panic!("expected PresetSwitched, got {other:?}"),
        }
        let rev_work = engine.list_presets().revision;
        assert_ne!(rev_work, rev_before);

        // 1. Stale preset/revision is rejected with PRESET_CHANGED_CONFLICT for all 3 import variants.
        for req in [
            IpcRequest::ImportMihomoLocalYaml {
                name: "stale-local.yaml".into(),
                yaml_content: "proxies: []\nrules:\n  - MATCH,DIRECT\n".into(),
                expected_preset_id: Some(DEFAULT_PRESET_ID),
                expected_revision: Some(rev_before),
            },
            IpcRequest::ImportMihomoShareLinks {
                name: "stale-links".into(),
                links_text: "ss://YWVzLTEyOC1nY206cGFzc0AxOTguNTEuMTAwLjE6NDQz#Node1".into(),
                activate: true,
                expected_preset_id: Some(work_id),
                expected_revision: Some(rev_before),
            },
            IpcRequest::AddRemoteMihomoProfile {
                name: Some("stale-remote".into()),
                url: "http://127.0.0.1:1/sub.yaml".into(),
                user_agent: None,
                update_interval_minutes: 0,
                use_proxy_for_update: false,
                activate: true,
                expected_preset_id: Some(DEFAULT_PRESET_ID),
                expected_revision: Some(rev_work),
            },
        ] {
            match admin_handler.handle(req, pid, true).await {
                IpcResponse::Error { message } => assert!(
                    is_preset_changed_conflict(&message),
                    "expected PRESET_CHANGED_CONFLICT, got: {message}"
                ),
                other => panic!("expected PRESET_CHANGED_CONFLICT error, got {other:?}"),
            }
        }

        // 2. Matching concurrency token allows ImportMihomoLocalYaml and advances revision.
        match admin_handler
            .handle(
                IpcRequest::ImportMihomoLocalYaml {
                    name: "ok-local.yaml".into(),
                    yaml_content: "proxies: []\nrules:\n  - MATCH,DIRECT\n".into(),
                    expected_preset_id: Some(work_id),
                    expected_revision: Some(rev_work),
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::MihomoProfileSaved { .. } => {}
            other => panic!("expected MihomoProfileSaved, got {other:?}"),
        }
        let rev_after_local = engine.list_presets().revision;
        assert!(rev_after_local > rev_work);

        // 3. Reusing old rev_work for ImportMihomoShareLinks now conflicts, while rev_after_local succeeds.
        match admin_handler
            .handle(
                IpcRequest::ImportMihomoShareLinks {
                    name: "stale-after-local".into(),
                    links_text: "ss://YWVzLTEyOC1nY206cGFzc0AxOTguNTEuMTAwLjE6NDQz#Node1".into(),
                    activate: true,
                    expected_preset_id: Some(work_id),
                    expected_revision: Some(rev_work),
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::Error { message } => assert!(
                is_preset_changed_conflict(&message),
                "expected PRESET_CHANGED_CONFLICT, got: {message}"
            ),
            other => panic!("expected PRESET_CHANGED_CONFLICT error, got {other:?}"),
        }
        match admin_handler
            .handle(
                IpcRequest::ImportMihomoShareLinks {
                    name: "ok-links".into(),
                    links_text: "ss://YWVzLTEyOC1nY206cGFzc0AxOTguNTEuMTAwLjE6NDQz#Node1".into(),
                    activate: true,
                    expected_preset_id: Some(work_id),
                    expected_revision: Some(rev_after_local),
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::MihomoProfileSaved { .. } => {}
            other => panic!("expected MihomoProfileSaved, got {other:?}"),
        }
        let rev_after_share = engine.list_presets().revision;
        assert!(rev_after_share > rev_after_local);

        // 4. AddRemoteMihomoProfile with matching token passes optimistic concurrency check
        //    (fails on local HTTP fetch/connection, NOT PRESET_CHANGED_CONFLICT).
        match admin_handler
            .handle(
                IpcRequest::AddRemoteMihomoProfile {
                    name: Some("ok-token-remote".into()),
                    url: "http://127.0.0.1:1/sub.yaml".into(),
                    user_agent: None,
                    update_interval_minutes: 0,
                    use_proxy_for_update: false,
                    activate: true,
                    expected_preset_id: Some(work_id),
                    expected_revision: Some(rev_after_share),
                },
                pid,
                true,
            )
            .await
        {
            IpcResponse::Error { message } => assert!(
                !is_preset_changed_conflict(&message),
                "matching token must pass concurrency check, got conflict: {message}"
            ),
            IpcResponse::MihomoProfileSaved { .. } => {}
            other => panic!("unexpected response: {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pooled_ipc_servers_handle_24_concurrent_burst_requests() {
        // Control pipe pool burst
        let control_pipe = format!(r"\\.\pipe\AntlaneTestBurstCtrl_{}", std::process::id());
        let (tx_ctrl, rx_ctrl) = tokio::sync::watch::channel(false);
        let h_ctrl = Arc::new(MockHandler {
            blocked_pid: u32::MAX,
        });
        let p_ctrl = control_pipe.clone();
        let srv_ctrl = tokio::spawn(async move {
            let _ = run_ipc_server(h_ctrl, p_ctrl, None, rx_ctrl).await;
        });

        // Standard-user pipe pool burst
        let user_pipe = format!(r"\\.\pipe\AntlaneTestBurstUser_{}", std::process::id());
        let (tx_user, rx_user) = tokio::sync::watch::channel(false);
        let h_user = Arc::new(MockHandler {
            blocked_pid: u32::MAX,
        });
        let p_user = user_pipe.clone();
        let srv_user = tokio::spawn(async move {
            let _ = run_user_ipc_server(h_user, p_user, None, rx_user).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        let mut ctrl_tasks = tokio::task::JoinSet::new();
        for _ in 0..24 {
            let p = control_pipe.clone();
            ctrl_tasks.spawn(async move { send_single_ipc_request(&p, &IpcRequest::Ping).await });
        }
        while let Some(res) = ctrl_tasks.join_next().await {
            let resp = res.expect("join control client").expect("control burst request");
            assert!(matches!(resp, IpcResponse::Pong));
        }

        let mut user_tasks = tokio::task::JoinSet::new();
        for _ in 0..24 {
            let p = user_pipe.clone();
            user_tasks.spawn(async move { send_single_ipc_request(&p, &IpcRequest::Ping).await });
        }
        while let Some(res) = user_tasks.join_next().await {
            let resp = res.expect("join user client").expect("user burst request");
            assert!(matches!(resp, IpcResponse::Pong));
        }

        let _ = tx_ctrl.send(true);
        let _ = tx_user.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), srv_ctrl)
            .await
            .expect("control server shutdown should not hang");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), srv_user)
            .await
            .expect("user server shutdown should not hang");
    }
}
