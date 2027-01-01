mod app_log;
mod app_picker;
mod autostart;
mod exe_icon;
mod ipc_client;
mod notifications;
mod process_picker;
mod rule_file_resolver;
mod service_bootstrap;
mod shims;
mod single_instance;
mod themes;
mod tray;
mod ui_prefs;
mod updater;
mod view_state;

use antlane_common::{
    custom_proxy_mihomo_name, AiServiceProbeResult, AppConfig, AppRule, AutomationConfig,
    AutomationStatusSnapshot, BackupEnvelopeInfo, BackupImportResult, BackupPreview, BackupUiPrefs,
    ConfigPresetInput, ConnectionEvent, CustomListenerConfig, DefaultAppPolicy,
    DirectBypassConfig, EngineStatus,
    ExitIpInfo, GeoAssetInfo, IpcRequest, IpcResponse, MatchMode, MihomoConfig, MihomoCoreChannel,
    MihomoCoreUpdateCheckResult, MihomoCoreUpdateProgress, MihomoCoreUpdateTarget, MihomoLogLevel,
    MihomoMode, MihomoProfile, MihomoProxiesSnapshot, MihomoProxyProviderInfo, MihomoRuleItem,
    MihomoRuleProviderInfo, MinimalEngineStatus, PresetRegistrySnapshot, PresetSaveResult,
    PresetSwitchResult, ProfileBindableNodesEntry, ProcessLineageSnapshot, ProxyHealthStatus, ProxyServerConfig,
    RoutingTemplate,
    RoutingTemplateDetail, RuleAction, RuleDeleteResult, RuleExitGuardStatus, RuleSaveResult,
    RulesBatchSaveResult,
    RunningProcessInfo,
    SubscriptionRoutingSummary, SystemUpdaterProxyConfig, TrafficBucketWindow,
    TrafficStatsSnapshot, UserMihomoConfigPatch, WslProxyConfig, BUILTIN_MIHOMO_PROXY_ID,
};
use serde::Serialize;
use service_bootstrap::{
    BackendStartupStatus, ElevatedServiceAction, ServiceBootstrapState, WindowsServiceState,
};
use view_state::RelaunchViewState;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use tauri::{Emitter, Manager};
use uuid::Uuid;

struct ProfilesRefreshState {
    in_progress: AtomicBool,
    next_batch_id: AtomicU64,
    unacked_finished: Mutex<Option<ProfilesRefreshFinishedPayload>>,
}

impl ProfilesRefreshState {
    fn new() -> Self {
        Self {
            in_progress: AtomicBool::new(false),
            next_batch_id: AtomicU64::new(1),
            unacked_finished: Mutex::new(None),
        }
    }

    fn next_batch_id(&self) -> u64 {
        self.next_batch_id.fetch_add(1, Ordering::SeqCst)
    }

    fn clear_unacked(&self) {
        if let Ok(mut guard) = self.unacked_finished.lock() {
            *guard = None;
        }
    }

    fn record_unacked_finished(&self, payload: ProfilesRefreshFinishedPayload) {
        if let Ok(mut guard) = self.unacked_finished.lock() {
            *guard = Some(payload);
        }
    }

    fn snapshot(&self) -> ProfilesRefreshSnapshot {
        let in_progress = self.in_progress.load(Ordering::SeqCst);
        let finished = self
            .unacked_finished
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        ProfilesRefreshSnapshot {
            in_progress,
            finished,
        }
    }

    fn ack_finished(&self, batch_id: u64) {
        if let Ok(mut guard) = self.unacked_finished.lock() {
            if guard.as_ref().is_some_and(|p| p.batch_id == batch_id) {
                *guard = None;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ProfilesRefreshFinishedPayload {
    batch_id: u64,
    ids: Vec<Uuid>,
    errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ProfilesRefreshSnapshot {
    in_progress: bool,
    finished: Option<ProfilesRefreshFinishedPayload>,
}

struct ProfilesRefreshGuard {
    app: tauri::AppHandle,
    active: bool,
}

impl ProfilesRefreshGuard {
    fn new(app: tauri::AppHandle) -> Self {
        Self { app, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for ProfilesRefreshGuard {
    fn drop(&mut self) {
        if self.active {
            self.app
                .state::<ProfilesRefreshState>()
                .in_progress
                .store(false, Ordering::SeqCst);
            let _ = self.app.emit("profiles-refresh-state", false);
        }
    }
}

fn map_err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

#[tauri::command]
fn is_gui_elevated() -> bool {
    service_bootstrap::is_current_process_elevated()
}

#[tauri::command]
async fn get_minimal_status(app: tauri::AppHandle) -> Result<MinimalEngineStatus, String> {
    match ipc_client::get_minimal_status().await {
        Ok(data) => {
            tray::sync_from_minimal_status(&app, &data);
            Ok(data)
        }
        Err(err) => {
            tray::mark_service_offline(&app);
            Err(map_err(err))
        }
    }
}

fn resolve_relaunch_view_state(
    app: &tauri::AppHandle,
    view_state: Option<RelaunchViewState>,
) -> Option<RelaunchViewState> {
    view_state
        .and_then(RelaunchViewState::sanitize)
        .or_else(|| {
            if app.get_webview_window("main").is_some() {
                app.state::<tray::AppLifecycleState>().active_view_state()
            } else {
                None
            }
        })
}

#[tauri::command]
async fn relaunch_as_admin(
    app: tauri::AppHandle,
    view_state: Option<RelaunchViewState>,
) -> Result<(), String> {
    let locale = app.state::<tray::AppLifecycleState>().locale();
    let resolved_view = resolve_relaunch_view_state(&app, view_state);
    tokio::task::spawn_blocking(move || {
        service_bootstrap::relaunch_gui_as_admin(&app, locale, resolved_view)
    })
    .await
    .map_err(map_err)?
}

#[tauri::command]
async fn relaunch_as_standard_user(
    app: tauri::AppHandle,
    view_state: Option<RelaunchViewState>,
) -> Result<(), String> {
    let locale = app.state::<tray::AppLifecycleState>().locale();
    let resolved_view = resolve_relaunch_view_state(&app, view_state);
    tokio::task::spawn_blocking(move || {
        service_bootstrap::relaunch_gui_as_standard_user(&app, locale, resolved_view)
    })
    .await
    .map_err(map_err)?
}

#[tauri::command]
async fn get_status(
    app: tauri::AppHandle,
    include_dashboard_sockets: Option<bool>,
) -> Result<EngineStatus, String> {
    match ipc_client::get_status_with_dashboard(include_dashboard_sockets.unwrap_or(false)).await {
        Ok(data) => {
            tray::sync_from_engine_status(&app, &data);
            Ok(data)
        }
        Err(err) => {
            tray::mark_service_offline(&app);
            Err(map_err(err))
        }
    }
}

#[tauri::command]
async fn get_recent_events(since_id: u64, limit: usize) -> Result<Vec<ConnectionEvent>, String> {
    match ipc_client::request(IpcRequest::GetRecentEvents { since_id, limit })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Events { items } => Ok(items),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn get_process_lineage_snapshot() -> Result<ProcessLineageSnapshot, String> {
    match ipc_client::request(IpcRequest::GetProcessLineageSnapshot)
        .await
        .map_err(map_err)?
    {
        IpcResponse::ProcessLineageSnapshot { snapshot } => Ok(snapshot),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn clear_events() -> Result<(), String> {
    match ipc_client::request(IpcRequest::ClearEvents)
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn get_traffic_stats(
    buckets: Vec<TrafficBucketWindow>,
) -> Result<TrafficStatsSnapshot, String> {
    match ipc_client::request(IpcRequest::GetTrafficStats { buckets })
        .await
        .map_err(map_err)?
    {
        IpcResponse::TrafficStats { data } => Ok(*data),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn clear_traffic_stats() -> Result<(), String> {
    match ipc_client::request(IpcRequest::ClearTrafficStats)
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

fn map_check_exit_ip_error(message: String) -> String {
    if message.contains("unknown variant")
        || (message.contains("Invalid IPC request") && message.contains("check_exit_ip"))
    {
        return "当前运行的后台服务版本过旧，不支持代理出口 IP 探测，请先升级并重启 Antlane 服务"
            .to_string();
    }
    message
}

#[tauri::command]
async fn check_exit_ip() -> Result<ExitIpInfo, String> {
    match ipc_client::request_with_timeout(
        IpcRequest::CheckExitIp,
        std::time::Duration::from_secs(20),
    )
    .await
    .map_err(map_err)?
    {
        IpcResponse::ExitIp { data } => Ok(*data),
        IpcResponse::Error { message } => Err(map_check_exit_ip_error(message)),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn check_ai_exit_probes() -> Result<Option<Vec<AiServiceProbeResult>>, String> {
    match ipc_client::request_with_timeout(
        IpcRequest::CheckAiExitProbes,
        std::time::Duration::from_secs(10),
    )
    .await
    .map_err(map_err)?
    {
        IpcResponse::AiExitProbes { items } => Ok(Some(items)),
        IpcResponse::Error { message }
            if message.contains("unknown variant")
                || (message.contains("Invalid IPC request")
                    && message.contains("check_ai_exit_probes")) =>
        {
            Ok(None)
        }
        IpcResponse::Error { message } => Err(map_err(anyhow::anyhow!(message))),
        _ => Err("Unexpected IPC response".into()),
    }
}

const EXIT_PROBE_CACHE_TTL_MS: u64 = 180_000;

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[tauri::command]
fn get_cached_exit_probe(
    app: tauri::AppHandle,
    key: String,
) -> Option<tray::CachedExitProbeEntry> {
    app.state::<tray::AppLifecycleState>()
        .get_cached_exit_probe(&key, current_unix_ms(), EXIT_PROBE_CACHE_TTL_MS)
}

#[tauri::command]
fn set_cached_exit_probe(
    app: tauri::AppHandle,
    key: String,
    entry: tray::CachedExitProbeEntry,
) {
    app.state::<tray::AppLifecycleState>()
        .set_cached_exit_probe(key, entry);
}

#[tauri::command]
fn clear_cached_exit_probes(app: tauri::AppHandle) {
    app.state::<tray::AppLifecycleState>()
        .clear_cached_exit_probes();
}

#[tauri::command]
async fn probe_rule_exit(rule_id: Uuid) -> Result<RuleExitGuardStatus, String> {
    match ipc_client::request_with_timeout(
        IpcRequest::ProbeRuleExit { rule_id },
        std::time::Duration::from_secs(30),
    )
    .await
    .map_err(map_err)?
    {
        IpcResponse::RuleExitGuardStatus { data } => Ok(*data),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn accept_rule_exit_baseline(
    rule_id: Uuid,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<RuleExitGuardStatus, String> {
    match ipc_client::request(IpcRequest::AcceptRuleExitBaseline {
        rule_id,
        expected_preset_id,
        expected_revision,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::RuleExitGuardStatus { data } => Ok(*data),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn pause_rule_exit_guard(
    rule_id: Uuid,
    duration_minutes: u16,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<RuleExitGuardStatus, String> {
    match ipc_client::request(IpcRequest::PauseRuleExitGuard {
        rule_id,
        duration_minutes,
        expected_preset_id,
        expected_revision,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::RuleExitGuardStatus { data } => Ok(*data),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn set_engine_enabled(enabled: bool) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SetEngineEnabled { enabled })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn set_block_ipv6_on_proxy(enabled: bool) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SetBlockIpv6OnProxy { enabled })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn save_wsl_proxy_config(config: WslProxyConfig) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SaveWslProxyConfig { config })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn save_custom_listeners(listeners: Vec<CustomListenerConfig>) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SaveCustomListeners { listeners })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn refresh_wsl_status() -> Result<(), String> {
    match ipc_client::request(IpcRequest::RefreshWslStatus)
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn save_system_updater_config(config: SystemUpdaterProxyConfig) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SaveSystemUpdaterConfig { config })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn save_direct_bypass_config(config: DirectBypassConfig) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SaveDirectBypassConfig { config })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn flush_dns_cache() -> Result<(), String> {
    match ipc_client::request(IpcRequest::FlushDnsCache)
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

fn proxy_requires_v3_ipc(proxy: &ProxyServerConfig) -> bool {
    proxy.requires_mihomo_core()
}

fn proxy_requires_v2_ipc(proxy: &ProxyServerConfig) -> bool {
    proxy.tls
        || proxy
            .tls_server_name
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
}

fn is_unknown_v3_proxy_variant_error(message: &str) -> bool {
    (message.contains("unknown variant") && (message.contains("save_proxy_v3") || message.contains("test_proxy_v3")))
        || (message.contains("Invalid IPC request")
            && (message.contains("save_proxy_v3") || message.contains("test_proxy_v3")))
}

fn is_unknown_v2_proxy_variant_error(message: &str) -> bool {
    (message.contains("unknown variant") && (message.contains("save_proxy_v2") || message.contains("test_proxy_v2")))
        || (message.contains("Invalid IPC request")
            && (message.contains("save_proxy_v2") || message.contains("test_proxy_v2")))
}

#[cfg(test)]
fn should_fallback_v3_to_v2_proxy_ipc(proxy: &ProxyServerConfig, err_message: &str) -> bool {
    !proxy_requires_v3_ipc(proxy) && is_unknown_v3_proxy_variant_error(err_message)
}

fn should_fallback_to_legacy_proxy_ipc(proxy: &ProxyServerConfig, err_message: &str) -> bool {
    !proxy_requires_v3_ipc(proxy)
        && !proxy_requires_v2_ipc(proxy)
        && is_unknown_v2_proxy_variant_error(err_message)
}

fn map_proxy_v3_ipc_error(message: String) -> String {
    if is_unknown_v3_proxy_variant_error(&message) {
        return "当前运行的后台服务版本过旧，不支持多协议独立节点或前置中转，请先升级并重启 Antlane 服务后再保存或测试"
            .to_string();
    }
    message
}

fn map_proxy_v2_ipc_error(is_v2: bool, message: String) -> String {
    if is_v2 && is_unknown_v2_proxy_variant_error(&message) {
        return "当前运行的后台服务版本过旧，不支持 TLS 代理，请先升级并重启 Antlane 服务后再保存或测试 TLS 代理"
            .to_string();
    }
    message
}

#[tauri::command]
async fn parse_custom_proxy_node(
    input: String,
) -> Result<antlane_common::ParsedCustomProxyPreview, String> {
    match ipc_client::request(IpcRequest::ParseCustomProxyNode { input })
        .await
        .map_err(map_err)?
    {
        IpcResponse::ParsedCustomProxyNode(preview) => Ok(preview),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn preview_custom_proxy_group_sources(
    members: Vec<String>,
    sources: Vec<antlane_common::CustomProxyGroupSource>,
) -> Result<antlane_common::CustomProxyGroupSourcesPreview, String> {
    match ipc_client::request(IpcRequest::PreviewCustomProxyGroupSources { members, sources })
        .await
        .map_err(map_err)?
    {
        IpcResponse::CustomProxyGroupSourcesPreviewed { preview } => Ok(preview),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn save_proxy(proxy: ProxyServerConfig) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SaveProxyV3 {
        proxy: proxy.clone(),
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => {
            if is_unknown_v3_proxy_variant_error(&message) {
                if proxy_requires_v3_ipc(&proxy) {
                    return Err(map_proxy_v3_ipc_error(message));
                }
                match ipc_client::request(IpcRequest::SaveProxyV2 {
                    proxy: proxy.clone(),
                })
                .await
                .map_err(map_err)?
                {
                    IpcResponse::Ok => Ok(()),
                    IpcResponse::Error { message: v2_msg } => {
                        if should_fallback_to_legacy_proxy_ipc(&proxy, &v2_msg) {
                            match ipc_client::request(IpcRequest::SaveProxy { proxy })
                                .await
                                .map_err(map_err)?
                            {
                                IpcResponse::Ok => Ok(()),
                                IpcResponse::Error { message: v1_msg } => Err(v1_msg),
                                _ => Err("Unexpected IPC response".into()),
                            }
                        } else {
                            Err(map_proxy_v2_ipc_error(true, v2_msg))
                        }
                    }
                    _ => Err("Unexpected IPC response".into()),
                }
            } else {
                Err(message)
            }
        }
        _ => Err("Unexpected IPC response".into()),
    }
}

fn is_unknown_custom_proxy_group_variant_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("unknown variant")
        && (lower.contains("save_custom_proxy_group")
            || lower.contains("delete_custom_proxy_group"))
}

#[tauri::command]
async fn delete_proxy(proxy_id: Uuid) -> Result<(), String> {
    match ipc_client::request(IpcRequest::DeleteProxy { proxy_id })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn save_custom_proxy_group(
    group: antlane_common::CustomProxyGroupConfig,
) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SaveCustomProxyGroup { group })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => {
            if is_unknown_custom_proxy_group_variant_error(&message) {
                Err("当前后台服务版本过旧，不支持自定义代理组，请更新并重启 Antlane 服务后重试".into())
            } else {
                Err(message)
            }
        }
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn delete_custom_proxy_group(group_id: Uuid) -> Result<(), String> {
    match ipc_client::request(IpcRequest::DeleteCustomProxyGroup { group_id })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => {
            if is_unknown_custom_proxy_group_variant_error(&message) {
                Err("当前后台服务版本过旧，不支持自定义代理组，请更新并重启 Antlane 服务后重试".into())
            } else {
                Err(message)
            }
        }
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn test_proxy(proxy: ProxyServerConfig) -> Result<ProxyHealthStatus, String> {
    match ipc_client::request(IpcRequest::TestProxyV3 {
        proxy: proxy.clone(),
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::ProxyTested { result } => Ok(result),
        IpcResponse::Error { message } => {
            if is_unknown_v3_proxy_variant_error(&message) {
                if proxy_requires_v3_ipc(&proxy) {
                    return Err(map_proxy_v3_ipc_error(message));
                }
                match ipc_client::request(IpcRequest::TestProxyV2 {
                    proxy: proxy.clone(),
                })
                .await
                .map_err(map_err)?
                {
                    IpcResponse::ProxyTested { result } => Ok(result),
                    IpcResponse::Error { message: v2_msg } => {
                        if should_fallback_to_legacy_proxy_ipc(&proxy, &v2_msg) {
                            match ipc_client::request(IpcRequest::TestProxy { proxy })
                                .await
                                .map_err(map_err)?
                            {
                                IpcResponse::ProxyTested { result } => Ok(result),
                                IpcResponse::Error { message: v1_msg } => Err(v1_msg),
                                _ => Err("Unexpected IPC response".into()),
                            }
                        } else {
                            Err(map_proxy_v2_ipc_error(true, v2_msg))
                        }
                    }
                    _ => Err("Unexpected IPC response".into()),
                }
            } else {
                Err(message)
            }
        }
        _ => Err("Unexpected IPC response".into()),
    }
}

fn is_unknown_ipc_variant(message: &str, variant: &str) -> bool {
    message.contains("unknown variant")
        || (message.contains("Invalid IPC request") && message.contains(variant))
}

fn normalize_expected_rule_for_legacy_check(rule: &AppRule) -> AppRule {
    let mut normalized = rule.clone();
    normalized.pattern = AppConfig::normalize_pattern(normalized.match_mode, &normalized.pattern);
    if normalized.name.trim().is_empty() {
        normalized.name = match normalized.match_mode {
            MatchMode::ExecutablePath | MatchMode::ProcessName => {
                std::path::Path::new(&normalized.pattern)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&normalized.pattern)
                    .to_string()
            }
            MatchMode::DirectoryPrefix => normalized.pattern.clone(),
            MatchMode::PackageFamily => normalized
                .pattern
                .rsplit_once('_')
                .map(|(n, _)| n)
                .unwrap_or(&normalized.pattern)
                .to_string(),
        };
    }
    match normalized.action {
        RuleAction::Proxy { proxy_id } => {
            if proxy_id != BUILTIN_MIHOMO_PROXY_ID {
                normalized.action = RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                };
                normalized.mihomo_target = Some(custom_proxy_mihomo_name(proxy_id));
            } else {
                normalized.mihomo_target = normalized
                    .mihomo_target
                    .take()
                    .filter(|s| !s.trim().is_empty());
            }
        }
        RuleAction::Direct | RuleAction::Block => {
            normalized.mihomo_target = None;
            normalized.allow_quic = false;
            normalized.bypass_tailscale = false;
            normalized.bypass_lan_direct = false;
        }
    }
    normalized
}

fn is_legacy_save_wfp_apply_error(message: &str) -> bool {
    message.starts_with("规则已保存，但 WFP 内核网络锁应用失败")
}

fn is_legacy_delete_wfp_apply_error(message: &str) -> bool {
    message.starts_with("规则已删除，但 WFP 内核同步失败")
}

fn reconcile_legacy_save_error(
    requested: &AppRule,
    message: String,
    server_rules: Option<&[AppRule]>,
) -> Result<RuleSaveResult, String> {
    if !is_legacy_save_wfp_apply_error(&message) {
        return Err(message);
    }
    let expected = normalize_expected_rule_for_legacy_check(requested);
    if let Some(rules) = server_rules {
        if let Some(persisted) = rules.iter().find(|r| r.id == requested.id) {
            if *persisted == expected {
                return Ok(RuleSaveResult {
                    persisted: true,
                    rule: persisted.clone(),
                    apply_error: Some(message),
                });
            }
        }
    }
    Err(message)
}

fn reconcile_legacy_delete_error(
    rule_id: Uuid,
    message: String,
    server_rules: Option<&[AppRule]>,
) -> Result<RuleDeleteResult, String> {
    if !is_legacy_delete_wfp_apply_error(&message) {
        return Err(message);
    }
    if let Some(rules) = server_rules {
        if !rules.iter().any(|r| r.id == rule_id) {
            return Ok(RuleDeleteResult {
                persisted: true,
                rule_id,
                apply_error: Some(message),
            });
        }
    }
    Err(message)
}

async fn fetch_server_rules_for_legacy_reconcile() -> Option<Vec<AppRule>> {
    match ipc_client::request(IpcRequest::GetStatus {
        include_dashboard_sockets: false,
    })
    .await
    .ok()?
    {
        IpcResponse::Status { data } => Some(data.config.rules),
        _ => None,
    }
}

#[tauri::command]
async fn save_rule(
    rule: AppRule,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<RuleSaveResult, String> {
    match ipc_client::request(IpcRequest::SaveRuleV2 {
        rule: rule.clone(),
        expected_preset_id,
        expected_revision,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::RuleSaved { result } => Ok(*result),
        IpcResponse::Error { message } if is_unknown_ipc_variant(&message, "save_rule_v2") => {
            match ipc_client::request(IpcRequest::SaveRule {
                rule: rule.clone(),
                expected_preset_id,
                expected_revision,
            })
            .await
            .map_err(map_err)?
            {
                IpcResponse::Ok => Ok(RuleSaveResult {
                    persisted: true,
                    rule: normalize_expected_rule_for_legacy_check(&rule),
                    apply_error: None,
                }),
                IpcResponse::Error { message } => {
                    if !is_legacy_save_wfp_apply_error(&message) {
                        return Err(message);
                    }
                    let server_rules = fetch_server_rules_for_legacy_reconcile().await;
                    reconcile_legacy_save_error(&rule, message, server_rules.as_deref())
                }
                _ => Err("Unexpected IPC response".into()),
            }
        }
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn save_rules_batch(
    rules: Vec<AppRule>,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<RulesBatchSaveResult, String> {
    match ipc_client::request(IpcRequest::SaveRulesBatch {
        rules: rules.clone(),
        expected_preset_id,
        expected_revision,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::RulesBatchSaved { result } => Ok(*result),
        IpcResponse::Error { message } if is_unknown_ipc_variant(&message, "save_rules_batch") => {
            let mut saved_rules = Vec::with_capacity(rules.len());
            let mut apply_errors = Vec::new();
            for rule in rules {
                let res = save_rule(rule, expected_preset_id, expected_revision).await?;
                if let Some(err) = res.apply_error {
                    apply_errors.push(err);
                }
                saved_rules.push(res.rule);
            }
            Ok(RulesBatchSaveResult {
                persisted: true,
                rules: saved_rules,
                apply_error: if apply_errors.is_empty() {
                    None
                } else {
                    Some(apply_errors.join("；"))
                },
            })
        }
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn delete_rule(
    rule_id: Uuid,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<RuleDeleteResult, String> {
    match ipc_client::request(IpcRequest::DeleteRuleV2 {
        rule_id,
        expected_preset_id,
        expected_revision,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::RuleDeleted { result } => Ok(result),
        IpcResponse::Error { message } if is_unknown_ipc_variant(&message, "delete_rule_v2") => {
            match ipc_client::request(IpcRequest::DeleteRule {
                rule_id,
                expected_preset_id,
                expected_revision,
            })
            .await
            .map_err(map_err)?
            {
                IpcResponse::Ok => Ok(RuleDeleteResult {
                    persisted: true,
                    rule_id,
                    apply_error: None,
                }),
                IpcResponse::Error { message } => {
                    if !is_legacy_delete_wfp_apply_error(&message) {
                        return Err(message);
                    }
                    let server_rules = fetch_server_rules_for_legacy_reconcile().await;
                    reconcile_legacy_delete_error(rule_id, message, server_rules.as_deref())
                }
                _ => Err("Unexpected IPC response".into()),
            }
        }
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn emergency_unlock(app: tauri::AppHandle) -> Result<(), String> {
    if service_bootstrap::is_current_process_elevated() {
        if let Ok(resp) = ipc_client::request(IpcRequest::EmergencyUnlock).await {
            return match resp {
                IpcResponse::Ok => Ok(()),
                IpcResponse::Error { message } => Err(message),
                _ => Err("Unexpected IPC response".into()),
            };
        }
    }
    let locale = app.state::<tray::AppLifecycleState>().locale();
    app_log::warn(
        "Using elevated unlock-all helper for emergency_unlock (non-elevated GUI or service offline)",
    );
    // Service offline -> run elevated unlock-all directly via UAC and wait for exit code
    let res = tokio::task::spawn_blocking(move || {
        service_bootstrap::run_elevated_service_action_and_wait(
            ElevatedServiceAction::UnlockAll,
            locale,
            std::time::Duration::from_secs(30),
        )
    })
    .await
    .map_err(map_err)?;
    if let Err(ref e) = res {
        app_log::error(&format!("Elevated emergency_unlock failed: {e}"));
    } else {
        app_log::info("Elevated emergency_unlock succeeded");
    }
    res
}

#[tauri::command]
async fn sync_wfp() -> Result<(), String> {
    match ipc_client::request(IpcRequest::SyncWfp)
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn reload_windivert() -> Result<(), String> {
    match ipc_client::request(IpcRequest::ReloadWinDivert)
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
fn pick_executable() -> Option<String> {
    rfd::FileDialog::new()
        .add_filter("Windows Executable", &["exe"])
        .pick_file()
        .map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
async fn pick_rule_target_file(
    window: tauri::WebviewWindow,
) -> Result<Option<rule_file_resolver::ResolvedRuleTarget>, String> {
    let parent_hwnd = window.hwnd().ok().map(|h| h.0 as isize);
    tokio::task::spawn_blocking(move || {
        let Some(raw) = rule_file_resolver::pick_rule_target_file_dialog(parent_hwnd)? else {
            return Ok(None);
        };
        rule_file_resolver::resolve_rule_target_file(&raw).map(Some)
    })
    .await
    .map_err(map_err)?
}

#[tauri::command]
async fn resolve_rule_target_file(
    raw_path: String,
) -> Result<rule_file_resolver::ResolvedRuleTarget, String> {
    tokio::task::spawn_blocking(move || rule_file_resolver::resolve_rule_target_file(&raw_path))
        .await
        .map_err(map_err)?
}

#[tauri::command]
async fn inspect_rule_target_path(
    raw_path: String,
) -> Result<Option<rule_file_resolver::ResolvedRuleTarget>, String> {
    tokio::task::spawn_blocking(move || rule_file_resolver::inspect_pasted_rule_target(&raw_path))
        .await
        .map_err(map_err)
}

#[tauri::command]
fn pick_directory() -> Option<String> {
    rfd::FileDialog::new()
        .pick_folder()
        .map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
async fn save_mihomo_config(
    config: MihomoConfig,
    apply_bundled_binary_name: Option<bool>,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SaveMihomoConfig {
        config,
        apply_bundled_binary_name: apply_bundled_binary_name.unwrap_or(false),
        expected_preset_id,
        expected_revision,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn save_user_mihomo_config(
    patch: UserMihomoConfigPatch,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SaveUserMihomoConfig {
        patch,
        expected_preset_id,
        expected_revision,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[derive(Serialize)]
struct MihomoProfilesResult {
    items: Vec<MihomoProfile>,
    active_profile_id: Option<Uuid>,
}

#[derive(Serialize)]
struct MihomoDelayResultDto {
    name: String,
    delay_ms: Option<u64>,
    error: Option<String>,
}

#[derive(Serialize)]
struct RoutingTemplatesResult {
    items: Vec<RoutingTemplate>,
    active_template_id: Option<Uuid>,
    subscription_routing: Option<SubscriptionRoutingSummary>,
}

#[derive(Serialize)]
struct ExtractedRoutingTemplateResult {
    yaml_content: String,
    stripped_keys: Vec<String>,
}

#[derive(Serialize)]
struct SavedRoutingTemplateResult {
    template: RoutingTemplate,
    stripped_keys: Vec<String>,
}

#[derive(Serialize)]
struct PickedYamlFile {
    file_name: String,
    content: String,
}

async fn request_ok(req: IpcRequest) -> Result<(), String> {
    match ipc_client::request(req).await.map_err(map_err)? {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

async fn pick_regular_yaml_file(
    title: &str,
    max_bytes: u64,
    default_name: &str,
) -> Result<Option<(String, String)>, String> {
    let dialog_title = title.to_string();
    let picked = tokio::task::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&dialog_title)
            .add_filter("Clash YAML Config", &["yaml", "yml"])
            .pick_file()
    })
    .await
    .map_err(map_err)?;

    let Some(path_buf) = picked else {
        return Ok(None);
    };

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        let meta = tokio::fs::symlink_metadata(&path_buf)
            .await
            .map_err(|e| format!("Failed reading YAML file metadata: {e}"))?;
        if meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || !meta.is_file()
        {
            return Err("Selected path must be a regular non-symlink YAML file".into());
        }
        if meta.len() > max_bytes {
            let max_mb = max_bytes / (1024 * 1024);
            return Err(format!("YAML file exceeds {max_mb} MB size limit"));
        }
    }

    let yaml_content = tokio::fs::read_to_string(&path_buf)
        .await
        .map_err(|e| format!("Failed reading YAML file as UTF-8: {e}"))?;
    let name = path_buf
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(default_name)
        .to_string();

    Ok(Some((name, yaml_content)))
}

#[tauri::command]
async fn pick_and_import_mihomo_yaml(
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<Option<MihomoProfile>, String> {
    const MAX_YAML_BYTES: u64 = 6 * 1024 * 1024;
    let Some((name, yaml_content)) =
        pick_regular_yaml_file("Import Clash YAML", MAX_YAML_BYTES, "profile.yaml").await?
    else {
        return Ok(None);
    };

    ipc_client::import_mihomo_local_yaml(
        name,
        yaml_content,
        expected_preset_id,
        expected_revision,
    )
    .await
    .map(Some)
    .map_err(map_err)
}

#[tauri::command]
async fn pick_routing_template_yaml_file() -> Result<Option<PickedYamlFile>, String> {
    const MAX_TEMPLATE_BYTES: u64 = 2 * 1024 * 1024;
    let Some((file_name, content)) =
        pick_regular_yaml_file("Select Routing Template YAML", MAX_TEMPLATE_BYTES, "template.yaml")
            .await?
    else {
        return Ok(None);
    };
    Ok(Some(PickedYamlFile { file_name, content }))
}

#[tauri::command]
async fn list_mihomo_profiles() -> Result<MihomoProfilesResult, String> {
    match ipc_client::request(IpcRequest::ListMihomoProfiles)
        .await
        .map_err(map_err)?
    {
        IpcResponse::MihomoProfiles {
            items,
            active_profile_id,
        } => Ok(MihomoProfilesResult {
            items,
            active_profile_id,
        }),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn list_profile_bindable_nodes() -> Result<Vec<ProfileBindableNodesEntry>, String> {
    match ipc_client::request(IpcRequest::ListProfileBindableNodes)
        .await
        .map_err(map_err)?
    {
        IpcResponse::ProfileBindableNodes { items } => Ok(items),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn add_remote_mihomo_profile(
    name: Option<String>,
    url: String,
    user_agent: Option<String>,
    update_interval_minutes: u32,
    use_proxy_for_update: bool,
    activate: bool,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<MihomoProfile, String> {
    ipc_client::add_remote_mihomo_profile(
        name,
        url,
        user_agent,
        update_interval_minutes,
        use_proxy_for_update,
        activate,
        expected_preset_id,
        expected_revision,
    )
    .await
    .map_err(map_err)
}

#[tauri::command]
async fn update_mihomo_profile_meta(
    id: Uuid,
    name: String,
    url: Option<String>,
    user_agent: Option<String>,
    update_interval_minutes: u32,
    use_proxy_for_update: bool,
) -> Result<(), String> {
    match ipc_client::request(IpcRequest::UpdateMihomoProfileMeta {
        id,
        name,
        url,
        user_agent,
        update_interval_minutes,
        use_proxy_for_update,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn refresh_mihomo_profile(id: Uuid) -> Result<MihomoProfile, String> {
    match ipc_client::request(IpcRequest::RefreshMihomoProfile { id })
        .await
        .map_err(map_err)?
    {
        IpcResponse::MihomoProfileSaved { profile } => Ok(*profile),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
fn get_profiles_refresh_state(
    state: tauri::State<'_, ProfilesRefreshState>,
) -> ProfilesRefreshSnapshot {
    state.snapshot()
}

#[tauri::command]
fn ack_profiles_refresh(state: tauri::State<'_, ProfilesRefreshState>, batch_id: u64) {
    state.ack_finished(batch_id);
}

#[tauri::command]
async fn refresh_all_mihomo_profiles(
    app: tauri::AppHandle,
    ids: Vec<Uuid>,
) -> Result<Vec<String>, String> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let refresh_state = app.state::<ProfilesRefreshState>();
    if refresh_state
        .in_progress
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Ok(Vec::new());
    }
    let batch_id = refresh_state.next_batch_id();
    refresh_state.clear_unacked();
    let mut guard = ProfilesRefreshGuard::new(app.clone());
    let _ = app.emit("profiles-refresh-state", true);

    let task = tauri::async_runtime::spawn(async move {
        let mut errors = Vec::new();
        for id in &ids {
            match ipc_client::request(IpcRequest::RefreshMihomoProfile { id: *id }).await {
                Ok(IpcResponse::MihomoProfileSaved { .. }) => {}
                Ok(IpcResponse::Error { message }) => errors.push(message),
                Ok(_) => errors.push("Unexpected IPC response".to_string()),
                Err(err) => errors.push(map_err(err)),
            }
        }
        guard.disarm();
        let payload = ProfilesRefreshFinishedPayload {
            batch_id,
            ids,
            errors: errors.clone(),
        };
        let refresh_state = app.state::<ProfilesRefreshState>();
        refresh_state.record_unacked_finished(payload.clone());
        refresh_state.in_progress.store(false, Ordering::SeqCst);
        let _ = app.emit("profiles-refresh-state", false);
        let _ = app.emit("profiles-refresh-finished", payload);
        if !tray::is_main_window_visible(&app) {
            tray::refresh_from_ipc(app).await;
        }
        errors
    });
    task.await.map_err(map_err)
}

#[tauri::command]
async fn activate_mihomo_profile(
    id: Uuid,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<(), String> {
    match ipc_client::request(IpcRequest::ActivateMihomoProfile {
        id,
        expected_preset_id,
        expected_revision,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn delete_mihomo_profile(id: Uuid) -> Result<(), String> {
    match ipc_client::request(IpcRequest::DeleteMihomoProfile { id })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn list_routing_templates() -> Result<RoutingTemplatesResult, String> {
    match ipc_client::request(IpcRequest::ListRoutingTemplates)
        .await
        .map_err(map_err)?
    {
        IpcResponse::RoutingTemplates {
            items,
            active_template_id,
            subscription_routing,
        } => Ok(RoutingTemplatesResult {
            items,
            active_template_id,
            subscription_routing,
        }),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn get_routing_template(id: Option<Uuid>) -> Result<RoutingTemplateDetail, String> {
    match ipc_client::request(IpcRequest::GetRoutingTemplate { id })
        .await
        .map_err(map_err)?
    {
        IpcResponse::RoutingTemplateDetail { detail } => Ok(*detail),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn preview_extract_routing_template(
    yaml_content: String,
) -> Result<ExtractedRoutingTemplateResult, String> {
    match ipc_client::request(IpcRequest::PreviewExtractRoutingTemplate { yaml_content })
        .await
        .map_err(map_err)?
    {
        IpcResponse::ExtractedRoutingTemplate {
            yaml_content,
            stripped_keys,
        } => Ok(ExtractedRoutingTemplateResult {
            yaml_content,
            stripped_keys,
        }),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn save_routing_template(
    id: Option<Uuid>,
    name: String,
    description: String,
    yaml_content: String,
    apply: bool,
) -> Result<SavedRoutingTemplateResult, String> {
    match ipc_client::request(IpcRequest::SaveRoutingTemplate {
        id,
        name,
        description,
        yaml_content,
        apply,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::RoutingTemplateSaved {
            template,
            stripped_keys,
        } => Ok(SavedRoutingTemplateResult {
            template: *template,
            stripped_keys,
        }),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn duplicate_routing_template(
    source_id: Option<Uuid>,
    name: Option<String>,
) -> Result<SavedRoutingTemplateResult, String> {
    match ipc_client::request(IpcRequest::DuplicateRoutingTemplate { source_id, name })
        .await
        .map_err(map_err)?
    {
        IpcResponse::RoutingTemplateSaved {
            template,
            stripped_keys,
        } => Ok(SavedRoutingTemplateResult {
            template: *template,
            stripped_keys,
        }),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn apply_routing_template(
    id: Option<Uuid>,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<(), String> {
    request_ok(IpcRequest::ApplyRoutingTemplate {
        id,
        expected_preset_id,
        expected_revision,
    })
    .await
}

#[tauri::command]
async fn delete_routing_template(id: Uuid) -> Result<(), String> {
    request_ok(IpcRequest::DeleteRoutingTemplate { id }).await
}

#[tauri::command]
async fn set_mihomo_mode(
    mode: MihomoMode,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SetMihomoMode {
        mode,
        expected_preset_id,
        expected_revision,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn get_mihomo_proxies(app: tauri::AppHandle) -> Result<MihomoProxiesSnapshot, String> {
    match ipc_client::request(IpcRequest::GetMihomoProxies)
        .await
        .map_err(map_err)?
    {
        IpcResponse::MihomoProxies { data } => {
            tray::sync_from_proxies_snapshot(&app, &data);
            Ok(*data)
        }
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn select_mihomo_proxy(
    group: String,
    proxy: String,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SelectMihomoProxy {
        group,
        proxy,
        expected_preset_id,
        expected_revision,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn test_mihomo_proxy_delay(
    proxy: String,
    url: Option<String>,
    timeout_ms: Option<u32>,
) -> Result<MihomoDelayResultDto, String> {
    match ipc_client::request(IpcRequest::TestMihomoProxyDelay {
        proxy,
        url,
        timeout_ms,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::MihomoDelayResult {
            name,
            delay_ms,
            error,
        } => Ok(MihomoDelayResultDto {
            name,
            delay_ms,
            error,
        }),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn test_mihomo_group_delay(
    group: String,
    url: Option<String>,
    timeout_ms: Option<u32>,
) -> Result<HashMap<String, u64>, String> {
    match ipc_client::request(IpcRequest::TestMihomoGroupDelay {
        group,
        url,
        timeout_ms,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::MihomoGroupDelayResult { delays, .. } => Ok(delays),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn import_mihomo_share_links(
    name: String,
    links_text: String,
    activate: bool,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<MihomoProfile, String> {
    ipc_client::import_mihomo_share_links(
        name,
        links_text,
        activate,
        expected_preset_id,
        expected_revision,
    )
    .await
    .map_err(map_err)
}

#[tauri::command]
async fn get_mihomo_rules() -> Result<Vec<MihomoRuleItem>, String> {
    match ipc_client::request(IpcRequest::GetMihomoRules)
        .await
        .map_err(map_err)?
    {
        IpcResponse::MihomoRules { rules } => Ok(rules),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn get_mihomo_proxy_providers() -> Result<Vec<MihomoProxyProviderInfo>, String> {
    match ipc_client::request(IpcRequest::GetMihomoProxyProviders)
        .await
        .map_err(map_err)?
    {
        IpcResponse::MihomoProxyProviders { items } => Ok(items),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn update_mihomo_proxy_provider(
    name: String,
    expected_profile_id: Option<Uuid>,
    expected_runtime_config_generation: Option<u64>,
) -> Result<u64, String> {
    match ipc_client::request(IpcRequest::UpdateMihomoProxyProvider {
        name,
        expected_profile_id,
        expected_runtime_config_generation,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::MihomoProviderUpdated {
            runtime_config_generation,
        } => Ok(runtime_config_generation),
        IpcResponse::Ok => Ok(0),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn get_mihomo_rule_providers() -> Result<Vec<MihomoRuleProviderInfo>, String> {
    match ipc_client::request(IpcRequest::GetMihomoRuleProviders)
        .await
        .map_err(map_err)?
    {
        IpcResponse::MihomoRuleProviders { items } => Ok(items),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn update_mihomo_rule_provider(
    name: String,
    expected_profile_id: Option<Uuid>,
    expected_runtime_config_generation: Option<u64>,
) -> Result<u64, String> {
    match ipc_client::request(IpcRequest::UpdateMihomoRuleProvider {
        name,
        expected_profile_id,
        expected_runtime_config_generation,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::MihomoProviderUpdated {
            runtime_config_generation,
        } => Ok(runtime_config_generation),
        IpcResponse::Ok => Ok(0),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn list_geo_assets() -> Result<Vec<GeoAssetInfo>, String> {
    match ipc_client::request(IpcRequest::ListGeoAssets)
        .await
        .map_err(map_err)?
    {
        IpcResponse::GeoAssets { assets } => Ok(assets),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn update_geo_asset(name: String, use_proxy: bool) -> Result<Vec<GeoAssetInfo>, String> {
    match ipc_client::request_with_timeout(
        IpcRequest::UpdateGeoAsset { name, use_proxy },
        std::time::Duration::from_secs(90),
    )
    .await
    .map_err(map_err)?
    {
        IpcResponse::GeoAssets { assets } => Ok(assets),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn check_mihomo_core_update(
    channel: MihomoCoreChannel,
    use_proxy: bool,
) -> Result<MihomoCoreUpdateCheckResult, String> {
    match ipc_client::request_with_timeout(
        IpcRequest::CheckMihomoCoreUpdate { channel, use_proxy },
        std::time::Duration::from_secs(30),
    )
    .await
    .map_err(map_err)?
    {
        IpcResponse::MihomoCoreUpdateChecked { result } => Ok(*result),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn get_mihomo_core_update_progress() -> Result<MihomoCoreUpdateProgress, String> {
    match ipc_client::request(IpcRequest::GetMihomoCoreUpdateProgress)
        .await
        .map_err(map_err)?
    {
        IpcResponse::MihomoCoreUpdateProgress { progress } => Ok(*progress),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn start_mihomo_core_update(
    channel: MihomoCoreChannel,
    use_proxy: bool,
    expected_target: Option<MihomoCoreUpdateTarget>,
) -> Result<MihomoCoreUpdateProgress, String> {
    match ipc_client::request(IpcRequest::StartMihomoCoreUpdate {
        channel,
        use_proxy,
        expected_target,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::MihomoCoreUpdateProgress { progress } => {
            app_log::info(&format!(
                "Started Mihomo core update (channel={channel:?}, use_proxy={use_proxy})"
            ));
            Ok(*progress)
        }
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn reset_mihomo_managed_core() -> Result<(), String> {
    match ipc_client::request_with_timeout(
        IpcRequest::ResetMihomoManagedCore,
        std::time::Duration::from_secs(90),
    )
    .await
    .map_err(map_err)?
    {
        IpcResponse::Ok => {
            app_log::info("Reset Mihomo core back to bundled binary");
            Ok(())
        }
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4096
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Invalid external URL".into());
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| format!("Invalid URL: {e}"))?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("Only http:// or https:// URLs are allowed".into());
    }
    if parsed.host_str().map(|h| h.is_empty()).unwrap_or(true) {
        return Err("URL missing host".into());
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let op: Vec<u16> = "open\0".encode_utf16().collect();
        let file: Vec<u16> = parsed.as_str().encode_utf16().chain(std::iter::once(0)).collect();
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        } as isize;
        if rc <= 32 {
            return Err(format!("Failed opening URL in browser (code {rc})"));
        }
    }
    Ok(())
}

#[tauri::command]
async fn pick_and_set_custom_mihomo_binary(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let picked = tokio::task::spawn_blocking(|| {
        rfd::FileDialog::new()
            .add_filter("Windows Executable", &["exe"])
            .pick_file()
    })
    .await
    .map_err(map_err)?;

    let Some(path_buf) = picked else {
        return Ok(None);
    };
    let exe_str = path_buf.to_string_lossy().into_owned();
    let args = format!(
        "set-mihomo-binary --path {}",
        updater::format_windows_arg(&exe_str)
    );
    let locale = app.state::<tray::AppLifecycleState>().locale();
    let res = tokio::task::spawn_blocking(move || {
        service_bootstrap::run_elevated_service_args_and_wait(
            &args,
            locale,
            std::time::Duration::from_secs(90),
        )
    })
    .await
    .map_err(map_err)?;
    if let Err(e) = res {
        app_log::error(&format!("Setting custom mihomo binary failed: {e}"));
        return Err(e);
    }
    app_log::info(&format!("Custom mihomo binary updated: {exe_str}"));

    Ok(Some(exe_str))
}

#[tauri::command]
async fn reload_mihomo() -> Result<(), String> {
    match ipc_client::request(IpcRequest::ReloadMihomo)
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn get_mihomo_logs(limit: usize) -> Result<Vec<String>, String> {
    match ipc_client::request(IpcRequest::GetMihomoLogs { limit })
        .await
        .map_err(map_err)?
    {
        IpcResponse::MihomoLogs { lines } => Ok(lines),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn clear_mihomo_logs() -> Result<(), String> {
    match ipc_client::request(IpcRequest::ClearMihomoLogs)
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn set_mihomo_log_level(log_level: MihomoLogLevel) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SetMihomoLogLevel { log_level })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => {
            app_log::info(&format!(
                "Mihomo log level changed to '{}'",
                log_level.as_mihomo_str()
            ));
            Ok(())
        }
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn set_mihomo_bundled_binary_name(
    bundled_binary_name: Option<String>,
) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SetMihomoBundledBinaryName {
        bundled_binary_name: bundled_binary_name.clone(),
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::Ok => {
            app_log::info(&format!(
                "Mihomo bundled binary alias set to '{}'",
                bundled_binary_name.as_deref().unwrap_or("mihomo.exe")
            ));
            Ok(())
        }
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn get_service_logs(limit: usize) -> Result<Vec<String>, String> {
    match ipc_client::request(IpcRequest::GetServiceLogs { limit })
        .await
        .map_err(map_err)?
    {
        IpcResponse::ServiceLogs { lines } => Ok(lines),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn clear_service_logs() -> Result<(), String> {
    match ipc_client::request(IpcRequest::ClearServiceLogs)
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
fn get_app_logs(limit: usize) -> Vec<String> {
    app_log::recent_lines(limit)
}

#[tauri::command]
fn clear_app_logs() {
    app_log::clear_memory();
}

#[tauri::command]
async fn export_diagnostic_logs(
    content: String,
    default_name: String,
) -> Result<Option<String>, String> {
    const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;
    if content.len() > MAX_EXPORT_BYTES {
        return Err("Diagnostic log payload exceeds 16 MB limit".into());
    }

    let safe_name: String = default_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let file_name = if safe_name.is_empty() || safe_name.starts_with('.') {
        "antlane-diagnostic.log".to_string()
    } else {
        safe_name
    };

    let result = tokio::task::spawn_blocking(move || -> Result<Option<String>, String> {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Log File", &["log", "txt"])
            .set_file_name(&file_name)
            .save_file()
        else {
            return Ok(None);
        };
        std::fs::write(&path, content.as_bytes()).map_err(map_err)?;
        Ok(Some(path.to_string_lossy().into_owned()))
    })
    .await
    .map_err(map_err)??;

    if let Some(ref path_str) = result {
        app_log::info(&format!("Diagnostic logs exported to {path_str}"));
    }
    Ok(result)
}

#[derive(Debug, Clone, Serialize)]
struct PickedBackupFile {
    file_name: String,
    json_content: String,
    info: BackupEnvelopeInfo,
}

#[tauri::command]
async fn export_config_backup(
    app: tauri::AppHandle,
    encrypted: bool,
    passphrase: Option<String>,
    ui_prefs: Option<BackupUiPrefs>,
    default_name: String,
) -> Result<Option<String>, String> {
    if encrypted
        && passphrase
            .as_deref()
            .map(|p| p.chars().count() < 6)
            .unwrap_or(true)
    {
        return Err("加密备份密码长度至少需要 6 个字符".into());
    }

    let safe_name: String = default_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let mut file_name = if safe_name.is_empty() || safe_name.starts_with('.') {
        "antlane-backup.json".to_string()
    } else {
        safe_name
    };
    if !file_name.to_ascii_lowercase().ends_with(".json") {
        file_name.push_str(".json");
    }

    let picked_path = tokio::task::spawn_blocking(move || {
        rfd::FileDialog::new()
            .add_filter("Antlane Backup (JSON)", &["json"])
            .set_file_name(&file_name)
            .save_file()
    })
    .await
    .map_err(map_err)?;

    let Some(path) = picked_path else {
        return Ok(None);
    };

    let json_content = if !encrypted || service_bootstrap::is_current_process_elevated() {
        match ipc_client::request(IpcRequest::ExportBackup {
            encrypted,
            passphrase,
            ui_prefs,
        })
        .await
        .map_err(map_err)?
        {
            IpcResponse::BackupExported { json_content } => json_content,
            IpcResponse::Error { message } => return Err(message),
            _ => return Err("Unexpected IPC response".into()),
        }
    } else {
        let locale = app.state::<tray::AppLifecycleState>().locale();
        service_bootstrap::run_elevated_encrypted_backup_export(passphrase, ui_prefs, locale)
            .await?
    };

    let write_path = path.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let tmp_name = format!(
            "{}.{}.tmp",
            write_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("antlane-backup.json"),
            Uuid::new_v4().simple()
        );
        let tmp_path = write_path.with_file_name(tmp_name);
        if let Err(e) = std::fs::write(&tmp_path, json_content.as_bytes()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(map_err(e));
        }
        if std::fs::rename(&tmp_path, &write_path).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            std::fs::write(&write_path, json_content.as_bytes()).map_err(map_err)?;
        }
        Ok(())
    })
    .await
    .map_err(map_err)??;

    let path_str = path.to_string_lossy().into_owned();
    app_log::info(&format!(
        "Configuration backup exported (encrypted={encrypted}) to {path_str}"
    ));
    Ok(Some(path_str))
}

#[tauri::command]
async fn pick_backup_file() -> Result<Option<PickedBackupFile>, String> {
    const MAX_BACKUP_FILE_BYTES: u64 = 16 * 1024 * 1024;
    let picked = tokio::task::spawn_blocking(|| {
        rfd::FileDialog::new()
            .add_filter("Antlane Backup (JSON)", &["json"])
            .pick_file()
    })
    .await
    .map_err(map_err)?;

    let Some(path) = picked else {
        return Ok(None);
    };

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("backup.json")
        .to_string();

    let json_content = tokio::task::spawn_blocking(move || -> Result<String, String> {
        use std::io::Read as _;
        let file = std::fs::File::open(&path).map_err(map_err)?;
        let mut buf = Vec::new();
        file.take(MAX_BACKUP_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(map_err)?;
        if (buf.len() as u64) > MAX_BACKUP_FILE_BYTES {
            return Err("备份文件大小超过 16 MiB 上限".into());
        }
        String::from_utf8(buf).map_err(|_| "备份文件不是有效的 UTF-8 编码文本".to_string())
    })
    .await
    .map_err(map_err)??;

    let info = match ipc_client::request(IpcRequest::InspectBackup {
        json_content: json_content.clone(),
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::BackupInspected { info } => info,
        IpcResponse::Error { message } => return Err(message),
        _ => return Err("Unexpected IPC response".into()),
    };

    Ok(Some(PickedBackupFile {
        file_name,
        json_content,
        info,
    }))
}

#[tauri::command]
async fn preview_config_backup(
    json_content: String,
    passphrase: Option<String>,
) -> Result<BackupPreview, String> {
    match ipc_client::request(IpcRequest::PreviewBackup {
        json_content,
        passphrase,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::BackupPreviewed { preview } => Ok(*preview),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn import_config_backup(
    json_content: String,
    passphrase: Option<String>,
) -> Result<BackupImportResult, String> {
    match ipc_client::request(IpcRequest::ImportBackup {
        json_content,
        passphrase,
    })
    .await
    .map_err(map_err)?
    {
        IpcResponse::BackupImported { result } => {
            app_log::info(&format!(
                "Configuration backup restored: rules={}, proxies={}, profiles={}",
                result.rules_imported, result.custom_proxies_imported, result.profiles_imported
            ));
            Ok(*result)
        }
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn get_exe_icon(
    path: String,
    theme: Option<String>,
) -> Result<Option<exe_icon::ResolvedAppIcon>, String> {
    let icon_theme = exe_icon::IconTheme::from_opt_str(theme.as_deref());
    tokio::task::spawn_blocking(move || exe_icon::get_exe_icon(&path, icon_theme))
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn get_package_icon(
    package_family: String,
    theme: Option<String>,
) -> Result<Option<exe_icon::ResolvedAppIcon>, String> {
    let icon_theme = exe_icon::IconTheme::from_opt_str(theme.as_deref());
    tokio::task::spawn_blocking(move || exe_icon::get_package_icon(&package_family, icon_theme))
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn list_installed_apps() -> Result<Vec<app_picker::InstalledAppInfo>, String> {
    tokio::task::spawn_blocking(app_picker::list_installed_apps)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn list_running_processes() -> Result<Vec<RunningProcessInfo>, String> {
    let elevated = service_bootstrap::is_current_process_elevated();
    if elevated {
        if let Ok(Ok(IpcResponse::RunningProcesses { items })) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            ipc_client::request(IpcRequest::ListRunningProcesses),
        )
        .await
        {
            return Ok(items);
        }
    }
    tokio::task::spawn_blocking(move || {
        process_picker::list_running_processes_local_with_instances(elevated)
    })
    .await
    .map_err(map_err)
}

#[tauri::command]
fn set_window_theme(app: tauri::AppHandle, mode: String) -> Result<String, String> {
    tray::set_window_theme_mode(&app, &mode);
    if let Some(win) = app.get_webview_window("main") {
        let actual = match win.theme() {
            Ok(tauri::Theme::Light) => "light",
            _ => "dark",
        };
        return Ok(actual.to_string());
    }
    Ok(if ui_prefs::resolve_effective_is_light(&mode) {
        "light"
    } else {
        "dark"
    }
    .to_string())
}

#[tauri::command]
fn set_window_theme_palette(app: tauri::AppHandle, palette: String) -> String {
    tray::set_window_theme_palette(&app, &palette)
}

#[tauri::command]
fn list_custom_themes(
    app: tauri::AppHandle,
) -> Result<Vec<themes::InstalledCustomTheme>, String> {
    let dir = themes::themes_dir(&app)
        .ok_or_else(|| "无法解析自定义主题存储目录".to_string())?;
    themes::list_custom_themes_in_dir_result(&dir)
}

#[tauri::command]
async fn pick_and_preview_custom_theme(
    app: tauri::AppHandle,
) -> Result<Option<themes::CustomThemePreview>, String> {
    let picked = tokio::task::spawn_blocking(|| {
        rfd::FileDialog::new()
            .add_filter("Antlane Theme Pack (JSON)", &["json"])
            .pick_file()
    })
    .await
    .map_err(map_err)?;

    let Some(path) = picked else {
        return Ok(None);
    };

    let dir = themes::themes_dir(&app)
        .ok_or_else(|| "无法解析自定义主题存储目录".to_string())?;
    let raw_json = tokio::task::spawn_blocking(move || themes::read_theme_file_capped(&path))
        .await
        .map_err(map_err)??;
    let preview = themes::preview_custom_theme_in_dir(&dir, &raw_json)?;
    Ok(Some(preview))
}

#[tauri::command]
fn import_custom_theme(
    app: tauri::AppHandle,
    raw_json: String,
    apply_immediately: bool,
) -> Result<themes::InstalledCustomTheme, String> {
    let dir = themes::themes_dir(&app)
        .ok_or_else(|| "无法解析自定义主题存储目录".to_string())?;
    let installed = themes::import_custom_theme_in_dir(&dir, &raw_json)?;
    if apply_immediately {
        tray::set_window_theme_palette(&app, &installed.palette_id);
    }
    Ok(installed)
}

#[tauri::command]
fn delete_custom_theme(
    app: tauri::AppHandle,
    id: String,
) -> Result<themes::DeleteCustomThemeResult, String> {
    let dir = themes::themes_dir(&app)
        .ok_or_else(|| "无法解析自定义主题存储目录".to_string())?;
    let deleted_id = themes::delete_custom_theme_in_dir(&dir, &id)?;
    let deleted_palette_id = themes::palette_id_for_slug(&deleted_id);
    let current_palette = app.state::<tray::AppLifecycleState>().theme_palette();
    let (active_palette, fallback_to_default) = if current_palette == deleted_palette_id {
        let next = tray::set_window_theme_palette(&app, ui_prefs::DEFAULT_THEME_PALETTE);
        (next, true)
    } else {
        (current_palette, false)
    };
    Ok(themes::DeleteCustomThemeResult {
        deleted_id,
        active_palette,
        fallback_to_default,
    })
}

#[tauri::command]
async fn export_theme_template(base: String) -> Result<Option<String>, String> {
    let normalized_base = themes::template_base(&base);
    let default_name = themes::template_file_name(normalized_base);
    let content = themes::build_theme_template_json(normalized_base);
    save_theme_json_with_dialog(default_name, content).await
}

#[tauri::command]
async fn export_custom_theme(app: tauri::AppHandle, id: String) -> Result<Option<String>, String> {
    let dir = themes::themes_dir(&app)
        .ok_or_else(|| "无法解析自定义主题存储目录".to_string())?;
    let (slug, content) =
        tokio::task::spawn_blocking(move || themes::export_custom_theme_json_in_dir(&dir, &id))
            .await
            .map_err(map_err)??;
    save_theme_json_with_dialog(format!("{slug}.antlane-theme.json"), content).await
}

async fn save_theme_json_with_dialog(
    default_name: String,
    content: String,
) -> Result<Option<String>, String> {
    let picked = tokio::task::spawn_blocking(move || {
        rfd::FileDialog::new()
            .add_filter("Antlane Theme Pack (JSON)", &["json"])
            .set_file_name(default_name)
            .save_file()
    })
    .await
    .map_err(map_err)?;

    let Some(path) = picked else {
        return Ok(None);
    };
    tokio::task::spawn_blocking(move || std::fs::write(&path, content.as_bytes()).map(|_| path))
        .await
        .map_err(map_err)?
        .map(|p| Some(p.to_string_lossy().into_owned()))
        .map_err(map_err)
}

#[tauri::command]
fn is_window_mica_active(app: tauri::AppHandle) -> bool {
    app.state::<tray::AppLifecycleState>().is_mica_active()
}

#[tauri::command]
fn window_start_dragging(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(win) = app.get_webview_window("main") {
        win.start_dragging().map_err(map_err)?;
    }
    Ok(())
}

#[tauri::command]
fn window_minimize(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(win) = app.get_webview_window("main") {
        win.minimize().map_err(map_err)?;
    }
    Ok(())
}

#[tauri::command]
fn window_toggle_maximize(app: tauri::AppHandle) -> Result<bool, String> {
    if let Some(win) = app.get_webview_window("main") {
        if win.is_maximized().unwrap_or(false) {
            win.unmaximize().map_err(map_err)?;
        } else {
            win.maximize().map_err(map_err)?;
        }
        return Ok(win.is_maximized().unwrap_or(false));
    }
    Ok(false)
}

#[tauri::command]
fn window_close(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(win) = app.get_webview_window("main") {
        win.close().map_err(map_err)?;
    }
    Ok(())
}

#[tauri::command]
fn is_window_maximized(app: tauri::AppHandle) -> bool {
    app.get_webview_window("main")
        .and_then(|w| w.is_maximized().ok())
        .unwrap_or(false)
}

#[tauri::command]
fn set_active_view_state(app: tauri::AppHandle, view_state: RelaunchViewState) {
    app.state::<tray::AppLifecycleState>()
        .set_active_view_state(view_state);
}

#[tauri::command]
fn take_pending_navigation(app: tauri::AppHandle) -> Option<RelaunchViewState> {
    app.state::<tray::AppLifecycleState>()
        .claim_nav_listener_and_take_pending()
}

#[tauri::command]
fn mark_window_ready(app: tauri::AppHandle) {
    tray::mark_window_ready(&app);
}

#[tauri::command]
fn set_app_locale(app: tauri::AppHandle, locale: String) -> Result<(), String> {
    tray::apply_locale(&app, tray::AppLocale::from_tag(&locale)).map_err(map_err)
}

#[tauri::command]
fn get_startup_state(state: tauri::State<'_, ServiceBootstrapState>) -> BackendStartupStatus {
    state.snapshot()
}

#[tauri::command]
async fn start_daemon_elevated(app: tauri::AppHandle) -> Result<(), String> {
    service_bootstrap::ensure_service_running(app).await
}

#[tauri::command]
async fn get_windows_service_state() -> Result<WindowsServiceState, String> {
    tokio::task::spawn_blocking(service_bootstrap::query_windows_service_state)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn install_service_elevated(app: tauri::AppHandle) -> Result<WindowsServiceState, String> {
    service_bootstrap::install_service_and_wait(app).await
}

#[tauri::command]
async fn uninstall_service_elevated(app: tauri::AppHandle) -> Result<WindowsServiceState, String> {
    service_bootstrap::uninstall_service_and_wait(app).await
}

#[tauri::command]
fn get_app_version(app: tauri::AppHandle) -> String {
    app.package_info().version.to_string()
}

#[tauri::command]
fn get_autostart_enabled() -> Result<bool, String> {
    autostart::is_autostart_enabled()
}

#[tauri::command]
fn set_autostart_enabled(enabled: bool) -> Result<bool, String> {
    autostart::set_autostart_enabled(enabled)
}

#[tauri::command]
fn get_lightweight_mode(app: tauri::AppHandle) -> bool {
    app.state::<tray::AppLifecycleState>().lightweight_mode()
}

#[tauri::command]
fn set_lightweight_mode(app: tauri::AppHandle, enabled: bool) -> Result<bool, String> {
    tray::set_lightweight_mode(&app, enabled)
}

#[derive(Debug, Clone, Serialize)]
struct UiPrefsSummary {
    desktop_notifications_enabled: bool,
    lightweight_mode: bool,
    locale: String,
    theme_mode: String,
    theme_palette: String,
}

#[tauri::command]
fn get_ui_prefs(app: tauri::AppHandle) -> UiPrefsSummary {
    let lifecycle = app.state::<tray::AppLifecycleState>();
    UiPrefsSummary {
        desktop_notifications_enabled: lifecycle.desktop_notifications_enabled(),
        lightweight_mode: lifecycle.lightweight_mode(),
        locale: lifecycle.locale().as_tag().to_string(),
        theme_mode: lifecycle.theme_mode(),
        theme_palette: lifecycle.theme_palette(),
    }
}

#[tauri::command]
fn set_ui_prefs(
    app: tauri::AppHandle,
    desktop_notifications_enabled: Option<bool>,
    lightweight_mode: Option<bool>,
) -> Result<UiPrefsSummary, String> {
    if let Some(enabled) = desktop_notifications_enabled {
        tray::set_desktop_notifications_enabled(&app, enabled)?;
    }
    if let Some(lw) = lightweight_mode {
        tray::set_lightweight_mode(&app, lw)?;
    }
    Ok(get_ui_prefs(app))
}

#[tauri::command]
async fn send_test_notification(app: tauri::AppHandle) -> Result<(), String> {
    let locale = app.state::<tray::AppLifecycleState>().locale();
    let (title, body) = notifications::format_test_notification_toast(locale);
    tokio::task::spawn_blocking(move || notifications::show_toast(&title, &body))
        .await
        .map_err(map_err)?
}

#[tauri::command]
async fn check_for_updates(
    app: tauri::AppHandle,
    include_prerelease: bool,
    use_cache: Option<bool>,
    use_proxy: Option<bool>,
) -> Result<updater::UpdateCheckResult, String> {
    updater::check_for_updates(
        &app,
        include_prerelease,
        use_cache.unwrap_or(false),
        use_proxy.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn download_and_install_update(
    app: tauri::AppHandle,
    tag: String,
    use_proxy: Option<bool>,
) -> Result<(), String> {
    updater::download_and_install_update(app, tag, use_proxy.unwrap_or(false)).await
}

#[tauri::command]
async fn repair_bundled_mihomo(
    app: tauri::AppHandle,
    use_proxy: Option<bool>,
) -> Result<(), String> {
    let use_proxy = use_proxy.unwrap_or(false);
    app_log::info(&format!(
        "Starting bundled mihomo repair (use_proxy={use_proxy})"
    ));
    let res = updater::repair_bundled_mihomo(app, use_proxy).await;
    match &res {
        Ok(()) => app_log::info("Bundled mihomo repair launched updater"),
        Err(e) => app_log::error(&format!("Bundled mihomo repair failed: {e}")),
    }
    res
}

#[tauri::command]
fn get_cli_entrypoint_status() -> updater::CliEntrypointStatus {
    updater::get_cli_entrypoint_status()
}

#[tauri::command]
async fn repair_cli_launcher(
    app: tauri::AppHandle,
    use_proxy: Option<bool>,
) -> Result<(), String> {
    let use_proxy = use_proxy.unwrap_or(false);
    app_log::info(&format!(
        "Starting CLI entrypoint antlane.com repair (use_proxy={use_proxy})"
    ));
    let res = updater::repair_cli_launcher(app, use_proxy).await;
    match &res {
        Ok(()) => app_log::info("CLI entrypoint repair launched updater"),
        Err(e) => app_log::error(&format!("CLI entrypoint repair failed: {e}")),
    }
    res
}

#[tauri::command]
fn take_last_update_error() -> Option<String> {
    updater::take_last_update_error()
}

#[tauri::command]
async fn list_presets(app: tauri::AppHandle) -> Result<PresetRegistrySnapshot, String> {
    let snapshot = ipc_client::list_presets().await.map_err(map_err)?;
    tray::sync_from_preset_registry(&app, &snapshot);
    Ok(snapshot)
}

#[tauri::command]
async fn switch_preset(
    app: tauri::AppHandle,
    preset_id: Uuid,
) -> Result<PresetSwitchResult, String> {
    let result = ipc_client::switch_preset(preset_id).await.map_err(map_err)?;
    if result.committed {
        let handle = app.clone();
        tauri::async_runtime::spawn(async move {
            tray::refresh_from_ipc(handle).await;
        });
    }
    Ok(result)
}

#[tauri::command]
async fn save_preset(
    app: tauri::AppHandle,
    preset: ConfigPresetInput,
    clone_from_id: Option<Uuid>,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<PresetSaveResult, String> {
    let result = ipc_client::save_preset(
        preset,
        clone_from_id,
        expected_preset_id,
        expected_revision,
    )
    .await
    .map_err(map_err)?;
    if result.persisted {
        let handle = app.clone();
        tauri::async_runtime::spawn(async move {
            tray::refresh_from_ipc(handle).await;
        });
    }
    Ok(result)
}

#[tauri::command]
async fn duplicate_preset(
    app: tauri::AppHandle,
    source_preset_id: Uuid,
    name: String,
) -> Result<PresetSaveResult, String> {
    let result = ipc_client::duplicate_preset(source_preset_id, name)
        .await
        .map_err(map_err)?;
    if result.persisted {
        let handle = app.clone();
        tauri::async_runtime::spawn(async move {
            tray::refresh_from_ipc(handle).await;
        });
    }
    Ok(result)
}

#[tauri::command]
async fn delete_preset(
    app: tauri::AppHandle,
    preset_id: Uuid,
) -> Result<ipc_client::PresetDeleteResult, String> {
    let result = ipc_client::delete_preset(preset_id)
        .await
        .map_err(map_err)?;
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tray::refresh_from_ipc(handle).await;
    });
    Ok(result)
}

#[tauri::command]
async fn set_default_app_policy(
    policy: DefaultAppPolicy,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<PresetSaveResult, String> {
    ipc_client::set_default_app_policy(policy, expected_preset_id, expected_revision)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn get_automation_status() -> Result<AutomationStatusSnapshot, String> {
    ipc_client::get_automation_status().await.map_err(map_err)
}

#[tauri::command]
async fn save_automation_config(
    app: tauri::AppHandle,
    config: AutomationConfig,
) -> Result<AutomationStatusSnapshot, String> {
    let snapshot = ipc_client::save_automation_config(config)
        .await
        .map_err(map_err)?;
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tray::refresh_from_ipc(handle).await;
    });
    Ok(snapshot)
}

#[tauri::command]
async fn refresh_wifi_status(app: tauri::AppHandle) -> Result<AutomationStatusSnapshot, String> {
    let snapshot = ipc_client::refresh_wifi_status().await.map_err(map_err)?;
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tray::refresh_from_ipc(handle).await;
    });
    Ok(snapshot)
}

fn sanitize_webview_env() {
    #[cfg(all(target_os = "windows", not(debug_assertions)))]
    {
        for key in [
            "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
            "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
            "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
        ] {
            std::env::remove_var(key);
        }
    }
}

#[cfg(any(target_os = "windows", test))]
fn matches_origin(uri: &str, origin: &str) -> bool {
    if uri.len() < origin.len() || !uri[..origin.len()].eq_ignore_ascii_case(origin) {
        return false;
    }
    matches!(uri.as_bytes().get(origin.len()), None | Some(b'/' | b'?' | b'#'))
}

#[cfg(any(target_os = "windows", test))]
fn is_allowed_webview_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return true;
    }
    const PROD_ORIGINS: &[&str] = &[
        "http://tauri.localhost",
        "https://tauri.localhost",
        "tauri://localhost",
    ];
    if PROD_ORIGINS
        .iter()
        .any(|origin| matches_origin(trimmed, origin))
    {
        return true;
    }
    #[cfg(debug_assertions)]
    {
        const DEV_ORIGINS: &[&str] = &["http://localhost:1420", "http://127.0.0.1:1420"];
        if DEV_ORIGINS
            .iter()
            .any(|origin| matches_origin(trimmed, origin))
        {
            return true;
        }
    }
    false
}

pub(crate) fn harden_main_webview_window(window: &tauri::WebviewWindow) {
    let _ = window.with_webview(|webview| {
        #[cfg(target_os = "windows")]
        {
            use webview2_com::Microsoft::Web::WebView2::Win32::{
                ICoreWebView2Settings4, ICoreWebView2Settings5, ICoreWebView2Settings6,
            };
            use webview2_com::{
                take_pwstr, NavigationStartingEventHandler, NewWindowRequestedEventHandler,
            };
            use windows_core::{Interface, PWSTR};

            unsafe {
                if let Ok(core) = webview.controller().CoreWebView2() {
                    if let Ok(settings) = core.Settings() {
                        // Disable WebView2 native context menu, status bar, zoom control, and built-in error page
                        let _ = settings.SetAreDefaultContextMenusEnabled(false);
                        let _ = settings.SetIsStatusBarEnabled(false);
                        let _ = settings.SetIsZoomControlEnabled(false);
                        let _ = settings.SetIsBuiltInErrorPageEnabled(false);
                        if let Ok(settings4) = settings.cast::<ICoreWebView2Settings4>() {
                            let _ = settings4.SetIsGeneralAutofillEnabled(false);
                            let _ = settings4.SetIsPasswordAutosaveEnabled(false);
                        }
                        if let Ok(settings5) = settings.cast::<ICoreWebView2Settings5>() {
                            let _ = settings5.SetIsPinchZoomEnabled(false);
                        }
                        if let Ok(settings6) = settings.cast::<ICoreWebView2Settings6>() {
                            let _ = settings6.SetIsSwipeNavigationEnabled(false);
                        }
                        // Release builds: disable DevTools and browser accelerator keys (F12, Ctrl+Shift+I, F5, Ctrl+R, Ctrl+P, etc.)
                        // Standard text editing & clipboard shortcuts (Ctrl+C/V/X/A/Z) remain enabled by WebView2.
                        #[cfg(not(debug_assertions))]
                        {
                            use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Settings3;
                            let _ = settings.SetAreDevToolsEnabled(false);
                            if let Ok(settings3) = settings.cast::<ICoreWebView2Settings3>() {
                                let _ = settings3.SetAreBrowserAcceleratorKeysEnabled(false);
                            }
                        }
                    }

                    // Prevent opening popups or spawning secondary windows
                    let new_window_handler = NewWindowRequestedEventHandler::create(Box::new(
                        |_, args| {
                            if let Some(args) = args {
                                let _ = args.SetHandled(true);
                            }
                            Ok(())
                        },
                    ));
                    let mut new_window_token = Default::default();
                    let _ = core.add_NewWindowRequested(&new_window_handler, &mut new_window_token);

                    // Enforce strict navigation URI allowlist (blocks devtools://, edge://, view-source:, file://, external URLs)
                    let nav_handler = NavigationStartingEventHandler::create(Box::new(|_, args| {
                        if let Some(args) = args {
                            let mut uri_pwstr = PWSTR::null();
                            if args.Uri(&mut uri_pwstr).is_ok() {
                                let uri = take_pwstr(uri_pwstr);
                                if !is_allowed_webview_uri(&uri) {
                                    let _ = args.SetCancel(true);
                                }
                            }
                        }
                        Ok(())
                    }));
                    let mut nav_token = Default::default();
                    let _ = core.add_NavigationStarting(&nav_handler, &mut nav_token);
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = webview;
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    sanitize_webview_env();

    let takeover = std::env::args().any(|a| a == "--takeover-instance");
    let initial_view_state = if takeover {
        view_state::parse_restore_view_from_args(std::env::args())
    } else {
        None
    };
    let Some(instance_guard) = (if takeover {
        single_instance::SingleInstanceGuard::try_acquire_with_takeover(
            std::time::Duration::from_secs(5),
        )
    } else {
        single_instance::SingleInstanceGuard::try_acquire()
    }) else {
        return;
    };

    app_log::init();
    app_log::info(&format!(
        "Antlane desktop v{} started",
        env!("CARGO_PKG_VERSION")
    ));

    let app = tauri::Builder::default()
        .manage(instance_guard)
        .manage(tray::AppLifecycleState::new())
        .manage(ServiceBootstrapState::new())
        .manage(updater::UpdaterState::new())
        .manage(ProfilesRefreshState::new())
        .setup(move |app| {
            notifications::ensure_aumid_registered();
            let prefs = ui_prefs::load_prefs(app.handle());
            app.state::<tray::AppLifecycleState>()
                .init_from_prefs(&prefs);
            if !autostart::is_launched_with_autostart() {
                if let Some(view) = initial_view_state {
                    app.state::<tray::AppLifecycleState>()
                        .set_pending_view_state(view);
                }
            }
            tray::setup_tray(app)?;
            if !autostart::is_launched_with_autostart() {
                if let Err(err) = tray::create_main_window_now(app.handle()) {
                    app_log::error(&format!("Failed creating initial main window: {err}"));
                }
            } else {
                app_log::info("Launched with --autostart in lightweight mode (WebView deferred)");
            }
            let bg_tray_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                interval.tick().await;
                loop {
                    interval.tick().await;
                    if bg_tray_handle
                        .state::<tray::AppLifecycleState>()
                        .is_quitting()
                    {
                        break;
                    }
                    if !tray::is_main_window_visible(&bg_tray_handle) {
                        tray::refresh_from_ipc(bg_tray_handle.clone()).await;
                    }
                }
            });
            app.state::<single_instance::SingleInstanceGuard>()
                .spawn_activation_listener(app.handle().clone());
            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_secs(3));
                updater::cleanup_stale_update_dirs();
            });
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let _ = service_bootstrap::ensure_service_running(handle).await;
            });
            Ok(())
        })
        .on_window_event(tray::handle_window_event)
        .invoke_handler(tauri::generate_handler![
            is_gui_elevated,
            get_minimal_status,
            relaunch_as_admin,
            relaunch_as_standard_user,
            shims::get_shims_snapshot,
            shims::save_shim,
            shims::toggle_shim,
            shims::delete_shim,
            shims::set_shims_path_enabled,
            shims::sync_shims,
            shims::run_shims_doctor,
            shims::resolve_shim_command_candidates,
            get_status,
            get_startup_state,
            get_recent_events,
            get_process_lineage_snapshot,
            clear_events,
            get_traffic_stats,
            clear_traffic_stats,
            check_exit_ip,
            check_ai_exit_probes,
            get_cached_exit_probe,
            set_cached_exit_probe,
            clear_cached_exit_probes,
            probe_rule_exit,
            accept_rule_exit_baseline,
            pause_rule_exit_guard,
            set_engine_enabled,
            set_block_ipv6_on_proxy,
            save_system_updater_config,
            save_wsl_proxy_config,
            save_custom_listeners,
            refresh_wsl_status,
            save_direct_bypass_config,
            flush_dns_cache,
            save_proxy,
            parse_custom_proxy_node,
            preview_custom_proxy_group_sources,
            delete_proxy,
            save_custom_proxy_group,
            delete_custom_proxy_group,
            test_proxy,
            save_rule,
            save_rules_batch,
            delete_rule,
            emergency_unlock,
            sync_wfp,
            reload_windivert,
            pick_executable,
            pick_rule_target_file,
            resolve_rule_target_file,
            inspect_rule_target_path,
            pick_directory,
            save_mihomo_config,
            save_user_mihomo_config,
            pick_and_import_mihomo_yaml,
            pick_and_set_custom_mihomo_binary,
            reload_mihomo,
            get_mihomo_logs,
            clear_mihomo_logs,
            set_mihomo_log_level,
            set_mihomo_bundled_binary_name,
            get_service_logs,
            clear_service_logs,
            get_app_logs,
            clear_app_logs,
            export_diagnostic_logs,
            export_config_backup,
            pick_backup_file,
            preview_config_backup,
            import_config_backup,
            list_mihomo_profiles,
            list_profile_bindable_nodes,
            add_remote_mihomo_profile,
            update_mihomo_profile_meta,
            refresh_mihomo_profile,
            refresh_all_mihomo_profiles,
            get_profiles_refresh_state,
            ack_profiles_refresh,
            activate_mihomo_profile,
            delete_mihomo_profile,
            list_routing_templates,
            get_routing_template,
            preview_extract_routing_template,
            save_routing_template,
            duplicate_routing_template,
            apply_routing_template,
            delete_routing_template,
            pick_routing_template_yaml_file,
            set_mihomo_mode,
            get_mihomo_proxies,
            select_mihomo_proxy,
            test_mihomo_proxy_delay,
            test_mihomo_group_delay,
            import_mihomo_share_links,
            get_mihomo_rules,
            get_mihomo_proxy_providers,
            update_mihomo_proxy_provider,
            get_mihomo_rule_providers,
            update_mihomo_rule_provider,
            list_geo_assets,
            update_geo_asset,
            check_mihomo_core_update,
            get_mihomo_core_update_progress,
            start_mihomo_core_update,
            reset_mihomo_managed_core,
            open_external_url,
            get_exe_icon,
            get_package_icon,
            list_installed_apps,
            list_running_processes,
            start_daemon_elevated,
            get_windows_service_state,
            install_service_elevated,
            uninstall_service_elevated,
            set_window_theme,
            set_window_theme_palette,
            list_custom_themes,
            pick_and_preview_custom_theme,
            import_custom_theme,
            delete_custom_theme,
            export_theme_template,
            export_custom_theme,
            is_window_mica_active,
            window_start_dragging,
            window_minimize,
            window_toggle_maximize,
            window_close,
            is_window_maximized,
            set_app_locale,
            set_active_view_state,
            take_pending_navigation,
            mark_window_ready,
            get_app_version,
            get_autostart_enabled,
            set_autostart_enabled,
            get_lightweight_mode,
            set_lightweight_mode,
            get_ui_prefs,
            set_ui_prefs,
            send_test_notification,
            check_for_updates,
            download_and_install_update,
            repair_bundled_mihomo,
            get_cli_entrypoint_status,
            repair_cli_launcher,
            take_last_update_error,
            list_presets,
            switch_preset,
            save_preset,
            duplicate_preset,
            delete_preset,
            set_default_app_policy,
            get_automation_status,
            save_automation_config,
            refresh_wifi_status,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
            if code.is_none()
                && !app_handle
                    .state::<tray::AppLifecycleState>()
                    .is_quitting()
            {
                api.prevent_exit();
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{
        custom_proxy_mihomo_name, is_allowed_webview_uri, map_check_exit_ip_error,
        map_proxy_v2_ipc_error, map_proxy_v3_ipc_error, reconcile_legacy_delete_error,
        reconcile_legacy_save_error, should_fallback_to_legacy_proxy_ipc,
        should_fallback_v3_to_v2_proxy_ipc, AppRule, MatchMode, ProfilesRefreshFinishedPayload,
        ProfilesRefreshState, ProxyServerConfig, RuleAction, Uuid, BUILTIN_MIHOMO_PROXY_ID,
    };

    #[test]
    fn webview_uri_allowlist_blocks_devtools_and_untrusted_origins() {
        assert!(is_allowed_webview_uri("about:blank"));
        assert!(is_allowed_webview_uri("http://tauri.localhost"));
        assert!(is_allowed_webview_uri("http://tauri.localhost/"));
        assert!(is_allowed_webview_uri(
            "http://tauri.localhost/index.html?x=1"
        ));
        assert!(is_allowed_webview_uri("https://tauri.localhost/#settings"));
        assert!(is_allowed_webview_uri("tauri://localhost/"));

        assert!(!is_allowed_webview_uri("http://tauri.localhost.evil.com/"));
        assert!(!is_allowed_webview_uri("https://example.com"));
        assert!(!is_allowed_webview_uri("file:///C:/Windows/win.ini"));
        assert!(!is_allowed_webview_uri(
            "devtools://devtools/bundled/inspector.html"
        ));
        assert!(!is_allowed_webview_uri("edge://settings"));
        assert!(!is_allowed_webview_uri(
            "view-source:http://tauri.localhost/"
        ));
        assert!(!is_allowed_webview_uri("javascript:alert(1)"));
        assert!(!is_allowed_webview_uri(
            "data:text/html,<script></script>"
        ));
        assert!(!is_allowed_webview_uri(""));
    }

    #[test]
    fn profiles_refresh_state_tracks_and_acks_finished_payload_by_batch_id() {
        let state = ProfilesRefreshState::new();
        let initial = state.snapshot();
        assert!(!initial.in_progress);
        assert!(initial.finished.is_none());

        let id1 = uuid::Uuid::new_v4();
        let batch1 = state.next_batch_id();
        let payload1 = ProfilesRefreshFinishedPayload {
            batch_id: batch1,
            ids: vec![id1],
            errors: vec!["network timeout".to_string()],
        };
        state.record_unacked_finished(payload1.clone());

        // Non-destructive snapshot preserves unacked payload across repeated reads
        let snap1 = state.snapshot();
        let snap2 = state.snapshot();
        assert!(!snap1.in_progress);
        assert_eq!(snap1.finished, Some(payload1.clone()));
        assert_eq!(snap2.finished, Some(payload1));

        // Acking a mismatched batch ID does not clear the recorded payload
        state.ack_finished(batch1 + 1);
        assert!(state.snapshot().finished.is_some());

        // Acking the matching batch ID clears it
        state.ack_finished(batch1);
        assert!(state.snapshot().finished.is_none());

        // Starting a new batch clears any leftover unacked payload
        let batch2 = state.next_batch_id();
        assert!(batch2 > batch1);
        state.record_unacked_finished(ProfilesRefreshFinishedPayload {
            batch_id: batch2,
            ids: vec![id1],
            errors: vec!["old error".to_string()],
        });
        state.clear_unacked();
        assert!(state.snapshot().finished.is_none());
    }

    #[test]
    fn tls_proxy_requests_use_v2_first_and_only_fallback_for_plain_proxies() {
        let plain = ProxyServerConfig {
            id: uuid::Uuid::new_v4(),
            name: "Plain".into(),
            protocol: antlane_common::ProxyProtocol::Http,
            host: "198.51.100.1".into(),
            port: 8080,
            username: None,
            password: None,
            udp_enabled: false,
            probe_target: None,
            tls: false,
            tls_server_name: None,
            mihomo_type: None,
            mihomo_node_yaml: None,
            mihomo_node_summary: None,
            dialer_proxy: None,
        };
        let old_save_err = "Invalid IPC request: unknown variant `save_proxy_v2`, expected one of ...";
        let old_test_err = "Invalid IPC request: unknown variant `test_proxy_v2`, expected one of ...";

        assert!(should_fallback_to_legacy_proxy_ipc(&plain, old_save_err));
        assert!(should_fallback_to_legacy_proxy_ipc(&plain, old_test_err));
        assert!(!should_fallback_to_legacy_proxy_ipc(&plain, "permission denied"));

        let tls_proxy = ProxyServerConfig {
            tls: true,
            tls_server_name: Some("proxy.example.com".into()),
            ..plain.clone()
        };
        assert!(!should_fallback_to_legacy_proxy_ipc(&tls_proxy, old_save_err));
        assert!(!should_fallback_to_legacy_proxy_ipc(&tls_proxy, old_test_err));

        let sni_only = ProxyServerConfig {
            tls: false,
            tls_server_name: Some("proxy.example.com".into()),
            ..plain
        };
        assert!(!should_fallback_to_legacy_proxy_ipc(&sni_only, old_save_err));

        let mapped = map_proxy_v2_ipc_error(true, old_test_err.to_string());
        assert!(mapped.contains("不支持 TLS 代理"), "got: {mapped}");
        assert_eq!(
            map_proxy_v2_ipc_error(true, "other error".to_string()),
            "other error"
        );

        let old_exit_err = "Invalid IPC request: unknown variant `check_exit_ip`, expected one of ...";
        let mapped_exit = map_check_exit_ip_error(old_exit_err.to_string());
        assert!(mapped_exit.contains("不支持代理出口 IP 探测"), "got: {mapped_exit}");
        assert_eq!(
            map_check_exit_ip_error("network timeout".to_string()),
            "network timeout"
        );
    }

    #[test]
    fn p1_4_v3_proxy_ipc_fallback_ladder_refuses_downgrade_for_mihomo_node_and_dialer_proxy() {
        let plain = ProxyServerConfig {
            id: uuid::Uuid::new_v4(),
            name: "Plain".into(),
            protocol: antlane_common::ProxyProtocol::Socks5,
            host: "198.51.100.1".into(),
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
        let tls_only = ProxyServerConfig { tls: true, ..plain.clone() };
        let with_dp = ProxyServerConfig {
            dialer_proxy: Some("Relay".into()),
            ..plain.clone()
        };
        let mihomo_node = ProxyServerConfig {
            protocol: antlane_common::ProxyProtocol::MihomoNode,
            mihomo_type: Some("vless".into()),
            mihomo_node_yaml: Some("type: vless\n".into()),
            ..plain.clone()
        };

        let old_v3_save = "Invalid IPC request: unknown variant `save_proxy_v3`, expected one of ...";
        let old_v3_test = "Invalid IPC request: unknown variant `test_proxy_v3`, expected one of ...";

        assert!(should_fallback_v3_to_v2_proxy_ipc(&plain, old_v3_save));
        assert!(should_fallback_v3_to_v2_proxy_ipc(&tls_only, old_v3_save));
        assert!(!should_fallback_v3_to_v2_proxy_ipc(&with_dp, old_v3_save));
        assert!(!should_fallback_v3_to_v2_proxy_ipc(&mihomo_node, old_v3_test));
        assert!(!should_fallback_v3_to_v2_proxy_ipc(&plain, "permission denied"));
        assert!(!should_fallback_to_legacy_proxy_ipc(
            &with_dp,
            "Invalid IPC request: unknown variant `save_proxy_v2`"
        ));
        assert!(map_proxy_v3_ipc_error(old_v3_save.to_string()).contains("不支持多协议独立节点或前置中转"));
    }

    #[test]
    fn legacy_save_error_reconciles_partial_success_only_when_persisted_rule_matches() {
        let id1 = Uuid::new_v4();
        let req_ks_on = AppRule {
            id: id1,
            name: "KS".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "app.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };
        let persisted_same = req_ks_on.clone();
        let wfp_msg = "规则已保存，但 WFP 内核网络锁应用失败: mock".to_string();

        // 1. Kill Switch 0->1 persisted on server despite legacy error -> partial success.
        let ok_partial =
            reconcile_legacy_save_error(&req_ks_on, wfp_msg.clone(), Some(&[persisted_same]))
                .expect("matching persisted rule should reconcile as partial success");
        assert!(ok_partial.persisted);
        assert!(ok_partial.rule.kill_switch);
        assert_eq!(ok_partial.apply_error.as_deref(), Some(wfp_msg.as_str()));

        // 2. Not persisted (server still has kill_switch = false) -> keep Err.
        let server_old = AppRule {
            kill_switch: false,
            ..req_ks_on.clone()
        };
        assert_eq!(
            reconcile_legacy_save_error(&req_ks_on, wfp_msg.clone(), Some(&[server_old]))
                .unwrap_err(),
            wfp_msg
        );

        // 3. Normalized Direct rule + auto-name + custom proxy mapping matches server normalization.
        let custom_proxy_id = Uuid::new_v4();
        let req_custom = AppRule {
            id: Uuid::new_v4(),
            name: "".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "  Tool.EXE ".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: custom_proxy_id,
            },
            mihomo_target: None,
            allow_quic: true,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };
        let persisted_custom = AppRule {
            name: "tool.exe".into(),
            pattern: "tool.exe".into(),
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some(custom_proxy_mihomo_name(custom_proxy_id)),
            ..req_custom.clone()
        };
        let custom_partial = reconcile_legacy_save_error(
            &req_custom,
            wfp_msg.clone(),
            Some(&[persisted_custom.clone()]),
        )
        .expect("normalized custom proxy rule should match server");
        assert_eq!(custom_partial.rule, persisted_custom);

        let req_direct = AppRule {
            id: Uuid::new_v4(),
            name: "Direct".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "direct.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: Some("Proxy".into()),
            allow_quic: true,
            bypass_tailscale: true,
            bypass_lan_direct: true,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };
        let persisted_direct = AppRule {
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            ..req_direct.clone()
        };
        assert!(reconcile_legacy_save_error(
            &req_direct,
            wfp_msg.clone(),
            Some(&[persisted_direct]),
        )
        .is_ok());

        // 4. Status fetch failure -> Err.
        assert_eq!(
            reconcile_legacy_save_error(&req_ks_on, wfp_msg.clone(), None).unwrap_err(),
            wfp_msg
        );

        // 5. Ordinary disk write / config save error stays Err even if in-memory rules already match.
        let disk_err = "保存配置文件失败: Access is denied".to_string();
        assert_eq!(
            reconcile_legacy_save_error(
                &req_ks_on,
                disk_err.clone(),
                Some(&[req_ks_on.clone()]),
            )
            .unwrap_err(),
            disk_err
        );
    }

    #[test]
    fn legacy_delete_error_reconciles_partial_success_only_when_rule_absent() {
        let target_id = Uuid::new_v4();
        let other_id = Uuid::new_v4();
        let other_rule = AppRule {
            id: other_id,
            name: "Other".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "other.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
        };
        let wfp_msg = "规则已删除，但 WFP 内核同步失败: mock".to_string();

        // 1. Target rule is absent on server -> partial success.
        let ok_del = reconcile_legacy_delete_error(target_id, wfp_msg.clone(), Some(&[other_rule.clone()]))
            .expect("absent rule should reconcile delete as partial success");
        assert!(ok_del.persisted);
        assert_eq!(ok_del.rule_id, target_id);
        assert_eq!(ok_del.apply_error.as_deref(), Some(wfp_msg.as_str()));

        // 2. Target rule is still present on server -> Err.
        let still_there = AppRule {
            id: target_id,
            ..other_rule.clone()
        };
        assert_eq!(
            reconcile_legacy_delete_error(target_id, wfp_msg.clone(), Some(&[still_there]))
                .unwrap_err(),
            wfp_msg
        );

        // 3. Status fetch failure -> Err.
        assert_eq!(
            reconcile_legacy_delete_error(target_id, wfp_msg.clone(), None).unwrap_err(),
            wfp_msg
        );

        // 4. Disk write failure on old service (in-memory rule removed, disk unchanged) stays Err.
        let disk_err = "保存配置文件失败: Access is denied".to_string();
        assert_eq!(
            reconcile_legacy_delete_error(target_id, disk_err.clone(), Some(&[other_rule]))
                .unwrap_err(),
            disk_err
        );
    }
}
