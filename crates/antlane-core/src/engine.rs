use crate::interceptor::{
    extract_bootstrap_ips, EventSink, InterceptorCounters, RuntimeDnsState, SharedInterceptorState,
    WinDivertInterceptor, WslState, DEFAULT_RELAY_PORT,
};
use crate::mihomo::{
    capture_mihomo_pre_import_disk_snapshot, fetch_controller_connections, is_direct_like_outbound,
    is_loopback_host_str, is_valid_rule_target_input, resolve_system_updater_fallback_proxy_id,
    restore_mihomo_pre_import_disk_snapshot, KillSwitchRulePolicy, MihomoBackupRestoreError,
    MihomoConnectionsSnapshot, MihomoManager, MihomoPreImportDiskSnapshot,
    PresetMihomoSwitchOutcome, PresetMihomoSwitchPlan, PresetRuntimeSwitchError,
    RuleTargetBinding, SelectProxyOutcome, SystemUpdaterRuntimeRoute,
};
pub use crate::mihomo::validate_standard_user_mihomo_config_change;
use crate::mihomo_profiles::now_unix_ms;
use crate::nat_table::NatTable;
use crate::presets::{
    automation_config_path, check_optimistic_concurrency, clear_pending_selection_auth,
    collect_custom_proxy_references, collect_preset_custom_proxy_refs, determine_journal_commit_fact,
    disable_automation_enabled_on_disk, has_emergency_unlock_marker,
    load_automation_config_if_exists, load_or_migrate_presets, load_presets_registry,
    materialize_app_config_from_preset, materialize_mihomo_config_from_preset,
    pending_preset_switch_journal_path, presets_path, read_preset_switch_journal,
    remove_emergency_unlock_marker, remove_preset_switch_journal, save_automation_config_file,
    save_presets_registry, strip_pending_selection_auth_in_registry,
    unlock_all_presets_in_registry, unlock_app_config_for_emergency,
    write_emergency_unlock_marker, write_preset_switch_journal, JournalCommitFact,
    PresetSwitchJournal, PresetSwitchRollbackSnapshot, PresetSwitchStage,
};
use crate::process_tree::{
    find_direct_rule, is_process_alive_with_creation_time, query_live_process,
    query_process_user_sid, EphemeralRunSession, ProcessTreeTracker,
};
use crate::proxy_client::{lookup_exit_ip_via_proxy, probe_ai_exits_via_proxy, probe_proxy};
use crate::service_resolver::ServicePidResolver;
use crate::traffic_stats::{
    classify_mihomo_chains, traffic_stats_path, TrafficStatsCollector,
};
use crate::wfp::{write_wfp_audit_manifest, WfpManager};
use crate::windivert_ffi::WinDivertApi;
use antlane_common::{
    compile_valid_lan_targets, custom_proxy_mihomo_name, format_pending_recovery_required,
    is_run_session_id, is_valid_package_family_name,
    new_run_session_id, normalize_and_validate_direct_bypass_config, parse_custom_proxy_mihomo_name,
    AiServiceProbeResult, AppConfig, AppRule, AutomationConfig, AutomationRuntimeSummary,
    BackupEnvelopeInfo, BackupImportResult, BackupPreview, BackupUiPrefs, BackupWarning,
    ConfigPreset, ConfigPresetInput, ConnectionEvent, DefaultAppPolicy, DiagnosticsSnapshot,
    DirectBypassConfig, DnsProxyScope, EngineStatus, ExitIpInfo, GeoAssetInfo,
    GroupSelectionsState, MatchMode, MihomoConfig, MihomoCoreChannel, MihomoCoreSource,
    MihomoCoreUpdateCheckResult, MihomoCoreUpdatePhase, MihomoCoreUpdateProgress,
    MihomoCoreUpdateTarget, MihomoDnsConfig, MihomoMode, MihomoProfile, MihomoProxiesSnapshot,
    MihomoProxyProviderInfo, MihomoRuleItem, MihomoRuleProviderInfo, MinimalEngineStatus,
    MinimalPresetItem, PresetRegistry, PresetRegistrySnapshot, PresetSaveResult, PresetSummary,
    PresetSwitchResult, ProxyHealthStatus, ProxyProtocol, ProxyServerConfig, RoutingTemplate,
    RoutingTemplateDetail, RuleAction, RuleDeleteResult, RuleDirectBlockInfo, RuleSaveResult,
    RunSessionPolicy, RunningProcessInfo, SubscriptionRoutingSummary, SystemUpdaterProxyConfig,
    TrafficBucketWindow, TrafficStatsSnapshot, UserEngineStatus, UserMihomoConfigPatch,
    UserMihomoStatus, UserProxyInfo, WfpFilterRecord, WslProxyConfig, BUILTIN_MIHOMO_PROXY_ID,
    CUSTOM_PROXY_MIHOMO_PREFIX, DEFAULT_POLICY_RULE_ID, DEFAULT_PRESET_ID, MAX_PRESETS,
    MAX_PRESET_NAME_CHARS, MIXED_PORT_LISTENER_NAME, SYSTEM_UPDATER_RULE_ID,
    TRAFFIC_MIXED_PORT_KEY,
};
use anyhow::{anyhow, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tracing::{error, info, warn};
use uuid::Uuid;
use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPT_INTEGER_BLOB,
};
use windows_sys::Win32::Security::{
    SetFileSecurityW, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub use antlane_common::PASSWORD_MASK;

const MAX_ACTIVE_RUN_SESSIONS: usize = 64;
const MAX_RUN_SESSIONS_PER_USER: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSessionRegistration {
    pub session_id: Uuid,
    pub effective_target: Option<String>,
    pub shadowed_by_rule: Option<String>,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedRunPolicy {
    mihomo_target: Option<String>,
    display_target: Option<String>,
    warning: Option<String>,
}

struct RingEventSink {
    events: Mutex<VecDeque<ConnectionEvent>>,
    capacity: usize,
}

impl RingEventSink {
    fn new(capacity: usize) -> Self {
        Self {
            events: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
        }
    }

    fn recent(&self, since_id: u64, limit: usize) -> Vec<ConnectionEvent> {
        let guard = self.events.lock().unwrap();
        let mut items: Vec<ConnectionEvent> = guard
            .iter()
            .filter(|e| e.id > since_id)
            .cloned()
            .collect();
        if items.len() > limit {
            let start = items.len() - limit;
            items.drain(..start);
        }
        items
    }

    fn clear(&self) {
        self.events.lock().unwrap().clear();
    }
}

impl EventSink for RingEventSink {
    fn emit(&self, event: ConnectionEvent) {
        let mut guard = self.events.lock().unwrap();
        if guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(event);
    }
}

struct CachedGitHubBridge {
    port: u16,
    token: String,
    proxy: ProxyServerConfig,
    expires_at: std::time::Instant,
}

fn normalized_tls_server_name(proxy: &ProxyServerConfig) -> Option<String> {
    if !proxy.tls || proxy.protocol != ProxyProtocol::Http {
        return None;
    }
    proxy
        .tls_server_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}

fn is_valid_tls_sni(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn proxy_bridge_config_eq(a: &ProxyServerConfig, b: &ProxyServerConfig) -> bool {
    a.protocol == b.protocol
        && a.host == b.host
        && a.port == b.port
        && a.username == b.username
        && a.password == b.password
        && a.udp_enabled == b.udp_enabled
        && a.tls == b.tls
        && normalized_tls_server_name(a) == normalized_tls_server_name(b)
}

pub fn extract_mihomo_rule_bindings(rules: &[AppRule]) -> Vec<RuleTargetBinding> {
    rules
        .iter()
        .filter(|r| r.enabled)
        .filter(|r| {
            matches!(
                r.action,
                RuleAction::Proxy { proxy_id } if proxy_id == BUILTIN_MIHOMO_PROXY_ID
            )
        })
        .filter_map(|r| {
            let target = r.mihomo_target.as_deref().filter(|s| !s.trim().is_empty())?;
            Some(RuleTargetBinding {
                rule_id: r.id,
                target: target.to_string(),
            })
        })
        .collect()
}

pub fn extract_mihomo_rule_bindings_with_default(
    rules: &[AppRule],
    default_policy: &DefaultAppPolicy,
) -> Vec<RuleTargetBinding> {
    let mut bindings = extract_mihomo_rule_bindings(rules);
    if let DefaultAppPolicy::Proxy {
        mihomo_target: Some(ref target),
        ..
    } = default_policy
    {
        let trimmed = target.trim();
        if !trimmed.is_empty() {
            bindings.push(RuleTargetBinding {
                rule_id: DEFAULT_POLICY_RULE_ID,
                target: trimmed.to_string(),
            });
        }
    }
    bindings
}

pub fn has_non_ks_allow_quic_auto_with_default(
    rules: &[AppRule],
    default_policy: &DefaultAppPolicy,
) -> bool {
    has_non_ks_allow_quic_auto_rules(rules)
        || matches!(
            default_policy,
            DefaultAppPolicy::Proxy {
                mihomo_target: None,
                allow_quic: true,
            }
        )
        || matches!(
            default_policy,
            DefaultAppPolicy::Proxy {
                mihomo_target: Some(t),
                allow_quic: true,
            } if t.trim().is_empty()
        )
}

pub fn extract_mihomo_kill_switch_rules(rules: &[AppRule]) -> Vec<KillSwitchRulePolicy> {
    rules
        .iter()
        .filter(|r| r.enabled && r.kill_switch && r.id != SYSTEM_UPDATER_RULE_ID)
        .filter(|r| {
            matches!(
                r.action,
                RuleAction::Proxy { proxy_id } if proxy_id == BUILTIN_MIHOMO_PROXY_ID
            )
        })
        .map(|r| KillSwitchRulePolicy {
            rule_id: r.id,
            target: r
                .mihomo_target
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(ToString::to_string),
            allow_quic: r.allow_quic,
        })
        .collect()
}

pub fn has_non_ks_allow_quic_auto_rules(rules: &[AppRule]) -> bool {
    rules.iter().any(|r| {
        r.enabled
            && !r.kill_switch
            && r.allow_quic
            && r.id != SYSTEM_UPDATER_RULE_ID
            && matches!(
                r.action,
                RuleAction::Proxy { proxy_id } if proxy_id == BUILTIN_MIHOMO_PROXY_ID
            )
            && r.mihomo_target
                .as_deref()
                .map(str::trim)
                .map(str::is_empty)
                .unwrap_or(true)
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WfpAppliedGatewayState {
    Unsynced,
    Applied(Option<Vec<std::net::Ipv4Addr>>),
}

#[derive(Debug, Default)]
struct MihomoPolicyResyncState {
    dirty: bool,
    consecutive_failures: u32,
    next_retry_at: Option<std::time::Instant>,
}

enum WfpSyncBackend {
    Live,
    Mock {
        next_error: RwLock<Option<String>>,
    },
}

pub struct AntlaneEngine {
    config_path: PathBuf,
    state: Arc<SharedInterceptorState>,
    mihomo: Arc<MihomoManager>,
    traffic_stats: Arc<TrafficStatsCollector>,
    events: Arc<RingEventSink>,
    mixed_events: Arc<RingEventSink>,
    next_mixed_event_id: AtomicU64,
    seen_mixed_event_ids: Mutex<HashSet<String>>,
    windivert_loaded: AtomicBool,
    windivert_error: RwLock<Option<String>>,
    config_error: RwLock<Option<String>>,
    interceptor: AsyncMutex<Option<WinDivertInterceptor>>,
    wfp: AsyncMutex<Option<WfpManager>>,
    wfp_sync_backend: WfpSyncBackend,
    wfp_active: Arc<std::sync::atomic::AtomicBool>,
    persistent_rules: Arc<std::sync::atomic::AtomicUsize>,
    wfp_error: RwLock<Option<String>>,
    wfp_filters: RwLock<Vec<WfpFilterRecord>>,
    wfp_applied_default_gateways: RwLock<WfpAppliedGatewayState>,
    github_bridges: AsyncMutex<HashMap<Uuid, CachedGitHubBridge>>,
    rule_mutation_lock: AsyncMutex<()>,
    wsl_runtime_lock: AsyncMutex<()>,
    shutting_down: AtomicBool,
    mihomo_policy_resync: Mutex<MihomoPolicyResyncState>,
    mihomo_core_update_progress: Arc<RwLock<MihomoCoreUpdateProgress>>,
    mihomo_core_update_running: Arc<AtomicBool>,
    presets: RwLock<PresetRegistry>,
    automation_summary: RwLock<AutomationRuntimeSummary>,
    emergency_unlock_in_progress: AtomicBool,
    started_at_ms: u64,
    bg_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

fn default_fallback_preset_registry() -> PresetRegistry {
    PresetRegistry {
        active_preset_id: DEFAULT_PRESET_ID,
        revision: 1,
        presets: vec![ConfigPreset {
            id: DEFAULT_PRESET_ID,
            name: "Default".to_string(),
            default_app_policy: DefaultAppPolicy::default(),
            rules: Vec::new(),
            active_profile_id: None,
            active_routing_template_id: None,
            mihomo_mode: MihomoMode::default(),
            group_selections: HashMap::new(),
            group_selections_state: GroupSelectionsState::FreshBlank,
            allow_standard_user_switch: false,
            pending_selection_caller_elevated: None,
            pending_unverified_groups: Vec::new(),
            created_at_ms: 0,
            updated_at_ms: 0,
        }],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupJournalRecoveryKind {
    UncommittedRollback,
    CommittedRollForward,
}

struct StartupPresetsReconcileResult {
    presets: PresetRegistry,
    automation_summary: AutomationRuntimeSummary,
    resuming_emergency_unlock: bool,
    pending_startup_journal_recovery: Option<StartupJournalRecoveryKind>,
    emergency_unlock_persist_ok: bool,
}

fn startup_reconcile_config_and_presets(
    config_path: &Path,
    config: &mut AppConfig,
    config_error: &mut Option<String>,
    has_dpapi_decrypt_failure: bool,
    mihomo: &MihomoManager,
    defer_committed_journal_removal: bool,
) -> StartupPresetsReconcileResult {
    let resuming_emergency_unlock = has_emergency_unlock_marker(config_path);
    let can_persist = |cfg_err: &Option<String>| {
        should_persist_startup_migration(cfg_err.is_some(), has_dpapi_decrypt_failure)
    };
    let mut pending_startup_journal_recovery = None;
    let mut emergency_unlock_persist_ok = !resuming_emergency_unlock || config_error.is_none();
    let mut presets_opt: Option<PresetRegistry> = None;

    if resuming_emergency_unlock {
        let mut emerg_errs: Vec<String> = Vec::new();
        if let Err(e) = remove_preset_switch_journal(config_path) {
            emergency_unlock_persist_ok = false;
            emerg_errs.push(format!("清理预设切换恢复日志失败: {e}"));
        }
        if config_error.is_none() {
            let mut app_changed = unlock_app_config_for_emergency(config);
            if presets_path(config_path).exists() {
                match load_presets_registry(&presets_path(config_path)) {
                    Ok(Some(mut reg)) => {
                        let presets_changed = unlock_all_presets_in_registry(&mut reg);
                        if presets_changed > 0 {
                            if can_persist(config_error) {
                                if let Err(e) =
                                    save_presets_registry(&presets_path(config_path), &reg)
                                {
                                    emergency_unlock_persist_ok = false;
                                    emerg_errs.push(format!("保存解锁后的 presets.json 失败: {e}"));
                                }
                            } else {
                                emergency_unlock_persist_ok = false;
                                emerg_errs.push(
                                    "存在 DPAPI 解密失败，跳过保存 unlocked presets.json"
                                        .to_string(),
                                );
                            }
                        }
                        if let Some(active) =
                            reg.presets.iter().find(|p| p.id == reg.active_preset_id)
                        {
                            let mut materialized = config.clone();
                            materialize_app_config_from_preset(&mut materialized, active);
                            if materialized != *config {
                                *config = materialized;
                                app_changed += 1;
                            }
                        }
                        presets_opt = Some(reg);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        emergency_unlock_persist_ok = false;
                        emerg_errs.push(format!("读取 presets.json 失败: {e}"));
                    }
                }
            }
            if app_changed > 0 {
                if can_persist(config_error) {
                    if let Err(e) = save_config(config_path, config) {
                        emergency_unlock_persist_ok = false;
                        emerg_errs.push(format!("保存解锁后的 config.json 失败: {e}"));
                    }
                } else {
                    emergency_unlock_persist_ok = false;
                    emerg_errs.push(
                        "存在 DPAPI 解密失败，跳过保存 unlocked config.json".to_string(),
                    );
                }
            }
            if let Err(e) = disable_automation_enabled_on_disk(config_path) {
                emergency_unlock_persist_ok = false;
                emerg_errs.push(format!("停用 automation.json 失败: {e}"));
            }
            if !emerg_errs.is_empty() {
                let msg = format!(
                    "启动恢复紧急解锁状态失败（已保留紧急解锁标记）: {}",
                    emerg_errs.join("；")
                );
                warn!("{msg}");
                *config_error = Some(msg);
            }
        } else {
            emergency_unlock_persist_ok = false;
        }
    } else if config_error.is_none() {
        let journal_path = pending_preset_switch_journal_path(config_path);
        if journal_path.exists() {
            match read_preset_switch_journal(config_path) {
                Err(e) => {
                    let msg = format_pending_recovery_required(&format!(
                        "读取未完成的预设切换恢复日志失败: {e}"
                    ));
                    error!("{msg}");
                    *config_error = Some(msg);
                }
                Ok(None) => {}
                Ok(Some(journal)) => match load_presets_registry(&presets_path(config_path)) {
                    Err(e) => {
                        let msg = format_pending_recovery_required(&format!(
                            "存在预设切换恢复日志，但读取 presets.json 失败: {e}"
                        ));
                        error!("{msg}");
                        *config_error = Some(msg);
                    }
                    Ok(None) => {
                        let msg = format_pending_recovery_required(
                            "存在预设切换恢复日志，但 presets.json 不存在",
                        );
                        error!("{msg}");
                        *config_error = Some(msg);
                    }
                    Ok(Some(reg)) => match determine_journal_commit_fact(&journal, &reg) {
                        JournalCommitFact::UncommittedRollback => {
                            let mut proj_errs = Vec::new();
                            if let Some(active) =
                                reg.presets.iter().find(|p| p.id == reg.active_preset_id)
                            {
                                let mut materialized = config.clone();
                                materialize_app_config_from_preset(&mut materialized, active);
                                if materialized != *config {
                                    *config = materialized;
                                    if can_persist(config_error) {
                                        if let Err(e) = save_config(config_path, config) {
                                            proj_errs.push(format!("保存 config.json 失败: {e}"));
                                        }
                                    }
                                }
                                if let Err(e) = mihomo.reconcile_from_preset_on_startup(active) {
                                    proj_errs.push(format!("恢复 Mihomo 投影失败: {e}"));
                                }
                            }
                            if !proj_errs.is_empty() {
                                let msg = format_pending_recovery_required(&format!(
                                    "启动回滚未提交预设切换投影失败（已保留恢复日志）: {}",
                                    proj_errs.join("；")
                                ));
                                error!("{msg}");
                                *config_error = Some(msg);
                            } else if defer_committed_journal_removal {
                                pending_startup_journal_recovery =
                                    Some(StartupJournalRecoveryKind::UncommittedRollback);
                                presets_opt = Some(reg);
                            } else if let Err(e) = remove_preset_switch_journal(config_path) {
                                let msg = format_pending_recovery_required(&format!(
                                    "已回滚未提交的预设切换，但清理恢复日志失败: {e}"
                                ));
                                error!("{msg}");
                                *config_error = Some(msg);
                            } else {
                                presets_opt = Some(reg);
                            }
                        }
                        JournalCommitFact::CommittedRollForward => {
                            let mut proj_errs = Vec::new();
                            if let Some(active) =
                                reg.presets.iter().find(|p| p.id == reg.active_preset_id)
                            {
                                let mut materialized = config.clone();
                                materialize_app_config_from_preset(&mut materialized, active);
                                if materialized != *config {
                                    *config = materialized;
                                    if can_persist(config_error) {
                                        if let Err(e) = save_config(config_path, config) {
                                            proj_errs.push(format!("保存 config.json 失败: {e}"));
                                        }
                                    }
                                }
                                if let Err(e) = mihomo.reconcile_from_preset_on_startup(active) {
                                    proj_errs.push(format!("前滚 Mihomo 投影失败: {e}"));
                                }
                            }
                            if !proj_errs.is_empty() {
                                let msg = format_pending_recovery_required(&format!(
                                    "启动前滚已提交预设切换投影失败（已保留恢复日志）: {}",
                                    proj_errs.join("；")
                                ));
                                error!("{msg}");
                                *config_error = Some(msg);
                            } else if defer_committed_journal_removal {
                                pending_startup_journal_recovery =
                                    Some(StartupJournalRecoveryKind::CommittedRollForward);
                                presets_opt = Some(reg);
                            } else if let Err(e) = remove_preset_switch_journal(config_path) {
                                let msg = format_pending_recovery_required(&format!(
                                    "已向前完成预设切换，但清理恢复日志失败: {e}"
                                ));
                                error!("{msg}");
                                *config_error = Some(msg);
                            } else {
                                presets_opt = Some(reg);
                            }
                        }
                        JournalCommitFact::CorruptOrDiverged => {
                            let msg = format_pending_recovery_required(
                                "presets.json (active_preset_id, revision) 与未完成的预设切换日志不匹配",
                            );
                            error!("{msg}");
                            *config_error = Some(msg);
                        }
                    },
                },
            }
        }
    }

    let presets = if config_error.is_none() {
        let mut reg = match presets_opt {
            Some(r) => r,
            None => load_or_migrate_presets(
                config_path,
                config,
                &mihomo.config(),
                None,
                can_persist(config_error),
            )
            .map(|(r, _migrated)| r)
            .unwrap_or_else(|e| {
                let msg = format!("加载或迁移 presets.json 失败: {e}");
                error!("{msg}");
                *config_error = Some(msg);
                default_fallback_preset_registry()
            }),
        };
        if config_error.is_none() {
            let mut preset_rules_sanitized = 0usize;
            for p in &mut reg.presets {
                preset_rules_sanitized += sanitize_reserved_rule_ids_in_rules(&mut p.rules);
            }
            if preset_rules_sanitized > 0 && can_persist(config_error) {
                if let Err(e) = save_presets_registry(&presets_path(config_path), &reg) {
                    warn!("Failed persisting sanitized preset rule IDs on startup: {}", e);
                }
            }
            if let Some(active) = reg.presets.iter().find(|p| p.id == reg.active_preset_id) {
                let mut materialized = config.clone();
                materialize_app_config_from_preset(&mut materialized, active);
                if materialized != *config {
                    *config = materialized;
                    if can_persist(config_error) {
                        if let Err(e) = save_config(config_path, config) {
                            warn!("Failed reconciling config.json projection from active preset on startup: {}", e);
                        }
                    }
                }
                if let Err(e) = mihomo.reconcile_from_preset_on_startup(active) {
                    warn!("Failed reconciling mihomo projections from active preset on startup: {}", e);
                }
            }
        }
        reg
    } else {
        default_fallback_preset_registry()
    };

    let auto_enabled = load_automation_config_if_exists(config_path)
        .ok()
        .flatten()
        .map(|a| a.enabled && !resuming_emergency_unlock)
        .unwrap_or(false);
    let automation_summary = AutomationRuntimeSummary {
        enabled: auto_enabled,
        ..Default::default()
    };

    StartupPresetsReconcileResult {
        presets,
        automation_summary,
        resuming_emergency_unlock,
        pending_startup_journal_recovery,
        emergency_unlock_persist_ok,
    }
}

fn initialize_mihomo_startup_policies(mihomo: &MihomoManager, config: &AppConfig) {
    mihomo.set_initial_custom_proxies(config.proxies.clone());
    mihomo.set_initial_rule_policies(
        extract_mihomo_rule_bindings_with_default(&config.rules, &config.default_app_policy),
        extract_mihomo_kill_switch_rules(&config.rules),
        has_non_ks_allow_quic_auto_with_default(&config.rules, &config.default_app_policy),
    );
    mihomo.set_initial_system_updater(config.system_updater.clone(), config.default_proxy_id);
}

impl AntlaneEngine {
    pub fn default_config_path() -> PathBuf {
        if let Ok(program_data) = std::env::var("ProgramData") {
            let p = PathBuf::from(program_data).join("Antlane").join("config.json");
            return p;
        }
        PathBuf::from("config").join("antlane.json")
    }

    pub async fn start(config_path: Option<PathBuf>) -> Result<Arc<Self>> {
        let config_path = config_path.unwrap_or_else(Self::default_config_path);
        let (mut config, mut config_error, has_dpapi_decrypt_failure) =
            match load_config_state_with_recovery(&config_path) {
                ConfigLoadState::NotFound => (AppConfig::default(), None, false),
                ConfigLoadState::Loaded {
                    config,
                    has_dpapi_decrypt_failure,
                } => (config, None, has_dpapi_decrypt_failure),
                ConfigLoadState::Failed(err) => {
                    error!("{err}");
                    (AppConfig::default(), Some(err), false)
                }
            };
        let initial_config_load_failed = config_error.is_some();
        let mihomo_pid = Arc::new(AtomicU32::new(0));
        let mihomo = MihomoManager::new(&config_path, Arc::clone(&mihomo_pid));

        if !initial_config_load_failed {
            let sanitized_rule_ids = sanitize_reserved_rule_ids(&mut config);
            let (migrated_count, enabled_migrated) =
                migrate_legacy_external_proxy_rules(&mut config);
            if sanitized_rule_ids > 0 || migrated_count > 0 {
                if migrated_count > 0 {
                    info!(
                        "Migrated {migrated_count} legacy external-proxy config items ({enabled_migrated} enabled rules) to built-in mihomo"
                    );
                }
                if should_persist_startup_migration(
                    initial_config_load_failed,
                    has_dpapi_decrypt_failure,
                ) {
                    if let Err(e) = save_config(&config_path, &config) {
                        warn!(
                            "Failed persisting migrated config {}: {}",
                            config_path.display(),
                            e
                        );
                    }
                } else {
                    warn!(
                        "Skipping persisting startup migration to {} because DPAPI decryption failed for one or more proxy credentials",
                        config_path.display()
                    );
                }
                if enabled_migrated > 0 && !mihomo.config().enabled {
                    if let Err(e) = mihomo.enable_for_migration() {
                        warn!("Failed auto-enabling built-in mihomo during migration: {}", e);
                    }
                }
            }
        }

        let startup_presets = startup_reconcile_config_and_presets(
            &config_path,
            &mut config,
            &mut config_error,
            has_dpapi_decrypt_failure,
            &mihomo,
            true,
        );
        let config_load_failed = config_error.is_some();
        let resuming_emergency_unlock = startup_presets.resuming_emergency_unlock;
        let pending_startup_journal_recovery = startup_presets.pending_startup_journal_recovery;
        let emergency_unlock_persist_ok = startup_presets.emergency_unlock_persist_ok;

        mihomo.reconcile_managed_core_on_startup().await;
        let startup_alias_ok = match mihomo.sync_bundled_alias_on_startup().await {
            Ok(_) => true,
            Err(e) => {
                warn!("Failed syncing renamed built-in mihomo binary on startup: {}", e);
                false
            }
        };
        let mihomo_exe = if startup_alias_ok {
            mihomo.verified_wfp_exempt_binary_path()
        } else {
            None
        };

        let process_tree = Arc::new(ProcessTreeTracker::new());
        process_tree.set_block_ipv6_on_proxy(config.block_ipv6_on_proxy);
        process_tree.update_rules(&config.rules);
        let service_resolver = Arc::new(ServicePidResolver::new());

        let events = Arc::new(RingEventSink::new(1000));
        let event_sink: Arc<dyn EventSink> = events.clone();
        let traffic_stats = TrafficStatsCollector::load_or_new(traffic_stats_path(&config_path));

        let initial_health = HashMap::new();
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let initial_default_gateways =
            match tokio::task::spawn_blocking(crate::gateway::try_detect_default_ipv4_gateways)
                .await
            {
                Ok(Ok(gws)) => Some(gws),
                Ok(Err(code)) => {
                    warn!(
                        "Initial IPv4 default gateway detection failed (Win32 error {}); deferring wide-CIDR LAN bypass while exclude_default_gateway is enabled",
                        code
                    );
                    None
                }
                Err(e) => {
                    warn!(
                        "Initial IPv4 default gateway detection task failed: {}; deferring wide-CIDR LAN bypass while exclude_default_gateway is enabled",
                        e
                    );
                    None
                }
            };
        let initial_compiled_lan_targets =
            compile_valid_lan_targets(&config.direct_bypass.lan_targets);

        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(config.clone()),
            health: RwLock::new(initial_health),
            process_tree,
            service_resolver,
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink,
            next_event_id: std::sync::atomic::AtomicU64::new(0),
            next_flow_id: std::sync::atomic::AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid,
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(initial_default_gateways),
            compiled_lan_targets: RwLock::new(initial_compiled_lan_targets),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: Arc::clone(&traffic_stats),
        });

        let mut windivert_loaded = false;
        let mut windivert_error = None;
        let mut interceptor_opt = None;

        match WinDivertApi::load() {
            Ok(api) => {
                info!("Loaded WinDivert.dll from {}", api.loaded_path().display());
                match WinDivertInterceptor::start(api, Arc::clone(&state)).await {
                    Ok(interceptor) => {
                        windivert_loaded = true;
                        interceptor_opt = Some(interceptor);
                    }
                    Err(e) => {
                        error!("Failed starting WinDivert interceptor: {}", e);
                        windivert_error = Some(e.to_string());
                    }
                }
            }
            Err(e) => {
                error!("Failed loading WinDivert.dll: {}", e);
                windivert_error = Some(e.to_string());
            }
        }

        let relay_port = interceptor_opt.as_ref().map(|i| i.relay_port()).unwrap_or(DEFAULT_RELAY_PORT);

        let needs_wfp = config_needs_wfp(&config, mihomo_exe.as_deref());
        let mut wfp_opt = None;
        let mut wfp_active = false;
        let mut persistent_count = 0usize;
        let mut initial_wfp_error = None;
        let mut initial_wfp_filters = Vec::new();
        let mut target_executables = Vec::new();

        if resuming_emergency_unlock {
            warn!("Pending emergency unlock marker detected on startup; unlocking persistent WFP rules without reinstalling locks.");
            match WfpManager::unlock_all_persistent() {
                Ok(_) => {
                    if !config_load_failed && emergency_unlock_persist_ok {
                        if let Err(e) = remove_emergency_unlock_marker(&config_path) {
                            warn!("Failed clearing startup emergency unlock marker: {}", e);
                            config_error = Some(format!(
                                "紧急解锁已完成，但清理标记文件失败（已保留标记并暂停写入）: {e}"
                            ));
                        }
                    }
                }
                Err(e) => {
                    let err_msg = e.to_string();
                    warn!("Startup emergency WFP unlock failed: {}", err_msg);
                    initial_wfp_error = Some(err_msg);
                }
            }
            if let Ok(existing) = WfpManager::list_active_filters() {
                persistent_count = existing
                    .iter()
                    .filter(|f| f.persistent || f.boottime)
                    .count();
                wfp_active = !existing.is_empty();
                initial_wfp_filters = existing;
            }
        } else if config_load_failed {
            warn!("Config load failed; preserving existing WFP rules without startup sweep.");
            if let Ok(existing) = WfpManager::list_active_filters() {
                persistent_count = existing
                    .iter()
                    .filter(|f| f.persistent || f.boottime)
                    .count();
                wfp_active = !existing.is_empty();
                initial_wfp_filters = existing;
            }
        } else if needs_wfp {
            // Initialize WFP self-exemptions (including mihomo.exe) BEFORE starting the mihomo sidecar
            match WfpManager::initialize(relay_port, mihomo_exe.clone()) {
                Ok(wfp_mgr) => {
                    wfp_active = true;
                    wfp_opt = Some(wfp_mgr);
                }
                Err(e) => {
                    let err_msg = e.to_string();
                    warn!(
                        "WFP Kill Switch initialization failed (requires elevated Admin/SYSTEM): {}",
                        err_msg
                    );
                    initial_wfp_error = Some(err_msg);
                    if let Ok(existing) = WfpManager::list_active_filters() {
                        persistent_count = existing
                            .iter()
                            .filter(|f| f.persistent || f.boottime)
                            .count();
                        wfp_active = !existing.is_empty();
                        initial_wfp_filters = existing;
                    }
                }
            }
        } else if should_sweep_wfp_on_startup(config_load_failed, needs_wfp) {
            match WfpManager::has_any_managed_objects() {
                Ok(true) => {
                    info!("No active Kill Switch or Block rules configured; sweeping leftover Antlane/AgentWall WFP objects.");
                    if let Err(e) = WfpManager::unlock_all_persistent() {
                        let err_msg = e.to_string();
                        warn!("Startup WFP sweep failed: {}", err_msg);
                        initial_wfp_error = Some(err_msg);
                    }
                }
                Ok(false) => {}
                Err(e) => {
                    warn!("Skipping startup WFP check (requires elevated Admin/SYSTEM): {}", e);
                }
            }
            if let Ok(existing) = WfpManager::list_active_filters() {
                persistent_count = existing
                    .iter()
                    .filter(|f| f.persistent || f.boottime)
                    .count();
                wfp_active = !existing.is_empty();
                initial_wfp_filters = existing;
            }
        }

        initialize_mihomo_startup_policies(&mihomo, &config);
        let initial_wsl_env = crate::wsl::detect_wsl_environment();
        if !config_load_failed
            && migrate_wsl_proxy_startup_config(
                &mut config,
                &mihomo.config(),
                relay_port,
                initial_wsl_env.resolved_mode,
            )
        {
            *state.config.write().unwrap() = config.clone();
            if should_persist_startup_migration(config_load_failed, has_dpapi_decrypt_failure) {
                if let Err(e) = save_config(&config_path, &config) {
                    warn!(
                        "Failed persisting migrated WSL proxy config {}: {}",
                        config_path.display(),
                        e
                    );
                }
            } else {
                warn!(
                    "Skipping persisting migrated WSL proxy config to {} because DPAPI decryption failed for one or more proxy credentials",
                    config_path.display()
                );
            }
        }
        *state.wsl.adapters.write().unwrap() = initial_wsl_env.adapters.clone();
        let initial_wsl_listen_ips: Vec<String> = if config.wsl_proxy.enabled {
            initial_wsl_env
                .adapters
                .iter()
                .map(|a| a.host_ip.to_string())
                .collect()
        } else {
            Vec::new()
        };
        *state.wsl.status.write().unwrap() = crate::wsl::build_runtime_status(
            &config.wsl_proxy,
            &initial_wsl_env,
            false,
            false,
            None,
            Vec::new(),
            false,
            None,
        );
        mihomo.set_initial_wsl_proxy(
            config.wsl_proxy.clone(),
            initial_wsl_listen_ips,
            initial_wsl_env.resolved_mode,
        );
        if resuming_emergency_unlock {
            // Startup emergency WFP unlock was already executed above; do not start sidecar locks.
        } else if config_load_failed {
            if mihomo.config().enabled {
                warn!("Config load failed; skipping built-in mihomo auto-start until configuration is recovered.");
            }
        } else if mihomo.config().enabled {
            if let Err(e) = mihomo.start(config.block_ipv6_on_proxy).await {
                warn!("Failed starting built-in mihomo sidecar: {}", e);
            }
            apply_mihomo_runtime_snapshot_to_state(
                &state,
                mihomo.runtime_proxy(),
                mihomo.runtime_target_ports(),
                mihomo.runtime_quic_rules_port(),
                mihomo.runtime_ks_rules_port(),
                mihomo.runtime_ks_quic_rules_port(),
                mihomo.runtime_ks_target_ports(),
                mihomo.runtime_direct_blocked_rules(),
                mihomo.runtime_ks_strict_epoch(),
                mihomo.runtime_system_updater_port(),
                mihomo.runtime_system_updater_route(),
                mihomo.runtime_wsl_port(),
                mihomo.runtime_wsl_route(),
            );
        }
        if !config_load_failed && (mihomo.config().enabled || config_references_builtin_mihomo(&config)) {
            let mihomo_health = mihomo.probe_health().await;
            state
                .health
                .write()
                .unwrap()
                .insert(BUILTIN_MIHOMO_PROXY_ID, mihomo_health);
        }

        let mut initial_wfp_applied_gateways = WfpAppliedGatewayState::Unsynced;
        if let Some(wfp_mgr) = wfp_opt.as_mut() {
            let health_snapshot = state.health.read().unwrap().clone();
            let direct_blocked_ids: HashSet<Uuid> = state
                .mihomo_direct_blocked_rules
                .read()
                .unwrap()
                .keys()
                .copied()
                .collect();
            let default_gateways = state.current_default_gateways_opt();
            match wfp_mgr.sync_rules(
                &config,
                windivert_loaded,
                &health_snapshot,
                &direct_blocked_ids,
                default_gateways.as_deref(),
            ) {
                Ok(report) => {
                    persistent_count = report.persistent_count;
                    initial_wfp_filters = report.filters;
                    target_executables = report.target_executables;
                    initial_wfp_applied_gateways =
                        WfpAppliedGatewayState::Applied(default_gateways);
                }
                Err(e) => {
                    let err_msg = e.to_string();
                    warn!("Initial WFP rule sync failed: {}", err_msg);
                    initial_wfp_error = Some(err_msg);
                    if let Ok(existing) = WfpManager::list_active_filters() {
                        persistent_count = existing
                            .iter()
                            .filter(|f| f.persistent || f.boottime)
                            .count();
                        initial_wfp_filters = existing;
                    }
                }
            }
        }

        if !resuming_emergency_unlock && !config_load_failed {
            if let Err(e) =
                write_wfp_audit_manifest(&config_path, &target_executables, &initial_wfp_filters)
            {
                warn!("Failed writing WFP audit manifest: {}", e);
            }
        }

        let engine = Arc::new(Self {
            config_path,
            state,
            mihomo,
            traffic_stats,
            events,
            windivert_loaded: AtomicBool::new(windivert_loaded),
            windivert_error: RwLock::new(windivert_error),
            config_error: RwLock::new(config_error),
            interceptor: AsyncMutex::new(interceptor_opt),
            wfp: AsyncMutex::new(wfp_opt),
            wfp_sync_backend: WfpSyncBackend::Live,
            wfp_active: Arc::new(std::sync::atomic::AtomicBool::new(wfp_active)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(persistent_count)),
            wfp_error: RwLock::new(initial_wfp_error),
            wfp_filters: RwLock::new(initial_wfp_filters),
            wfp_applied_default_gateways: RwLock::new(initial_wfp_applied_gateways),
            github_bridges: AsyncMutex::new(HashMap::new()),
            mixed_events: Arc::new(RingEventSink::new(1000)),
            next_mixed_event_id: AtomicU64::new(0),
            seen_mixed_event_ids: Mutex::new(HashSet::new()),
            rule_mutation_lock: AsyncMutex::new(()),
            wsl_runtime_lock: AsyncMutex::new(()),
            shutting_down: AtomicBool::new(false),
            mihomo_policy_resync: Mutex::new(MihomoPolicyResyncState::default()),
            mihomo_core_update_progress: Arc::new(RwLock::new(MihomoCoreUpdateProgress::default())),
            mihomo_core_update_running: Arc::new(AtomicBool::new(false)),
            presets: RwLock::new(startup_presets.presets),
            automation_summary: RwLock::new(startup_presets.automation_summary),
            emergency_unlock_in_progress: AtomicBool::new(false),
            started_at_ms: now_unix_ms(),
            bg_tasks: Mutex::new(Vec::new()),
        });

        engine.sync_dns_state();
        let has_startup_config_error = engine.config_error.read().unwrap().is_some();
        if let Some(recovery_kind) = pending_startup_journal_recovery {
            if !config_load_failed && !has_startup_config_error {
                engine.complete_startup_journal_recovery(recovery_kind).await;
            }
        }
        engine.reconcile_pending_preset_selections_if_needed().await;
        engine.spawn_background_workers();
        if !config_load_failed
            && engine.state.config.read().unwrap().wsl_proxy.enabled
        {
            if let Err(e) = engine.refresh_wsl_status().await {
                warn!("Initial WSL proxy runtime sync failed: {}", e);
            }
        }
        Ok(engine)
    }

    #[doc(hidden)]
    pub fn new_offline_for_test(config_path: PathBuf) -> Arc<Self> {
        Self::new_offline_for_test_inner(config_path, false).0
    }

    #[cfg(test)]
    fn new_offline_with_deferred_journal_for_test(
        config_path: PathBuf,
    ) -> (Arc<Self>, Option<StartupJournalRecoveryKind>) {
        Self::new_offline_for_test_inner(config_path, true)
    }

    fn new_offline_for_test_inner(
        config_path: PathBuf,
        defer_committed_journal_removal: bool,
    ) -> (Arc<Self>, Option<StartupJournalRecoveryKind>) {
        let (mut config, mut initial_config_error, has_dpapi_decrypt_failure) =
            match load_config_state_with_recovery(&config_path) {
                ConfigLoadState::Loaded {
                    config,
                    has_dpapi_decrypt_failure,
                } => (config, None, has_dpapi_decrypt_failure),
                ConfigLoadState::NotFound => (AppConfig::default(), None, false),
                ConfigLoadState::Failed(err) => (AppConfig::default(), Some(err), false),
            };
        let mihomo_pid = Arc::new(AtomicU32::new(0));
        let mihomo = MihomoManager::new(&config_path, Arc::clone(&mihomo_pid));
        let startup_presets = startup_reconcile_config_and_presets(
            &config_path,
            &mut config,
            &mut initial_config_error,
            has_dpapi_decrypt_failure,
            &mihomo,
            defer_committed_journal_removal,
        );
        if startup_presets.resuming_emergency_unlock
            && initial_config_error.is_none()
            && startup_presets.emergency_unlock_persist_ok
        {
            let _ = remove_emergency_unlock_marker(&config_path);
        }
        initialize_mihomo_startup_policies(&mihomo, &config);
        mihomo.set_initial_wsl_proxy(
            config.wsl_proxy.clone(),
            Vec::new(),
            antlane_common::ipc::WslNetworkMode::NotDetected,
        );

        let process_tree = Arc::new(ProcessTreeTracker::new());
        process_tree.set_block_ipv6_on_proxy(config.block_ipv6_on_proxy);
        process_tree.update_rules(&config.rules);
        let initial_compiled_lan_targets =
            compile_valid_lan_targets(&config.direct_bypass.lan_targets);
        let events = Arc::new(RingEventSink::new(100));
        let event_sink: Arc<dyn EventSink> = events.clone();
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(config),
            health: RwLock::new(HashMap::new()),
            process_tree,
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink,
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid,
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(initial_compiled_lan_targets),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        });

        let engine = Arc::new(Self {
            config_path,
            state,
            mihomo,
            traffic_stats: TrafficStatsCollector::new_in_memory(),
            events,
            windivert_loaded: AtomicBool::new(false),
            windivert_error: RwLock::new(None),
            config_error: RwLock::new(initial_config_error),
            interceptor: AsyncMutex::new(None),
            wfp: AsyncMutex::new(None),
            wfp_sync_backend: WfpSyncBackend::Mock {
                next_error: RwLock::new(None),
            },
            wfp_active: Arc::new(AtomicBool::new(false)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            wfp_error: RwLock::new(None),
            wfp_filters: RwLock::new(Vec::new()),
            wfp_applied_default_gateways: RwLock::new(WfpAppliedGatewayState::Unsynced),
            github_bridges: AsyncMutex::new(HashMap::new()),
            mixed_events: Arc::new(RingEventSink::new(100)),
            next_mixed_event_id: AtomicU64::new(0),
            seen_mixed_event_ids: Mutex::new(HashSet::new()),
            rule_mutation_lock: AsyncMutex::new(()),
            wsl_runtime_lock: AsyncMutex::new(()),
            shutting_down: AtomicBool::new(false),
            mihomo_policy_resync: Mutex::new(MihomoPolicyResyncState::default()),
            mihomo_core_update_progress: Arc::new(RwLock::new(MihomoCoreUpdateProgress::default())),
            mihomo_core_update_running: Arc::new(AtomicBool::new(false)),
            presets: RwLock::new(startup_presets.presets),
            automation_summary: RwLock::new(startup_presets.automation_summary),
            emergency_unlock_in_progress: AtomicBool::new(false),
            started_at_ms: 0,
            bg_tasks: Mutex::new(Vec::new()),
        });
        (engine, startup_presets.pending_startup_journal_recovery)
    }

    fn spawn_background_workers(self: &Arc<Self>) {
        let mut tasks = self.bg_tasks.lock().unwrap();

        // 1. Process snapshot & NAT cleanup every 1 second
        let eng1 = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            let mut last_roots_epoch =
                crate::process_tree::refresh_registered_windowsapps_roots_if_expired();
            loop {
                ticker.tick().await;
                let cur_roots_epoch =
                    crate::process_tree::refresh_registered_windowsapps_roots_if_expired();
                eng1.state.process_tree.refresh_snapshot();
                eng1.reap_exited_run_sessions().await;
                eng1.state.process_tree.attach_matching_running_roots();
                if cur_roots_epoch != last_roots_epoch {
                    last_roots_epoch = cur_roots_epoch;
                    eng1.state.clear_caches();
                }
                eng1.state.service_resolver.refresh_snapshot();
                eng1.state.nat_table.prune_expired(Duration::from_secs(60));
                eng1.state.wsl.nat_table.prune_expired(Duration::from_secs(60));
                let now = std::time::Instant::now();
                eng1.state
                    .tcp_bypass
                    .retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(300));
                eng1.state.prune_idle_udp_flows(Duration::from_secs(300));
                eng1.state
                    .udp_relays
                    .retain(|_, ch| ch.is_recent(now, Duration::from_secs(65)));
                eng1.state
                    .ipv6_log_last
                    .retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(30));
                eng1.state
                    .dns_inflight
                    .retain(|_, entry| now.duration_since(entry.created_at) < Duration::from_secs(10));
                eng1.state
                    .dns_log_last
                    .retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(30));
                eng1.state
                    .prune_direct_bypass_log_last(Duration::from_secs(30));
            }
        }));

        // 2. Upstream proxy health monitor every 5 seconds -> dynamically triggers WFP Kill Switch
        let eng2 = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            let mut pkg_check_ticks: u32 = 0;
            let init_rules =
                collect_protected_package_family_rules(&eng2.state.config.read().unwrap());
            let mut last_pkg_exes: Option<Vec<(Uuid, Vec<String>)>> = if init_rules.is_empty() {
                Some(Vec::new())
            } else {
                // Leave baseline unset until the first successful WFP sync verification after startup.
                None
            };
            loop {
                ticker.tick().await;
                eng2.check_all_proxies_and_sync_wfp().await;
                let poll_res = match tokio::task::spawn_blocking(
                    crate::gateway::try_detect_default_ipv4_gateways,
                )
                .await
                {
                    Ok(Ok(gws)) => Ok(gws),
                    Ok(Err(code)) => Err(format!("Win32 error {code}")),
                    Err(e) => Err(e.to_string()),
                };
                eng2.apply_default_gateway_poll_result(poll_res, || eng2.sync_wfp_state())
                    .await;
                pkg_check_ticks = pkg_check_ticks.wrapping_add(1);
                if pkg_check_ticks % 6 == 0 {
                    let pkg_rules = collect_protected_package_family_rules(
                        &eng2.state.config.read().unwrap(),
                    );
                    let cur_pkg_exes = if pkg_rules.is_empty() {
                        Vec::new()
                    } else {
                        let extra_protected_exe = eng2.mihomo.verified_wfp_exempt_binary_path();
                        match tokio::task::spawn_blocking(move || {
                            resolve_protected_package_family_exes(pkg_rules, extra_protected_exe)
                        })
                        .await
                        {
                            Ok(exes) => exes,
                            Err(e) => {
                                warn!("Failed snapshotting MSIX PackageFamily executables: {}", e);
                                continue;
                            }
                        }
                    };
                    let has_wfp_err = eng2.wfp_error.read().unwrap().is_some();
                    let needs_resync = last_pkg_exes.as_ref() != Some(&cur_pkg_exes)
                        || (!cur_pkg_exes.is_empty() && has_wfp_err);
                    if needs_resync {
                        if last_pkg_exes.is_some() || has_wfp_err {
                            info!("Detected MSIX PackageFamily executable set change or prior WFP error; resyncing WFP rules");
                        }
                        match eng2.sync_wfp_state().await {
                            Ok(()) => {
                                last_pkg_exes = Some(cur_pkg_exes);
                            }
                            Err(e) => {
                                warn!(
                                    "Failed resyncing WFP after MSIX package change (will retry): {}",
                                    e
                                );
                            }
                        }
                    }
                }
            }
        }));

        // 3. Built-in mihomo sidecar watchdog every 2 seconds
        let eng3 = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            const PENDING_BACKOFF_SECS: [u64; 5] = [2, 5, 10, 20, 30];
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            let mut last_pid = eng3.mihomo.runtime_pid();
            let mut backoff_idx: usize = 0;
            let mut next_pending_reconcile_at: Option<tokio::time::Instant> = None;
            let mut last_preset_rev: Option<(Uuid, u64)> = None;
            loop {
                ticker.tick().await;
                if eng3.config_error.read().unwrap().is_some() {
                    continue;
                }
                let block_ipv6 = eng3.state.config.read().unwrap().block_ipv6_on_proxy;
                let changed = eng3.mihomo.reconcile_watchdog(block_ipv6).await;
                let cur_pid = eng3.mihomo.runtime_pid();
                let cur_preset_rev = {
                    let reg = eng3.presets.read().unwrap();
                    (reg.active_preset_id, reg.revision)
                };
                if last_preset_rev != Some(cur_preset_rev) {
                    last_preset_rev = Some(cur_preset_rev);
                    backoff_idx = 0;
                    next_pending_reconcile_at = None;
                }
                if changed || cur_pid != last_pid {
                    let pid_unchanged = cur_pid == last_pid;
                    last_pid = cur_pid;
                    backoff_idx = 0;
                    next_pending_reconcile_at = None;
                    eng3.sync_mihomo_runtime_to_state().await;
                    let progressed = eng3.reconcile_pending_preset_selections_inner().await;
                    if eng3.has_pending_preset_selection_work()
                        && eng3.mihomo.runtime_controller().is_some()
                    {
                        if !progressed {
                            backoff_idx = (backoff_idx + 1).min(PENDING_BACKOFF_SECS.len() - 1);
                        }
                        next_pending_reconcile_at = Some(
                            tokio::time::Instant::now()
                                + Duration::from_secs(PENDING_BACKOFF_SECS[backoff_idx]),
                        );
                    }
                    eng3.refresh_wsl_after_mihomo_change().await;
                    if changed && pid_unchanged {
                        eng3.state.clear_caches();
                        if let Err(e) = flush_windows_dns_cache() {
                            warn!(
                                "Auto DNS cache flush failed after watchdog DNS alignment: {}",
                                e
                            );
                        }
                    }
                } else if eng3.has_pending_preset_selection_work()
                    && eng3.mihomo.runtime_controller().is_some()
                {
                    let now = tokio::time::Instant::now();
                    let due = next_pending_reconcile_at.is_none_or(|t| now >= t);
                    if due {
                        let progressed = eng3.reconcile_pending_preset_selections_inner().await;
                        if eng3.has_pending_preset_selection_work() {
                            if progressed {
                                backoff_idx = 0;
                            } else {
                                backoff_idx =
                                    (backoff_idx + 1).min(PENDING_BACKOFF_SECS.len() - 1);
                            }
                            next_pending_reconcile_at = Some(
                                tokio::time::Instant::now()
                                    + Duration::from_secs(PENDING_BACKOFF_SECS[backoff_idx]),
                            );
                        } else {
                            backoff_idx = 0;
                            next_pending_reconcile_at = None;
                        }
                    }
                } else {
                    backoff_idx = 0;
                    next_pending_reconcile_at = None;
                }
            }
        }));

        // 4. Remote subscription auto-updater check every 60 seconds
        let eng4 = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            // Skip immediate trigger right at boot
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if eng4.config_error.read().unwrap().is_some() {
                    continue;
                }
                let due_ids = eng4.mihomo.due_auto_update_profile_ids();
                for id in due_ids {
                    if let Err(e) = eng4.refresh_mihomo_profile(id).await {
                        warn!("Scheduled mihomo profile refresh failed ({}): {}", id, e);
                    }
                }
            }
        }));

        // 5. Traffic statistics reconciliation (1000ms) and periodic disk persistence (30s)
        let eng5 = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(1000));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut ticks: u64 = 0;
            let mut last_proxy_seed_tick: Option<u64> = None;
            let mut last_conn_err_log_tick: Option<u64> = None;
            let mut cached_custom_proxies = Arc::new(Vec::<ProxyServerConfig>::new());
            loop {
                ticker.tick().await;
                ticks = ticks.wrapping_add(1);

                let (mihomo_enabled, mihomo_mode, mixed_port_enabled) =
                    eng5.mihomo.runtime_traffic_flags();
                let controller = eng5.mihomo.runtime_controller();

                if controller.is_some() && mihomo_enabled {
                    if eng5.mihomo.has_cached_proxies_snapshot() {
                        last_proxy_seed_tick = None;
                    } else if last_proxy_seed_tick
                        .map(|prev| ticks.saturating_sub(prev) >= 30)
                        .unwrap_or(true)
                    {
                        last_proxy_seed_tick = Some(ticks);
                        let _ = eng5.mihomo.get_proxies().await;
                    }
                } else {
                    last_proxy_seed_tick = None;
                }

                {
                    let cfg_guard = eng5.state.config.read().unwrap();
                    if *cached_custom_proxies != cfg_guard.proxies {
                        cached_custom_proxies = Arc::new(cfg_guard.proxies.clone());
                    }
                }

                let cached_proxies_snap = eng5.mihomo.cached_proxies_snapshot();
                let cached_proxies_snap_for_events = cached_proxies_snap.clone();
                eng5.traffic_stats.update_routing_context(
                    mihomo_mode,
                    cached_proxies_snap,
                    Arc::clone(&cached_custom_proxies),
                );

                if let Some((port, secret)) = controller {
                    let wsl_mixed_port_active = eng5.mihomo.runtime_wsl_mixed_port().is_some();
                    let mixed_listener_active = mixed_port_enabled || wsl_mixed_port_active;
                    if !mixed_listener_active {
                        eng5.traffic_stats.clear_mixed_poll_failure_if_idle();
                    }
                    if should_poll_mihomo_connections(
                        eng5.traffic_stats.has_active_flows(),
                        mixed_port_enabled,
                        wsl_mixed_port_active,
                        eng5.traffic_stats.has_active_mixed_conns(),
                    ) {
                        match fetch_controller_connections(port, &secret).await {
                            Ok(snap) => {
                                last_conn_err_log_tick = None;
                                eng5.traffic_stats
                                    .reconcile_mihomo_connections(&snap, &cached_custom_proxies);
                                eng5.ingest_mixed_port_connections(
                                    &snap,
                                    cached_proxies_snap_for_events.as_deref(),
                                    &cached_custom_proxies,
                                );
                            }
                            Err(e) => {
                                eng5.traffic_stats
                                    .record_mihomo_poll_failure(mixed_listener_active);
                                let should_log = last_conn_err_log_tick
                                    .map(|prev| ticks.saturating_sub(prev) >= 60)
                                    .unwrap_or(true);
                                if should_log {
                                    last_conn_err_log_tick = Some(ticks);
                                    warn!("Failed polling mihomo /connections for traffic stats: {}", e);
                                }
                            }
                        }
                    }
                } else {
                    eng5.traffic_stats.clear_mihomo_tracked_conns();
                }

                if ticks % 30 == 0 && eng5.traffic_stats.is_dirty() {
                    let ts = Arc::clone(&eng5.traffic_stats);
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Err(e) = ts.flush_if_dirty() {
                            warn!("Failed flushing traffic stats to disk: {}", e);
                        }
                    })
                    .await;
                }
            }
        }));

        // 6. WSL adapter / .wslconfig / forwarded listener reconciliation
        let eng6 = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(3));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut ticks: u64 = 0;
            let mut last_fingerprint: Option<(Vec<String>, String)> = None;
            loop {
                ticker.tick().await;
                ticks = ticks.wrapping_add(1);
                if eng6.config_error.read().unwrap().is_some() {
                    continue;
                }
                let cfg = eng6.state.config.read().unwrap().wsl_proxy.clone();
                if !cfg.enabled && ticks % 10 != 0 && last_fingerprint.is_some() {
                    continue;
                }
                let env =
                    match tokio::task::spawn_blocking(crate::wsl::detect_wsl_environment).await {
                        Ok(env) => env,
                        Err(_) => continue,
                    };
                let fingerprint = (
                    env.adapters
                        .iter()
                        .map(|a| format!("{}:{}:{}", a.if_idx, a.host_ip, a.subnet_cidr))
                        .collect::<Vec<_>>(),
                    format!("{:?}", env.resolved_mode),
                );
                let changed = last_fingerprint.as_ref() != Some(&fingerprint);
                let periodic = cfg.enabled && ticks % 10 == 0;
                let initial_idle = last_fingerprint.is_none() && ticks <= 2;
                if changed || periodic || initial_idle {
                    last_fingerprint = Some(fingerprint);
                    if let Err(e) = eng6.refresh_wsl_status().await {
                        warn!("Periodic WSL proxy status refresh failed: {}", e);
                    }
                }
            }
        }));
    }

    fn sync_dns_state(&self) {
        let mcfg = self.mihomo.config();
        let dns_port = self.mihomo.runtime_dns_port();
        let mihomo_healthy = self
            .state
            .health
            .read()
            .unwrap()
            .get(&BUILTIN_MIHOMO_PROXY_ID)
            .map(|h| h.healthy)
            .unwrap_or(false);
        *self.state.dns_state.write().unwrap() = RuntimeDnsState {
            scope: if mcfg.enabled {
                mcfg.dns.scope
            } else {
                DnsProxyScope::Off
            },
            enhanced_mode: mcfg.dns.enhanced_mode,
            block_dot_853: mcfg.dns.block_dot_853,
            fail_closed: mcfg.dns.fail_closed,
            dns_port,
            mihomo_healthy,
            bootstrap_ips: extract_bootstrap_ips(&mcfg.dns.default_nameservers),
        };
    }

    pub fn flush_dns_cache(&self) -> Result<()> {
        self.state.dns_inflight.clear();
        self.state.dns_log_last.clear();
        flush_windows_dns_cache()
    }

    fn sync_wsl_listener_status_from_mihomo(&self) {
        let mut wsl_status = self.state.wsl.status.write().unwrap();
        wsl_status.active_port = self.mihomo.runtime_wsl_mixed_port();
        wsl_status.active_listen_ips = self.mihomo.runtime_wsl_listen_ips();
    }

    async fn sync_mihomo_runtime_to_state(&self) {
        let next_blocked = self.mihomo.runtime_direct_blocked_rules();
        let next_blocked_map: HashMap<Uuid, String> = next_blocked
            .iter()
            .map(|item| (item.rule_id, item.detail.clone()))
            .collect();
        let blocked_rules_changed =
            *self.state.mihomo_direct_blocked_rules.read().unwrap() != next_blocked_map;
        apply_mihomo_runtime_snapshot_to_state(
            &self.state,
            self.mihomo.runtime_proxy(),
            self.mihomo.runtime_target_ports(),
            self.mihomo.runtime_quic_rules_port(),
            self.mihomo.runtime_ks_rules_port(),
            self.mihomo.runtime_ks_quic_rules_port(),
            self.mihomo.runtime_ks_target_ports(),
            next_blocked,
            self.mihomo.runtime_ks_strict_epoch(),
            self.mihomo.runtime_system_updater_port(),
            self.mihomo.runtime_system_updater_route(),
            self.mihomo.runtime_wsl_port(),
            self.mihomo.runtime_wsl_route(),
        );
        self.sync_dns_state();
        self.sync_wsl_listener_status_from_mihomo();

        let mihomo_exe = self.mihomo.verified_wfp_exempt_binary_path();
        if !self.emergency_unlock_in_progress.load(Ordering::Acquire)
            && !has_emergency_unlock_marker(&self.config_path)
        {
            let mut wfp_guard = self.wfp.lock().await;
            if let Some(wfp) = wfp_guard.as_mut() {
                if let Err(e) = wfp.set_extra_exempt_executable(mihomo_exe) {
                    warn!("Failed updating WFP mihomo exemption: {}", e);
                }
            }
        }

        self.check_all_proxies_and_sync_wfp().await;
        if blocked_rules_changed
            && !self.emergency_unlock_in_progress.load(Ordering::Acquire)
            && !has_emergency_unlock_marker(&self.config_path)
        {
            self.state.clear_caches();
            let _ = self.sync_wfp_state().await;
        }
    }

    async fn check_all_proxies_and_sync_wfp(&self) {
        let has_builtin_rule = {
            let cfg = self.state.config.read().unwrap();
            config_references_builtin_mihomo(&cfg)
        };
        let mihomo_enabled = self.mihomo.config().enabled;
        if !mihomo_enabled && !has_builtin_rule {
            self.sync_dns_state();
            return;
        }
        let mut changed = false;
        let mut next_health = HashMap::new();

        let mut mh = self.mihomo.probe_health().await;
        if !mh.healthy && self.mihomo.is_in_reload_grace() {
            let was_healthy = self
                .state
                .health
                .read()
                .unwrap()
                .get(&BUILTIN_MIHOMO_PROXY_ID)
                .map(|h| h.healthy)
                .unwrap_or(false);
            if was_healthy {
                mh.healthy = true;
                mh.last_error = None;
            }
        }
        next_health.insert(BUILTIN_MIHOMO_PROXY_ID, mh);

        {
            let mut guard = self.state.health.write().unwrap();
            for (id, new_st) in &next_health {
                if guard.get(id).map(|old| old.healthy) != Some(new_st.healthy) {
                    changed = true;
                }
            }
            for id in guard.keys() {
                if !next_health.contains_key(id) {
                    changed = true;
                }
            }
            *guard = next_health;
        }

        self.sync_dns_state();

        if changed {
            self.state.clear_caches();
            let _ = self.sync_wfp_state().await;
        }
    }

    fn ensure_config_writable(&self) -> Result<()> {
        if let Some(err) = self.config_error.read().unwrap().as_ref() {
            return Err(anyhow!(
                "配置文件加载失败，已暂停保存以防止覆盖原配置（请先修复配置文件或执行紧急解锁）: {err}"
            ));
        }
        Ok(())
    }

    pub fn is_pid_controlled(&self, pid: u32) -> bool {
        pid > 4 && self.state.process_tree.resolve_pid(pid).is_some()
    }

    #[doc(hidden)]
    pub fn set_mock_wfp_sync_error_for_test(&self, err: Option<String>) {
        if let WfpSyncBackend::Mock { ref next_error } = self.wfp_sync_backend {
            *next_error.write().unwrap() = err;
        }
    }

    fn refresh_wfp_state_from_bfe(&self, target_executables: &[String]) {
        if matches!(self.wfp_sync_backend, WfpSyncBackend::Mock { .. }) {
            return;
        }
        if let Ok(filters) = WfpManager::list_active_filters() {
            let persistent_count = filters
                .iter()
                .filter(|f| f.persistent || f.boottime)
                .count();
            self.persistent_rules
                .store(persistent_count, Ordering::Relaxed);
            self.wfp_active
                .store(!filters.is_empty(), Ordering::Relaxed);
            *self.wfp_filters.write().unwrap() = filters.clone();
            if self.config_error.read().unwrap().is_none() {
                let _ = write_wfp_audit_manifest(&self.config_path, target_executables, &filters);
            }
        }
    }

    pub fn is_windivert_loaded(&self) -> bool {
        self.windivert_loaded.load(Ordering::Acquire)
    }

    async fn try_load_windivert_locked(&self) -> Result<u16> {
        let mut interceptor_guard = self.interceptor.lock().await;
        if let Some(existing) = interceptor_guard.as_ref() {
            let port = existing.relay_port();
            self.windivert_loaded.store(true, Ordering::Release);
            *self.windivert_error.write().unwrap() = None;
            return Ok(port);
        }

        let load_res = match WinDivertApi::load() {
            Ok(api) => {
                info!("Loaded WinDivert.dll from {}", api.loaded_path().display());
                WinDivertInterceptor::start(api, Arc::clone(&self.state)).await
            }
            Err(e) => Err(e),
        };

        match load_res {
            Ok(interceptor) => {
                let relay_port = interceptor.relay_port();
                *interceptor_guard = Some(interceptor);
                self.windivert_loaded.store(true, Ordering::Release);
                *self.windivert_error.write().unwrap() = None;
                Ok(relay_port)
            }
            Err(e) => {
                let msg = e.to_string();
                error!("Failed reloading WinDivert interceptor: {}", msg);
                self.windivert_loaded.store(false, Ordering::Release);
                *self.windivert_error.write().unwrap() = Some(msg);
                Err(e)
            }
        }
    }

    pub async fn reload_windivert(&self) -> Result<()> {
        let _rule_guard = self.rule_mutation_lock.lock().await;
        let relay_port = self.try_load_windivert_locked().await?;
        self.state.clear_caches();
        self.sync_dns_state();
        if self.config_error.read().unwrap().is_none() {
            let mut wfp_guard = self.wfp.lock().await;
            if let Err(e) = self.sync_wfp_state_locked(&mut wfp_guard, relay_port) {
                warn!("WFP resync after WinDivert reload failed: {}", e);
            }
        }
        Ok(())
    }

    async fn apply_default_gateway_poll_result<F, Fut>(
        &self,
        poll_result: std::result::Result<Vec<std::net::Ipv4Addr>, String>,
        sync_wfp: F,
    ) -> bool
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let gw_changed = match poll_result {
            Ok(gws) => self.state.update_default_gateways(gws),
            Err(err) => {
                warn!(
                    "Periodic IPv4 default gateway detection failed ({}); retaining last valid gateway state",
                    err
                );
                false
            }
        };
        let (should_clear_caches, needs_wfp_gw_policy) = {
            let cfg = self.state.config.read().unwrap();
            let has_lan_bypass = cfg.rules.iter().any(|r| {
                r.enabled
                    && r.bypass_lan_direct
                    && matches!(r.action, RuleAction::Proxy { .. })
            }) || self.state.process_tree.active_run_session_rules().iter().any(|r| {
                r.enabled
                    && r.bypass_lan_direct
                    && matches!(r.action, RuleAction::Proxy { .. })
            });
            let needs_wfp = cfg.direct_bypass.allow_during_kill_switch
                && cfg.direct_bypass.exclude_default_gateway
                && cfg.rules.iter().any(|r| {
                    r.enabled
                        && r.kill_switch
                        && r.bypass_lan_direct
                        && matches!(r.action, RuleAction::Proxy { .. })
                });
            (
                gw_changed && has_lan_bypass && cfg.direct_bypass.exclude_default_gateway,
                needs_wfp,
            )
        };
        if should_clear_caches {
            self.state.clear_caches();
        }
        let current_gws = self.state.current_default_gateways_opt();
        let wfp_gw_out_of_sync = needs_wfp_gw_policy
            && *self.wfp_applied_default_gateways.read().unwrap()
                != WfpAppliedGatewayState::Applied(current_gws);
        if wfp_gw_out_of_sync && self.config_error.read().unwrap().is_none() {
            info!("Detected IPv4 default gateway change or pending WFP gateway sync; resyncing WFP rules");
            if let Err(e) = sync_wfp().await {
                warn!(
                    "Failed resyncing WFP for IPv4 default gateway state (will retry): {}",
                    e
                );
            }
            return true;
        }
        false
    }

    pub async fn sync_wfp_state(&self) -> Result<()> {
        if self.emergency_unlock_in_progress.load(Ordering::Acquire)
            || has_emergency_unlock_marker(&self.config_path)
        {
            return Err(anyhow!("正在执行紧急解锁，已暂停 WFP 规则同步"));
        }
        if self.config_error.read().unwrap().is_some() {
            return Err(anyhow!("配置文件加载失败，已跳过 WFP 同步以保留现有内核规则"));
        }

        let relay_port = self
            .interceptor
            .lock()
            .await
            .as_ref()
            .map(|i| i.relay_port())
            .unwrap_or(DEFAULT_RELAY_PORT);

        let mut wfp_guard = self.wfp.lock().await;
        self.sync_wfp_state_locked(&mut wfp_guard, relay_port)
    }

    fn sync_wfp_state_locked(&self, wfp_guard: &mut Option<WfpManager>, relay_port: u16) -> Result<()> {
        if self.emergency_unlock_in_progress.load(Ordering::Acquire)
            || has_emergency_unlock_marker(&self.config_path)
        {
            return Err(anyhow!("正在执行紧急解锁，已暂停 WFP 规则同步"));
        }
        if self.config_error.read().unwrap().is_some() {
            return Err(anyhow!("配置文件加载失败，已跳过 WFP 同步以保留现有内核规则"));
        }

        if let WfpSyncBackend::Mock { ref next_error } = self.wfp_sync_backend {
            if let Some(msg) = next_error.read().unwrap().clone() {
                *self.wfp_error.write().unwrap() = Some(msg.clone());
                return Err(anyhow!(msg));
            }
            *self.wfp_error.write().unwrap() = None;
            return Ok(());
        }

        let cfg = self.state.config.read().unwrap().clone();
        let health = self.state.health.read().unwrap().clone();
        let mihomo_exe = self.mihomo.verified_wfp_exempt_binary_path();
        let needs_wfp = config_needs_wfp(&cfg, mihomo_exe.as_deref());
        if !needs_wfp {
            *wfp_guard = None;
            let should_clean = WfpManager::has_any_managed_objects().unwrap_or(true);
            if should_clean {
                match WfpManager::unlock_all_persistent() {
                    Ok(_) => {
                        self.persistent_rules.store(0, Ordering::Relaxed);
                        self.wfp_active.store(false, Ordering::Relaxed);
                        self.wfp_filters.write().unwrap().clear();
                        *self.wfp_error.write().unwrap() = None;
                        *self.wfp_applied_default_gateways.write().unwrap() =
                            WfpAppliedGatewayState::Unsynced;
                        if let Err(e) = write_wfp_audit_manifest(&self.config_path, &[], &[]) {
                            warn!("Failed writing WFP audit manifest: {}", e);
                        }
                        return Ok(());
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        warn!("WFP cleanup during sync failed: {}", msg);
                        *self.wfp_error.write().unwrap() = Some(msg);
                        *self.wfp_applied_default_gateways.write().unwrap() =
                            WfpAppliedGatewayState::Unsynced;
                        self.refresh_wfp_state_from_bfe(&[]);
                        return Err(e);
                    }
                }
            } else {
                self.persistent_rules.store(0, Ordering::Relaxed);
                self.wfp_active.store(false, Ordering::Relaxed);
                self.wfp_filters.write().unwrap().clear();
                *self.wfp_error.write().unwrap() = None;
                *self.wfp_applied_default_gateways.write().unwrap() =
                    WfpAppliedGatewayState::Unsynced;
                let _ = write_wfp_audit_manifest(&self.config_path, &[], &[]);
                return Ok(());
            }
        }

        if wfp_guard.is_none() {
            let mihomo_exe = self.mihomo.verified_wfp_exempt_binary_path();
            match WfpManager::initialize(relay_port, mihomo_exe) {
                Ok(mgr) => {
                    *wfp_guard = Some(mgr);
                    self.wfp_active.store(true, Ordering::Relaxed);
                }
                Err(e) => {
                    let msg = e.to_string();
                    warn!("Failed re-initializing WFP Kill Switch: {}", msg);
                    *self.wfp_error.write().unwrap() = Some(msg);
                    *self.wfp_applied_default_gateways.write().unwrap() =
                        WfpAppliedGatewayState::Unsynced;
                    self.refresh_wfp_state_from_bfe(&[]);
                    return Err(e);
                }
            }
        }
        if let Some(wfp) = wfp_guard.as_mut() {
            if let Err(e) = wfp.set_relay_port(relay_port) {
                let msg = e.to_string();
                warn!("WFP relay port exemption update failed: {}", msg);
                *self.wfp_error.write().unwrap() = Some(msg);
                *self.wfp_applied_default_gateways.write().unwrap() =
                    WfpAppliedGatewayState::Unsynced;
                self.refresh_wfp_state_from_bfe(&[]);
                return Err(e);
            }
            let direct_blocked_ids: HashSet<Uuid> = self
                .state
                .mihomo_direct_blocked_rules
                .read()
                .unwrap()
                .keys()
                .copied()
                .collect();
            let default_gateways = self.state.current_default_gateways_opt();
            match wfp.sync_rules(
                &cfg,
                self.is_windivert_loaded(),
                &health,
                &direct_blocked_ids,
                default_gateways.as_deref(),
            ) {
                Ok(report) => {
                    self.persistent_rules
                        .store(report.persistent_count, Ordering::Relaxed);
                    self.wfp_active.store(true, Ordering::Relaxed);
                    *self.wfp_filters.write().unwrap() = report.filters.clone();
                    *self.wfp_error.write().unwrap() = None;
                    *self.wfp_applied_default_gateways.write().unwrap() =
                        WfpAppliedGatewayState::Applied(default_gateways);
                    if let Err(e) = write_wfp_audit_manifest(
                        &self.config_path,
                        &report.target_executables,
                        &report.filters,
                    ) {
                        warn!("Failed writing WFP audit manifest: {}", e);
                    }
                    return Ok(());
                }
                Err(e) => {
                    let msg = e.to_string();
                    warn!("WFP sync_rules failed: {}", msg);
                    *self.wfp_error.write().unwrap() = Some(msg);
                    *self.wfp_applied_default_gateways.write().unwrap() =
                        WfpAppliedGatewayState::Unsynced;
                    self.refresh_wfp_state_from_bfe(&[]);
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    pub async fn get_status(&self) -> EngineStatus {
        let relay_port = self
            .interceptor
            .lock()
            .await
            .as_ref()
            .map(|i| i.relay_port())
            .unwrap_or(0);

        let rev_before_mihomo = self.presets.read().unwrap().revision;
        let mut mihomo = self.mihomo.status().await;
        if self.presets.read().unwrap().revision != rev_before_mihomo {
            mihomo = self.mihomo.status().await;
        }
        mihomo.stale_rule_bindings.retain(|id| !is_run_session_id(*id));
        mihomo
            .direct_blocked_rules
            .retain(|item| !is_run_session_id(item.rule_id));

        let (
            cfg,
            active_preset_id,
            active_preset_name,
            presets_revision,
            active_default_policy,
            presets_count,
            automation,
        ) = {
            let reg = self.presets.read().unwrap();
            let cfg = self.state.config.read().unwrap().clone();
            let active = reg.presets.iter().find(|p| p.id == reg.active_preset_id);
            if let Some(p) = active {
                self.mihomo.project_preset_fields_onto_status(
                    &mut mihomo,
                    p.active_profile_id,
                    p.active_routing_template_id,
                    p.mihomo_mode,
                );
            }
            let name = active
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "Default".to_string());
            let policy = active
                .map(|p| p.default_app_policy.clone())
                .unwrap_or_else(|| cfg.default_app_policy.clone());
            let automation = self.automation_summary.read().unwrap().clone();
            (
                cfg,
                reg.active_preset_id,
                name,
                reg.revision,
                policy,
                reg.presets.len(),
                automation,
            )
        };

        let engine_enabled = cfg.engine_enabled;
        let redacted_cfg = redact_config_passwords(cfg);
        let health = self.state.health.read().unwrap().clone();
        let wfp_filters = self.wfp_filters.read().unwrap().clone();
        let config_error = self.config_error.read().unwrap().clone();
        let wfp_error = self.wfp_error.read().unwrap().clone();
        let rules_count = Some(redacted_cfg.rules.len());
        let enabled_rules_count = Some(redacted_cfg.rules.iter().filter(|r| r.enabled).count());
        let kill_switch_rules_count = Some(
            redacted_cfg
                .rules
                .iter()
                .filter(|r| r.enabled && r.kill_switch)
                .count(),
        );
        let total_connections = self.state.counters.total_connections.load(Ordering::Relaxed);
        let total_proxied = self.state.counters.total_proxied.load(Ordering::Relaxed);
        let total_blocked = self.state.counters.total_blocked.load(Ordering::Relaxed);
        let active_tracked_pids = self.state.process_tree.tracked_count();
        let (active_connections, active_apps) = self.traffic_stats.live_counts();
        let privileged_proxy_ids = self
            .collect_effective_privileged_proxy_ids(&redacted_cfg)
            .into_iter()
            .collect();
        let detected_default_gateways =
            crate::gateway::format_ipv4_gateways(&self.state.current_default_gateways());
        let wsl_status = self.state.wsl.status.read().unwrap().clone();

        EngineStatus {
            service_running: true,
            engine_enabled,
            windivert_loaded: self.is_windivert_loaded(),
            windivert_error: self.windivert_error.read().unwrap().clone(),
            config_error,
            wfp_active: self.wfp_active.load(Ordering::Relaxed),
            persistent_kill_switch_rules: self.persistent_rules.load(Ordering::Relaxed),
            wfp_error,
            wfp_filters,
            upstream_health: health,
            active_tracked_pids,
            active_connections,
            active_apps: Some(active_apps),
            rules_count,
            enabled_rules_count,
            kill_switch_rules_count,
            total_connections: Some(total_connections),
            total_proxied: Some(total_proxied),
            total_blocked: Some(total_blocked),
            privileged_proxy_ids,
            user_scoped: false,
            detected_default_gateways,
            config: redacted_cfg,
            diagnostics: Some(DiagnosticsSnapshot {
                relay_port,
                nat_entries: self.state.nat_table.len(),
                udp_flows: self.state.udp_policies.len(),
                cached_processes: active_tracked_pids,
                active_jobs: self.state.process_tree.active_job_count(),
                total_connections,
                total_blocked,
                total_proxied,
            }),
            started_at_ms: self.started_at_ms,
            mihomo,
            wsl_status,
            active_preset_id,
            active_preset_name,
            presets_revision,
            active_default_policy,
            presets_count,
            automation,
        }
    }

    pub async fn get_user_status(&self) -> UserEngineStatus {
        let rev_before_mihomo = self.presets.read().unwrap().revision;
        let mut mihomo = self.mihomo.status().await;
        if self.presets.read().unwrap().revision != rev_before_mihomo {
            mihomo = self.mihomo.status().await;
        }

        let (
            cfg_snapshot,
            active_preset_id,
            active_preset_name,
            presets_revision,
            active_default_policy,
            presets_count,
            automation,
        ) = {
            let reg = self.presets.read().unwrap();
            let cfg = self.state.config.read().unwrap().clone();
            let active = reg.presets.iter().find(|p| p.id == reg.active_preset_id);
            if let Some(p) = active {
                self.mihomo.project_preset_fields_onto_status(
                    &mut mihomo,
                    p.active_profile_id,
                    p.active_routing_template_id,
                    p.mihomo_mode,
                );
            }
            let name = active
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "Default".to_string());
            let policy = active
                .map(|p| p.default_app_policy.clone())
                .unwrap_or_else(|| cfg.default_app_policy.clone());
            let automation = self.automation_summary.read().unwrap().clone();
            (
                cfg,
                reg.active_preset_id,
                name,
                reg.revision,
                policy,
                reg.presets.len(),
                automation,
            )
        };

        let privileged_ids = self.collect_effective_privileged_proxy_ids(&cfg_snapshot);
        let engine_enabled = cfg_snapshot.engine_enabled;
        let block_ipv6_on_proxy = cfg_snapshot.block_ipv6_on_proxy;
        let system_updater_enabled = cfg_snapshot.system_updater.enabled;
        let rules_count = cfg_snapshot.rules.len();
        let enabled_rules_count = cfg_snapshot.rules.iter().filter(|r| r.enabled).count();
        let kill_switch_rules_count = cfg_snapshot
            .rules
            .iter()
            .filter(|r| r.enabled && r.kill_switch)
            .count();
        let default_proxy_id = cfg_snapshot.default_proxy_id;
        let wsl_proxy_enabled = cfg_snapshot.wsl_proxy.enabled;
        let wsl_proxy_mode = cfg_snapshot.wsl_proxy.mode;
        let wsl_proxy_port = cfg_snapshot.wsl_proxy.port;
        let wsl_proxy_port_enabled = cfg_snapshot.wsl_proxy.port_enabled;
        let wsl_proxy_bypass_lan = cfg_snapshot.wsl_proxy.bypass_lan;
        let raw_proxies = cfg_snapshot.proxies;

        let proxies: Vec<UserProxyInfo> = raw_proxies
            .into_iter()
            .map(|p| {
                let has_username = p
                    .username
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
                let has_password = p.password.as_deref().is_some_and(|s| !s.is_empty());
                let privileged_bound = privileged_ids.contains(&p.id);
                UserProxyInfo {
                    id: p.id,
                    name: p.name,
                    protocol: p.protocol,
                    host: p.host,
                    port: p.port,
                    has_username,
                    has_password,
                    udp_enabled: p.udp_enabled,
                    probe_target: p.probe_target,
                    tls: p.tls,
                    tls_server_name: p.tls_server_name,
                    privileged_bound,
                }
            })
            .collect();

        let visible_proxy_ids: HashSet<Uuid> = proxies
            .iter()
            .map(|p| p.id)
            .chain(std::iter::once(BUILTIN_MIHOMO_PROXY_ID))
            .collect();
        let upstream_health: HashMap<Uuid, ProxyHealthStatus> = self
            .state
            .health
            .read()
            .unwrap()
            .iter()
            .filter(|(id, _)| visible_proxy_ids.contains(id))
            .map(|(k, v)| (*k, v.clone()))
            .collect();

        let config_error = self.config_error.read().unwrap().clone();
        let has_wfp_error = self.wfp_error.read().unwrap().is_some();
        let wsl_status = self.state.wsl.status.read().unwrap().clone();
        let (active_connections, active_apps) = self.traffic_stats.live_counts();

        UserEngineStatus {
            service_running: true,
            engine_enabled,
            windivert_loaded: self.is_windivert_loaded(),
            windivert_error: self.windivert_error.read().unwrap().clone(),
            config_error,
            wfp_active: self.wfp_active.load(Ordering::Relaxed),
            persistent_kill_switch_rules: self.persistent_rules.load(Ordering::Relaxed),
            has_wfp_error,
            block_ipv6_on_proxy,
            system_updater_enabled,
            rules_count,
            enabled_rules_count,
            kill_switch_rules_count,
            active_tracked_pids: self.state.process_tree.tracked_count(),
            active_connections,
            active_apps: Some(active_apps),
            total_connections: self.state.counters.total_connections.load(Ordering::Relaxed),
            total_proxied: self.state.counters.total_proxied.load(Ordering::Relaxed),
            total_blocked: self.state.counters.total_blocked.load(Ordering::Relaxed),
            default_proxy_id,
            proxies,
            upstream_health,
            started_at_ms: self.started_at_ms,
            wsl_proxy_enabled,
            wsl_proxy_mode,
            wsl_proxy_port,
            wsl_proxy_port_enabled,
            wsl_proxy_bypass_lan,
            wsl_status,
            mihomo: UserMihomoStatus {
                enabled: mihomo.enabled,
                running: mihomo.running,
                version: mihomo.version,
                binary_exists: mihomo.binary_exists,
                bundled_binary_exists: mihomo.bundled_binary_exists,
                has_profile: mihomo.has_profile,
                active_profile_id: mihomo.active_profile_id,
                active_profile_name: mihomo.active_profile_name,
                active_profile_updated_at_ms: mihomo.active_profile_updated_at_ms,
                active_routing_template_id: mihomo.active_routing_template_id,
                active_routing_template_name: mihomo.active_routing_template_name,
                runtime_config_generation: mihomo.runtime_config_generation,
                profiles_count: mihomo.profiles_count,
                mixed_port: mihomo.mixed_port,
                internal_dns_ready: mihomo.internal_dns_ready,
                last_error: mihomo.last_error,
                telemetry: mihomo.telemetry,
                mode: mihomo.config.mode,
                mixed_port_enabled: mihomo.config.mixed_port_enabled,
                configured_mixed_port: mihomo.config.mixed_port,
                mixed_default_policy: mihomo.config.mixed_default_policy,
                delay_test_url: mihomo.config.delay_test_url,
                delay_test_timeout_ms: mihomo.config.delay_test_timeout_ms,
                unified_delay: mihomo.config.unified_delay,
                custom_rules: mihomo.config.custom_rules,
                dns_scope: mihomo.config.dns.scope,
                dns_enhanced_mode: mihomo.config.dns.enhanced_mode,
                dns_block_dot_853: mihomo.config.dns.block_dot_853,
                dns_fail_closed: mihomo.config.dns.fail_closed,
                has_custom_binary: mihomo.has_custom_binary,
                bundled_binary_name: mihomo.config.bundled_binary_name,
                core_source: mihomo.core_source,
                managed_core: mihomo.managed_core,
                bundled_version: mihomo.bundled_version,
                core_recovery_pending: mihomo.core_recovery_pending,
                log_level: mihomo.config.log_level,
            },
            active_preset_id,
            active_preset_name,
            presets_revision,
            active_default_policy,
            presets_count,
            automation,
        }
    }

    pub async fn get_minimal_status(&self) -> MinimalEngineStatus {
        let engine_enabled = self.state.config.read().unwrap().engine_enabled;
        let mihomo = self.mihomo.status().await;
        let (active_preset_id, active_preset_name, mihomo_mode, presets, presets_revision) = {
            let reg = self.presets.read().unwrap();
            let active = reg.presets.iter().find(|p| p.id == reg.active_preset_id);
            let active_name = active
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "Default".to_string());
            let mihomo_mode = active
                .map(|p| p.mihomo_mode)
                .unwrap_or(mihomo.config.mode);
            let items = reg
                .presets
                .iter()
                .map(|p| MinimalPresetItem {
                    id: p.id,
                    name: p.name.clone(),
                    allow_standard_user_switch: p.allow_standard_user_switch,
                })
                .collect();
            (
                reg.active_preset_id,
                active_name,
                mihomo_mode,
                items,
                reg.revision,
            )
        };

        MinimalEngineStatus {
            service_running: true,
            engine_enabled,
            windivert_loaded: self.is_windivert_loaded(),
            wfp_active: self.wfp_active.load(Ordering::Relaxed),
            persistent_kill_switch_rules: self.persistent_rules.load(Ordering::Relaxed),
            mihomo_enabled: mihomo.config.enabled,
            mihomo_running: mihomo.running,
            mihomo_mode,
            mixed_port_enabled: mihomo.config.mixed_port_enabled,
            mixed_port: mihomo.mixed_port.or(Some(mihomo.config.mixed_port)),
            started_at_ms: self.started_at_ms,
            active_preset_id,
            active_preset_name,
            presets,
            presets_revision: Some(presets_revision),
        }
    }

    fn ingest_mixed_port_connections(
        &self,
        snapshot: &MihomoConnectionsSnapshot,
        proxies_snap: Option<&MihomoProxiesSnapshot>,
        custom_proxies: &[ProxyServerConfig],
    ) {
        let now_ms = now_unix_ms();
        let mut current_mixed_ids = HashSet::new();
        let mut pending_mixed: Vec<&crate::mihomo::MihomoConnectionItem> = Vec::new();

        for conn in &snapshot.connections {
            if conn.metadata.inbound_name == MIXED_PORT_LISTENER_NAME
                || conn
                    .metadata
                    .inbound_name
                    .starts_with(antlane_common::WSL_MIXED_LISTENER_PREFIX)
            {
                current_mixed_ids.insert(conn.id.clone());
                pending_mixed.push(conn);
            }
        }

        let new_conns: Vec<&crate::mihomo::MihomoConnectionItem> = {
            let mut seen = self.seen_mixed_event_ids.lock().unwrap();
            seen.retain(|id| current_mixed_ids.contains(id));
            pending_mixed
                .into_iter()
                .filter(|conn| seen.insert(conn.id.clone()))
                .collect()
        };

        for conn in new_conns {
            let is_wsl = conn
                .metadata
                .inbound_name
                .starts_with(antlane_common::WSL_MIXED_LISTENER_PREFIX);
            let reject_hop = conn.chains.iter().find_map(|hop| {
                let t = hop.trim();
                if t.eq_ignore_ascii_case("REJECT") || t.eq_ignore_ascii_case("REJECT-DROP") {
                    return Some(t.to_ascii_uppercase());
                }
                if let Some(node) = proxies_snap.and_then(|snap| snap.nodes.get(t)) {
                    let pt = node.proxy_type.trim();
                    if pt.eq_ignore_ascii_case("reject") || pt.eq_ignore_ascii_case("rejectdrop") {
                        return Some(t.to_string());
                    }
                }
                None
            });
            let (decision, rule_name) = if let Some(rej) = reject_hop {
                ("block", Some(rej))
            } else if let Some(proxy_name) =
                classify_mihomo_chains(&conn.chains, proxies_snap, custom_proxies)
            {
                ("proxy", Some(proxy_name))
            } else {
                ("direct", Some("DIRECT".to_string()))
            };
            let (process_name, rule_name) = if is_wsl {
                ("WSL 2".to_string(), Some("WSL 代理".to_string()))
            } else {
                (TRAFFIC_MIXED_PORT_KEY.to_string(), rule_name)
            };

            self.state
                .counters
                .total_connections
                .fetch_add(1, Ordering::Relaxed);
            match decision {
                "proxy" => {
                    self.state
                        .counters
                        .total_proxied
                        .fetch_add(1, Ordering::Relaxed);
                }
                "block" => {
                    self.state
                        .counters
                        .total_blocked
                        .fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }

            let proto = if conn.metadata.network.is_empty() {
                "TCP".to_string()
            } else {
                conn.metadata.network.to_ascii_uppercase()
            };
            let domain_sni = (!conn.metadata.host.is_empty()).then(|| conn.metadata.host.clone());
            let dst_ip = conn.metadata.destination_ip.clone();
            let dst_port = conn.metadata.destination_port.unwrap_or(0);

            let admin_id = self.state.next_event_id.fetch_add(1, Ordering::Relaxed) + 1;
            self.events.emit(ConnectionEvent {
                id: admin_id,
                timestamp_ms: now_ms,
                pid: 0,
                process_name: process_name.clone(),
                process_path: String::new(),
                root_process_name: None,
                protocol: proto.clone(),
                dst_ip: dst_ip.clone(),
                dst_port,
                domain_sni: domain_sni.clone(),
                decision: decision.to_string(),
                rule_name: rule_name.clone(),
                error: None,
            });

            let mixed_id = self.next_mixed_event_id.fetch_add(1, Ordering::Relaxed) + 1;
            self.mixed_events.emit(ConnectionEvent {
                id: mixed_id,
                timestamp_ms: now_ms,
                pid: 0,
                process_name,
                process_path: String::new(),
                root_process_name: None,
                protocol: proto,
                dst_ip,
                dst_port,
                domain_sni,
                decision: decision.to_string(),
                rule_name,
                error: None,
            });
        }
    }

    pub fn get_recent_events(&self, since_id: u64, limit: usize) -> Vec<ConnectionEvent> {
        self.get_recent_events_for_caller(since_id, limit, true)
    }

    pub fn get_recent_events_for_caller(
        &self,
        since_id: u64,
        limit: usize,
        caller_elevated: bool,
    ) -> Vec<ConnectionEvent> {
        let capped = limit.min(1000);
        if caller_elevated {
            self.events.recent(since_id, capped)
        } else {
            self.mixed_events.recent(since_id, capped)
        }
    }

    pub fn clear_events(&self) {
        self.events.clear();
        self.mixed_events.clear();
    }

    pub fn get_traffic_stats(
        &self,
        buckets: Vec<TrafficBucketWindow>,
    ) -> Result<TrafficStatsSnapshot> {
        self.get_traffic_stats_for_caller(buckets, true)
    }

    pub fn get_traffic_stats_for_caller(
        &self,
        buckets: Vec<TrafficBucketWindow>,
        caller_elevated: bool,
    ) -> Result<TrafficStatsSnapshot> {
        let cfg = self.state.config.read().unwrap().clone();
        self.traffic_stats
            .query_for_caller(&buckets, &cfg, caller_elevated)
    }

    pub fn clear_traffic_stats(&self) -> Result<()> {
        self.traffic_stats.clear()
    }

    pub async fn list_running_processes(&self) -> Vec<RunningProcessInfo> {
        tokio::task::spawn_blocking(crate::process_tree::list_running_processes)
            .await
            .unwrap_or_default()
    }

    pub async fn open_github_proxy_bridge(&self, proxy_id: Uuid) -> Result<(u16, String)> {
        let proxy = {
            let cfg = self.state.config.read().unwrap();
            if proxy_id == BUILTIN_MIHOMO_PROXY_ID {
                self.mihomo.runtime_proxy()
            } else {
                cfg.find_proxy(proxy_id).cloned()
            }
            .ok_or_else(|| anyhow!("未找到 ID 为 {proxy_id} 的上游代理"))?
        };
        let mut bridges = self.github_bridges.lock().await;
        let now = std::time::Instant::now();
        bridges.retain(|_, b| b.expires_at > now);

        if let Some(existing) = bridges.get(&proxy_id) {
            if proxy_bridge_config_eq(&existing.proxy, &proxy)
                && existing.expires_at.saturating_duration_since(now) > Duration::from_secs(60)
            {
                return Ok((existing.port, existing.token.clone()));
            }
            bridges.remove(&proxy_id);
        }

        if bridges.len() >= 4 {
            return Err(anyhow!("当前活动的 GitHub 代理桥接数量已达上限，请稍后重试"));
        }

        let (port, token) = crate::proxy_client::spawn_github_proxy_bridge(proxy.clone()).await?;
        bridges.insert(
            proxy_id,
            CachedGitHubBridge {
                port,
                token: token.clone(),
                proxy,
                expires_at: std::time::Instant::now() + Duration::from_secs(300),
            },
        );
        Ok((port, token))
    }

    async fn resolve_exit_probe_proxy(
        &self,
    ) -> Result<(ProxyServerConfig, String, String, Option<MihomoMode>)> {
        let mihomo_status = self.mihomo.status().await;
        if mihomo_status.config.enabled {
            if !mihomo_status.running {
                return Err(anyhow!("内置代理内核未运行，无法探测代理出口"));
            }
            let proxy = self
                .mihomo
                .runtime_proxy()
                .ok_or_else(|| anyhow!("内置代理内核监听端口尚未就绪"))?;
            return Ok((
                proxy,
                "mihomo".to_string(),
                String::new(),
                Some(mihomo_status.config.mode),
            ));
        }

        let custom_proxy = {
            let cfg = self.state.config.read().unwrap();
            cfg.default_proxy_id
                .and_then(|id| cfg.find_proxy(id))
                .or_else(|| cfg.proxies.first())
                .cloned()
        };
        let proxy = custom_proxy
            .ok_or_else(|| anyhow!("未配置可用的代理服务器，请先启用内置内核或添加独立代理"))?;
        let via_label = proxy.name.clone();
        Ok((proxy, "custom_proxy".to_string(), via_label, None))
    }

    pub async fn check_exit_ip(&self) -> Result<ExitIpInfo> {
        let (proxy, via_kind, via_label, mihomo_mode) = self.resolve_exit_probe_proxy().await?;
        lookup_exit_ip_via_proxy(&proxy, via_kind, via_label, mihomo_mode).await
    }

    pub async fn check_ai_exit_probes(&self) -> Result<Vec<AiServiceProbeResult>> {
        let (proxy, _, _, _) = self.resolve_exit_probe_proxy().await?;
        Ok(probe_ai_exits_via_proxy(&proxy).await)
    }

    pub async fn set_engine_enabled(&self, enabled: bool) -> Result<()> {
        self.set_engine_enabled_with_strict_terminator(
            enabled,
            terminate_strict_sessions_before_engine_disable,
        )
        .await
    }

    async fn set_engine_enabled_with_strict_terminator<FTerm>(
        &self,
        enabled: bool,
        mut terminate_strict: FTerm,
    ) -> Result<()>
    where
        FTerm: FnMut(&SharedInterceptorState, &str) -> Result<usize>,
    {
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        if enabled
            && !self.is_windivert_loaded()
            && self.windivert_error.read().unwrap().is_some()
        {
            if let Err(e) = self.try_load_windivert_locked().await {
                warn!("Automatic WinDivert reload on engine enable failed: {}", e);
            }
        }
        let relay_port = self
            .interceptor
            .lock()
            .await
            .as_ref()
            .map(|i| i.relay_port())
            .unwrap_or(DEFAULT_RELAY_PORT);

        let prev_enabled = self.state.config.read().unwrap().engine_enabled;
        let toggle_res = run_engine_toggle_in_wfp_critical_section(
            &self.wfp,
            |wfp_guard| {
                if !enabled {
                    if let Some(wfp) = wfp_guard.as_mut() {
                        if let Err(e) = wfp.revoke_dynamic_permits() {
                            let msg = e.to_string();
                            *self.wfp_error.write().unwrap() = Some(msg);
                            return Err(anyhow!(
                                "撤销 WFP 动态放行失败，已保持引擎启用以防直连泄漏: {e}"
                            ));
                        }
                    }
                }
                Ok(())
            },
            || {
                if !enabled {
                    terminate_strict(&self.state, "engine disable")?;
                }
                {
                    let mut cfg = self.state.config.write().unwrap();
                    let mut next_cfg = cfg.clone();
                    next_cfg.engine_enabled = enabled;
                    save_config(&self.config_path, &next_cfg)?;
                    cfg.engine_enabled = enabled;
                }
                self.state.clear_caches();
                Ok(())
            },
            |wfp_guard| {
                if !enabled {
                    // Abort before committing disabled state (strict termination or save_config
                    // failed); restore permits under the same critical section so kernel enforcement
                    // matches the unchanged engine_enabled=true state.
                    self.sync_wfp_state_locked(wfp_guard, relay_port)?;
                }
                Ok(())
            },
            |wfp_guard| {
                self.sync_wfp_state_locked(wfp_guard, relay_port)
                    .map_err(|e| anyhow!("配置已保存，但 WFP 内核同步失败: {e}"))
            },
        )
        .await;
        let cur_enabled = self.state.config.read().unwrap().engine_enabled;
        if cur_enabled != prev_enabled && self.mihomo.config().dns.scope != DnsProxyScope::Off {
            if let Err(e) = flush_windows_dns_cache() {
                warn!("Auto DNS cache flush failed after engine toggle: {}", e);
            }
        }
        if toggle_res.is_ok() {
            let _ = self.refresh_wsl_status().await;
        }
        toggle_res
    }

    pub async fn set_block_ipv6_on_proxy(&self, enabled: bool) -> Result<()> {
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        {
            let mut cfg = self.state.config.write().unwrap();
            let mut next_cfg = cfg.clone();
            next_cfg.block_ipv6_on_proxy = enabled;
            save_config(&self.config_path, &next_cfg)?;
            cfg.block_ipv6_on_proxy = enabled;
        }
        self.state.process_tree.set_block_ipv6_on_proxy(enabled);
        self.state.ipv6_log_last.clear();
        self.state.clear_caches();
        let wfp_res = self.sync_wfp_state().await;
        if self.mihomo.reload_if_running(enabled).await? {
            self.sync_mihomo_runtime_to_state().await;
        }
        wfp_res.map_err(|e| anyhow!("IPv6 策略已保存并同步内核，但 WFP 内核同步失败: {e}"))?;
        Ok(())
    }

    pub async fn save_system_updater_config(&self, mut next: SystemUpdaterProxyConfig) -> Result<()> {
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        next.target_override = next
            .target_override
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let (prev_updater, default_proxy_id, block_ipv6) = {
            let cfg = self.state.config.read().unwrap();
            if let Some(ref target) = next.target_override {
                if !is_valid_rule_target_input(target) {
                    return Err(anyhow!("系统应用更新通道指定的策略组或节点名称包含非法字符"));
                }
                if target.eq_ignore_ascii_case("REJECT")
                    || target.eq_ignore_ascii_case("PASS")
                    || target.eq_ignore_ascii_case("COMPATIBLE")
                    || target.eq_ignore_ascii_case(antlane_common::SYSTEM_UPDATER_LISTENER_NAME)
                {
                    return Err(anyhow!(
                        "系统应用更新通道不能指定保留目标 '{}'",
                        target
                    ));
                }
                if target
                    .to_ascii_lowercase()
                    .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                {
                    let Some(custom_id) = parse_custom_proxy_mihomo_name(target) else {
                        return Err(anyhow!("系统应用更新通道指定的独立代理标识无效"));
                    };
                    if !cfg.proxies.iter().any(|p| p.id == custom_id) {
                        return Err(anyhow!("系统应用更新通道指定的独立代理服务器不存在，请先添加并保存"));
                    }
                }
            }
            next.fallback_proxy_id = next
                .fallback_proxy_id
                .or(cfg.system_updater.fallback_proxy_id)
                .filter(|fb_id| cfg.proxies.iter().any(|p| p.id == *fb_id));
            (
                cfg.system_updater.clone(),
                cfg.default_proxy_id,
                cfg.block_ipv6_on_proxy,
            )
        };

        let reloaded = self
            .mihomo
            .set_system_updater(next.clone(), default_proxy_id, block_ipv6)
            .await?;

        let save_res = {
            let mut cfg = self.state.config.write().unwrap();
            cfg.system_updater = next;
            if let Err(e) = save_config(&self.config_path, &cfg) {
                cfg.system_updater = prev_updater.clone();
                Err(e)
            } else {
                Ok(())
            }
        };
        if let Err(e) = save_res {
            let rb_reloaded = self
                .mihomo
                .set_system_updater(prev_updater, default_proxy_id, block_ipv6)
                .await
                .unwrap_or(false);
            if reloaded || rb_reloaded {
                self.sync_mihomo_runtime_to_state().await;
            }
            return Err(e);
        }

        self.state.clear_caches();
        if reloaded {
            self.sync_mihomo_runtime_to_state().await;
        }
        self.check_all_proxies_and_sync_wfp().await;
        Ok(())
    }

    pub async fn save_wsl_proxy_config(&self, mut next: WslProxyConfig) -> Result<()> {
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        next.mode = antlane_common::config::WslProxyMode::Port;
        next.port_enabled = true;
        next.target_override = next
            .target_override
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let relay_port = self
            .interceptor
            .lock()
            .await
            .as_ref()
            .map(|i| i.relay_port())
            .unwrap_or(DEFAULT_RELAY_PORT);

        let (prev_wsl, block_ipv6) = {
            let cfg = self.state.config.read().unwrap();
            if let Some(ref target) = next.target_override {
                if !is_valid_rule_target_input(target) {
                    return Err(anyhow!("WSL 代理指定的策略组或节点名称包含非法字符"));
                }
                if target.eq_ignore_ascii_case("REJECT")
                    || target.eq_ignore_ascii_case("PASS")
                    || target.eq_ignore_ascii_case("COMPATIBLE")
                    || target.eq_ignore_ascii_case(antlane_common::WSL_PROXY_LISTENER_NAME)
                    || target.eq_ignore_ascii_case(antlane_common::SYSTEM_UPDATER_LISTENER_NAME)
                    || target.eq_ignore_ascii_case(antlane_common::MIXED_PORT_LISTENER_NAME)
                    || target
                        .to_ascii_lowercase()
                        .starts_with(antlane_common::WSL_MIXED_LISTENER_PREFIX)
                {
                    return Err(anyhow!("WSL 代理不能指定保留目标 '{}'", target));
                }
                if target
                    .to_ascii_lowercase()
                    .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                {
                    let Some(custom_id) = parse_custom_proxy_mihomo_name(target) else {
                        return Err(anyhow!("WSL 代理指定的独立代理标识无效"));
                    };
                    if !cfg.proxies.iter().any(|p| p.id == custom_id) {
                        return Err(anyhow!(
                            "WSL 代理指定的独立代理服务器不存在，请先添加并保存"
                        ));
                    }
                }
            }
            next.fallback_proxy_id = next
                .fallback_proxy_id
                .or(cfg.wsl_proxy.fallback_proxy_id)
                .filter(|fb_id| cfg.proxies.iter().any(|p| p.id == *fb_id));
            (cfg.wsl_proxy.clone(), cfg.block_ipv6_on_proxy)
        };

        if next.port == 0 {
            return Err(anyhow!("WSL 混合端口必须在 1..=65535 之间"));
        }
        if crate::wsl::wsl_config_reserves_mixed_port(&next) {
            if next.port == relay_port {
                return Err(anyhow!("WSL 混合端口不能与透明代理中继端口冲突"));
            }
            {
                let cfg = self.state.config.read().unwrap();
                if cfg.proxies.iter().any(|p| {
                    p.port == next.port && crate::mihomo::is_loopback_host_str(&p.host)
                }) {
                    return Err(anyhow!(
                        "WSL 混合端口 {} 与已配置的本机独立代理服务器端口冲突，请更换端口以防流量死循环",
                        next.port
                    ));
                }
            }
            {
                let mihomo_cfg = self.mihomo.config();
                if mihomo_cfg.mixed_port_enabled && mihomo_cfg.mixed_port == next.port {
                    return Err(anyhow!("WSL 混合端口不能与内置内核混合端口冲突"));
                }
            }
            if Some(next.port) != self.mihomo.runtime_wsl_mixed_port()
                && self
                    .mihomo
                    .blocked_internal_loopback_ports()
                    .contains(&next.port)
            {
                return Err(anyhow!(
                    "WSL 混合端口不能使用内置内核内部监听端口 ({})",
                    next.port
                ));
            }
        }

        {
            let mut cfg = self.state.config.write().unwrap();
            cfg.wsl_proxy = next.clone();
            if let Err(e) = save_config(&self.config_path, &cfg) {
                cfg.wsl_proxy = prev_wsl.clone();
                return Err(e);
            }
        }

        match self.apply_wsl_runtime(&next, block_ipv6).await {
            Ok(_) => {
                self.state.clear_caches();
                self.check_all_proxies_and_sync_wfp().await;
                Ok(())
            }
            Err(e) => {
                {
                    let mut cfg = self.state.config.write().unwrap();
                    cfg.wsl_proxy = prev_wsl.clone();
                    let _ = save_config(&self.config_path, &cfg);
                }
                let _ = self.apply_wsl_runtime(&prev_wsl, block_ipv6).await;
                Err(e)
            }
        }
    }

    pub async fn refresh_wsl_status(&self) -> Result<antlane_common::WslRuntimeStatus> {
        self.apply_wsl_runtime_current().await
    }

    async fn apply_wsl_runtime_current(&self) -> Result<antlane_common::WslRuntimeStatus> {
        let _wsl_guard = self.wsl_runtime_lock.lock().await;
        let env = match tokio::task::spawn_blocking(crate::wsl::detect_wsl_environment).await {
            Ok(env) => env,
            Err(e) => {
                return Err(anyhow!("WSL 环境检测任务失败: {e}"));
            }
        };
        let (wsl_proxy, block_ipv6_on_proxy) = {
            let cfg = self.state.config.read().unwrap();
            (cfg.wsl_proxy.clone(), cfg.block_ipv6_on_proxy)
        };
        self.apply_wsl_runtime_with_env(&wsl_proxy, block_ipv6_on_proxy, env)
            .await
    }

    async fn apply_wsl_runtime(
        &self,
        wsl_proxy: &WslProxyConfig,
        block_ipv6_on_proxy: bool,
    ) -> Result<antlane_common::WslRuntimeStatus> {
        let _wsl_guard = self.wsl_runtime_lock.lock().await;
        let env = match tokio::task::spawn_blocking(crate::wsl::detect_wsl_environment).await {
            Ok(env) => env,
            Err(e) => {
                return Err(anyhow!("WSL 环境检测任务失败: {e}"));
            }
        };
        self.apply_wsl_runtime_with_env(wsl_proxy, block_ipv6_on_proxy, env)
            .await
    }

    async fn apply_wsl_runtime_with_env(
        &self,
        wsl_proxy: &WslProxyConfig,
        block_ipv6_on_proxy: bool,
        env: crate::wsl::WslEnvironment,
    ) -> Result<antlane_common::WslRuntimeStatus> {
        *self.state.wsl.adapters.write().unwrap() = env.adapters.clone();
        let listen_ips: Vec<String> = env.adapters.iter().map(|a| a.host_ip.to_string()).collect();
        let reloaded = self
            .mihomo
            .set_wsl_proxy(
                wsl_proxy.clone(),
                if wsl_proxy.enabled {
                    listen_ips.clone()
                } else {
                    Vec::new()
                },
                env.resolved_mode,
                block_ipv6_on_proxy,
            )
            .await?;
        if reloaded {
            self.sync_mihomo_runtime_to_state().await;
        }

        let mixed_enabled = crate::wsl::should_enable_wsl_mixed_port(wsl_proxy, env.resolved_mode);
        let engine_enabled = self.state.config.read().unwrap().engine_enabled;
        let cidrs = env.adapter_cidrs();
        let exe = self.mihomo.verified_wfp_exempt_binary_path();
        let desired_signature: Option<(String, u16, Vec<String>)> =
            if mixed_enabled && !cidrs.is_empty() {
                exe.map(|exe| {
                    (
                        exe.to_string_lossy().into_owned(),
                        wsl_proxy.port,
                        cidrs.clone(),
                    )
                })
            } else {
                None
            };
        let prev_signature = self.state.wsl.firewall_signature.read().unwrap().clone();
        let prev_synced = self.state.wsl.status.read().unwrap().firewall_rule_synced;
        let no_rules_marker = (String::new(), 0u16, Vec::new());
        let firewall_synced = if mixed_enabled {
            if cidrs.is_empty() {
                // Mirrored loopback-only mode: 127.0.0.1 needs no Windows Firewall rule.
                if prev_signature.as_ref() != Some(&no_rules_marker) {
                    if prev_signature.is_some() || prev_synced {
                        let _ = tokio::task::spawn_blocking(
                            crate::firewall::remove_wsl_mixed_inbound_rules,
                        )
                        .await;
                    }
                    *self.state.wsl.firewall_signature.write().unwrap() =
                        Some(no_rules_marker.clone());
                }
                true
            } else if let Some(signature) = desired_signature {
                let cached_ok =
                    wsl_firewall_cache_matches(&prev_signature, &Some(signature.clone()), prev_synced);
                if cached_ok {
                    true
                } else {
                    let exe = std::path::PathBuf::from(&signature.0);
                    let port = signature.1;
                    let cidrs = signature.2.clone();
                    match tokio::task::spawn_blocking(move || {
                        crate::firewall::ensure_wsl_mixed_inbound_rules(&exe, port, &cidrs)
                    })
                    .await
                    {
                        Ok(Ok(())) => {
                            *self.state.wsl.firewall_signature.write().unwrap() =
                                Some(signature);
                            true
                        }
                        Ok(Err(e)) => {
                            warn!("Failed syncing WSL mixed firewall rules: {}", e);
                            *self.state.wsl.firewall_signature.write().unwrap() = None;
                            false
                        }
                        Err(e) => {
                            warn!("WSL firewall sync task failed: {}", e);
                            *self.state.wsl.firewall_signature.write().unwrap() = None;
                            false
                        }
                    }
                }
            } else {
                false
            }
        } else {
            if prev_signature.as_ref() != Some(&no_rules_marker) {
                if prev_signature.is_some() || prev_synced {
                    let _ = tokio::task::spawn_blocking(
                        crate::firewall::remove_wsl_mixed_inbound_rules,
                    )
                    .await;
                }
                *self.state.wsl.firewall_signature.write().unwrap() =
                    Some(no_rules_marker);
            }
            false
        };

        let effective = crate::wsl::resolve_wsl_effective_mode(
            wsl_proxy,
            env.resolved_mode,
            !env.adapters.is_empty(),
        );
        let desired_transparent =
            wsl_transparent_active(engine_enabled, wsl_proxy.enabled, effective);
        let mut forward_error: Option<String> = None;
        {
            let mut interceptor = self.interceptor.lock().await;
            match interceptor.as_mut() {
                Some(interceptor) => {
                    if desired_transparent {
                        if let Err(e) = interceptor.sync_wsl_forward_layer(true) {
                            forward_error =
                                Some(format!("WinDivert FORWARD 层启动失败: {e}"));
                        }
                    } else if let Err(e) = interceptor.sync_wsl_forward_layer(false) {
                        warn!("Failed stopping WSL FORWARD layer: {}", e);
                    }
                }
                None if desired_transparent => {
                    forward_error =
                        Some("WinDivert 驱动未就绪，无法启动 WSL 透明接管".to_string());
                }
                None => {}
            }
        }
        let forward_actually_running = self.state.wsl.forward_active.load(Ordering::Acquire);
        let mihomo_wsl_port_ready = self.mihomo.runtime_wsl_port().is_some();
        let mihomo_healthy = self
            .state
            .health
            .read()
            .unwrap()
            .get(&BUILTIN_MIHOMO_PROXY_ID)
            .map(|h| h.healthy)
            .unwrap_or(false);
        let transparent_active = compute_actual_wsl_transparent_active(
            desired_transparent,
            forward_actually_running,
            mihomo_wsl_port_ready,
            mihomo_healthy,
            forward_error.is_some(),
        );

        let target_stale = wsl_proxy.target_override.as_deref().is_some_and(|target| {
            target
                .to_ascii_lowercase()
                .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                && self
                    .state
                    .config
                    .read()
                    .unwrap()
                    .proxies
                    .iter()
                    .all(|p| custom_proxy_mihomo_name(p.id) != target)
        }) || (wsl_proxy.enabled && self.mihomo.wsl_target_stale());

        let last_error = forward_error.or_else(|| env.last_error.clone());
        let runtime_active_port = self.mihomo.runtime_wsl_mixed_port();
        let runtime_listen_ips = self.mihomo.runtime_wsl_listen_ips();
        let status = crate::wsl::build_runtime_status(
            wsl_proxy,
            &env,
            target_stale,
            firewall_synced,
            runtime_active_port,
            runtime_listen_ips,
            transparent_active,
            last_error,
        );
        *self.state.wsl.status.write().unwrap() = status.clone();
        Ok(status)
    }

    pub async fn save_direct_bypass_config(&self, config: DirectBypassConfig) -> Result<()> {
        self.save_direct_bypass_config_for_caller(config, true)
            .await
    }

    pub async fn save_direct_bypass_config_for_caller(
        &self,
        config: DirectBypassConfig,
        caller_elevated: bool,
    ) -> Result<()> {
        if !caller_elevated {
            return Err(anyhow!(
                "拒绝访问：修改局域网直连白名单及 Kill Switch 直连策略需要管理员权限，请以管理员身份重启 Antlane"
            ));
        }
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let (normalized_cfg, compiled_targets) =
            normalize_and_validate_direct_bypass_config(&config).map_err(|e| anyhow!(e))?;

        {
            let mut cfg = self.state.config.write().unwrap();
            let prev_direct_bypass = cfg.direct_bypass.clone();
            cfg.direct_bypass = normalized_cfg;
            if let Err(e) = save_config(&self.config_path, &cfg) {
                cfg.direct_bypass = prev_direct_bypass;
                return Err(e);
            }
        }

        let refreshed_gateways =
            match tokio::task::spawn_blocking(crate::gateway::try_detect_default_ipv4_gateways)
                .await
            {
                Ok(Ok(gws)) => Some(gws),
                Ok(Err(code)) => {
                    warn!(
                        "IPv4 default gateway detection failed (Win32 error {}) while saving direct-bypass config; retaining previous gateway state",
                        code
                    );
                    None
                }
                Err(e) => {
                    warn!(
                        "IPv4 default gateway detection task failed while saving direct-bypass config: {}; retaining previous gateway state",
                        e
                    );
                    None
                }
            };
        self.state
            .update_direct_bypass_runtime_opt(compiled_targets, refreshed_gateways);
        self.state.clear_caches();
        self.sync_wfp_state()
            .await
            .map_err(|e| anyhow!("直连绕过策略已保存，但 WFP 内核同步失败: {e}"))?;
        Ok(())
    }

    fn validate_custom_proxy_loopback_conflict(
        &self,
        host: &str,
        port: u16,
        relay_port: u16,
    ) -> Result<()> {
        if is_loopback_host_str(host)
            && (port == relay_port || self.mihomo.is_loopback_port_blocked(port))
        {
            return Err(anyhow!(
                "禁止将 Antlane 或内置内核自身监听端口设为独立代理服务器，以防流量死循环"
            ));
        }
        Ok(())
    }

    pub async fn save_proxy(&self, proxy: ProxyServerConfig) -> Result<()> {
        self.save_proxy_with_tls_policy_for_caller(proxy, true, true)
            .await
    }

    pub async fn save_proxy_with_tls_policy(
        &self,
        proxy: ProxyServerConfig,
        allow_tls_mutation: bool,
    ) -> Result<()> {
        self.save_proxy_with_tls_policy_for_caller(proxy, allow_tls_mutation, true)
            .await
    }

    pub async fn save_proxy_with_tls_policy_for_caller(
        &self,
        proxy: ProxyServerConfig,
        allow_tls_mutation: bool,
        caller_elevated: bool,
    ) -> Result<()> {
        self.ensure_config_writable()?;
        let mut proxy = normalize_and_validate_custom_proxy(proxy)?;
        let relay_port = self
            .interceptor
            .lock()
            .await
            .as_ref()
            .map(|i| i.relay_port())
            .unwrap_or(DEFAULT_RELAY_PORT);
        self.validate_custom_proxy_loopback_conflict(&proxy.host, proxy.port, relay_port)?;

        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let (prev_proxies, next_proxies, block_ipv6) = {
            let cfg = self.state.config.read().unwrap();
            let existing_match = cfg.proxies.iter().any(|p| p.id == proxy.id);
            if !caller_elevated {
                let (all_updater_custom_protected, updater_reachable_ids) = self
                    .mihomo
                    .collect_system_updater_reachable_custom_proxy_ids(&cfg.system_updater);
                let (all_wsl_custom_protected, wsl_reachable_ids) =
                    self.mihomo.collect_wsl_reachable_custom_proxy_ids(&cfg.wsl_proxy);
                if existing_match {
                    if let Some(reason) =
                        proxy_referenced_by_privileged_policy(&cfg, proxy.id, "修改")
                    {
                        return Err(anyhow!(reason));
                    }
                    {
                        let presets_reg = self.presets.read().unwrap();
                        let mihomo_cfg = self.mihomo.config();
                        let refs = collect_custom_proxy_references(
                            &cfg,
                            &mihomo_cfg,
                            Some(&presets_reg),
                        );
                        if let Some(loc) = refs.first_privileged_location(proxy.id) {
                            let scope = loc
                                .preset_name
                                .as_deref()
                                .map(|n| format!("预设「{n}」中的{}", loc.source_label))
                                .unwrap_or_else(|| loc.source_label.clone());
                            return Err(anyhow!(
                                "该独立代理正被「{scope}」引用，非管理员模式禁止修改，请以管理员身份重启 Antlane 后修改"
                            ));
                        }
                    }
                    if all_updater_custom_protected || updater_reachable_ids.contains(&proxy.id) {
                        return Err(anyhow!(
                            "该独立代理正被「系统应用更新通道」经由订阅策略组或拨号链间接引用，非管理员模式禁止修改，请以管理员身份重启 Antlane 后修改"
                        ));
                    }
                    if all_wsl_custom_protected || wsl_reachable_ids.contains(&proxy.id) {
                        return Err(anyhow!(
                            "该独立代理正被「WSL 代理」经由订阅策略组或拨号链间接引用，非管理员模式禁止修改，请以管理员身份重启 Antlane 后修改"
                        ));
                    }
                    let wsl_target = cfg
                        .wsl_proxy
                        .target_override
                        .as_deref()
                        .and_then(parse_custom_proxy_mihomo_name);
                    if wsl_target == Some(proxy.id)
                        || cfg.wsl_proxy.fallback_proxy_id == Some(proxy.id)
                    {
                        return Err(anyhow!(
                            "该独立代理正被「WSL 代理」引用，非管理员模式禁止修改，请以管理员身份重启 Antlane 后修改"
                        ));
                    }
                } else {
                    if all_updater_custom_protected {
                        return Err(anyhow!(
                            "当前「系统应用更新通道」关联策略组包含动态节点源或全量代理收集（include-all-proxies / GLOBAL），新增独立代理可能被系统更新出站选中，请以管理员身份操作"
                        ));
                    }
                    if all_wsl_custom_protected {
                        return Err(anyhow!(
                            "当前「WSL 代理」关联策略组包含动态节点源或全量代理收集（include-all-proxies / GLOBAL），新增独立代理可能被 WSL 代理出站选中，请以管理员身份操作"
                        ));
                    }
                    let no_explicit_target_override = cfg
                        .system_updater
                        .target_override
                        .as_deref()
                        .map(str::trim)
                        .map(str::is_empty)
                        .unwrap_or(true);
                    if cfg.proxies.is_empty()
                        && cfg.system_updater.enabled
                        && no_explicit_target_override
                    {
                        return Err(anyhow!(
                            "当前已开启「系统应用更新通道」自动选路且尚无代理节点，首个新增节点将被作为更新通道回退代理，请以管理员身份添加或先指定固定更新目标"
                        ));
                    }
                    let no_explicit_wsl_override = cfg
                        .wsl_proxy
                        .target_override
                        .as_deref()
                        .map(str::trim)
                        .map(str::is_empty)
                        .unwrap_or(true);
                    if cfg.proxies.is_empty()
                        && cfg.wsl_proxy.enabled
                        && no_explicit_wsl_override
                    {
                        return Err(anyhow!(
                            "当前已开启「WSL 代理」自动选路且尚无代理节点，首个新增节点将被作为 WSL 代理回退代理，请以管理员身份添加或先指定固定出站目标"
                        ));
                    }
                }
            }
            if !allow_tls_mutation
                && cfg.proxies.iter().any(|p| p.id == proxy.id && p.tls)
            {
                return Err(anyhow!(
                    "拒绝保存：该代理已启用 TLS，旧版客户端请求不包含 TLS 字段，为防止静默降级为明文已拒绝操作，请使用新版 Antlane 界面保存"
                ));
            }
            resolve_masked_credentials(&mut proxy, &cfg.proxies)?;
            validate_custom_proxy_fields(&proxy)?;
            let prev = cfg.proxies.clone();
            let mut next = prev.clone();
            if let Some(existing) = next.iter_mut().find(|p| p.id == proxy.id) {
                *existing = proxy.clone();
            } else {
                next.push(proxy.clone());
            }
            (prev, next, cfg.block_ipv6_on_proxy)
        };

        let reloaded = self
            .mihomo
            .set_custom_proxies(next_proxies.clone(), block_ipv6)
            .await?;

        let save_res = {
            let mut cfg = self.state.config.write().unwrap();
            cfg.proxies = next_proxies;
            if let Err(e) = save_config(&self.config_path, &cfg) {
                cfg.proxies = prev_proxies.clone();
                Err(e)
            } else {
                Ok(())
            }
        };
        if let Err(e) = save_res {
            let rb_reloaded = self
                .mihomo
                .set_custom_proxies(prev_proxies, block_ipv6)
                .await
                .unwrap_or(false);
            if reloaded || rb_reloaded {
                self.sync_mihomo_runtime_to_state().await;
            }
            return Err(e);
        }

        self.state.clear_caches();
        if reloaded {
            self.sync_mihomo_runtime_to_state().await;
        }
        Ok(())
    }

    pub async fn delete_proxy(&self, proxy_id: Uuid) -> Result<()> {
        self.delete_proxy_for_caller(proxy_id, true).await
    }

    pub async fn delete_proxy_for_caller(
        &self,
        proxy_id: Uuid,
        caller_elevated: bool,
    ) -> Result<()> {
        if proxy_id == BUILTIN_MIHOMO_PROXY_ID {
            return Err(anyhow!("内置 mihomo 代理通道不可删除，可在设置中停用"));
        }
        self.ensure_config_writable()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let target_name = custom_proxy_mihomo_name(proxy_id);
        let (
            prev_proxies,
            next_proxies,
            prev_default,
            next_default,
            prev_updater,
            next_updater,
            block_ipv6,
        ) = {
            let cfg = self.state.config.read().unwrap();
            if !caller_elevated {
                if let Some(reason) = proxy_referenced_by_privileged_policy(&cfg, proxy_id, "删除")
                {
                    return Err(anyhow!(reason));
                }
                {
                    let presets_reg = self.presets.read().unwrap();
                    let mihomo_cfg = self.mihomo.config();
                    let refs = collect_custom_proxy_references(
                        &cfg,
                        &mihomo_cfg,
                        Some(&presets_reg),
                    );
                    if let Some(loc) = refs.first_privileged_location(proxy_id) {
                        let scope = loc
                            .preset_name
                            .as_deref()
                            .map(|n| format!("预设「{n}」中的{}", loc.source_label))
                            .unwrap_or_else(|| loc.source_label.clone());
                        return Err(anyhow!(
                            "该独立代理正被「{scope}」引用，非管理员模式禁止删除，请以管理员身份重启 Antlane 后删除"
                        ));
                    }
                }
                let (all_updater_custom_protected, updater_reachable_ids) = self
                    .mihomo
                    .collect_system_updater_reachable_custom_proxy_ids(&cfg.system_updater);
                if all_updater_custom_protected || updater_reachable_ids.contains(&proxy_id) {
                    return Err(anyhow!(
                        "该独立代理正被「系统应用更新通道」经由订阅策略组或拨号链间接引用，非管理员模式禁止删除，请以管理员身份重启 Antlane 后删除"
                    ));
                }
                let (all_wsl_custom_protected, wsl_reachable_ids) =
                    self.mihomo.collect_wsl_reachable_custom_proxy_ids(&cfg.wsl_proxy);
                if all_wsl_custom_protected || wsl_reachable_ids.contains(&proxy_id) {
                    return Err(anyhow!(
                        "该独立代理正被「WSL 代理」经由订阅策略组或拨号链间接引用，非管理员模式禁止删除，请以管理员身份重启 Antlane 后删除"
                    ));
                }
            }
            if let Some(rule) = cfg.rules.iter().find(|r| {
                r.mihomo_target.as_deref() == Some(target_name.as_str())
                    || matches!(r.action, RuleAction::Proxy { proxy_id: pid } if pid == proxy_id)
            }) {
                return Err(anyhow!(
                    "无法删除该代理：规则「{}」正在引用它，请先修改或删除对应规则",
                    rule.name
                ));
            }
            {
                let presets_reg = self.presets.read().unwrap();
                let mihomo_cfg = self.mihomo.config();
                let refs = collect_custom_proxy_references(
                    &cfg,
                    &mihomo_cfg,
                    Some(&presets_reg),
                );
                if let Some(loc) = refs.first_admin_delete_blocker(proxy_id) {
                    let scope = loc
                        .preset_name
                        .as_deref()
                        .map(|n| format!("预设「{n}」中的{}", loc.source_label))
                        .unwrap_or_else(|| loc.source_label.clone());
                    return Err(anyhow!(
                        "无法删除该代理：「{scope}」正在引用它，请先修改或删除对应配置"
                    ));
                }
            }
            let mihomo_custom_rules = self.mihomo.config().custom_rules;
            if let Some(custom_rule) = crate::mihomo::custom_rule_referencing_proxy_target(
                &mihomo_custom_rules,
                &target_name,
            ) {
                return Err(anyhow!(
                    "无法删除该代理：自定义分流规则「{}」正在引用它，请先在「分流规则」中修改或删除对应规则",
                    custom_rule
                ));
            }
            if cfg
                .system_updater
                .target_override
                .as_deref()
                .and_then(parse_custom_proxy_mihomo_name)
                == Some(proxy_id)
            {
                return Err(anyhow!(
                    "无法删除该代理：「系统应用更新通道」正在引用它，请先在「设置」中更改出站目标"
                ));
            }
            if cfg
                .wsl_proxy
                .target_override
                .as_deref()
                .and_then(parse_custom_proxy_mihomo_name)
                == Some(proxy_id)
            {
                return Err(anyhow!(
                    "无法删除该代理：「WSL 代理」正在引用它，请先在「应用规则」中更改出站目标"
                ));
            }
            let prev = cfg.proxies.clone();
            let mut next = prev.clone();
            next.retain(|p| p.id != proxy_id);
            let prev_def = cfg.default_proxy_id;
            let next_def = if prev_def == Some(proxy_id) {
                None
            } else {
                prev_def
            };
            let prev_upd = cfg.system_updater.clone();
            let mut next_upd = prev_upd.clone();
            if next_upd.fallback_proxy_id == Some(proxy_id) {
                next_upd.fallback_proxy_id = None;
            }
            (
                prev,
                next,
                prev_def,
                next_def,
                prev_upd,
                next_upd,
                cfg.block_ipv6_on_proxy,
            )
        };

        let updater_changed = next_default != prev_default || next_updater != prev_updater;
        if updater_changed {
            self.mihomo
                .set_initial_system_updater(next_updater.clone(), next_default);
        }
        let reloaded = match self
            .mihomo
            .set_custom_proxies(next_proxies.clone(), block_ipv6)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                if updater_changed {
                    self.mihomo
                        .set_initial_system_updater(prev_updater, prev_default);
                }
                return Err(e);
            }
        };

        let save_res = {
            let mut cfg = self.state.config.write().unwrap();
            cfg.proxies = next_proxies;
            cfg.default_proxy_id = next_default;
            cfg.system_updater = next_updater;
            let prev_wsl_fallback = cfg.wsl_proxy.fallback_proxy_id;
            if prev_wsl_fallback == Some(proxy_id) {
                cfg.wsl_proxy.fallback_proxy_id = None;
            }
            if let Err(e) = save_config(&self.config_path, &cfg) {
                cfg.proxies = prev_proxies.clone();
                cfg.default_proxy_id = prev_default;
                cfg.system_updater = prev_updater.clone();
                cfg.wsl_proxy.fallback_proxy_id = prev_wsl_fallback;
                Err(e)
            } else {
                Ok(())
            }
        };
        if let Err(e) = save_res {
            if updater_changed {
                self.mihomo
                    .set_initial_system_updater(prev_updater, prev_default);
            }
            let rb_reloaded = self
                .mihomo
                .set_custom_proxies(prev_proxies, block_ipv6)
                .await
                .unwrap_or(false);
            if reloaded || rb_reloaded {
                self.sync_mihomo_runtime_to_state().await;
            }
            return Err(e);
        }

        self.state.clear_caches();
        if reloaded {
            self.sync_mihomo_runtime_to_state().await;
        }
        let _ = self.refresh_wsl_status().await;
        Ok(())
    }

    pub async fn test_proxy(&self, proxy: &ProxyServerConfig) -> Result<ProxyHealthStatus> {
        self.test_proxy_with_tls_policy(proxy, true).await
    }

    pub async fn test_proxy_with_tls_policy(
        &self,
        proxy: &ProxyServerConfig,
        allow_tls_mutation: bool,
    ) -> Result<ProxyHealthStatus> {
        let mut resolved = normalize_and_validate_custom_proxy(proxy.clone())?;
        let relay_port = self
            .interceptor
            .lock()
            .await
            .as_ref()
            .map(|i| i.relay_port())
            .unwrap_or(DEFAULT_RELAY_PORT);
        self.validate_custom_proxy_loopback_conflict(&resolved.host, resolved.port, relay_port)?;
        {
            let cfg = self.state.config.read().unwrap();
            if !allow_tls_mutation
                && cfg.proxies.iter().any(|p| p.id == resolved.id && p.tls)
            {
                return Err(anyhow!(
                    "拒绝测试：该代理已启用 TLS，旧版客户端请求不包含 TLS 字段，为防止通过明文发起测试已拒绝操作，请使用新版 Antlane 界面测试"
                ));
            }
            resolve_masked_credentials(&mut resolved, &cfg.proxies)?;
            validate_custom_proxy_fields(&resolved)?;
        }
        Ok(probe_proxy(&resolved).await)
    }

    fn effective_mihomo_rules(&self, persistent_rules: &[AppRule]) -> Vec<AppRule> {
        let mut combined = persistent_rules.to_vec();
        combined.extend(self.state.process_tree.active_run_session_rules());
        combined
    }

    fn apply_current_mihomo_snapshot(&self) {
        apply_mihomo_runtime_snapshot_to_state(
            &self.state,
            self.mihomo.runtime_proxy(),
            self.mihomo.runtime_target_ports(),
            self.mihomo.runtime_quic_rules_port(),
            self.mihomo.runtime_ks_rules_port(),
            self.mihomo.runtime_ks_quic_rules_port(),
            self.mihomo.runtime_ks_target_ports(),
            self.mihomo.runtime_direct_blocked_rules(),
            self.mihomo.runtime_ks_strict_epoch(),
            self.mihomo.runtime_system_updater_port(),
            self.mihomo.runtime_system_updater_route(),
            self.mihomo.runtime_wsl_port(),
            self.mihomo.runtime_wsl_route(),
        );
    }

    fn mihomo_resync_backoff(failures: u32) -> Duration {
        match failures {
            0 | 1 => Duration::from_secs(2),
            2 => Duration::from_secs(4),
            3 => Duration::from_secs(8),
            4 => Duration::from_secs(16),
            _ => Duration::from_secs(30),
        }
    }

    fn mark_mihomo_policy_resync_pending(&self, now: std::time::Instant) {
        let mut guard = self.mihomo_policy_resync.lock().unwrap();
        guard.dirty = true;
        guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
        guard.next_retry_at = Some(now + Self::mihomo_resync_backoff(guard.consecutive_failures));
    }

    fn clear_mihomo_policy_resync_pending(&self) {
        let mut guard = self.mihomo_policy_resync.lock().unwrap();
        guard.dirty = false;
        guard.consecutive_failures = 0;
        guard.next_retry_at = None;
    }

    fn should_retry_mihomo_policy_resync(&self, now: std::time::Instant) -> bool {
        let guard = self.mihomo_policy_resync.lock().unwrap();
        guard.dirty && guard.next_retry_at.is_none_or(|deadline| now >= deadline)
    }

    async fn sync_effective_mihomo_policies_with<F, Fut>(
        &self,
        now: std::time::Instant,
        apply_fn: F,
    ) -> Result<()>
    where
        F: FnOnce(
            Vec<RuleTargetBinding>,
            Vec<KillSwitchRulePolicy>,
            bool,
            bool,
        ) -> Fut,
        Fut: std::future::Future<Output = Result<bool>>,
    {
        let (combined, default_policy, block_ipv6) = {
            let cfg = self.state.config.read().unwrap();
            (
                self.effective_mihomo_rules(&cfg.rules),
                cfg.default_app_policy.clone(),
                cfg.block_ipv6_on_proxy,
            )
        };
        match apply_fn(
            extract_mihomo_rule_bindings_with_default(&combined, &default_policy),
            extract_mihomo_kill_switch_rules(&combined),
            has_non_ks_allow_quic_auto_with_default(&combined, &default_policy),
            block_ipv6,
        )
        .await
        {
            Ok(_) => {
                self.apply_current_mihomo_snapshot();
                self.sync_dns_state();
                self.clear_mihomo_policy_resync_pending();
                Ok(())
            }
            Err(e) => {
                self.mark_mihomo_policy_resync_pending(now);
                Err(e)
            }
        }
    }

    async fn reap_exited_run_sessions_with<F, Fut>(
        &self,
        now: std::time::Instant,
        apply_fn: F,
    ) where
        F: FnOnce(
            Vec<RuleTargetBinding>,
            Vec<KillSwitchRulePolicy>,
            bool,
            bool,
        ) -> Fut,
        Fut: std::future::Future<Output = Result<bool>>,
    {
        let removed = self.state.process_tree.prune_exited_run_sessions();
        if !removed.is_empty() {
            self.state.clear_caches();
        }
        let needs_resync_now = removed.iter().any(|s| {
            s.rule.mihomo_target.is_some() || s.rule.kill_switch || s.rule.allow_quic
        });
        let retry_due = self.should_retry_mihomo_policy_resync(now);
        if needs_resync_now || retry_due {
            let _rule_guard = self.rule_mutation_lock.lock().await;
            if let Err(e) = self.sync_effective_mihomo_policies_with(now, apply_fn).await {
                warn!(
                    "Failed updating mihomo policies after reaping run sessions (will retry): {}",
                    e
                );
            }
        }
    }

    async fn reap_exited_run_sessions(&self) {
        self.reap_exited_run_sessions_with(std::time::Instant::now(), |b, k, q, v6| {
            self.mihomo.set_rule_policies(b, k, q, v6)
        })
        .await;
    }

    async fn ensure_run_ready(&self) -> Result<MihomoMode> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(anyhow!("Antlane 后台服务正在关闭，无法启动新的代理会话"));
        }
        let engine_enabled = self.state.config.read().unwrap().engine_enabled;
        if !engine_enabled {
            return Err(anyhow!("Antlane 代理引擎当前已关闭，请先在 Antlane 中启用引擎"));
        }
        if !self.is_windivert_loaded() {
            let detail = self
                .windivert_error
                .read()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "WinDivert 驱动未就绪".to_string());
            return Err(anyhow!("Antlane 透明拦截驱动未加载：{detail}"));
        }
        let mihomo_cfg = self.mihomo.config();
        if !mihomo_cfg.enabled {
            return Err(anyhow!("Antlane 内置内核未启用，请先在 Antlane 设置中启用内置内核"));
        }
        if self.mihomo.runtime_pid() == 0 || self.mihomo.runtime_proxy().is_none() {
            return Err(anyhow!("Antlane 内置内核当前未运行，请确认订阅或节点配置有效后重试"));
        }
        let already_healthy = self
            .state
            .health
            .read()
            .unwrap()
            .get(&BUILTIN_MIHOMO_PROXY_ID)
            .is_some_and(|h| h.healthy);
        if !already_healthy {
            let probed = self.mihomo.probe_health().await;
            let healthy = probed.healthy;
            let err = probed.last_error.clone();
            self.state
                .health
                .write()
                .unwrap()
                .insert(BUILTIN_MIHOMO_PROXY_ID, probed);
            if !healthy {
                return Err(anyhow!(
                    "Antlane 内置内核健康检查未通过：{}",
                    err.unwrap_or_else(|| "代理端口未就绪".to_string())
                ));
            }
        }
        Ok(mihomo_cfg.mode)
    }

    async fn resolve_run_session_policy(
        &self,
        policy: &RunSessionPolicy,
        cfg: &AppConfig,
        mihomo_mode: MihomoMode,
        check_mihomo_snapshot: bool,
    ) -> Result<ResolvedRunPolicy> {
        if policy
            .mihomo_target
            .as_ref()
            .is_some_and(|s| s.trim().is_empty())
        {
            return Err(anyhow!("--target 目标策略组或节点名称不能为空"));
        }
        if policy
            .proxy_selector
            .as_ref()
            .is_some_and(|s| s.trim().is_empty())
        {
            return Err(anyhow!("--proxy 代理名称或 UUID 不能为空"));
        }
        let target_opt = policy
            .mihomo_target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let proxy_opt = policy
            .proxy_selector
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if target_opt.is_some() && proxy_opt.is_some() {
            return Err(anyhow!("--target 与 --proxy 不能同时使用"));
        }

        if policy.fail_closed && mihomo_mode == MihomoMode::Direct {
            return Err(anyhow!(
                "当前内置内核处于直连（Direct）模式，--fail-closed 严格防泄漏要求内核处于 Rule 或 Global 模式"
            ));
        }

        if let Some(selector) = proxy_opt {
            let matched_proxy = if let Ok(id) = Uuid::parse_str(&selector) {
                cfg.proxies
                    .iter()
                    .find(|p| p.id == id)
                    .ok_or_else(|| anyhow!("未找到 ID 为 '{selector}' 的独立代理服务器"))?
            } else {
                let matches: Vec<&ProxyServerConfig> = cfg
                    .proxies
                    .iter()
                    .filter(|p| p.name.eq_ignore_ascii_case(&selector))
                    .collect();
                match matches.len() {
                    0 => return Err(anyhow!("未找到名为 '{selector}' 的独立代理服务器")),
                    1 => matches[0],
                    _ => {
                        return Err(anyhow!(
                            "存在多个同名的独立代理服务器 '{selector}'，请改用代理 UUID 指定"
                        ))
                    }
                }
            };
            let warning = if policy.allow_quic && !matched_proxy.udp_enabled {
                Some(format!(
                    "独立代理 '{}' 未开启 UDP 转发，--allow-quic 不会放行 QUIC（UDP 443）",
                    matched_proxy.name
                ))
            } else {
                None
            };
            return Ok(ResolvedRunPolicy {
                mihomo_target: Some(custom_proxy_mihomo_name(matched_proxy.id)),
                display_target: Some(matched_proxy.name.clone()),
                warning,
            });
        }

        if let Some(target) = target_opt {
            if !is_valid_rule_target_input(&target) {
                return Err(anyhow!(
                    "所选 mihomo 策略组或节点名称 '{target}' 包含非法字符"
                ));
            }
            if target
                .to_ascii_lowercase()
                .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
            {
                let Some(custom_id) = parse_custom_proxy_mihomo_name(&target) else {
                    return Err(anyhow!(
                        "指定的独立代理内部标识 '{target}' 无效，请改用 -p/--proxy 指定代理名称或 UUID"
                    ));
                };
                if !cfg.proxies.iter().any(|p| p.id == custom_id) {
                    return Err(anyhow!(
                        "指定的独立代理 '{target}' 不存在，请先在 Antlane 中添加并保存"
                    ));
                }
            } else if policy.fail_closed && is_direct_like_outbound(&target) {
                return Err(anyhow!(
                    "已开启 --fail-closed / --strict，不允许将目标直接绑定到 DIRECT / PASS / COMPATIBLE"
                ));
            } else if check_mihomo_snapshot
                && !matches!(
                    target.as_str(),
                    "DIRECT" | "REJECT" | "REJECT-DROP" | "GLOBAL" | "PASS" | "COMPATIBLE"
                )
            {
                let in_cached = self.mihomo.cached_proxies_snapshot().is_some_and(|snap| {
                    snap.groups.iter().any(|g| g.name == target)
                        || snap.nodes.contains_key(&target)
                });
                if !in_cached {
                    let snap = self.mihomo.get_proxies().await?;
                    if !snap.groups.iter().any(|g| g.name == target)
                        && !snap.nodes.contains_key(&target)
                    {
                        return Err(anyhow!(
                            "内置内核中未找到策略组或代理节点 '{target}'"
                        ));
                    }
                }
            }
            if policy.fail_closed && mihomo_mode == MihomoMode::Direct {
                return Err(anyhow!(
                    "当前内置内核处于直连（Direct）模式，--fail-closed 严格防泄漏要求内核处于 Rule 或 Global 模式"
                ));
            }
            return Ok(ResolvedRunPolicy {
                mihomo_target: Some(target.clone()),
                display_target: Some(target),
                warning: None,
            });
        }

        if policy.fail_closed && mihomo_mode == MihomoMode::Direct {
            return Err(anyhow!(
                "当前内置内核处于直连（Direct）模式，--fail-closed 严格防泄漏要求内核处于 Rule 或 Global 模式"
            ));
        }

        let warning = if mihomo_mode == MihomoMode::Direct {
            Some("当前内置内核处于直连（Direct）模式，未指定 --target/--proxy 的流量将按直连规则处理".to_string())
        } else {
            None
        };
        Ok(ResolvedRunPolicy {
            mihomo_target: None,
            display_target: None,
            warning,
        })
    }
}

fn check_strict_run_persistent_rule_conflict(
    persistent_match: Option<&AppRule>,
    policy: &RunSessionPolicy,
    block_ipv6_on_proxy: bool,
    client_elevated: bool,
) -> Result<()> {
    if !policy.fail_closed {
        return Ok(());
    }
    let Some(rule) = persistent_match else {
        return Ok(());
    };
    let rule_label = if client_elevated {
        format!("「{}」", rule.name)
    } else {
        String::new()
    };
    match rule.action {
        RuleAction::Direct => Err(anyhow!(
            "无法以 --fail-closed / --strict 模式启动：目标程序已被管理员持久化直连（DIRECT）规则{}覆盖，无法兑现严格防泄漏保护",
            rule_label
        )),
        RuleAction::Proxy { .. } => {
            if !rule.kill_switch {
                return Err(anyhow!(
                    "无法以 --fail-closed / --strict 模式启动：目标程序已匹配管理员持久化代理规则{}（未开启 Kill Switch），该规则优先于临时参数生效，无法兑现严格防泄漏保护",
                    rule_label
                ));
            }
            if !block_ipv6_on_proxy {
                return Err(anyhow!(
                    "无法以 --fail-closed / --strict 模式启动：目标程序已匹配管理员持久化代理规则{}且全局代理 IPv6 阻断未开启，严格防泄漏无法独立保证",
                    rule_label
                ));
            }
            if (rule.bypass_tailscale && !policy.bypass_tailscale)
                || (rule.bypass_lan_direct && !policy.bypass_lan_direct)
            {
                return Err(anyhow!(
                    "无法以 --fail-closed / --strict 模式启动：目标程序已匹配允许额外直连旁路的管理员持久化规则{}，与本次严格会话策略冲突",
                    rule_label
                ));
            }
            if rule
                .mihomo_target
                .as_deref()
                .is_some_and(is_direct_like_outbound)
            {
                return Err(anyhow!(
                    "无法以 --fail-closed / --strict 模式启动：目标程序已匹配指向直连出站的管理员持久化规则{}，无法兑现严格防泄漏保护",
                    rule_label
                ));
            }
            Ok(())
        }
        RuleAction::Block => Ok(()),
    }
}

impl AntlaneEngine {
    async fn rollback_run_session_mihomo_policies(
        &self,
        prev_combined: &[AppRule],
        block_ipv6: bool,
        context: &str,
    ) {
        let default_policy = self.state.config.read().unwrap().default_app_policy.clone();
        match self
            .mihomo
            .set_rule_policies(
                extract_mihomo_rule_bindings_with_default(prev_combined, &default_policy),
                extract_mihomo_kill_switch_rules(prev_combined),
                has_non_ks_allow_quic_auto_with_default(prev_combined, &default_policy),
                block_ipv6,
            )
            .await
        {
            Ok(_) => self.clear_mihomo_policy_resync_pending(),
            Err(e) => {
                warn!(
                    "Failed rolling back mihomo policies after {} (will retry): {}",
                    context, e
                );
                self.mark_mihomo_policy_resync_pending(std::time::Instant::now());
            }
        }
        self.apply_current_mihomo_snapshot();
    }

    pub async fn validate_run_policy(
        &self,
        policy: RunSessionPolicy,
    ) -> Result<(Option<String>, MihomoMode, Option<String>)> {
        let mode = self.ensure_run_ready().await?;
        let cfg = self.state.config.read().unwrap().clone();
        let resolved = self
            .resolve_run_session_policy(&policy, &cfg, mode, true)
            .await?;
        Ok((resolved.display_target, mode, resolved.warning))
    }

    pub async fn register_run_session(
        &self,
        client_pid: u32,
        client_elevated: bool,
        target_pid: u32,
        creation_time: u64,
        policy: RunSessionPolicy,
        detached: bool,
    ) -> Result<RunSessionRegistration> {
        let _ = self.ensure_run_ready().await?;

        if client_pid <= 4 || target_pid <= 4 {
            return Err(anyhow!("无效的客户端或目标进程 PID"));
        }
        if target_pid == client_pid
            || target_pid == self.state.self_pid
            || target_pid == self.state.mihomo_pid.load(Ordering::Acquire)
        {
            return Err(anyhow!("目标进程 PID 无效或指向 Antlane 自身进程"));
        }

        let client_rec = query_live_process(client_pid)
            .ok_or_else(|| anyhow!("无法获取调用方 CLI 进程信息 (PID {client_pid})"))?;
        let target_rec = query_live_process(target_pid)
            .ok_or_else(|| anyhow!("无法获取目标进程信息 (PID {target_pid})"))?;

        if target_rec.creation_time == 0 || target_rec.creation_time != creation_time {
            return Err(anyhow!(
                "目标进程创建时间校验失败（可能已退出或发生了 PID 复用）"
            ));
        }
        if target_rec.parent_pid != client_pid
            || (client_rec.creation_time != 0 && target_rec.creation_time < client_rec.creation_time)
        {
            return Err(anyhow!(
                "拒绝注册：目标进程不是当前 CLI 调用方刚拉起的直接子进程"
            ));
        }

        let client_sid = query_process_user_sid(client_pid)
            .ok_or_else(|| anyhow!("无法校验调用方进程用户身份 (SID)"))?;
        let target_sid = query_process_user_sid(target_pid)
            .ok_or_else(|| anyhow!("无法校验目标进程用户身份 (SID)"))?;
        if client_sid != target_sid {
            return Err(anyhow!("拒绝注册：目标进程与调用方进程的用户身份不一致"));
        }

        let mihomo_exe = self.mihomo.active_binary_path();
        validate_run_target_process(
            &target_rec.exe_path,
            &target_rec.exe_name,
            mihomo_exe.as_deref(),
        )?;

        let _rule_guard = self.rule_mutation_lock.lock().await;
        let mihomo_mode = self.ensure_run_ready().await?;
        let (total_sessions, user_sessions) =
            self.state.process_tree.active_run_session_counts(&client_sid);
        if total_sessions >= MAX_ACTIVE_RUN_SESSIONS || user_sessions >= MAX_RUN_SESSIONS_PER_USER {
            return Err(anyhow!(
                "当前活跃的 antlane run 会话数量已达上限，请等待既有会话结束后重试"
            ));
        }
        let (cfg_snapshot, prev_persistent_rules, block_ipv6) = {
            let cfg = self.state.config.read().unwrap();
            (cfg.clone(), cfg.rules.clone(), cfg.block_ipv6_on_proxy)
        };
        let resolved = self
            .resolve_run_session_policy(&policy, &cfg_snapshot, mihomo_mode, true)
            .await?;

        let persistent_match = find_direct_rule(
            &prev_persistent_rules,
            &target_rec.exe_path,
            &target_rec.exe_name,
            target_rec.package_family_name.as_deref(),
        );
        check_strict_run_persistent_rule_conflict(
            persistent_match.as_ref(),
            &policy,
            block_ipv6,
            client_elevated,
        )?;
        let (shadowed_by_rule, shadow_warning) = match persistent_match {
            Some(r) if client_elevated => (
                Some(r.name.clone()),
                Some(format!(
                    "目标程序匹配管理员持久化规则「{}」，该规则将优先于本次命令行临时参数生效",
                    r.name
                )),
            ),
            Some(_) => (
                None,
                Some("目标程序已匹配管理员配置的持久化应用规则，将优先按既有规则生效".to_string()),
            ),
            None => (None, None),
        };
        let warning = match (shadow_warning, resolved.warning) {
            (Some(a), Some(b)) => Some(format!("{a}；{b}")),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let session_id = new_run_session_id();
        let rule_exe_name = if target_rec.exe_name.is_empty() {
            Path::new(&target_rec.exe_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("command.exe")
                .to_ascii_lowercase()
        } else {
            target_rec.exe_name.clone()
        };
        let rule = AppRule {
            id: session_id,
            name: format!("run: {rule_exe_name}"),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: rule_exe_name.clone(),
            include_children: policy.include_children,
            kill_switch: policy.fail_closed,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: resolved.mihomo_target.clone(),
            allow_quic: policy.allow_quic,
            bypass_tailscale: policy.bypass_tailscale,
            bypass_lan_direct: policy.bypass_lan_direct,
        };
        let activates_policy =
            rule.mihomo_target.is_some() || rule.kill_switch || rule.allow_quic;

        let prev_combined = self.effective_mihomo_rules(&prev_persistent_rules);
        if activates_policy {
            let mut next_combined = prev_combined.clone();
            next_combined.push(rule.clone());
            self.mihomo
                .set_rule_policies(
                    extract_mihomo_rule_bindings_with_default(
                        &next_combined,
                        &cfg_snapshot.default_app_policy,
                    ),
                    extract_mihomo_kill_switch_rules(&next_combined),
                    has_non_ks_allow_quic_auto_with_default(
                        &next_combined,
                        &cfg_snapshot.default_app_policy,
                    ),
                    block_ipv6,
                )
                .await?;
            self.apply_current_mihomo_snapshot();

            let is_stale = self
                .mihomo
                .runtime_stale_rule_bindings()
                .contains(&session_id);
            let blocked_detail = if policy.fail_closed {
                self.mihomo
                    .runtime_direct_blocked_rules()
                    .into_iter()
                    .find(|item| item.rule_id == session_id)
                    .map(|item| item.detail)
            } else {
                None
            };
            if is_stale || blocked_detail.is_some() {
                self.rollback_run_session_mihomo_policies(
                    &prev_combined,
                    block_ipv6,
                    "run session validation failure",
                )
                .await;
                if let Some(detail) = blocked_detail {
                    return Err(anyhow!("--fail-closed 严格防泄漏校验未通过：{detail}"));
                }
                return Err(anyhow!(
                    "所选代理目标 '{}' 在当前内置内核配置中不可用",
                    resolved.display_target.as_deref().unwrap_or("")
                ));
            }
        }

        if !is_process_alive_with_creation_time(target_pid, creation_time) {
            if activates_policy {
                self.rollback_run_session_mihomo_policies(
                    &prev_combined,
                    block_ipv6,
                    "early target exit",
                )
                .await;
            }
            return Err(anyhow!("目标进程在注册会话期间已提前退出"));
        }

        if policy.fail_closed {
            if let Err(e) = self.state.process_tree.attach_strict_run_session_guard_job(
                session_id,
                target_pid,
                creation_time,
                policy.include_children,
            ) {
                if activates_policy {
                    self.rollback_run_session_mihomo_policies(
                        &prev_combined,
                        block_ipv6,
                        "strict guard job attach failure",
                    )
                    .await;
                }
                return Err(anyhow!(
                    "--fail-closed / --strict 无法绑定服务退出保护作业（Job Object），已拒绝启动以防服务异常退出时直连泄漏：{e}"
                ));
            }
        }

        self.state.process_tree.register_run_session(EphemeralRunSession {
            session_id,
            root_pid: target_pid,
            root_creation_time: creation_time,
            root_exe_path: target_rec.exe_path.clone(),
            root_exe_name: rule_exe_name,
            rule,
            owner_client_pid: client_pid,
            owner_client_creation_time: client_rec.creation_time,
            owner_sid: client_sid,
            detached,
            created_at: std::time::Instant::now(),
        });
        self.state.clear_caches();
        if activates_policy {
            self.sync_dns_state();
            self.clear_mihomo_policy_resync_pending();
        }

        Ok(RunSessionRegistration {
            session_id,
            effective_target: resolved.display_target,
            shadowed_by_rule,
            warning,
        })
    }

    pub async fn unregister_run_session(
        &self,
        client_pid: u32,
        client_elevated: bool,
        session_id: Uuid,
    ) -> Result<()> {
        if !is_run_session_id(session_id) {
            return Err(anyhow!("无效的运行会话 ID"));
        }
        let client_creation_time = query_live_process(client_pid)
            .map(|r| r.creation_time)
            .unwrap_or(0);
        let _rule_guard = self.rule_mutation_lock.lock().await;
        let removed = self
            .state
            .process_tree
            .unregister_run_session(session_id, client_pid, client_creation_time, client_elevated)
            .map_err(|msg| anyhow!(msg))?;
        let Some(session) = removed else {
            return Ok(());
        };
        self.state.clear_caches();
        let needs_resync = session.rule.mihomo_target.is_some()
            || session.rule.kill_switch
            || session.rule.allow_quic;
        if needs_resync {
            if let Err(e) = self
                .sync_effective_mihomo_policies_with(
                    std::time::Instant::now(),
                    |b, k, q, v6| self.mihomo.set_rule_policies(b, k, q, v6),
                )
                .await
            {
                warn!(
                    "Failed updating mihomo policies after unregistering run session {} (will retry): {}",
                    session_id, e
                );
            }
        }
        Ok(())
    }

    pub async fn save_rule(&self, rule: AppRule) -> Result<()> {
        let res = self.save_rule_with_result(rule).await?;
        if let Some(msg) = res.apply_error {
            return Err(anyhow!(msg));
        }
        Ok(())
    }

    pub async fn save_rule_with_result(&self, rule: AppRule) -> Result<RuleSaveResult> {
        self.save_rule_with_result_expected(rule, None, None).await
    }

    pub async fn save_rule_with_result_expected(
        &self,
        mut rule: AppRule,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<RuleSaveResult> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        if is_reserved_rule_id(rule.id) {
            return Err(anyhow!("规则 ID 为系统保留标识，不能用于普通应用规则"));
        }
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        rule.pattern = AppConfig::normalize_pattern(rule.match_mode, &rule.pattern);
        if rule.pattern.is_empty() {
            return Err(anyhow!("规则目标路径或进程名不能为空"));
        }
        let mihomo_exe = self.mihomo.active_binary_path();
        validate_rule_target(rule.match_mode, &rule.pattern, mihomo_exe.as_deref())?;
        if rule.name.trim().is_empty() {
            rule.name = match rule.match_mode {
                MatchMode::ExecutablePath | MatchMode::ProcessName => Path::new(&rule.pattern)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&rule.pattern)
                    .to_string(),
                MatchMode::DirectoryPrefix => rule.pattern.clone(),
                MatchMode::PackageFamily => rule
                    .pattern
                    .rsplit_once('_')
                    .map(|(n, _)| n)
                    .unwrap_or(&rule.pattern)
                    .to_string(),
            };
        }

        let (prev_rules, next_rules_preview, default_policy, block_ipv6) = {
            let cfg = self.state.config.read().unwrap();
            match rule.action {
                RuleAction::Proxy { proxy_id } => {
                    if proxy_id != BUILTIN_MIHOMO_PROXY_ID {
                        if !cfg.proxies.iter().any(|p| p.id == proxy_id) {
                            return Err(anyhow!("所选独立代理服务器不存在，请先添加并保存"));
                        }
                        rule.action = RuleAction::Proxy {
                            proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                        };
                        rule.mihomo_target = Some(custom_proxy_mihomo_name(proxy_id));
                    } else {
                        rule.mihomo_target = rule
                            .mihomo_target
                            .take()
                            .filter(|s| !s.trim().is_empty());
                        if let Some(ref target) = rule.mihomo_target {
                            if !is_valid_rule_target_input(target) {
                                return Err(anyhow!("所选 mihomo 策略组或节点名称包含非法字符"));
                            }
                            if target
                                .to_ascii_lowercase()
                                .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                            {
                                let Some(custom_id) = parse_custom_proxy_mihomo_name(target) else {
                                    return Err(anyhow!("所选独立代理服务器不存在，请先添加并保存"));
                                };
                                if !cfg.proxies.iter().any(|p| p.id == custom_id) {
                                    return Err(anyhow!("所选独立代理服务器不存在，请先添加并保存"));
                                }
                            }
                        }
                    }
                }
                RuleAction::Direct | RuleAction::Block => {
                    rule.mihomo_target = None;
                    rule.allow_quic = false;
                    rule.bypass_tailscale = false;
                    rule.bypass_lan_direct = false;
                }
            }
            let prev = cfg.rules.clone();
            let mut preview = prev.clone();
            if let Some(existing) = preview.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule.clone();
            } else {
                preview.push(rule.clone());
            }
            (
                prev,
                preview,
                cfg.default_app_policy.clone(),
                cfg.block_ipv6_on_proxy,
            )
        };
        let prev_combined = self.effective_mihomo_rules(&prev_rules);
        let next_combined = self.effective_mihomo_rules(&next_rules_preview);
        let prev_bindings =
            extract_mihomo_rule_bindings_with_default(&prev_combined, &default_policy);
        let uses_builtin_mihomo = matches!(
            rule.action,
            RuleAction::Proxy { proxy_id } if proxy_id == BUILTIN_MIHOMO_PROXY_ID
        );
        if rule.kill_switch
            && uses_builtin_mihomo
            && rule
                .mihomo_target
                .as_deref()
                .is_some_and(is_direct_like_outbound)
        {
            return Err(anyhow!(
                "已开启防泄露（Kill Switch）的代理规则不允许直接绑定 DIRECT / PASS / COMPATIBLE，请先关闭防泄露或改为有效代理组/节点"
            ));
        }
        let activates_policy = rule.enabled
            && uses_builtin_mihomo
            && (rule.mihomo_target.is_some() || rule.kill_switch || rule.allow_quic);
        let next_bindings =
            extract_mihomo_rule_bindings_with_default(&next_combined, &default_policy);
        let prev_ks_rules = extract_mihomo_kill_switch_rules(&prev_combined);
        let next_ks_rules = extract_mihomo_kill_switch_rules(&next_combined);
        let prev_non_ks_quic =
            has_non_ks_allow_quic_auto_with_default(&prev_combined, &default_policy);
        let next_non_ks_quic =
            has_non_ks_allow_quic_auto_with_default(&next_combined, &default_policy);

        // Validate preset concurrency BEFORE mutating Mihomo or disk.
        self.check_preset_expected(expected_preset_id, expected_revision)?;

        // Create dedicated IN-NAME listeners / KS strict sub-rules and publish ports+blocks BEFORE routing traffic
        let mut pre_reloaded = false;
        if activates_policy {
            pre_reloaded = self
                .mihomo
                .set_rule_policies(
                    next_bindings.clone(),
                    next_ks_rules.clone(),
                    next_non_ks_quic,
                    block_ipv6,
                )
                .await?;
            apply_mihomo_runtime_snapshot_to_state(
                &self.state,
                self.mihomo.runtime_proxy(),
                self.mihomo.runtime_target_ports(),
                self.mihomo.runtime_quic_rules_port(),
                self.mihomo.runtime_ks_rules_port(),
                self.mihomo.runtime_ks_quic_rules_port(),
                self.mihomo.runtime_ks_target_ports(),
                self.mihomo.runtime_direct_blocked_rules(),
                self.mihomo.runtime_ks_strict_epoch(),
                self.mihomo.runtime_system_updater_port(),
                self.mihomo.runtime_system_updater_route(),
                self.mihomo.runtime_wsl_port(),
                self.mihomo.runtime_wsl_route(),
            );
        }

        let saved_rule = rule.clone();
        // Class A: write presets.json authority FIRST; once committed, never roll back presets.json.
        let mut apply_errors: Vec<String> = Vec::new();
        let (_prev_presets, next_cfg, save_cfg_err) = match self
            .commit_active_preset_and_app_config_class_a(
                expected_preset_id,
                expected_revision,
                |preset| {
                    if let Some(existing) = preset.rules.iter_mut().find(|r| r.id == saved_rule.id) {
                        *existing = saved_rule.clone();
                    } else {
                        preset.rules.push(saved_rule.clone());
                    }
                    clear_pending_selection_auth(preset);
                    Ok(())
                },
                |cfg| {
                    if let Some(existing) = cfg.rules.iter_mut().find(|r| r.id == rule.id) {
                        *existing = rule;
                    } else {
                        cfg.rules.push(rule);
                    }
                },
            ) {
            Ok(res) => res,
            Err(e) => {
                if activates_policy {
                    let rb_reloaded = self
                        .mihomo
                        .set_rule_policies(
                            prev_bindings,
                            prev_ks_rules,
                            prev_non_ks_quic,
                            block_ipv6,
                        )
                        .await
                        .unwrap_or(false);
                    if pre_reloaded || rb_reloaded {
                        self.sync_mihomo_runtime_to_state().await;
                    } else {
                        self.apply_current_mihomo_snapshot();
                    }
                }
                return Err(e);
            }
        };
        if let Some(e) = save_cfg_err {
            apply_errors.push(format!("写入 config.json 投影失败: {e}"));
        }
        let rules_snapshot = next_cfg.rules;

        self.state.process_tree.update_rules(&rules_snapshot);
        self.state.clear_caches();
        if let Err(e) = self.sync_wfp_state().await {
            apply_errors.push(format!("WFP 内核网络锁应用失败: {e}"));
        }
        if pre_reloaded {
            self.sync_mihomo_runtime_to_state().await;
            self.clear_mihomo_policy_resync_pending();
        } else if !activates_policy {
            match self
                .mihomo
                .set_rule_policies(next_bindings, next_ks_rules, next_non_ks_quic, block_ipv6)
                .await
            {
                Ok(true) => {
                    self.sync_mihomo_runtime_to_state().await;
                    self.clear_mihomo_policy_resync_pending();
                }
                Ok(false) => {
                    self.clear_mihomo_policy_resync_pending();
                    let next_blocked = self.mihomo.runtime_direct_blocked_rules();
                    let next_blocked_map: HashMap<Uuid, String> = next_blocked
                        .iter()
                        .map(|item| (item.rule_id, item.detail.clone()))
                        .collect();
                    let blocked_changed =
                        *self.state.mihomo_direct_blocked_rules.read().unwrap() != next_blocked_map;
                    apply_mihomo_runtime_snapshot_to_state(
                        &self.state,
                        self.mihomo.runtime_proxy(),
                        self.mihomo.runtime_target_ports(),
                        self.mihomo.runtime_quic_rules_port(),
                        self.mihomo.runtime_ks_rules_port(),
                        self.mihomo.runtime_ks_quic_rules_port(),
                        self.mihomo.runtime_ks_target_ports(),
                        next_blocked,
                        self.mihomo.runtime_ks_strict_epoch(),
                        self.mihomo.runtime_system_updater_port(),
                        self.mihomo.runtime_system_updater_route(),
                        self.mihomo.runtime_wsl_port(),
                        self.mihomo.runtime_wsl_route(),
                    );
                    if blocked_changed {
                        if let Err(e) = self.sync_wfp_state().await {
                            apply_errors.push(format!("WFP 内核网络锁同步失败: {e}"));
                        }
                    }
                }
                Err(e) => {
                    warn!("Failed updating mihomo rule policies after rule save: {}", e);
                    self.mark_mihomo_policy_resync_pending(std::time::Instant::now());
                    apply_errors.push(format!("Mihomo 策略同步失败: {e}"));
                }
            }
        }
        let apply_error = if apply_errors.is_empty() {
            None
        } else {
            Some(format!("规则已保存，但{}", apply_errors.join("；")))
        };
        Ok(RuleSaveResult {
            persisted: true,
            rule: saved_rule,
            apply_error,
        })
    }

    pub async fn delete_rule(&self, rule_id: Uuid) -> Result<()> {
        let res = self.delete_rule_with_result(rule_id).await?;
        if let Some(msg) = res.apply_error {
            return Err(anyhow!(msg));
        }
        Ok(())
    }

    pub async fn delete_rule_with_result(&self, rule_id: Uuid) -> Result<RuleDeleteResult> {
        self.delete_rule_with_result_expected(rule_id, None, None)
            .await
    }

    pub async fn delete_rule_with_result_expected(
        &self,
        rule_id: Uuid,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<RuleDeleteResult> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let mut apply_errors: Vec<String> = Vec::new();
        let (_prev_presets, next_cfg, save_cfg_err) = self
            .commit_active_preset_and_app_config_class_a(
                expected_preset_id,
                expected_revision,
                |preset| {
                    preset.rules.retain(|r| r.id != rule_id);
                    clear_pending_selection_auth(preset);
                    Ok(())
                },
                |cfg| {
                    cfg.rules.retain(|r| r.id != rule_id);
                },
            )?;
        if let Some(e) = save_cfg_err {
            apply_errors.push(format!("写入 config.json 投影失败: {e}"));
        }
        let (rules_snapshot, default_policy, block_ipv6) = (
            next_cfg.rules,
            next_cfg.default_app_policy,
            next_cfg.block_ipv6_on_proxy,
        );
        self.state.process_tree.update_rules(&rules_snapshot);
        self.state.clear_caches();
        if let Err(e) = self.sync_wfp_state().await {
            apply_errors.push(format!("WFP 内核同步失败: {e}"));
        }
        let effective_rules = self.effective_mihomo_rules(&rules_snapshot);
        match self
            .mihomo
            .set_rule_policies(
                extract_mihomo_rule_bindings_with_default(&effective_rules, &default_policy),
                extract_mihomo_kill_switch_rules(&effective_rules),
                has_non_ks_allow_quic_auto_with_default(&effective_rules, &default_policy),
                block_ipv6,
            )
            .await
        {
            Ok(true) => {
                self.sync_mihomo_runtime_to_state().await;
                self.clear_mihomo_policy_resync_pending();
            }
            Ok(false) => {
                self.clear_mihomo_policy_resync_pending();
                let next_blocked = self.mihomo.runtime_direct_blocked_rules();
                let next_blocked_map: HashMap<Uuid, String> = next_blocked
                    .iter()
                    .map(|item| (item.rule_id, item.detail.clone()))
                    .collect();
                let blocked_changed =
                    *self.state.mihomo_direct_blocked_rules.read().unwrap() != next_blocked_map;
                apply_mihomo_runtime_snapshot_to_state(
                    &self.state,
                    self.mihomo.runtime_proxy(),
                    self.mihomo.runtime_target_ports(),
                    self.mihomo.runtime_quic_rules_port(),
                    self.mihomo.runtime_ks_rules_port(),
                    self.mihomo.runtime_ks_quic_rules_port(),
                    self.mihomo.runtime_ks_target_ports(),
                    next_blocked,
                    self.mihomo.runtime_ks_strict_epoch(),
                    self.mihomo.runtime_system_updater_port(),
                    self.mihomo.runtime_system_updater_route(),
                    self.mihomo.runtime_wsl_port(),
                    self.mihomo.runtime_wsl_route(),
                );
                if blocked_changed {
                    if let Err(e) = self.sync_wfp_state().await {
                        apply_errors.push(format!("WFP 内核同步失败: {e}"));
                    }
                }
            }
            Err(e) => {
                warn!(
                    "Failed updating mihomo rule policies after rule deletion: {}",
                    e
                );
                self.mark_mihomo_policy_resync_pending(std::time::Instant::now());
                apply_errors.push(format!("Mihomo 策略同步失败: {e}"));
            }
        }
        let apply_error = if apply_errors.is_empty() {
            None
        } else {
            Some(format!("规则已删除，但{}", apply_errors.join("；")))
        };
        Ok(RuleDeleteResult {
            persisted: true,
            rule_id,
            apply_error,
        })
    }

    pub async fn emergency_unlock(&self) -> Result<()> {
        write_emergency_unlock_marker(&self.config_path)?;
        self.emergency_unlock_in_progress
            .store(true, Ordering::Release);

        let _rule_guard = self.rule_mutation_lock.lock().await;
        let _mihomo_life_guard = self.mihomo.lock_lifecycle().await;
        let mut wfp_guard = self.wfp.lock().await;
        *wfp_guard = None;

        let wfp_unlock_res: Result<()> = if let WfpSyncBackend::Mock { ref next_error } =
            self.wfp_sync_backend
        {
            if let Some(msg) = next_error.read().unwrap().clone() {
                *self.wfp_error.write().unwrap() = Some(msg.clone());
                Err(anyhow!(msg))
            } else {
                self.persistent_rules.store(0, Ordering::Relaxed);
                self.wfp_active.store(false, Ordering::Relaxed);
                self.wfp_filters.write().unwrap().clear();
                *self.wfp_error.write().unwrap() = None;
                let _ = write_wfp_audit_manifest(&self.config_path, &[], &[]);
                Ok(())
            }
        } else {
            match WfpManager::unlock_all_persistent() {
                Ok(_) => {
                    self.persistent_rules.store(0, Ordering::Relaxed);
                    self.wfp_active.store(false, Ordering::Relaxed);
                    self.wfp_filters.write().unwrap().clear();
                    *self.wfp_error.write().unwrap() = None;
                    if let Err(e) = write_wfp_audit_manifest(&self.config_path, &[], &[]) {
                        warn!("Failed writing WFP audit manifest: {}", e);
                    }
                    Ok(())
                }
                Err(e) => {
                    *self.wfp_error.write().unwrap() = Some(e.to_string());
                    self.refresh_wfp_state_from_bfe(&[]);
                    Err(e)
                }
            }
        };
        drop(wfp_guard);

        let mut errs: Vec<String> = Vec::new();
        if let Err(ref e) = wfp_unlock_res {
            errs.push(format!("释放 WFP 锁失败: {e}"));
        }

        if let Err(e) = remove_preset_switch_journal(&self.config_path) {
            errs.push(format!("清理预设切换恢复日志失败: {e}"));
        }

        // Reconcile pending backup import journal if interrupted BEFORE unlocking presets/config,
        // so restored backup rules cannot re-lock kill switches or automation.
        let backup_journal_path = pending_backup_import_journal_path(&self.config_path);
        if backup_journal_path.exists() {
            match load_config_state_with_recovery(&self.config_path) {
                ConfigLoadState::Loaded { config: recovered, .. } => {
                    *self.state.config.write().unwrap() = recovered;
                    *self.config_error.write().unwrap() = None;
                }
                ConfigLoadState::NotFound => {
                    *self.config_error.write().unwrap() = None;
                }
                ConfigLoadState::Failed(err) => {
                    warn!(
                        "Pending backup import recovery during emergency unlock reported error: {}",
                        err
                    );
                }
            }
        }

        let config_load_failed = self.config_error.read().unwrap().is_some();
        let mut presets_save_err: Option<anyhow::Error> = None;

        let next_presets_reg = if presets_path(&self.config_path).exists() {
            match load_presets_registry(&presets_path(&self.config_path)) {
                Ok(Some(mut disk_reg)) => {
                    let _ = unlock_all_presets_in_registry(&mut disk_reg);
                    if let Err(e) =
                        save_presets_registry(&presets_path(&self.config_path), &disk_reg)
                    {
                        presets_save_err = Some(e);
                        let mut mem_reg = self.presets.read().unwrap().clone();
                        let _ = unlock_all_presets_in_registry(&mut mem_reg);
                        mem_reg
                    } else {
                        disk_reg
                    }
                }
                Ok(None) => {
                    let mut mem_reg = self.presets.read().unwrap().clone();
                    let _ = unlock_all_presets_in_registry(&mut mem_reg);
                    if !config_load_failed {
                        if let Err(save_e) =
                            save_presets_registry(&presets_path(&self.config_path), &mem_reg)
                        {
                            presets_save_err = Some(save_e);
                        }
                    }
                    mem_reg
                }
                Err(e) => {
                    let mut mem_reg = self.presets.read().unwrap().clone();
                    let _ = unlock_all_presets_in_registry(&mut mem_reg);
                    if !config_load_failed {
                        if let Err(save_e) =
                            save_presets_registry(&presets_path(&self.config_path), &mem_reg)
                        {
                            presets_save_err = Some(anyhow!("{e}; {save_e}"));
                        }
                    } else {
                        presets_save_err = Some(e);
                    }
                    mem_reg
                }
            }
        } else {
            let mut mem_reg = self.presets.read().unwrap().clone();
            let _ = unlock_all_presets_in_registry(&mut mem_reg);
            mem_reg
        };

        let (unlocked_rules_snapshot, unlocked_default_policy, block_ipv6, save_err) = {
            let active_preset_opt = next_presets_reg
                .presets
                .iter()
                .find(|p| p.id == next_presets_reg.active_preset_id)
                .cloned();
            let mut presets_guard = self.presets.write().unwrap();
            let mut cfg = self.state.config.write().unwrap();
            *presets_guard = next_presets_reg;
            if let Some(ref active) = active_preset_opt {
                materialize_app_config_from_preset(&mut cfg, active);
            }
            let _ = unlock_app_config_for_emergency(&mut cfg);
            let save_err = if config_load_failed {
                None
            } else {
                save_config(&self.config_path, &cfg).err()
            };
            (
                cfg.rules.clone(),
                cfg.default_app_policy.clone(),
                cfg.block_ipv6_on_proxy,
                save_err,
            )
        };

        if let Err(e) = disable_automation_enabled_on_disk(&self.config_path) {
            errs.push(format!("停用 Wi-Fi 自动化配置失败: {e}"));
        } else {
            self.automation_summary.write().unwrap().enabled = false;
        }

        self.state.process_tree.update_rules(&unlocked_rules_snapshot);
        self.state.clear_caches();
        drop(_mihomo_life_guard);
        let effective_rules = self.effective_mihomo_rules(&unlocked_rules_snapshot);
        if let Err(e) = self
            .mihomo
            .set_rule_policies(
                extract_mihomo_rule_bindings_with_default(
                    &effective_rules,
                    &unlocked_default_policy,
                ),
                extract_mihomo_kill_switch_rules(&effective_rules),
                has_non_ks_allow_quic_auto_with_default(
                    &effective_rules,
                    &unlocked_default_policy,
                ),
                block_ipv6,
            )
            .await
        {
            warn!("Failed refreshing mihomo rule policies during emergency unlock: {}", e);
        }
        self.sync_mihomo_runtime_to_state().await;

        if let Some(e) = presets_save_err {
            errs.push(format!("更新 presets.json 解锁状态失败: {e}"));
        }
        if let Some(e) = save_err {
            errs.push(format!("保存配置文件失败: {e}"));
        }

        if errs.is_empty() {
            if let Err(e) = remove_emergency_unlock_marker(&self.config_path) {
                warn!("Failed clearing emergency unlock marker: {}", e);
            }
            self.emergency_unlock_in_progress
                .store(false, Ordering::Release);
            Ok(())
        } else {
            // Keep marker on disk if unlock had failures until resolved or startup resumes it.
            self.emergency_unlock_in_progress
                .store(false, Ordering::Release);
            if wfp_unlock_res.is_ok() && errs.len() == 1 && !errs[0].contains("WFP") {
                Err(anyhow!("WFP 规则已全部清除，但{}", errs.join("；")))
            } else {
                Err(anyhow!("{}", errs.join("；")))
            }
        }
    }

    pub fn emergency_unlock_offline(
        config_path: Option<PathBuf>,
    ) -> Result<crate::wfp::WfpCleanupReport> {
        Self::emergency_unlock_offline_with_wfp(config_path, WfpManager::unlock_all_persistent)
    }

    pub fn emergency_unlock_offline_with_wfp<F>(
        config_path: Option<PathBuf>,
        wfp_unlock: F,
    ) -> Result<crate::wfp::WfpCleanupReport>
    where
        F: FnOnce() -> Result<crate::wfp::WfpCleanupReport>,
    {
        let path = config_path.unwrap_or_else(Self::default_config_path);
        write_emergency_unlock_marker(&path)?;

        let mut errs: Vec<String> = Vec::new();
        let wfp_report = match wfp_unlock() {
            Ok(report) => Some(report),
            Err(e) => {
                errs.push(format!("释放 WFP 锁失败: {e}"));
                None
            }
        };

        if let Err(e) = remove_preset_switch_journal(&path) {
            errs.push(format!("清理预设切换恢复日志失败: {e}"));
        }

        let mut config_load_failed = false;
        if pending_backup_import_journal_path(&path).exists()
            || pending_backup_import_mihomo_snapshot_path(&path).exists()
        {
            if let ConfigLoadState::Failed(err) = load_config_state_with_recovery(&path) {
                config_load_failed = true;
                errs.push(format!("恢复未完成的备份导入失败: {err}"));
            }
        }

        let mut active_preset_opt: Option<ConfigPreset> = None;
        let p_path = presets_path(&path);
        if p_path.exists() {
            match load_presets_registry(&p_path) {
                Ok(Some(mut reg)) => {
                    let unlocked = unlock_all_presets_in_registry(&mut reg);
                    if unlocked > 0 {
                        if let Err(e) = save_presets_registry(&p_path, &reg) {
                            errs.push(format!("更新 presets.json 解锁状态失败: {e}"));
                        }
                    }
                    active_preset_opt = reg
                        .presets
                        .iter()
                        .find(|p| p.id == reg.active_preset_id)
                        .cloned();
                }
                Ok(None) => {}
                Err(e) => errs.push(format!("读取 presets.json 失败: {e}")),
            }
        }

        if !config_load_failed && path.exists() {
            match std::fs::read_to_string(&path) {
                Ok(text) => match serde_json::from_str::<AppConfig>(&text) {
                    Ok(mut cfg) => {
                        let mut changed = 0usize;
                        if let Some(ref active) = active_preset_opt {
                            let mut materialized = cfg.clone();
                            materialize_app_config_from_preset(&mut materialized, active);
                            if materialized != cfg {
                                cfg = materialized;
                                changed += 1;
                            }
                        }
                        changed += unlock_app_config_for_emergency(&mut cfg);
                        if changed > 0 {
                            if let Err(e) = save_config(&path, &cfg) {
                                errs.push(format!("保存 config.json 失败: {e}"));
                            }
                        }
                    }
                    Err(e) => errs.push(format!("解析 config.json 失败: {e}")),
                },
                Err(e) => errs.push(format!("读取 config.json 失败: {e}")),
            }
        }

        if let Err(e) = disable_automation_enabled_on_disk(&path) {
            errs.push(format!("停用 automation.json 失败: {e}"));
        }

        if errs.is_empty() {
            if let Err(e) = remove_emergency_unlock_marker(&path) {
                return Err(anyhow!(
                    "紧急解锁已完成，但清理标记文件失败（已保留标记）: {e}"
                ));
            }
            Ok(wfp_report.unwrap_or_default())
        } else {
            Err(anyhow!("{}", errs.join("；")))
        }
    }

    pub fn disable_all_kill_switches_in_config(config_path: Option<PathBuf>) -> Result<usize> {
        let path = config_path.unwrap_or_else(Self::default_config_path);
        let mut changed = 0usize;
        let mut active_preset_opt: Option<ConfigPreset> = None;
        if presets_path(&path).exists() {
            let p_path = presets_path(&path);
            if let Some(mut reg) = load_presets_registry(&p_path)? {
                let unlocked = unlock_all_presets_in_registry(&mut reg);
                if unlocked > 0 {
                    save_presets_registry(&p_path, &reg)?;
                    changed += unlocked;
                }
                active_preset_opt = reg
                    .presets
                    .iter()
                    .find(|p| p.id == reg.active_preset_id)
                    .cloned();
            }
        }
        disable_automation_enabled_on_disk(&path)?;
        if path.exists() {
            let text = std::fs::read_to_string(&path)?;
            let mut cfg: AppConfig = serde_json::from_str(&text)?;
            let mut app_changed = 0usize;
            if let Some(ref active) = active_preset_opt {
                let mut materialized = cfg.clone();
                materialize_app_config_from_preset(&mut materialized, active);
                if materialized != cfg {
                    cfg = materialized;
                    app_changed += 1;
                }
            }
            app_changed += unlock_app_config_for_emergency(&mut cfg);
            if app_changed > 0 {
                save_config(&path, &cfg)?;
                changed += app_changed;
            }
        }
        Ok(changed)
    }

    pub fn clear_wfp_audit_manifest(config_path: Option<PathBuf>) -> Result<()> {
        let path = config_path.unwrap_or_else(Self::default_config_path);
        write_wfp_audit_manifest(&path, &[], &[])
    }
}

enum MihomoConfigMutation {
    Full {
        config: MihomoConfig,
        apply_bundled_binary_name: bool,
    },
    BundledBinaryName(Option<String>),
}

impl AntlaneEngine {

    pub async fn save_mihomo_config(
        &self,
        config: MihomoConfig,
        caller_elevated: bool,
    ) -> Result<()> {
        self.save_mihomo_config_with_options(config, caller_elevated, true)
            .await
    }

    pub async fn save_mihomo_config_with_options(
        &self,
        config: MihomoConfig,
        caller_elevated: bool,
        apply_bundled_binary_name: bool,
    ) -> Result<()> {
        self.save_mihomo_config_with_options_expected(
            config,
            caller_elevated,
            apply_bundled_binary_name,
            None,
            None,
        )
        .await
    }

    pub async fn save_mihomo_config_with_options_expected(
        &self,
        config: MihomoConfig,
        caller_elevated: bool,
        apply_bundled_binary_name: bool,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<()> {
        self.mutate_mihomo_config_expected(
            MihomoConfigMutation::Full {
                config,
                apply_bundled_binary_name,
            },
            caller_elevated,
            expected_preset_id,
            expected_revision,
        )
        .await
    }

    pub async fn set_mihomo_bundled_binary_name(
        &self,
        bundled_binary_name: Option<String>,
        caller_elevated: bool,
    ) -> Result<()> {
        self.mutate_mihomo_config_expected(
            MihomoConfigMutation::BundledBinaryName(bundled_binary_name),
            caller_elevated,
            None,
            None,
        )
        .await
    }

    fn validate_wsl_mixed_port_collision(&self, next: &MihomoConfig) -> Result<()> {
        let wsl_proxy = self.state.config.read().unwrap().wsl_proxy.clone();
        if !crate::wsl::wsl_config_reserves_mixed_port(&wsl_proxy) {
            return Ok(());
        }
        if next.mixed_port_enabled && next.mixed_port > 0 && next.mixed_port == wsl_proxy.port {
            return Err(anyhow!(
                "内置内核 Mixed 端口不能与 WSL 混合端口 ({}) 冲突",
                wsl_proxy.port
            ));
        }
        Ok(())
    }

    async fn refresh_wsl_after_mihomo_change(&self) {
        if self.state.config.read().unwrap().wsl_proxy.enabled {
            if let Err(e) = self.refresh_wsl_status().await {
                warn!("Failed refreshing WSL runtime after mihomo change: {}", e);
            }
        }
    }

    async fn mutate_mihomo_config_expected(
        &self,
        mutation: MihomoConfigMutation,
        caller_elevated: bool,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<()> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        self.check_preset_expected(expected_preset_id, expected_revision)?;
        let relay_port = self
            .interceptor
            .lock()
            .await
            .as_ref()
            .map(|i| i.relay_port())
            .unwrap_or(DEFAULT_RELAY_PORT);
        let prev_dns_port = self.mihomo.runtime_dns_port();
        let prev_applied_dns = self.mihomo.applied_dns_state();
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let pre_start_hook: Option<crate::mihomo::PreStartBinaryHook<'_>> = if caller_elevated {
            let wfp_lock = &self.wfp;
            Some(Box::new(move |exe| {
                Box::pin(async move {
                    let mut wfp_guard = wfp_lock.lock().await;
                    if let Some(wfp) = wfp_guard.as_mut() {
                        wfp.set_extra_exempt_executable(exe)
                            .map_err(|e| anyhow!("更新 WFP 内核出站豁免失败: {e}"))?;
                    }
                    Ok(())
                })
            }))
        } else {
            None
        };
        let save_res = match mutation {
            MihomoConfigMutation::Full {
                config,
                apply_bundled_binary_name,
            } => {
                self.validate_wsl_mixed_port_collision(&config)?;
                let mode_commit: Box<dyn FnOnce(MihomoMode) -> Result<()> + Send + '_> =
                    Box::new(move |new_mode| {
                        self.commit_active_preset_mode_if_changed(
                            expected_preset_id,
                            expected_revision,
                            new_mode,
                        )
                    });
                self.mihomo
                    .save_config_for_engine_with_options_and_preset_commit(
                        config,
                        block_ipv6,
                        caller_elevated,
                        Some(relay_port),
                        pre_start_hook,
                        !apply_bundled_binary_name,
                        Some(mode_commit),
                    )
                    .await
            }
            MihomoConfigMutation::BundledBinaryName(bundled_binary_name) => {
                self.mihomo
                    .set_bundled_binary_name_with_pre_start_hook(
                        bundled_binary_name,
                        block_ipv6,
                        caller_elevated,
                        Some(relay_port),
                        pre_start_hook,
                    )
                    .await
            }
        };
        let (prev_cfg, next_cfg) = match save_res {
            Ok(cfgs) => cfgs,
            Err(e) => {
                self.sync_mihomo_runtime_to_state().await;
                return Err(e);
            }
        };
        self.sync_mihomo_runtime_to_state().await;
        if prev_cfg.mode != next_cfg.mode || prev_cfg.custom_rules != next_cfg.custom_rules {
            self.invalidate_pending_selection_auth_on_active_preset()?;
        }
        let next_dns_port = self.mihomo.runtime_dns_port();
        let next_applied_dns = self.mihomo.applied_dns_state();
        let (clear_caches, flush_windows_dns) = should_refresh_dns_caches_after_mihomo_save(
            &prev_cfg,
            &next_cfg,
            prev_dns_port,
            next_dns_port,
            prev_applied_dns.as_ref(),
            next_applied_dns.as_ref(),
        );
        if clear_caches {
            self.state.clear_caches();
            if flush_windows_dns {
                if let Err(e) = flush_windows_dns_cache() {
                    warn!("Auto DNS cache flush failed after DNS update: {}", e);
                }
            }
        }
        drop(_rule_guard);
        self.reconcile_pending_preset_selections_if_needed().await;
        self.refresh_wsl_after_mihomo_change().await;
        Ok(())
    }

    pub async fn save_user_mihomo_config(&self, patch: UserMihomoConfigPatch) -> Result<()> {
        self.save_user_mihomo_config_expected(patch, None, None).await
    }

    pub async fn save_user_mihomo_config_expected(
        &self,
        patch: UserMihomoConfigPatch,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<()> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        self.check_preset_expected(expected_preset_id, expected_revision)?;
        let mut projected = self.mihomo.config();
        if let Some(enabled) = patch.mixed_port_enabled {
            projected.mixed_port_enabled = enabled;
        }
        if let Some(port) = patch.mixed_port {
            projected.mixed_port = port;
        }
        self.validate_wsl_mixed_port_collision(&projected)?;
        let relay_port = self
            .interceptor
            .lock()
            .await
            .as_ref()
            .map(|i| i.relay_port())
            .unwrap_or(DEFAULT_RELAY_PORT);
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let mode_commit: Box<dyn FnOnce(MihomoMode) -> Result<()> + Send + '_> =
            Box::new(move |new_mode| {
                self.commit_active_preset_mode_if_changed(
                    expected_preset_id,
                    expected_revision,
                    new_mode,
                )
            });
        let (prev_cfg, next_cfg) = self
            .mihomo
            .save_user_config_patch_with_preset_commit(
                patch,
                block_ipv6,
                Some(relay_port),
                Some(mode_commit),
            )
            .await?;
        self.sync_mihomo_runtime_to_state().await;
        if prev_cfg.mode != next_cfg.mode || prev_cfg.custom_rules != next_cfg.custom_rules {
            self.invalidate_pending_selection_auth_on_active_preset()?;
        }
        if prev_cfg.mode != next_cfg.mode {
            self.state.clear_caches();
            if next_cfg.dns.scope != DnsProxyScope::Off {
                if let Err(e) = flush_windows_dns_cache() {
                    warn!("Auto DNS cache flush failed after mode update: {}", e);
                }
            }
        }
        drop(_rule_guard);
        self.reconcile_pending_preset_selections_if_needed().await;
        self.refresh_wsl_after_mihomo_change().await;
        Ok(())
    }

    pub async fn import_mihomo_local_yaml(
        &self,
        name: String,
        yaml_content: String,
    ) -> Result<MihomoProfile> {
        self.import_mihomo_local_yaml_for_caller(name, yaml_content, true)
            .await
    }

    pub async fn import_mihomo_local_yaml_for_caller(
        &self,
        name: String,
        yaml_content: String,
        caller_elevated: bool,
    ) -> Result<MihomoProfile> {
        self.import_mihomo_local_yaml_for_caller_expected(
            name,
            yaml_content,
            caller_elevated,
            None,
            None,
        )
        .await
    }

    pub async fn import_mihomo_local_yaml_for_caller_expected(
        &self,
        name: String,
        yaml_content: String,
        caller_elevated: bool,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<MihomoProfile> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        self.check_preset_expected(expected_preset_id, expected_revision)?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let commit: Box<dyn FnOnce(Uuid, String) -> Result<()> + Send + '_> =
            Box::new(move |id, _name| {
                self.commit_active_preset_profile_ref(expected_preset_id, expected_revision, id)
            });
        let res = self
            .mihomo
            .import_local_yaml_for_caller_with_preset_commit(
                name,
                yaml_content,
                block_ipv6,
                caller_elevated,
                Some(commit),
            )
            .await;
        self.sync_mihomo_runtime_to_state().await;
        if res.is_ok() {
            self.refresh_wsl_after_mihomo_change().await;
        }
        res
    }

    pub async fn reload_mihomo(&self) -> Result<()> {
        self.ensure_config_writable()?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let prev_dns_port = self.mihomo.runtime_dns_port();
        let prev_applied_dns = self.mihomo.applied_dns_state();
        let res = self.mihomo.reload(block_ipv6).await;
        self.sync_mihomo_runtime_to_state().await;
        let next_dns_port = self.mihomo.runtime_dns_port();
        let next_applied_dns = self.mihomo.applied_dns_state();
        if res.is_ok()
            && should_refresh_dns_caches_after_runtime_dns_change(
                prev_dns_port,
                next_dns_port,
                prev_applied_dns.as_ref(),
                next_applied_dns.as_ref(),
            )
        {
            self.state.clear_caches();
            if let Err(e) = flush_windows_dns_cache() {
                warn!("Auto DNS cache flush failed after mihomo reload: {}", e);
            }
        }
        if res.is_ok() {
            self.refresh_wsl_after_mihomo_change().await;
        }
        res
    }

    pub fn get_mihomo_logs(&self, limit: usize) -> Vec<String> {
        self.mihomo.recent_logs(limit)
    }

    pub fn clear_mihomo_logs(&self) {
        self.mihomo.clear_logs();
    }

    pub async fn set_mihomo_log_level(
        &self,
        log_level: antlane_common::MihomoLogLevel,
    ) -> Result<()> {
        self.ensure_config_writable()?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let res = self.mihomo.set_log_level(log_level, block_ipv6).await;
        self.sync_mihomo_runtime_to_state().await;
        res
    }

    fn resolve_subscription_proxy_url(&self) -> Option<String> {
        let p = self.mihomo.runtime_proxy()?;
        if let (Some(u), Some(pass)) = (p.username.as_deref(), p.password.as_deref()) {
            Some(format!("socks5h://{u}:{pass}@{}:{}", p.host, p.port))
        } else {
            Some(format!("socks5h://{}:{}", p.host, p.port))
        }
    }

    pub fn list_mihomo_profiles(&self) -> (Vec<MihomoProfile>, Option<Uuid>) {
        self.mihomo.list_profiles()
    }

    pub async fn add_remote_mihomo_profile(
        &self,
        name: Option<String>,
        url: String,
        user_agent: Option<String>,
        update_interval_minutes: u32,
        use_proxy_for_update: bool,
        activate: bool,
    ) -> Result<MihomoProfile> {
        self.add_remote_mihomo_profile_for_caller(
            name,
            url,
            user_agent,
            update_interval_minutes,
            use_proxy_for_update,
            activate,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn add_remote_mihomo_profile_for_caller(
        &self,
        name: Option<String>,
        url: String,
        user_agent: Option<String>,
        update_interval_minutes: u32,
        use_proxy_for_update: bool,
        activate: bool,
        caller_elevated: bool,
    ) -> Result<MihomoProfile> {
        self.add_remote_mihomo_profile_for_caller_expected(
            name,
            url,
            user_agent,
            update_interval_minutes,
            use_proxy_for_update,
            activate,
            caller_elevated,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn add_remote_mihomo_profile_for_caller_expected(
        &self,
        name: Option<String>,
        url: String,
        user_agent: Option<String>,
        update_interval_minutes: u32,
        use_proxy_for_update: bool,
        activate: bool,
        caller_elevated: bool,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<MihomoProfile> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let (target_preset_id, target_revision) = {
            let reg = self.presets.read().unwrap();
            check_optimistic_concurrency(&reg, expected_preset_id, expected_revision)?;
            (reg.active_preset_id, reg.revision)
        };
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let fallback_proxy = if use_proxy_for_update {
            self.resolve_subscription_proxy_url()
        } else {
            None
        };
        let prepared = self
            .mihomo
            .fetch_remote_profile_for_add(
                name,
                url,
                user_agent,
                update_interval_minutes,
                use_proxy_for_update,
                activate,
                fallback_proxy,
                caller_elevated,
            )
            .await?;

        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        self.check_preset_expected(Some(target_preset_id), Some(target_revision))?;
        let mihomo_life = self.mihomo.lock_lifecycle().await;
        let commit: Box<dyn FnOnce(Uuid, String) -> Result<()> + Send + '_> =
            Box::new(move |id, _name| {
                self.ensure_mutation_preconditions_locked()?;
                self.commit_active_preset_profile_ref(
                    Some(target_preset_id),
                    Some(target_revision),
                    id,
                )
            });
        let res = self
            .mihomo
            .commit_fetched_remote_profile_locked(
                &mihomo_life,
                prepared,
                block_ipv6,
                caller_elevated,
                Some(commit),
            )
            .await;
        drop(mihomo_life);
        drop(_rule_guard);
        self.sync_mihomo_runtime_to_state().await;
        if res.is_ok() {
            self.refresh_wsl_after_mihomo_change().await;
        }
        res
    }

    pub async fn update_mihomo_profile_meta(
        &self,
        id: Uuid,
        name: String,
        url: Option<String>,
        user_agent: Option<String>,
        update_interval_minutes: u32,
        use_proxy_for_update: bool,
    ) -> Result<()> {
        self.update_mihomo_profile_meta_for_caller(
            id,
            name,
            url,
            user_agent,
            update_interval_minutes,
            use_proxy_for_update,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_mihomo_profile_meta_for_caller(
        &self,
        id: Uuid,
        name: String,
        url: Option<String>,
        user_agent: Option<String>,
        update_interval_minutes: u32,
        use_proxy_for_update: bool,
        caller_elevated: bool,
    ) -> Result<()> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        self.mihomo
            .update_profile_meta_for_caller(
                id,
                name,
                url,
                user_agent,
                update_interval_minutes,
                use_proxy_for_update,
                caller_elevated,
            )
            .await
    }

    pub async fn refresh_mihomo_profile(&self, id: Uuid) -> Result<MihomoProfile> {
        self.refresh_mihomo_profile_for_caller(id, true).await
    }

    pub async fn refresh_mihomo_profile_for_caller(
        &self,
        id: Uuid,
        caller_elevated: bool,
    ) -> Result<MihomoProfile> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let fallback_proxy = self.resolve_subscription_proxy_url();
        let prepared = self
            .mihomo
            .prepare_remote_profile_refresh_for_caller(
                id,
                fallback_proxy,
                block_ipv6,
                caller_elevated,
            )
            .await?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let mihomo_life = self.mihomo.lock_lifecycle().await;
        self.mihomo
            .preflight_remote_profile_refresh_commit_locked(
                &mihomo_life,
                &prepared,
                caller_elevated,
                block_ipv6,
            )
            .await?;
        // Persist deferred auth invalidation to presets.json BEFORE mutating <id>.yaml on disk.
        self.invalidate_pending_selection_auth_for_profile(id)?;
        let res = self
            .mihomo
            .commit_remote_profile_refresh_locked(&mihomo_life, prepared, block_ipv6)
            .await;
        drop(mihomo_life);
        drop(_rule_guard);
        self.sync_mihomo_runtime_to_state().await;
        if res.is_ok() {
            self.refresh_wsl_after_mihomo_change().await;
        }
        res
    }

    pub async fn activate_mihomo_profile(&self, id: Uuid) -> Result<()> {
        self.activate_mihomo_profile_for_caller(id, true).await
    }

    pub async fn activate_mihomo_profile_for_caller(
        &self,
        id: Uuid,
        caller_elevated: bool,
    ) -> Result<()> {
        self.activate_mihomo_profile_for_caller_expected(id, caller_elevated, None, None)
            .await
    }

    pub async fn activate_mihomo_profile_for_caller_expected(
        &self,
        id: Uuid,
        caller_elevated: bool,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<()> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        self.check_preset_expected(expected_preset_id, expected_revision)?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let commit: Box<dyn FnOnce(Uuid, String) -> Result<()> + Send + '_> =
            Box::new(move |pid, _name| {
                self.commit_active_preset_profile_ref(expected_preset_id, expected_revision, pid)
            });
        let res = self
            .mihomo
            .activate_profile_for_caller_with_preset_commit(
                id,
                block_ipv6,
                caller_elevated,
                Some(commit),
            )
            .await;
        self.sync_mihomo_runtime_to_state().await;
        if res.is_ok() {
            self.refresh_wsl_after_mihomo_change().await;
        }
        res
    }

    pub async fn delete_mihomo_profile(&self, id: Uuid) -> Result<()> {
        self.delete_mihomo_profile_for_caller(id, true).await
    }

    pub async fn delete_mihomo_profile_for_caller(
        &self,
        id: Uuid,
        caller_elevated: bool,
    ) -> Result<()> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let commit: Box<dyn FnOnce(Uuid, bool, Option<Uuid>) -> Result<()> + Send + '_> =
            Box::new(move |pid, was_active, next_active_id| {
                self.commit_profile_deletion_in_presets(pid, was_active, next_active_id)
            });
        let res = self
            .mihomo
            .delete_profile_for_caller_with_preset_commit(
                id,
                block_ipv6,
                caller_elevated,
                Some(commit),
            )
            .await;
        self.sync_mihomo_runtime_to_state().await;
        if res.is_ok() {
            self.refresh_wsl_after_mihomo_change().await;
        }
        res
    }

    pub fn list_routing_templates(&self) -> (Vec<RoutingTemplate>, Option<Uuid>) {
        self.mihomo.list_routing_templates()
    }

    pub fn get_subscription_routing_summary(&self) -> Option<SubscriptionRoutingSummary> {
        self.mihomo.get_subscription_routing_summary()
    }

    pub fn get_routing_template(&self, id: Option<Uuid>) -> Result<RoutingTemplateDetail> {
        self.get_routing_template_for_caller(id, true)
    }

    pub fn get_routing_template_for_caller(
        &self,
        id: Option<Uuid>,
        caller_elevated: bool,
    ) -> Result<RoutingTemplateDetail> {
        self.mihomo
            .get_routing_template_for_caller(id, caller_elevated)
    }

    pub fn preview_extract_routing_template(
        &self,
        yaml_content: &str,
    ) -> Result<(String, Vec<String>)> {
        self.mihomo.preview_extract_routing_template(yaml_content)
    }

    async fn finalize_routing_template_reload(&self) {
        self.sync_mihomo_runtime_to_state().await;
        self.state.clear_caches();
        let cfg = self.mihomo.config();
        if cfg.enabled && cfg.dns.scope != DnsProxyScope::Off {
            if let Err(e) = flush_windows_dns_cache() {
                warn!("Auto DNS cache flush failed after routing template change: {}", e);
            }
        }
    }

    pub async fn save_routing_template(
        &self,
        id: Option<Uuid>,
        name: String,
        description: String,
        yaml_content: String,
        apply: bool,
    ) -> Result<(RoutingTemplate, Vec<String>)> {
        self.save_routing_template_for_caller(id, name, description, yaml_content, apply, true)
            .await
    }

    pub async fn save_routing_template_for_caller(
        &self,
        id: Option<Uuid>,
        name: String,
        description: String,
        yaml_content: String,
        apply: bool,
        caller_elevated: bool,
    ) -> Result<(RoutingTemplate, Vec<String>)> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let commit: Box<dyn FnOnce(Option<Uuid>, Option<String>) -> Result<()> + Send + '_> =
            Box::new(move |tid, _tname| self.commit_active_preset_template_ref(None, None, tid));
        let pre_write_hook: Option<Box<dyn FnOnce(Uuid) -> Result<()> + Send + '_>> = id.map(|_| {
            Box::new(move |tid| self.invalidate_pending_selection_auth_for_template(tid))
                as Box<dyn FnOnce(Uuid) -> Result<()> + Send + '_>
        });
        let (tpl, stripped, reloaded) = self
            .mihomo
            .save_routing_template_for_caller_with_preset_commit_and_hook(
                id,
                name,
                description,
                yaml_content,
                apply,
                block_ipv6,
                caller_elevated,
                Some(commit),
                pre_write_hook,
            )
            .await?;
        if reloaded {
            self.finalize_routing_template_reload().await;
        }
        Ok((tpl, stripped))
    }

    pub async fn duplicate_routing_template(
        &self,
        source_id: Option<Uuid>,
        name: Option<String>,
    ) -> Result<(RoutingTemplate, Vec<String>)> {
        self.duplicate_routing_template_for_caller(source_id, name, true)
            .await
    }

    pub async fn duplicate_routing_template_for_caller(
        &self,
        source_id: Option<Uuid>,
        name: Option<String>,
        caller_elevated: bool,
    ) -> Result<(RoutingTemplate, Vec<String>)> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        self.mihomo
            .duplicate_routing_template_for_caller(source_id, name, block_ipv6, caller_elevated)
            .await
    }

    pub async fn apply_routing_template(&self, id: Option<Uuid>) -> Result<()> {
        self.apply_routing_template_for_caller(id, true).await
    }

    pub async fn apply_routing_template_for_caller(
        &self,
        id: Option<Uuid>,
        caller_elevated: bool,
    ) -> Result<()> {
        self.apply_routing_template_for_caller_expected(id, caller_elevated, None, None)
            .await
    }

    pub async fn apply_routing_template_for_caller_expected(
        &self,
        id: Option<Uuid>,
        caller_elevated: bool,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<()> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        self.check_preset_expected(expected_preset_id, expected_revision)?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let commit: Box<dyn FnOnce(Option<Uuid>, Option<String>) -> Result<()> + Send + '_> =
            Box::new(move |tid, _tname| {
                self.commit_active_preset_template_ref(expected_preset_id, expected_revision, tid)
            });
        let res = self
            .mihomo
            .apply_routing_template_for_caller_with_preset_commit(
                id,
                block_ipv6,
                caller_elevated,
                Some(commit),
            )
            .await;
        if res.is_ok() {
            self.finalize_routing_template_reload().await;
        }
        res.map(|_| ())
    }

    pub async fn delete_routing_template(&self, id: Uuid) -> Result<()> {
        self.delete_routing_template_for_caller(id, true).await
    }

    pub async fn delete_routing_template_for_caller(
        &self,
        id: Uuid,
        caller_elevated: bool,
    ) -> Result<()> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let commit: Box<dyn FnOnce(Uuid, bool) -> Result<()> + Send + '_> =
            Box::new(move |tid, was_active| {
                self.commit_template_deletion_in_presets(tid, was_active)
            });
        let res = self
            .mihomo
            .delete_routing_template_for_caller_with_preset_commit(
                id,
                block_ipv6,
                caller_elevated,
                Some(commit),
            )
            .await;
        if matches!(res, Ok(true)) {
            self.finalize_routing_template_reload().await;
        }
        res.map(|_| ())
    }

    fn apply_direct_block_preview(&self, preview: &[RuleDirectBlockInfo]) -> bool {
        if preview.is_empty() {
            return false;
        }
        let mut guard = self.state.mihomo_direct_blocked_rules.write().unwrap();
        let mut added = false;
        for item in preview {
            if !guard.contains_key(&item.rule_id) {
                added = true;
            }
            guard.insert(item.rule_id, item.detail.clone());
        }
        drop(guard);
        if added {
            self.state
                .mihomo_ks_strict_epoch
                .fetch_add(1, Ordering::AcqRel);
        }
        added
    }

    pub async fn set_mihomo_mode(&self, mode: MihomoMode) -> Result<()> {
        self.set_mihomo_mode_for_caller(mode, true).await
    }

    pub async fn set_mihomo_mode_for_caller(
        &self,
        mode: MihomoMode,
        caller_elevated: bool,
    ) -> Result<()> {
        self.set_mihomo_mode_for_caller_expected(mode, caller_elevated, None, None)
            .await
    }

    pub async fn set_mihomo_mode_for_caller_expected(
        &self,
        mode: MihomoMode,
        caller_elevated: bool,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<()> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        self.check_preset_expected(expected_preset_id, expected_revision)?;
        self.mihomo
            .check_mode_change_allowed_for_caller(mode, caller_elevated)?;
        let prev_cfg = self.mihomo.config();
        let dns_active = prev_cfg.enabled && prev_cfg.dns.scope != DnsProxyScope::Off;
        let system_updater_active = self.state.config.read().unwrap().system_updater.enabled;
        let wsl_proxy_active = self.state.config.read().unwrap().wsl_proxy.enabled;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let preview = self.mihomo.preview_direct_blocks_for_mode(mode);
        if self.apply_direct_block_preview(&preview) {
            self.state.clear_caches();
            let _ = self.sync_wfp_state().await;
        }
        let commit: Box<dyn FnMut(MihomoMode) -> Result<()> + Send + '_> =
            Box::new(move |next_mode| {
                self.commit_active_preset_mode(expected_preset_id, expected_revision, next_mode)
            });
        let res = self
            .mihomo
            .set_mode_for_caller_with_preset_commit(
                mode,
                block_ipv6,
                caller_elevated,
                Some(commit),
            )
            .await;
        self.sync_mihomo_runtime_to_state().await;
        if res.is_ok()
            && prev_cfg.mode != mode
            && (dns_active || system_updater_active || wsl_proxy_active)
        {
            self.state.clear_caches();
            if dns_active {
                if let Err(e) = flush_windows_dns_cache() {
                    warn!("Auto DNS cache flush failed after mihomo mode switch: {}", e);
                }
            }
        }
        if res.is_ok() {
            self.refresh_wsl_after_mihomo_change().await;
        }
        res
    }

    pub async fn get_mihomo_proxies(&self) -> Result<MihomoProxiesSnapshot> {
        self.mihomo.get_proxies().await
    }

    pub async fn select_mihomo_proxy(&self, group: &str, proxy: &str) -> Result<()> {
        self.select_mihomo_proxy_for_caller(group, proxy, true).await
    }

    pub async fn select_mihomo_proxy_for_caller(
        &self,
        group: &str,
        proxy: &str,
        caller_elevated: bool,
    ) -> Result<()> {
        self.select_mihomo_proxy_for_caller_expected(group, proxy, caller_elevated, None, None)
            .await
    }

    pub async fn select_mihomo_proxy_for_caller_expected(
        &self,
        group: &str,
        proxy: &str,
        caller_elevated: bool,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<()> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        self.check_preset_expected(expected_preset_id, expected_revision)?;
        self.mihomo
            .check_select_proxy_allowed_for_caller(group, caller_elevated)?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let preview = self.mihomo.preview_direct_blocks_for_selection(group, proxy);
        let pre_blocked = self.apply_direct_block_preview(&preview);
        if pre_blocked {
            self.state.clear_caches();
            let _ = self.sync_wfp_state().await;
        }
        let group_owned = group.to_string();
        let proxy_owned = proxy.to_string();
        let commit: Box<dyn FnOnce(&HashMap<String, String>) -> Result<()> + Send + '_> =
            Box::new(move |live_selected| {
                self.commit_active_preset_selection(
                    expected_preset_id,
                    expected_revision,
                    &group_owned,
                    &proxy_owned,
                    live_selected,
                )
            });
        let outcome: SelectProxyOutcome = match self
            .mihomo
            .select_proxy_for_caller_with_preset_commit(
                group,
                proxy,
                block_ipv6,
                caller_elevated,
                Some(commit),
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(e) => {
                self.sync_mihomo_runtime_to_state().await;
                return Err(e);
            }
        };
        if outcome.reloaded_yaml
            || outcome.dns_changed
            || outcome.direct_blocks_changed
            || outcome.strict_epoch_bumped
            || pre_blocked
        {
            self.sync_mihomo_runtime_to_state().await;
            self.state.clear_caches();
        }
        if outcome.reloaded_yaml || outcome.dns_changed {
            if let Err(e) = flush_windows_dns_cache() {
                warn!(
                    "Auto DNS cache flush failed after proxy selection changed DNS strategy: {}",
                    e
                );
            }
        }
        Ok(())
    }

    pub async fn test_mihomo_proxy_delay(
        &self,
        proxy: &str,
        url: Option<&str>,
        timeout_ms: Option<u32>,
    ) -> Result<u64> {
        self.mihomo.test_proxy_delay(proxy, url, timeout_ms).await
    }

    pub async fn test_mihomo_group_delay(
        &self,
        group: &str,
        url: Option<&str>,
        timeout_ms: Option<u32>,
    ) -> Result<HashMap<String, u64>> {
        self.mihomo.test_group_delay(group, url, timeout_ms).await
    }

    pub async fn import_mihomo_share_links(
        &self,
        name: String,
        links_text: String,
        activate: bool,
    ) -> Result<MihomoProfile> {
        self.import_mihomo_share_links_for_caller(name, links_text, activate, true)
            .await
    }

    pub async fn import_mihomo_share_links_for_caller(
        &self,
        name: String,
        links_text: String,
        activate: bool,
        caller_elevated: bool,
    ) -> Result<MihomoProfile> {
        self.import_mihomo_share_links_for_caller_expected(
            name,
            links_text,
            activate,
            caller_elevated,
            None,
            None,
        )
        .await
    }

    pub async fn import_mihomo_share_links_for_caller_expected(
        &self,
        name: String,
        links_text: String,
        activate: bool,
        caller_elevated: bool,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<MihomoProfile> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        self.check_preset_expected(expected_preset_id, expected_revision)?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let commit: Box<dyn FnOnce(Uuid, String) -> Result<()> + Send + '_> =
            Box::new(move |id, _name| {
                self.commit_active_preset_profile_ref(expected_preset_id, expected_revision, id)
            });
        let res = self
            .mihomo
            .import_share_links_for_caller_with_preset_commit(
                name,
                links_text,
                activate,
                block_ipv6,
                caller_elevated,
                Some(commit),
            )
            .await;
        self.sync_mihomo_runtime_to_state().await;
        if res.is_ok() {
            self.refresh_wsl_after_mihomo_change().await;
        }
        res
    }

    pub async fn get_mihomo_rules(&self) -> Result<Vec<MihomoRuleItem>> {
        self.mihomo.get_rules().await
    }

    pub async fn get_mihomo_proxy_providers(&self) -> Result<Vec<MihomoProxyProviderInfo>> {
        self.mihomo.get_proxy_providers().await
    }

    pub async fn update_mihomo_proxy_provider_for_caller(
        &self,
        name: &str,
        caller_elevated: bool,
        expected_profile_id: Option<Uuid>,
        expected_runtime_config_generation: Option<u64>,
    ) -> Result<u64> {
        self.ensure_config_writable()?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let prev_gen = self.mihomo.runtime_config_generation();
        let prev_dns = self.mihomo.runtime_dns_strategy();
        let outcome = match self
            .mihomo
            .update_proxy_provider_for_caller(
                name,
                caller_elevated,
                block_ipv6,
                expected_profile_id,
                expected_runtime_config_generation,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(e) => {
                self.sync_mihomo_runtime_to_state().await;
                self.state.clear_caches();
                if self.mihomo.runtime_config_generation() != prev_gen
                    || self.mihomo.runtime_dns_strategy() != prev_dns
                {
                    if let Err(flush_err) = flush_windows_dns_cache() {
                        warn!(
                            "Auto DNS cache flush failed after errored proxy-provider update changed DNS state: {}",
                            flush_err
                        );
                    }
                }
                return Err(e);
            }
        };
        self.sync_mihomo_runtime_to_state().await;
        self.state.clear_caches();
        self.reconcile_pending_preset_selections_if_needed().await;
        if outcome.direct_blocks_changed {
            let _ = self.sync_wfp_state().await;
        }
        if outcome.realigned || outcome.dns_changed {
            if let Err(e) = flush_windows_dns_cache() {
                warn!(
                    "Auto DNS cache flush failed after proxy-provider update changed DNS strategy: {}",
                    e
                );
            }
        }
        Ok(outcome.runtime_config_generation)
    }

    pub async fn get_mihomo_rule_providers(&self) -> Result<Vec<MihomoRuleProviderInfo>> {
        self.mihomo.get_rule_providers().await
    }

    pub async fn update_mihomo_rule_provider_for_caller(
        &self,
        name: &str,
        caller_elevated: bool,
        expected_profile_id: Option<Uuid>,
        expected_runtime_config_generation: Option<u64>,
    ) -> Result<u64> {
        self.ensure_config_writable()?;
        self.mihomo
            .update_rule_provider_for_caller(
                name,
                caller_elevated,
                expected_profile_id,
                expected_runtime_config_generation,
            )
            .await
    }

    pub fn list_geo_assets(&self) -> Vec<GeoAssetInfo> {
        self.mihomo.list_geo_assets()
    }

    pub async fn update_geo_asset(&self, name: &str, use_proxy: bool) -> Result<Vec<GeoAssetInfo>> {
        self.ensure_config_writable()?;
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let proxy_url = if use_proxy {
            self.resolve_subscription_proxy_url()
        } else {
            None
        };
        let res = self
            .mihomo
            .update_geo_asset(name, proxy_url.as_deref(), block_ipv6)
            .await;
        self.sync_mihomo_runtime_to_state().await;
        res
    }

    pub async fn check_mihomo_core_update(
        &self,
        channel: MihomoCoreChannel,
        use_proxy: bool,
    ) -> Result<MihomoCoreUpdateCheckResult> {
        let proxy_url = if use_proxy {
            self.resolve_subscription_proxy_url()
        } else {
            None
        };
        let bundled_version = self.mihomo.probe_bundled_version().await;
        let fetched =
            crate::mihomo_updater::check_mihomo_release(channel, proxy_url.as_deref()).await?;
        let status = self.mihomo.status().await;
        let managed_version = status.managed_core.as_ref().map(|m| m.version.clone());
        let current_version = match status.core_source {
            MihomoCoreSource::Custom => status
                .version
                .as_deref()
                .and_then(crate::mihomo_updater::parse_mihomo_version_token)
                .or_else(|| status.version.clone()),
            MihomoCoreSource::Managed => status
                .version
                .as_deref()
                .and_then(crate::mihomo_updater::parse_mihomo_version_token)
                .or_else(|| status.version.clone())
                .or(managed_version),
            MihomoCoreSource::Bundled => status
                .version
                .as_deref()
                .and_then(crate::mihomo_updater::parse_mihomo_version_token)
                .or_else(|| status.version.clone())
                .or_else(|| bundled_version.clone()),
        };
        let has_update = crate::mihomo_updater::compute_has_update(
            channel,
            current_version.as_deref(),
            &fetched.latest_version,
        );
        Ok(MihomoCoreUpdateCheckResult {
            channel,
            current_version,
            current_source: status.core_source,
            bundled_version,
            managed_core: status.managed_core,
            latest_version: fetched.latest_version,
            latest_tag: fetched.latest_tag,
            published_at: fetched.published_at,
            release_notes: fetched.release_notes,
            html_url: fetched.html_url,
            asset_name: fetched.asset_name,
            asset_size: fetched.asset_size,
            asset_sha256: fetched.asset_sha256,
            has_update,
        })
    }

    pub fn get_mihomo_core_update_progress(&self) -> MihomoCoreUpdateProgress {
        self.mihomo_core_update_progress.read().unwrap().clone()
    }

    fn set_mihomo_core_update_progress(&self, next: MihomoCoreUpdateProgress) {
        *self.mihomo_core_update_progress.write().unwrap() = next;
    }

    pub fn start_mihomo_core_update(
        self: &Arc<Self>,
        channel: MihomoCoreChannel,
        use_proxy: bool,
        expected_target: Option<MihomoCoreUpdateTarget>,
    ) -> Result<MihomoCoreUpdateProgress> {
        self.ensure_config_writable()?;
        if self
            .mihomo_core_update_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(self.get_mihomo_core_update_progress());
        }

        struct CoreUpdateRunningGuard(Arc<AtomicBool>);
        impl Drop for CoreUpdateRunningGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }

        let initial = MihomoCoreUpdateProgress {
            active: true,
            phase: MihomoCoreUpdatePhase::Checking,
            channel: Some(channel),
            target_version: None,
            downloaded_bytes: 0,
            total_bytes: None,
            percent: None,
            message: Some("正在获取远端版本信息...".to_string()),
            error: None,
            updated_at_ms: now_unix_ms(),
        };
        self.set_mihomo_core_update_progress(initial.clone());

        let eng = Arc::clone(self);
        tokio::spawn(async move {
            let _guard = CoreUpdateRunningGuard(Arc::clone(&eng.mihomo_core_update_running));
            let proxy_url = if use_proxy {
                eng.resolve_subscription_proxy_url()
            } else {
                None
            };
            let _ = eng.mihomo.probe_bundled_version().await;

            let release =
                match crate::mihomo_updater::check_mihomo_release(channel, proxy_url.as_deref())
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        eng.set_mihomo_core_update_progress(MihomoCoreUpdateProgress {
                            active: false,
                            phase: MihomoCoreUpdatePhase::Failed,
                            channel: Some(channel),
                            target_version: None,
                            downloaded_bytes: 0,
                            total_bytes: None,
                            percent: None,
                            message: None,
                            error: Some(e.to_string()),
                            updated_at_ms: now_unix_ms(),
                        });
                        return;
                    }
                };

            if let Some(target) = expected_target.as_ref() {
                if let Err(e) =
                    crate::mihomo_updater::validate_release_matches_target(&release, target)
                {
                    eng.set_mihomo_core_update_progress(MihomoCoreUpdateProgress {
                        active: false,
                        phase: MihomoCoreUpdatePhase::Failed,
                        channel: Some(channel),
                        target_version: Some(release.latest_version.clone()),
                        downloaded_bytes: 0,
                        total_bytes: None,
                        percent: None,
                        message: None,
                        error: Some(e.to_string()),
                        updated_at_ms: now_unix_ms(),
                    });
                    return;
                }
            }

            let target_version = release.latest_version.clone();
            let eng_dl = Arc::clone(&eng);
            let eng_verify = Arc::clone(&eng);
            let target_ver_dl = target_version.clone();
            let target_ver_verify = target_version.clone();
            let verify_total = (release.asset_size > 0).then_some(release.asset_size);
            let staged = match crate::mihomo_updater::download_and_stage_mihomo_binary(
                eng.mihomo.home_dir(),
                &release,
                proxy_url.as_deref(),
                move |downloaded, total| {
                    let pct = total.and_then(|t| {
                        if t > 0 {
                            Some(((downloaded.saturating_mul(100)) / t).min(100) as u8)
                        } else {
                            None
                        }
                    });
                    eng_dl.set_mihomo_core_update_progress(MihomoCoreUpdateProgress {
                        active: true,
                        phase: MihomoCoreUpdatePhase::Downloading,
                        channel: Some(channel),
                        target_version: Some(target_ver_dl.clone()),
                        downloaded_bytes: downloaded,
                        total_bytes: total,
                        percent: pct,
                        message: Some("正在下载内核安装包...".to_string()),
                        error: None,
                        updated_at_ms: now_unix_ms(),
                    });
                },
                move || {
                    eng_verify.set_mihomo_core_update_progress(MihomoCoreUpdateProgress {
                        active: true,
                        phase: MihomoCoreUpdatePhase::Verifying,
                        channel: Some(channel),
                        target_version: Some(target_ver_verify),
                        downloaded_bytes: release.asset_size,
                        total_bytes: verify_total,
                        percent: Some(100),
                        message: Some("正在校验 SHA-256 与内核版本...".to_string()),
                        error: None,
                        updated_at_ms: now_unix_ms(),
                    });
                },
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    eng.set_mihomo_core_update_progress(MihomoCoreUpdateProgress {
                        active: false,
                        phase: MihomoCoreUpdatePhase::Failed,
                        channel: Some(channel),
                        target_version: Some(target_version),
                        downloaded_bytes: 0,
                        total_bytes: None,
                        percent: None,
                        message: None,
                        error: Some(e.to_string()),
                        updated_at_ms: now_unix_ms(),
                    });
                    return;
                }
            };

            let block_ipv6 = eng.state.config.read().unwrap().block_ipv6_on_proxy;
            let wfp_lock = &eng.wfp;
            let pre_start_hook: Option<crate::mihomo::PreStartBinaryHook<'_>> =
                Some(Box::new(move |exe| {
                    Box::pin(async move {
                        let mut wfp_guard = wfp_lock.lock().await;
                        if let Some(wfp) = wfp_guard.as_mut() {
                            wfp.set_extra_exempt_executable(exe)
                                .map_err(|e| anyhow!("更新 WFP 内核出站豁免失败: {e}"))?;
                        }
                        Ok(())
                    })
                }));

            let eng_phase = Arc::clone(&eng);
            let verified_ver = staged.manifest.version.clone();
            let apply_res = eng
                .mihomo
                .apply_staged_managed_core(
                    &staged.staged_exe_path,
                    staged.manifest,
                    block_ipv6,
                    pre_start_hook,
                    move |phase| {
                        let msg = match phase {
                            MihomoCoreUpdatePhase::TestingConfig => {
                                "正在使用新内核预检当前运行配置 (-t)..."
                            }
                            MihomoCoreUpdatePhase::Swapping => "正在替换托管内核文件...",
                            MihomoCoreUpdatePhase::Restarting => "正在重启 Mihomo 内核...",
                            _ => "正在应用内核更新...",
                        };
                        eng_phase.set_mihomo_core_update_progress(MihomoCoreUpdateProgress {
                            active: true,
                            phase,
                            channel: Some(channel),
                            target_version: Some(verified_ver.clone()),
                            downloaded_bytes: release.asset_size,
                            total_bytes: (release.asset_size > 0).then_some(release.asset_size),
                            percent: Some(100),
                            message: Some(msg.to_string()),
                            error: None,
                            updated_at_ms: now_unix_ms(),
                        });
                    },
                )
                .await;

            eng.sync_mihomo_runtime_to_state().await;
            eng.refresh_wsl_after_mihomo_change().await;

            match apply_res {
                Ok(info) => {
                    let _ = eng.sync_wfp_state().await;
                    eng.set_mihomo_core_update_progress(MihomoCoreUpdateProgress {
                        active: false,
                        phase: MihomoCoreUpdatePhase::Done,
                        channel: Some(channel),
                        target_version: Some(info.version),
                        downloaded_bytes: release.asset_size,
                        total_bytes: (release.asset_size > 0).then_some(release.asset_size),
                        percent: Some(100),
                        message: Some("Mihomo 内核更新完成".to_string()),
                        error: None,
                        updated_at_ms: now_unix_ms(),
                    });
                }
                Err(e) => {
                    let _ = eng.sync_wfp_state().await;
                    eng.set_mihomo_core_update_progress(MihomoCoreUpdateProgress {
                        active: false,
                        phase: MihomoCoreUpdatePhase::Failed,
                        channel: Some(channel),
                        target_version: Some(target_version),
                        downloaded_bytes: 0,
                        total_bytes: None,
                        percent: None,
                        message: None,
                        error: Some(e.to_string()),
                        updated_at_ms: now_unix_ms(),
                    });
                }
            }
        });

        Ok(initial)
    }

    pub async fn reset_mihomo_managed_core(&self) -> Result<()> {
        self.ensure_config_writable()?;
        if self.mihomo_core_update_running.load(Ordering::Acquire) {
            return Err(anyhow!("当前正在更新 Mihomo 内核，请等待更新完成后再恢复内置版"));
        }
        let block_ipv6 = self.state.config.read().unwrap().block_ipv6_on_proxy;
        let wfp_lock = &self.wfp;
        let pre_start_hook: Option<crate::mihomo::PreStartBinaryHook<'_>> =
            Some(Box::new(move |exe| {
                Box::pin(async move {
                    let mut wfp_guard = wfp_lock.lock().await;
                    if let Some(wfp) = wfp_guard.as_mut() {
                        wfp.set_extra_exempt_executable(exe)
                            .map_err(|e| anyhow!("更新 WFP 内核出站豁免失败: {e}"))?;
                    }
                    Ok(())
                })
            }));
        let res = self
            .mihomo
            .reset_managed_core(block_ipv6, pre_start_hook)
            .await;
        self.sync_mihomo_runtime_to_state().await;
        self.refresh_wsl_after_mihomo_change().await;
        let _ = self.sync_wfp_state().await;
        res
    }

    fn ensure_mutation_preconditions_locked(&self) -> Result<()> {
        self.ensure_no_pending_switch_journal()?;
        self.ensure_config_writable()?;
        Ok(())
    }

    fn invalidate_pending_selection_auth_on_active_preset(&self) -> Result<()> {
        let mut reg_guard = self.presets.write().unwrap();
        let active_id = reg_guard.active_preset_id;
        let mut next = reg_guard.clone();
        let mut modified = false;
        if let Some(preset) = next.presets.iter_mut().find(|p| p.id == active_id) {
            if preset.pending_selection_caller_elevated.is_some()
                || !preset.pending_unverified_groups.is_empty()
            {
                clear_pending_selection_auth(preset);
                preset.updated_at_ms = now_unix_ms();
                modified = true;
            }
        }
        if modified {
            next.revision = next.revision.saturating_add(1);
            save_presets_registry(&presets_path(&self.config_path), &next)?;
            *reg_guard = next;
        }
        Ok(())
    }

    fn invalidate_pending_selection_auth_for_profile(&self, profile_id: Uuid) -> Result<()> {
        let mut reg_guard = self.presets.write().unwrap();
        let mut next = reg_guard.clone();
        let now_ms = now_unix_ms();
        let mut modified = false;
        for preset in &mut next.presets {
            if preset.active_profile_id == Some(profile_id)
                && (preset.pending_selection_caller_elevated.is_some()
                    || !preset.pending_unverified_groups.is_empty())
            {
                clear_pending_selection_auth(preset);
                preset.updated_at_ms = now_ms;
                modified = true;
            }
        }
        if modified {
            next.revision = next.revision.saturating_add(1);
            save_presets_registry(&presets_path(&self.config_path), &next)?;
            *reg_guard = next;
        }
        Ok(())
    }

    fn invalidate_pending_selection_auth_for_template(&self, template_id: Uuid) -> Result<()> {
        let mut reg_guard = self.presets.write().unwrap();
        let mut next = reg_guard.clone();
        let now_ms = now_unix_ms();
        let mut modified = false;
        for preset in &mut next.presets {
            if preset.active_routing_template_id == Some(template_id)
                && (preset.pending_selection_caller_elevated.is_some()
                    || !preset.pending_unverified_groups.is_empty())
            {
                clear_pending_selection_auth(preset);
                preset.updated_at_ms = now_ms;
                modified = true;
            }
        }
        if modified {
            next.revision = next.revision.saturating_add(1);
            save_presets_registry(&presets_path(&self.config_path), &next)?;
            *reg_guard = next;
        }
        Ok(())
    }

    pub fn is_rule_mutation_locked_or_recovery_pending(&self) -> bool {
        self.rule_mutation_lock.try_lock().is_err()
            || self.config_error.read().unwrap().is_some()
            || self.emergency_unlock_in_progress.load(Ordering::Acquire)
            || has_emergency_unlock_marker(&self.config_path)
            || pending_preset_switch_journal_path(&self.config_path).exists()
    }

    fn ensure_no_pending_switch_journal(&self) -> Result<()> {
        let journal_path = pending_preset_switch_journal_path(&self.config_path);
        if journal_path.exists() {
            return Err(anyhow!(format_pending_recovery_required(&format!(
                "检测到未完成的预设切换恢复日志 ({})，请先重启或恢复状态后再试",
                journal_path.display()
            ))));
        }
        Ok(())
    }

    fn check_preset_expected(
        &self,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<()> {
        let reg = self.presets.read().unwrap();
        check_optimistic_concurrency(&reg, expected_preset_id, expected_revision)
    }

    fn commit_active_preset_edit_class_a<F>(
        &self,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
        mutate: F,
    ) -> Result<PresetRegistry>
    where
        F: FnOnce(&mut ConfigPreset) -> Result<()>,
    {
        let mut guard = self.presets.write().unwrap();
        let prev = guard.clone();
        let mut next = prev.clone();
        check_optimistic_concurrency(&next, expected_preset_id, expected_revision)?;
        let active_id = next.active_preset_id;
        let preset = next
            .presets
            .iter_mut()
            .find(|p| p.id == active_id)
            .ok_or_else(|| anyhow!("当前激活预设 ({active_id}) 不存在"))?;
        mutate(preset)?;
        preset.updated_at_ms = now_unix_ms();
        next.revision = next.revision.saturating_add(1);
        save_presets_registry(&presets_path(&self.config_path), &next)?;
        *guard = next;
        Ok(prev)
    }

    fn commit_active_preset_and_app_config_class_a<FPreset, FApp>(
        &self,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
        mutate_preset: FPreset,
        mutate_app: FApp,
    ) -> Result<(PresetRegistry, AppConfig, Option<anyhow::Error>)>
    where
        FPreset: FnOnce(&mut ConfigPreset) -> Result<()>,
        FApp: FnOnce(&mut AppConfig),
    {
        let mut presets_guard = self.presets.write().unwrap();
        let mut cfg_guard = self.state.config.write().unwrap();
        let prev_presets = presets_guard.clone();
        let mut next_presets = prev_presets.clone();
        check_optimistic_concurrency(&next_presets, expected_preset_id, expected_revision)?;
        let active_id = next_presets.active_preset_id;
        let preset = next_presets
            .presets
            .iter_mut()
            .find(|p| p.id == active_id)
            .ok_or_else(|| anyhow!("当前激活预设 ({active_id}) 不存在"))?;
        mutate_preset(preset)?;
        preset.updated_at_ms = now_unix_ms();
        next_presets.revision = next_presets.revision.saturating_add(1);
        save_presets_registry(&presets_path(&self.config_path), &next_presets)?;

        let mut next_cfg = cfg_guard.clone();
        mutate_app(&mut next_cfg);
        let save_cfg_err = save_config(&self.config_path, &next_cfg).err();
        *presets_guard = next_presets;
        *cfg_guard = next_cfg.clone();
        Ok((prev_presets, next_cfg, save_cfg_err))
    }

    fn commit_active_preset_profile_ref(
        &self,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
        profile_id: Uuid,
    ) -> Result<()> {
        self.commit_active_preset_edit_class_a(
            expected_preset_id,
            expected_revision,
            |preset| {
                preset.active_profile_id = Some(profile_id);
                preset.group_selections.clear();
                preset.group_selections_state = GroupSelectionsState::FreshBlank;
                clear_pending_selection_auth(preset);
                Ok(())
            },
        )
        .map(|_| ())
    }

    fn commit_active_preset_template_ref(
        &self,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
        template_id: Option<Uuid>,
    ) -> Result<()> {
        self.commit_active_preset_edit_class_a(
            expected_preset_id,
            expected_revision,
            |preset| {
                preset.active_routing_template_id = template_id;
                preset.group_selections.clear();
                preset.group_selections_state = GroupSelectionsState::FreshBlank;
                clear_pending_selection_auth(preset);
                Ok(())
            },
        )
        .map(|_| ())
    }

    fn commit_active_preset_mode(
        &self,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
        mode: MihomoMode,
    ) -> Result<()> {
        self.commit_active_preset_edit_class_a(
            expected_preset_id,
            expected_revision,
            |preset| {
                preset.mihomo_mode = mode;
                clear_pending_selection_auth(preset);
                Ok(())
            },
        )
        .map(|_| ())
    }

    fn commit_active_preset_mode_if_changed(
        &self,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
        mode: MihomoMode,
    ) -> Result<()> {
        let needs_update = {
            let reg = self.presets.read().unwrap();
            check_optimistic_concurrency(&reg, expected_preset_id, expected_revision)?;
            reg.presets
                .iter()
                .find(|p| p.id == reg.active_preset_id)
                .is_some_and(|p| p.mihomo_mode != mode)
        };
        if !needs_update {
            return Ok(());
        }
        self.commit_active_preset_mode(expected_preset_id, expected_revision, mode)
    }

    fn commit_active_preset_selection(
        &self,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
        group: &str,
        proxy: &str,
        live_selected: &HashMap<String, String>,
    ) -> Result<()> {
        self.commit_active_preset_edit_class_a(
            expected_preset_id,
            expected_revision,
            |preset| {
                if preset.group_selections_state == GroupSelectionsState::LegacyMigratedPendingCapture
                {
                    for (k, v) in live_selected {
                        preset.group_selections.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
                preset
                    .group_selections
                    .insert(group.to_string(), proxy.to_string());
                preset.group_selections_state = GroupSelectionsState::Snapshot;
                clear_pending_selection_auth(preset);
                Ok(())
            },
        )
        .map(|_| ())
    }

    fn commit_profile_deletion_in_presets(
        &self,
        deleted_profile_id: Uuid,
        was_active: bool,
        next_active_profile_id: Option<Uuid>,
    ) -> Result<()> {
        let prev = self.presets.read().unwrap().clone();
        let active_id = prev.active_preset_id;
        if let Some(other) = prev
            .presets
            .iter()
            .find(|p| p.id != active_id && p.active_profile_id == Some(deleted_profile_id))
        {
            return Err(anyhow!(
                "无法删除该订阅：预设「{}」正在引用它，请先修改或删除对应预设",
                other.name
            ));
        }
        let active_references_it = prev
            .presets
            .iter()
            .find(|p| p.id == active_id)
            .is_some_and(|p| p.active_profile_id == Some(deleted_profile_id));
        if !was_active && !active_references_it {
            return Ok(());
        }
        let mut next = prev;
        if let Some(preset) = next.presets.iter_mut().find(|p| p.id == active_id) {
            if preset.active_profile_id == Some(deleted_profile_id) || was_active {
                preset.active_profile_id = next_active_profile_id;
                preset.group_selections.clear();
                preset.group_selections_state = GroupSelectionsState::FreshBlank;
                clear_pending_selection_auth(preset);
                preset.updated_at_ms = now_unix_ms();
            }
        }
        next.revision = next.revision.saturating_add(1);
        save_presets_registry(&presets_path(&self.config_path), &next)?;
        *self.presets.write().unwrap() = next;
        Ok(())
    }

    fn commit_template_deletion_in_presets(
        &self,
        deleted_template_id: Uuid,
        was_active: bool,
    ) -> Result<()> {
        let prev = self.presets.read().unwrap().clone();
        let active_id = prev.active_preset_id;
        if let Some(other) = prev
            .presets
            .iter()
            .find(|p| p.id != active_id && p.active_routing_template_id == Some(deleted_template_id))
        {
            return Err(anyhow!(
                "无法删除该规则模板：预设「{}」正在引用它，请先修改或删除对应预设",
                other.name
            ));
        }
        let active_references_it = prev
            .presets
            .iter()
            .find(|p| p.id == active_id)
            .is_some_and(|p| p.active_routing_template_id == Some(deleted_template_id));
        if !was_active && !active_references_it {
            return Ok(());
        }
        let mut next = prev;
        if let Some(preset) = next.presets.iter_mut().find(|p| p.id == active_id) {
            if preset.active_routing_template_id == Some(deleted_template_id) || was_active {
                preset.active_routing_template_id = None;
                preset.group_selections.clear();
                preset.group_selections_state = GroupSelectionsState::FreshBlank;
                clear_pending_selection_auth(preset);
                preset.updated_at_ms = now_unix_ms();
            }
        }
        next.revision = next.revision.saturating_add(1);
        save_presets_registry(&presets_path(&self.config_path), &next)?;
        *self.presets.write().unwrap() = next;
        Ok(())
    }

    fn build_preset_summary(&self, preset: &ConfigPreset, is_active: bool) -> PresetSummary {
        let proxies = self.state.config.read().unwrap().proxies.clone();
        let valid_proxy_ids: HashSet<Uuid> = proxies.iter().map(|p| p.id).collect();
        let mut reference_errors = Vec::new();
        let profile_valid = match preset.active_profile_id {
            Some(pid) => match self.mihomo.profile_exists_and_non_empty(pid) {
                Ok(()) => true,
                Err(msg) => {
                    reference_errors.push(msg);
                    false
                }
            },
            None => true,
        };
        let template_valid = match preset.active_routing_template_id {
            Some(tid) => match self.mihomo.template_exists(tid) {
                Ok(()) => true,
                Err(msg) => {
                    reference_errors.push(msg);
                    false
                }
            },
            None => true,
        };
        let mut proxies_valid = true;
        for loc in collect_preset_custom_proxy_refs(preset, false) {
            if !valid_proxy_ids.contains(&loc.proxy_id) {
                proxies_valid = false;
                reference_errors.push(format!(
                    "{}引用的独立代理 ({}) 不存在",
                    loc.source_label, loc.proxy_id
                ));
            }
        }
        let active_profile_name = preset
            .active_profile_id
            .and_then(|id| self.mihomo.profile_name_by_id(id));
        let active_routing_template_name = preset
            .active_routing_template_id
            .and_then(|id| self.mihomo.template_name_by_id(id));

        PresetSummary {
            id: preset.id,
            name: preset.name.clone(),
            is_builtin: preset.id == DEFAULT_PRESET_ID,
            is_active,
            default_app_policy: preset.default_app_policy.clone(),
            rules_count: preset.rules.len(),
            enabled_rules_count: preset.rules.iter().filter(|r| r.enabled).count(),
            active_profile_id: preset.active_profile_id,
            active_profile_name,
            active_routing_template_id: preset.active_routing_template_id,
            active_routing_template_name,
            mihomo_mode: preset.mihomo_mode,
            group_selections_count: preset.group_selections.len(),
            group_selections_state: preset.group_selections_state,
            allow_standard_user_switch: preset.allow_standard_user_switch,
            profile_valid,
            template_valid,
            proxies_valid,
            reference_errors,
            created_at_ms: preset.created_at_ms,
            updated_at_ms: preset.updated_at_ms,
        }
    }

    pub fn list_presets(&self) -> PresetRegistrySnapshot {
        let reg = self.presets.read().unwrap().clone();
        let active_id = reg.active_preset_id;
        let presets = reg
            .presets
            .iter()
            .map(|p| self.build_preset_summary(p, p.id == active_id))
            .collect();
        PresetRegistrySnapshot {
            active_preset_id: active_id,
            revision: reg.revision,
            started_at_ms: self.started_at_ms,
            presets,
        }
    }

    fn validate_preset_name_unique(
        presets: &[ConfigPreset],
        raw_name: &str,
        exclude_id: Option<Uuid>,
    ) -> Result<String> {
        if raw_name.chars().any(|c| c.is_control()) {
            return Err(anyhow!("预设名称包含非法控制字符"));
        }
        let trimmed = raw_name.trim().to_string();
        if trimmed.is_empty() {
            return Err(anyhow!("预设名称不能为空"));
        }
        if trimmed.chars().count() > MAX_PRESET_NAME_CHARS {
            return Err(anyhow!(
                "预设名称长度不能超过 {} 个字符",
                MAX_PRESET_NAME_CHARS
            ));
        }
        if presets.iter().any(|p| {
            Some(p.id) != exclude_id && p.name.eq_ignore_ascii_case(&trimmed)
        }) {
            return Err(anyhow!("已存在同名预设「{}」", trimmed));
        }
        Ok(trimmed)
    }

    fn validate_default_app_policy_input(
        &self,
        policy: &mut DefaultAppPolicy,
        proxies: &[ProxyServerConfig],
    ) -> Result<()> {
        if let DefaultAppPolicy::Proxy {
            ref mut mihomo_target,
            ..
        } = policy
        {
            *mihomo_target = mihomo_target
                .take()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref target) = mihomo_target {
                if !is_valid_rule_target_input(target) {
                    return Err(anyhow!("默认策略指定的 mihomo 策略组或节点名称包含非法字符"));
                }
                if target
                    .to_ascii_lowercase()
                    .starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
                {
                    let Some(custom_id) = parse_custom_proxy_mihomo_name(target) else {
                        return Err(anyhow!("默认策略引用的独立代理服务器标识格式无效"));
                    };
                    if !proxies.iter().any(|p| p.id == custom_id) {
                        return Err(anyhow!(
                            "默认策略引用的独立代理服务器 ({custom_id}) 不存在，请先添加并保存"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn save_preset(
        &self,
        mut input: ConfigPresetInput,
        clone_from_id: Option<Uuid>,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<PresetSaveResult> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        if input.id.is_some_and(is_reserved_rule_id) {
            return Err(anyhow!("预设 ID 为系统保留标识，不能用于配置方案"));
        }
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        self.check_preset_expected(expected_preset_id, expected_revision)?;

        let (proxies, block_ipv6) = {
            let cfg = self.state.config.read().unwrap();
            (cfg.proxies.clone(), cfg.block_ipv6_on_proxy)
        };
        self.validate_default_app_policy_input(&mut input.default_app_policy, &proxies)?;
        if let Some(pid) = input.active_profile_id {
            self.mihomo
                .profile_exists_and_non_empty(pid)
                .map_err(|e| anyhow!(e))?;
        }
        if let Some(tid) = input.active_routing_template_id {
            self.mihomo.template_exists(tid).map_err(|e| anyhow!(e))?;
        }

        let now_ms = now_unix_ms();
        let prev = self.presets.read().unwrap().clone();
        let mut next = prev.clone();
        let mut touched_active = false;
        let saved_id;
        let mut need_runtime_realign = false;

        if let Some(edit_id) = input.id {
            let clean_name =
                Self::validate_preset_name_unique(&next.presets, &input.name, Some(edit_id))?;
            let existing = next
                .presets
                .iter_mut()
                .find(|p| p.id == edit_id)
                .ok_or_else(|| anyhow!("找不到指定的预设 ({edit_id})"))?;
            let profile_or_tpl_changed = existing.active_profile_id != input.active_profile_id
                || existing.active_routing_template_id != input.active_routing_template_id;
            let mode_changed = existing.mihomo_mode != input.mihomo_mode;
            let policy_changed = existing.default_app_policy != input.default_app_policy;
            existing.name = clean_name;
            existing.default_app_policy = input.default_app_policy;
            existing.active_profile_id = input.active_profile_id;
            existing.active_routing_template_id = input.active_routing_template_id;
            existing.mihomo_mode = input.mihomo_mode;
            existing.allow_standard_user_switch = input.allow_standard_user_switch;
            if profile_or_tpl_changed {
                existing.group_selections.clear();
                existing.group_selections_state = GroupSelectionsState::FreshBlank;
            }
            let sanitized_rules = sanitize_reserved_rule_ids_in_rules(&mut existing.rules);
            if profile_or_tpl_changed || mode_changed || policy_changed || sanitized_rules > 0 {
                clear_pending_selection_auth(existing);
            }
            existing.updated_at_ms = now_ms;
            saved_id = edit_id;
            touched_active = edit_id == next.active_preset_id;
            need_runtime_realign = touched_active
                && (profile_or_tpl_changed
                    || mode_changed
                    || policy_changed
                    || sanitized_rules > 0);
        } else {
            if next.presets.len() >= MAX_PRESETS {
                return Err(anyhow!(
                    "已达到最大预设数量上限 ({MAX_PRESETS})，请先删除旧预设"
                ));
            }
            let clean_name = Self::validate_preset_name_unique(&next.presets, &input.name, None)?;
            let new_id = Uuid::new_v4();
            let new_preset = if let Some(src_id) = clone_from_id {
                let mut src = next
                    .presets
                    .iter()
                    .find(|p| p.id == src_id)
                    .ok_or_else(|| anyhow!("找不到用于复制的源预设 ({src_id})"))?
                    .clone();
                sanitize_reserved_rule_ids_in_rules(&mut src.rules);
                let same_yaml_combo = src.active_profile_id == input.active_profile_id
                    && src.active_routing_template_id == input.active_routing_template_id;
                let (group_selections, group_selections_state) = if same_yaml_combo {
                    (src.group_selections, src.group_selections_state)
                } else {
                    (HashMap::new(), GroupSelectionsState::FreshBlank)
                };
                ConfigPreset {
                    id: new_id,
                    name: clean_name,
                    default_app_policy: input.default_app_policy,
                    rules: src.rules,
                    active_profile_id: input.active_profile_id,
                    active_routing_template_id: input.active_routing_template_id,
                    mihomo_mode: input.mihomo_mode,
                    group_selections,
                    group_selections_state,
                    allow_standard_user_switch: input.allow_standard_user_switch,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: now_ms,
                    updated_at_ms: now_ms,
                }
            } else {
                ConfigPreset {
                    id: new_id,
                    name: clean_name,
                    default_app_policy: input.default_app_policy,
                    rules: Vec::new(),
                    active_profile_id: input.active_profile_id,
                    active_routing_template_id: input.active_routing_template_id,
                    mihomo_mode: input.mihomo_mode,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: input.allow_standard_user_switch,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: now_ms,
                    updated_at_ms: now_ms,
                }
            };
            next.presets.push(new_preset);
            saved_id = new_id;
        }

        next.revision = next.revision.saturating_add(1);
        save_presets_registry(&presets_path(&self.config_path), &next)?;
        let saved_preset_initial = next
            .presets
            .iter()
            .find(|p| p.id == saved_id)
            .cloned()
            .unwrap();
        if touched_active {
            let mut presets_guard = self.presets.write().unwrap();
            let mut cfg_guard = self.state.config.write().unwrap();
            let mut next_app_cfg = cfg_guard.clone();
            materialize_app_config_from_preset(&mut next_app_cfg, &saved_preset_initial);
            *presets_guard = next.clone();
            *cfg_guard = next_app_cfg;
        } else {
            *self.presets.write().unwrap() = next.clone();
        }

        let mut apply_error = None;
        if touched_active && need_runtime_realign {
            if let Err(e) = self
                .apply_active_preset_after_edit(&saved_preset_initial, block_ipv6)
                .await
            {
                apply_error = Some(format!("预设已保存，但实时应用更改失败: {e}"));
            }
        }
        let (final_preset, final_revision) = {
            let reg = self.presets.read().unwrap();
            let p = reg
                .presets
                .iter()
                .find(|p| p.id == saved_id)
                .cloned()
                .unwrap_or(saved_preset_initial);
            (p, reg.revision)
        };
        let summary = self.build_preset_summary(&final_preset, touched_active);
        Ok(PresetSaveResult {
            persisted: true,
            preset: summary,
            revision: final_revision,
            apply_error,
        })
    }

    pub async fn duplicate_preset(
        &self,
        source_preset_id: Uuid,
        name: String,
    ) -> Result<PresetSaveResult> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let prev = self.presets.read().unwrap().clone();
        if prev.presets.len() >= MAX_PRESETS {
            return Err(anyhow!(
                "已达到最大预设数量上限 ({MAX_PRESETS})，请先删除旧预设"
            ));
        }
        let clean_name = Self::validate_preset_name_unique(&prev.presets, &name, None)?;
        let src = prev
            .presets
            .iter()
            .find(|p| p.id == source_preset_id)
            .ok_or_else(|| anyhow!("找不到指定的源预设 ({source_preset_id})"))?
            .clone();
        let now_ms = now_unix_ms();
        let new_id = Uuid::new_v4();
        let mut copy = src;
        copy.id = new_id;
        copy.name = clean_name;
        clear_pending_selection_auth(&mut copy);
        copy.created_at_ms = now_ms;
        copy.updated_at_ms = now_ms;

        let mut next = prev;
        next.presets.push(copy.clone());
        next.revision = next.revision.saturating_add(1);
        save_presets_registry(&presets_path(&self.config_path), &next)?;
        *self.presets.write().unwrap() = next.clone();

        let summary = self.build_preset_summary(&copy, false);
        Ok(PresetSaveResult {
            persisted: true,
            preset: summary,
            revision: next.revision,
            apply_error: None,
        })
    }

    pub async fn delete_preset(&self, preset_id: Uuid) -> Result<u64> {
        if preset_id == DEFAULT_PRESET_ID {
            return Err(anyhow!("默认内置预设（Default）不可删除"));
        }
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let prev = self.presets.read().unwrap().clone();
        if prev.active_preset_id == preset_id {
            return Err(anyhow!("不能删除当前正在激活的预设，请先切换到其他预设"));
        }
        if !prev.presets.iter().any(|p| p.id == preset_id) {
            return Err(anyhow!("找不到指定的预设 ({preset_id})"));
        }
        let auto_opt = load_automation_config_if_exists(&self.config_path).map_err(|e| {
            anyhow!("无法校验 Wi-Fi 自动化配置引用，已阻止删除预设以防产生悬空引用: {e}")
        })?;
        if let Some(auto) = auto_opt {
            if let Some(rule) = auto
                .wifi_rules
                .iter()
                .find(|r| r.target_preset_id == preset_id)
            {
                return Err(anyhow!(
                    "无法删除该预设：Wi-Fi 自动化规则「{}」正在引用它，请先移除或更改规则目标",
                    rule.ssid
                ));
            }
        }
        let mut next = prev;
        next.presets.retain(|p| p.id != preset_id);
        next.revision = next.revision.saturating_add(1);
        save_presets_registry(&presets_path(&self.config_path), &next)?;
        *self.presets.write().unwrap() = next.clone();
        Ok(next.revision)
    }

    pub async fn set_default_app_policy(
        &self,
        mut policy: DefaultAppPolicy,
        expected_preset_id: Option<Uuid>,
        expected_revision: Option<u64>,
    ) -> Result<PresetSaveResult> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;

        let (proxies, rules_snapshot, block_ipv6) = {
            let cfg = self.state.config.read().unwrap();
            (
                cfg.proxies.clone(),
                cfg.rules.clone(),
                cfg.block_ipv6_on_proxy,
            )
        };
        self.validate_default_app_policy_input(&mut policy, &proxies)?;

        let mut errors = Vec::new();
        let (_prev_presets, _next_cfg, save_cfg_err) = self
            .commit_active_preset_and_app_config_class_a(
                expected_preset_id,
                expected_revision,
                |preset| {
                    preset.default_app_policy = policy.clone();
                    clear_pending_selection_auth(preset);
                    Ok(())
                },
                |cfg| {
                    cfg.default_app_policy = policy.clone();
                },
            )?;
        if let Some(e) = save_cfg_err {
            errors.push(format!("写入 config.json 投影失败: {e}"));
        }
        self.state.clear_caches();
        if let Err(e) = self.sync_wfp_state().await {
            errors.push(format!("WFP 同步失败: {e}"));
        }
        let effective_rules = self.effective_mihomo_rules(&rules_snapshot);
        match self
            .mihomo
            .set_rule_policies(
                extract_mihomo_rule_bindings_with_default(&effective_rules, &policy),
                extract_mihomo_kill_switch_rules(&effective_rules),
                has_non_ks_allow_quic_auto_with_default(&effective_rules, &policy),
                block_ipv6,
            )
            .await
        {
            Ok(_) => {
                self.sync_mihomo_runtime_to_state().await;
                self.clear_mihomo_policy_resync_pending();
            }
            Err(e) => {
                self.mark_mihomo_policy_resync_pending(std::time::Instant::now());
                errors.push(format!("Mihomo 策略同步失败: {e}"));
            }
        }
        let reg = self.presets.read().unwrap().clone();
        let active = reg
            .presets
            .iter()
            .find(|p| p.id == reg.active_preset_id)
            .cloned()
            .unwrap();
        let summary = self.build_preset_summary(&active, true);
        Ok(PresetSaveResult {
            persisted: true,
            preset: summary,
            revision: reg.revision,
            apply_error: if errors.is_empty() {
                None
            } else {
                Some(format!("默认策略已保存，但{}", errors.join("；")))
            },
        })
    }

    async fn apply_active_preset_after_edit(
        &self,
        preset: &ConfigPreset,
        block_ipv6: bool,
    ) -> Result<()> {
        let mut apply_errs: Vec<String> = Vec::new();
        let next_app_cfg = {
            let mut presets_guard = self.presets.write().unwrap();
            let mut cfg_guard = self.state.config.write().unwrap();
            let mut next_cfg = cfg_guard.clone();
            materialize_app_config_from_preset(&mut next_cfg, preset);
            if let Err(e) = save_config(&self.config_path, &next_cfg) {
                apply_errs.push(format!("写入 config.json 投影失败: {e}"));
            }
            if let Some(p) = presets_guard.presets.iter_mut().find(|p| p.id == preset.id) {
                *p = preset.clone();
            }
            *cfg_guard = next_cfg.clone();
            next_cfg
        };
        self.state.process_tree.update_rules(&next_app_cfg.rules);
        self.state.clear_caches();

        let prof_name = preset
            .active_profile_id
            .and_then(|id| self.mihomo.profile_name_by_id(id));
        let tpl_name = preset
            .active_routing_template_id
            .and_then(|id| self.mihomo.template_name_by_id(id));
        let eff_rules = self.effective_mihomo_rules(&next_app_cfg.rules);
        let bindings =
            extract_mihomo_rule_bindings_with_default(&eff_rules, &next_app_cfg.default_app_policy);
        let ks_rules = extract_mihomo_kill_switch_rules(&eff_rules);
        let non_ks_quic =
            has_non_ks_allow_quic_auto_with_default(&eff_rules, &next_app_cfg.default_app_policy);
        let (effective_yaml, has_profile) = self
            .mihomo
            .resolve_effective_yaml_for_ids(
                preset.active_profile_id,
                preset.active_routing_template_id,
            )
            .unwrap_or((None, preset.active_profile_id.is_some()));

        let mihomo_life = self.mihomo.lock_lifecycle().await;
        let mut rb = self.mihomo.capture_preset_rollback_state();
        let plan = PresetMihomoSwitchPlan {
            target_profile_id: preset.active_profile_id,
            target_profile_name: prof_name.clone(),
            target_template_id: preset.active_routing_template_id,
            target_template_name: tpl_name.clone(),
            target_mode: preset.mihomo_mode,
            target_group_selections: preset.group_selections.clone(),
            target_group_selections_state: preset.group_selections_state,
            target_rule_bindings: bindings.clone(),
            target_ks_rules: ks_rules.clone(),
            target_non_ks_allow_quic_auto: non_ks_quic,
            block_ipv6_on_proxy: block_ipv6,
            caller_elevated: true,
            target_effective_yaml: effective_yaml,
            has_target_profile: has_profile,
            wsl_proxy: next_app_cfg.wsl_proxy.clone(),
            default_proxy_id: next_app_cfg.default_proxy_id,
            custom_proxies: next_app_cfg.proxies.clone(),
        };
        match self
            .mihomo
            .switch_preset_runtime_locked(&mihomo_life, &plan, &mut rb)
            .await
        {
            Ok(outcome) => {
                for w in outcome.warnings {
                    warn!("{}", w);
                }
                let save_presets_res = {
                    let mut presets_guard = self.presets.write().unwrap();
                    let mut next_reg = presets_guard.clone();
                    if let Some(p) = next_reg.presets.iter_mut().find(|p| p.id == preset.id) {
                        p.group_selections = outcome.resolved_selections;
                        p.group_selections_state = outcome.resolved_selections_state;
                        p.pending_selection_caller_elevated =
                            outcome.pending_selection_caller_elevated;
                        p.pending_unverified_groups = outcome.pending_unverified_groups;
                        p.updated_at_ms = now_unix_ms();
                    }
                    match save_presets_registry(&presets_path(&self.config_path), &next_reg) {
                        Ok(()) => {
                            *presets_guard = next_reg;
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                };
                if let Err(e) = save_presets_res {
                    let _ = self
                        .mihomo
                        .rollback_preset_runtime_locked(&mihomo_life, &rb, block_ipv6)
                        .await;
                    apply_errs.push(format!("保存策略组选点快照失败: {e}"));
                } else {
                    self.mihomo.clear_pending_deferred_post_apply();
                    if let Err(e) = self.mihomo.apply_preset_projection_to_mihomo_locked(
                        &mihomo_life,
                        preset.active_profile_id,
                        prof_name,
                        preset.active_routing_template_id,
                        tpl_name,
                        preset.mihomo_mode,
                        bindings,
                        ks_rules,
                        non_ks_quic,
                    ) {
                        apply_errs.push(format!("写入 Mihomo 投影失败: {e}"));
                    }
                    if self.mihomo.config().enabled {
                        if let Err(e) = self.mihomo.close_all_controller_connections().await {
                            apply_errs.push(format!("关闭存量 Mihomo 连接失败: {e}"));
                        }
                    }
                    self.clear_mihomo_policy_resync_pending();
                }
            }
            Err(e) => {
                self.mark_mihomo_policy_resync_pending(std::time::Instant::now());
                apply_errs.push(format!("Mihomo 策略同步失败: {e}"));
            }
        }
        drop(mihomo_life);
        if let Err(e) = self.sync_wfp_state().await {
            apply_errs.push(format!("WFP 同步失败: {e}"));
        }
        self.sync_mihomo_runtime_to_state().await;
        self.refresh_wsl_after_mihomo_change().await;
        if !apply_errs.is_empty() {
            return Err(anyhow!("{}", apply_errs.join("；")));
        }
        Ok(())
    }

    pub async fn switch_preset(&self, preset_id: Uuid) -> Result<PresetSwitchResult> {
        self.switch_preset_for_caller(preset_id, true, None).await
    }

    pub async fn switch_preset_from_automation(
        &self,
        preset_id: Uuid,
    ) -> Result<PresetSwitchResult> {
        self.switch_preset_from_automation_expected(preset_id, None)
            .await
    }

    pub async fn switch_preset_from_automation_expected(
        &self,
        preset_id: Uuid,
        expected_revision: Option<u64>,
    ) -> Result<PresetSwitchResult> {
        self.switch_preset_for_caller(preset_id, true, expected_revision)
            .await
    }

    pub async fn switch_preset_for_caller(
        &self,
        preset_id: Uuid,
        caller_elevated: bool,
        expected_revision: Option<u64>,
    ) -> Result<PresetSwitchResult> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;

        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let mihomo_life = self.mihomo.lock_lifecycle().await;

        let prev_reg = self.presets.read().unwrap().clone();
        if let Some(exp_rev) = expected_revision {
            check_optimistic_concurrency(&prev_reg, None, Some(exp_rev))?;
        }

        let from_preset = prev_reg
            .presets
            .iter()
            .find(|p| p.id == prev_reg.active_preset_id)
            .cloned()
            .ok_or_else(|| anyhow!("当前激活预设 ({}) 不存在", prev_reg.active_preset_id))?;
        let mut to_preset = prev_reg
            .presets
            .iter()
            .find(|p| p.id == preset_id)
            .cloned()
            .ok_or_else(|| anyhow!("找不到指定的目标预设 ({preset_id})"))?;

        if !caller_elevated && !to_preset.allow_standard_user_switch {
            return Err(anyhow!(
                "预设「{}」未授权普通用户切换，请以管理员身份操作",
                to_preset.name
            ));
        }
        if to_preset.id == from_preset.id {
            return Ok(PresetSwitchResult {
                committed: false,
                active_preset_id: to_preset.id,
                apply_error: None,
                warnings: Vec::new(),
            });
        }

        if let Some(pid) = to_preset.active_profile_id {
            self.mihomo
                .profile_exists_and_non_empty(pid)
                .map_err(|e| anyhow!(e))?;
        }
        if let Some(tid) = to_preset.active_routing_template_id {
            self.mihomo.template_exists(tid).map_err(|e| anyhow!(e))?;
        }

        let prev_app_cfg = self.state.config.read().unwrap().clone();
        let valid_proxy_ids: HashSet<Uuid> = prev_app_cfg.proxies.iter().map(|p| p.id).collect();
        for loc in collect_preset_custom_proxy_refs(&to_preset, false) {
            if !valid_proxy_ids.contains(&loc.proxy_id) {
                return Err(anyhow!(
                    "无法切换到预设「{}」：{}引用的独立代理服务器 ({}) 不存在",
                    to_preset.name,
                    loc.source_label,
                    loc.proxy_id
                ));
            }
        }
        for rule in &to_preset.rules {
            if rule.enabled
                && rule.kill_switch
                && matches!(
                    rule.action,
                    RuleAction::Proxy { proxy_id } if proxy_id == BUILTIN_MIHOMO_PROXY_ID
                )
                && rule
                    .mihomo_target
                    .as_deref()
                    .is_some_and(is_direct_like_outbound)
            {
                return Err(anyhow!(
                    "预设「{}」规则「{}」开启了防泄露（Kill Switch），不允许直接绑定 DIRECT / PASS / COMPATIBLE",
                    to_preset.name,
                    rule.name
                ));
            }
        }

        let (target_effective_yaml, has_target_profile) = self
            .mihomo
            .resolve_effective_yaml_for_ids(
                to_preset.active_profile_id,
                to_preset.active_routing_template_id,
            )?;
        let mut warnings = self.mihomo.preview_effective_yaml_warnings(
            target_effective_yaml.as_deref(),
            &to_preset.rules,
            &to_preset.default_app_policy,
            &to_preset.group_selections,
        );

        let mihomo_cfg_snapshot = self.mihomo.config();
        let _static_unverified_groups = self.mihomo.check_preset_static_auth(
            caller_elevated,
            &from_preset,
            &to_preset,
            target_effective_yaml.as_deref(),
            has_target_profile,
            &prev_app_cfg.wsl_proxy,
            prev_app_cfg.default_proxy_id,
            &prev_app_cfg.proxies,
            &mihomo_cfg_snapshot.custom_rules,
            &to_preset.group_selections,
        )?;

        let captured_from_selections = if from_preset.group_selections_state
            == GroupSelectionsState::LegacyMigratedPendingCapture
        {
            self.mihomo.capture_live_group_selections().await.ok()
        } else {
            None
        };

        let target_profile_name = to_preset
            .active_profile_id
            .and_then(|id| self.mihomo.profile_name_by_id(id));
        let target_template_name = to_preset
            .active_routing_template_id
            .and_then(|id| self.mihomo.template_name_by_id(id));

        let next_revision = prev_reg.revision.saturating_add(1);
        let mut rb = self.mihomo.capture_preset_rollback_state();

        let mut journal = PresetSwitchJournal {
            schema_version: 1,
            from_id: from_preset.id,
            to_id: to_preset.id,
            from_revision: prev_reg.revision,
            to_revision: next_revision,
            stage: PresetSwitchStage::Prepared,
            pre_switch_snapshot: PresetSwitchRollbackSnapshot {
                prev_default_app_policy: prev_app_cfg.default_app_policy.clone(),
                prev_rules: prev_app_cfg.rules.clone(),
                prev_mihomo_config: mihomo_cfg_snapshot.clone(),
                prev_active_profile_id: rb.prev_active_profile_id,
                prev_active_template_id: rb.prev_active_template_id,
                prev_group_selections: from_preset.group_selections.clone(),
                prev_group_selections_state: from_preset.group_selections_state,
            },
        };
        write_preset_switch_journal(&self.config_path, &journal)?;

        journal.stage = PresetSwitchStage::RuntimePrepared;
        if let Err(e) = write_preset_switch_journal(&self.config_path, &journal) {
            let _ = remove_preset_switch_journal(&self.config_path);
            return Err(e);
        }

        let target_effective_rules = self.effective_mihomo_rules(&to_preset.rules);
        let target_bindings = extract_mihomo_rule_bindings_with_default(
            &target_effective_rules,
            &to_preset.default_app_policy,
        );
        let target_ks_rules = extract_mihomo_kill_switch_rules(&target_effective_rules);
        let target_non_ks_quic = has_non_ks_allow_quic_auto_with_default(
            &target_effective_rules,
            &to_preset.default_app_policy,
        );

        let plan = PresetMihomoSwitchPlan {
            target_profile_id: to_preset.active_profile_id,
            target_profile_name: target_profile_name.clone(),
            target_template_id: to_preset.active_routing_template_id,
            target_template_name: target_template_name.clone(),
            target_mode: to_preset.mihomo_mode,
            target_group_selections: to_preset.group_selections.clone(),
            target_group_selections_state: to_preset.group_selections_state,
            target_rule_bindings: target_bindings.clone(),
            target_ks_rules: target_ks_rules.clone(),
            target_non_ks_allow_quic_auto: target_non_ks_quic,
            block_ipv6_on_proxy: prev_app_cfg.block_ipv6_on_proxy,
            caller_elevated,
            target_effective_yaml,
            has_target_profile,
            wsl_proxy: prev_app_cfg.wsl_proxy.clone(),
            default_proxy_id: prev_app_cfg.default_proxy_id,
            custom_proxies: prev_app_cfg.proxies.clone(),
        };

        let mihomo_outcome: PresetMihomoSwitchOutcome = match self
            .mihomo
            .switch_preset_runtime_locked(&mihomo_life, &plan, &mut rb)
            .await
        {
            Ok(outcome) => outcome,
            Err(e) => {
                let rollback_incomplete = e
                    .downcast_ref::<PresetRuntimeSwitchError>()
                    .is_some_and(|err| err.rollback_incomplete);
                if rollback_incomplete {
                    let msg = format_pending_recovery_required(&format!(
                        "预设切换运行态失败且回滚未完成（已保留恢复日志）: {e}"
                    ));
                    *self.config_error.write().unwrap() = Some(msg);
                } else {
                    let _ = remove_preset_switch_journal(&self.config_path);
                }
                self.sync_mihomo_runtime_to_state().await;
                return Err(e);
            }
        };
        warnings.extend(mihomo_outcome.warnings);

        to_preset.group_selections = mihomo_outcome.resolved_selections;
        to_preset.group_selections_state = mihomo_outcome.resolved_selections_state;
        to_preset.pending_selection_caller_elevated =
            mihomo_outcome.pending_selection_caller_elevated;
        to_preset.pending_unverified_groups = mihomo_outcome.pending_unverified_groups;
        to_preset.updated_at_ms = now_unix_ms();

        let mut next_reg = prev_reg.clone();
        if let Some(captured) = captured_from_selections {
            if let Some(fp) = next_reg.presets.iter_mut().find(|p| p.id == from_preset.id) {
                if !captured.is_empty() {
                    fp.group_selections = captured;
                }
                fp.group_selections_state = GroupSelectionsState::Snapshot;
            }
        }
        if let Some(tp) = next_reg.presets.iter_mut().find(|p| p.id == to_preset.id) {
            *tp = to_preset.clone();
        }
        next_reg.active_preset_id = to_preset.id;
        next_reg.revision = next_revision;

        if let Err(save_err) = save_presets_registry(&presets_path(&self.config_path), &next_reg) {
            let rb_res = self
                .mihomo
                .rollback_preset_runtime_locked(&mihomo_life, &rb, prev_app_cfg.block_ipv6_on_proxy)
                .await;
            if let Err(rb_err) = rb_res {
                let msg = format_pending_recovery_required(&format!(
                    "提交 presets.json 失败且运行态回滚未完成（已保留恢复日志）: {save_err}；回滚错误: {rb_err}"
                ));
                *self.config_error.write().unwrap() = Some(msg);
            } else {
                let _ = remove_preset_switch_journal(&self.config_path);
            }
            self.sync_mihomo_runtime_to_state().await;
            return Err(save_err);
        }
        self.mihomo.clear_pending_deferred_post_apply();
        let mut new_app_cfg = prev_app_cfg.clone();
        materialize_app_config_from_preset(&mut new_app_cfg, &to_preset);
        {
            let mut presets_guard = self.presets.write().unwrap();
            let mut cfg_guard = self.state.config.write().unwrap();
            *presets_guard = next_reg;
            *cfg_guard = new_app_cfg.clone();
        }

        journal.stage = PresetSwitchStage::Committed;
        let mut post_commit_errors = Vec::new();
        if let Err(e) = write_preset_switch_journal(&self.config_path, &journal) {
            post_commit_errors.push(format!("更新切换日志 Stage=Committed 失败: {e}"));
        }

        self.state.process_tree.update_rules(&new_app_cfg.rules);
        let mut projections_ok = true;
        if let Err(e) = save_config(&self.config_path, &new_app_cfg) {
            projections_ok = false;
            post_commit_errors.push(format!("写入 config.json 投影失败: {e}"));
        }
        if let Err(e) = self.mihomo.apply_preset_projection_to_mihomo_locked(
            &mihomo_life,
            to_preset.active_profile_id,
            target_profile_name,
            to_preset.active_routing_template_id,
            target_template_name,
            to_preset.mihomo_mode,
            target_bindings,
            target_ks_rules,
            target_non_ks_quic,
        ) {
            projections_ok = false;
            post_commit_errors.push(format!("写入 mihomo 投影失败: {e}"));
        }

        if projections_ok {
            journal.stage = PresetSwitchStage::ProjectionsApplied;
            if let Err(e) = write_preset_switch_journal(&self.config_path, &journal) {
                post_commit_errors.push(format!("更新切换日志 Stage=ProjectionsApplied 失败: {e}"));
            }
        }

        self.state.clear_caches();
        let next_blocked = self.mihomo.runtime_direct_blocked_rules();
        apply_mihomo_runtime_snapshot_to_state(
            &self.state,
            self.mihomo.runtime_proxy(),
            self.mihomo.runtime_target_ports(),
            self.mihomo.runtime_quic_rules_port(),
            self.mihomo.runtime_ks_rules_port(),
            self.mihomo.runtime_ks_quic_rules_port(),
            self.mihomo.runtime_ks_target_ports(),
            next_blocked,
            self.mihomo.runtime_ks_strict_epoch(),
            self.mihomo.runtime_system_updater_port(),
            self.mihomo.runtime_system_updater_route(),
            self.mihomo.runtime_wsl_port(),
            self.mihomo.runtime_wsl_route(),
        );
        self.sync_dns_state();
        self.sync_wsl_listener_status_from_mihomo();

        if !self.emergency_unlock_in_progress.load(Ordering::Acquire)
            && !has_emergency_unlock_marker(&self.config_path)
        {
            let relay_port = self
                .interceptor
                .lock()
                .await
                .as_ref()
                .map(|i| i.relay_port())
                .unwrap_or(DEFAULT_RELAY_PORT);
            let mut wfp_guard = self.wfp.lock().await;
            if let Err(e) = self.sync_wfp_state_locked(&mut wfp_guard, relay_port) {
                post_commit_errors.push(format!("同步 WFP 锁定规则失败: {e}"));
            }
        }
        if mihomo_cfg_snapshot.enabled {
            if let Err(e) = self.mihomo.close_all_controller_connections().await {
                post_commit_errors.push(format!("关闭存量 Mihomo 连接失败: {e}"));
            }
        }
        if mihomo_cfg_snapshot.dns.scope != DnsProxyScope::Off {
            let _ = flush_windows_dns_cache();
        }
        drop(mihomo_life);
        self.refresh_wsl_after_mihomo_change().await;

        if post_commit_errors.is_empty() {
            journal.stage = PresetSwitchStage::WfpSynchronized;
            if let Err(e) = write_preset_switch_journal(&self.config_path, &journal) {
                post_commit_errors.push(format!("更新切换日志 Stage=WfpSynchronized 失败: {e}"));
            }
        }

        if post_commit_errors.is_empty() {
            if let Err(rm_err) = remove_preset_switch_journal(&self.config_path) {
                let msg = format_pending_recovery_required(&format!(
                    "预设切换已提交，但清理恢复日志失败: {rm_err}"
                ));
                *self.config_error.write().unwrap() = Some(msg.clone());
                post_commit_errors.push(msg);
            }
        } else {
            let msg = format_pending_recovery_required(&format!(
                "预设切换已提交，但后续投影或运行态同步未完成（已保留恢复日志）: {}",
                post_commit_errors.join("；")
            ));
            *self.config_error.write().unwrap() = Some(msg);
        }

        Ok(PresetSwitchResult {
            committed: true,
            active_preset_id: to_preset.id,
            apply_error: if post_commit_errors.is_empty() {
                None
            } else {
                Some(post_commit_errors.join("；"))
            },
            warnings,
        })
    }

    pub fn has_pending_preset_selection_work(&self) -> bool {
        if self.config_error.read().unwrap().is_some()
            || self.emergency_unlock_in_progress.load(Ordering::Acquire)
            || has_emergency_unlock_marker(&self.config_path)
            || pending_preset_switch_journal_path(&self.config_path).exists()
        {
            return false;
        }
        let reg = self.presets.read().unwrap();
        reg.presets
            .iter()
            .find(|p| p.id == reg.active_preset_id)
            .is_some_and(|p| {
                p.group_selections_state == GroupSelectionsState::LegacyMigratedPendingCapture
                    || !p.pending_unverified_groups.is_empty()
                    || p.pending_selection_caller_elevated.is_some()
                    || self.mihomo.has_pending_deferred_post_apply(p.id)
            })
    }

    pub async fn reconcile_pending_preset_selections_if_needed(&self) {
        let _ = self.reconcile_pending_preset_selections_inner().await;
    }

    async fn reconcile_pending_preset_selections_inner(&self) -> bool {
        if !self.has_pending_preset_selection_work()
            || self.mihomo.runtime_controller().is_none()
        {
            return false;
        }

        let Ok(_rule_guard) = self.rule_mutation_lock.try_lock() else {
            return false;
        };
        let mihomo_life = self.mihomo.lock_lifecycle().await;
        if self.mihomo.runtime_controller().is_none() {
            return false;
        }
        let mut reg = self.presets.read().unwrap().clone();
        let active_id = reg.active_preset_id;
        let Some(active) = reg.presets.iter_mut().find(|p| p.id == active_id) else {
            return false;
        };

        let mut modified = false;
        let mut controller_mutated = false;
        let mut post_apply_failed = false;
        if active.group_selections_state == GroupSelectionsState::LegacyMigratedPendingCapture {
            if let Ok(captured) = self.mihomo.capture_live_group_selections().await {
                if !captured.is_empty() {
                    active.group_selections = captured;
                    active.group_selections_state = GroupSelectionsState::Snapshot;
                    modified = true;
                }
            }
        }
        if !active.pending_unverified_groups.is_empty()
            || active.pending_selection_caller_elevated.is_some()
            || self.mihomo.has_pending_deferred_post_apply(active.id)
        {
            let cfg = self.state.config.read().unwrap().clone();
            if let Ok(outcome) = self
                .mihomo
                .verify_and_apply_pending_selections_locked(
                    &mihomo_life,
                    active,
                    &cfg.wsl_proxy,
                    cfg.default_proxy_id,
                    &cfg.proxies,
                    cfg.block_ipv6_on_proxy,
                )
                .await
            {
                for w in outcome.warnings {
                    warn!("{}", w);
                }
                if outcome.made_progress {
                    modified = true;
                }
                if outcome.controller_mutated {
                    controller_mutated = true;
                }
                if outcome.post_apply_failed {
                    post_apply_failed = true;
                }
            }
        }
        let mut persisted_ok = false;
        if modified {
            active.updated_at_ms = now_unix_ms();
            if let Err(e) = save_presets_registry(&presets_path(&self.config_path), &reg) {
                warn!("Failed persisting reconciled preset selections: {}", e);
            } else {
                *self.presets.write().unwrap() = reg;
                persisted_ok = true;
            }
        }
        drop(mihomo_life);
        if controller_mutated || persisted_ok {
            self.sync_mihomo_runtime_to_state().await;
            self.state.clear_caches();
            let _ = self.sync_wfp_state().await;
        }
        if post_apply_failed {
            return false;
        }
        if modified {
            persisted_ok
        } else {
            controller_mutated
        }
    }

    async fn complete_startup_journal_recovery(&self, kind: StartupJournalRecoveryKind) {
        let mut recovery_errs: Vec<String> = Vec::new();
        if let Some(wfp_err) = self.wfp_error.read().unwrap().as_ref() {
            recovery_errs.push(format!("WFP 同步失败: {wfp_err}"));
        }

        if self.mihomo.config().enabled {
            let (app_cfg, active_preset_opt) = {
                let reg = self.presets.read().unwrap();
                let cfg = self.state.config.read().unwrap().clone();
                let active = reg
                    .presets
                    .iter()
                    .find(|p| p.id == reg.active_preset_id)
                    .cloned();
                (cfg, active)
            };
            if let Some(mut active_preset) = active_preset_opt {
                let eff_rules = self.effective_mihomo_rules(&app_cfg.rules);
                let bindings = extract_mihomo_rule_bindings_with_default(
                    &eff_rules,
                    &app_cfg.default_app_policy,
                );
                let ks_rules = extract_mihomo_kill_switch_rules(&eff_rules);
                let non_ks_quic = has_non_ks_allow_quic_auto_with_default(
                    &eff_rules,
                    &app_cfg.default_app_policy,
                );
                let mihomo_life = self.mihomo.lock_lifecycle().await;
                match self
                    .mihomo
                    .restore_preset_selections_on_startup_locked(
                        &mihomo_life,
                        &mut active_preset,
                        &bindings,
                        &ks_rules,
                        non_ks_quic,
                        &app_cfg.proxies,
                        &app_cfg.wsl_proxy,
                        app_cfg.default_proxy_id,
                        app_cfg.block_ipv6_on_proxy,
                    )
                    .await
                {
                    Ok(preset_changed) => {
                        if preset_changed {
                            let mut reg_guard = self.presets.write().unwrap();
                            let mut next = reg_guard.clone();
                            if let Some(p) =
                                next.presets.iter_mut().find(|p| p.id == active_preset.id)
                            {
                                *p = active_preset;
                                p.updated_at_ms = now_unix_ms();
                            }
                            if let Err(e) =
                                save_presets_registry(&presets_path(&self.config_path), &next)
                            {
                                recovery_errs.push(format!("保存恢复后的 presets.json 失败: {e}"));
                            } else {
                                *reg_guard = next;
                            }
                        }
                    }
                    Err(e) => {
                        recovery_errs.push(format!("恢复 Mihomo 策略组选点失败: {e}"));
                    }
                }
                drop(mihomo_life);
                self.sync_mihomo_runtime_to_state().await;
                if let Err(e) = self.sync_wfp_state().await {
                    recovery_errs.push(format!("WFP 同步失败: {e}"));
                }
            }
        } else {
            let mut reg_guard = self.presets.write().unwrap();
            let mut next = reg_guard.clone();
            let active_id = next.active_preset_id;
            let mut changed = false;
            if let Some(active) = next.presets.iter_mut().find(|p| p.id == active_id) {
                if active.group_selections_state
                    != GroupSelectionsState::LegacyMigratedPendingCapture
                {
                    let had_no_prior_pending = active.pending_unverified_groups.is_empty()
                        && active.pending_selection_caller_elevated.is_none();
                    if !active
                        .pending_unverified_groups
                        .iter()
                        .any(|g| g == crate::presets::PENDING_FULL_SELECTOR_RESTORE_MARKER)
                    {
                        active.pending_unverified_groups =
                            vec![crate::presets::PENDING_FULL_SELECTOR_RESTORE_MARKER.to_string()];
                        changed = true;
                    }
                    if kind == StartupJournalRecoveryKind::UncommittedRollback
                        && had_no_prior_pending
                    {
                        active.pending_selection_caller_elevated = Some(true);
                        changed = true;
                    }
                    if changed {
                        active.updated_at_ms = now_unix_ms();
                    }
                }
            }
            if changed {
                if let Err(e) = save_presets_registry(&presets_path(&self.config_path), &next) {
                    recovery_errs.push(format!("保存待恢复选点标记失败: {e}"));
                } else {
                    *reg_guard = next;
                }
            }
        }

        self.state.clear_caches();
        if recovery_errs.is_empty() {
            if let Err(e) = remove_preset_switch_journal(&self.config_path) {
                let msg = format_pending_recovery_required(&format!(
                    "启动恢复预设切换完成，但清理恢复日志失败: {e}"
                ));
                error!("{msg}");
                *self.config_error.write().unwrap() = Some(msg);
            }
        } else {
            let msg = format_pending_recovery_required(&format!(
                "启动恢复预设切换未全部完成（已保留恢复日志）: {}",
                recovery_errs.join("；")
            ));
            error!("{msg}");
            *self.config_error.write().unwrap() = Some(msg);
        }
    }

    pub fn load_automation_config(&self) -> Result<AutomationConfig> {
        Ok(load_automation_config_if_exists(&self.config_path)?.unwrap_or_default())
    }

    pub async fn save_automation_config(
        &self,
        mut config: AutomationConfig,
    ) -> Result<AutomationConfig> {
        self.ensure_config_writable()?;
        self.ensure_no_pending_switch_journal()?;
        let _rule_guard = self.rule_mutation_lock.lock().await;
        self.ensure_mutation_preconditions_locked()?;
        let reg = self.presets.read().unwrap().clone();
        let valid_ids: HashSet<Uuid> = reg.presets.iter().map(|p| p.id).collect();
        let mut seen_ids = HashSet::new();
        for rule in &mut config.wifi_rules {
            if !seen_ids.insert(rule.id) {
                return Err(anyhow!("Wi-Fi 自动化规则存在重复 ID: {}", rule.id));
            }
            if rule.ssid.chars().any(|c| c.is_control()) {
                return Err(anyhow!("Wi-Fi 自动化规则 SSID 包含非法控制字符"));
            }
            rule.ssid = rule.ssid.trim().to_string();
            if rule.ssid.is_empty() {
                return Err(anyhow!("Wi-Fi 自动化规则 SSID 不能为空"));
            }
            if !valid_ids.contains(&rule.target_preset_id) {
                return Err(anyhow!(
                    "Wi-Fi 自动化规则「{}」引用了不存在的预设 ({})",
                    rule.ssid,
                    rule.target_preset_id
                ));
            }
        }
        save_automation_config_file(&self.config_path, &config)?;
        {
            let mut summary = self.automation_summary.write().unwrap();
            summary.enabled = config.enabled;
        }
        Ok(config)
    }

    pub fn update_automation_runtime_summary(&self, summary: AutomationRuntimeSummary) {
        *self.automation_summary.write().unwrap() = summary;
    }

    pub fn get_automation_runtime_summary(&self) -> AutomationRuntimeSummary {
        self.automation_summary.read().unwrap().clone()
    }

    pub async fn export_backup(
        &self,
        encrypted: bool,
        passphrase: Option<String>,
        ui_prefs: Option<BackupUiPrefs>,
        caller_elevated: bool,
    ) -> Result<String> {
        ensure_backup_export_authorized(encrypted, caller_elevated)?;
        let (app_config, presets_snapshot, automation_snapshot, mihomo_cfg, profiles_snapshot, templates_snapshot) = {
            let _rule_guard = self.rule_mutation_lock.lock().await;
            let mihomo_life = self.mihomo.lock_lifecycle().await;
            if let Some(config_err) = self.config_error.read().unwrap().as_ref() {
                return Err(anyhow!(
                    "当前配置处于异常或恢复回退状态，为避免导出缺失规则的备份已中止导出：{config_err}"
                ));
            }
            let switch_journal_path = pending_preset_switch_journal_path(&self.config_path);
            if switch_journal_path.exists() {
                return Err(anyhow!(
                    "检测到未完成方案切换恢复日志 ({})，为避免导出不一致配置已中止导出；请先解决恢复状态或重新导入有效备份",
                    switch_journal_path.display()
                ));
            }
            let app_config = self.state.config.read().unwrap().clone();
            let presets_snapshot = self.presets.read().unwrap().clone();
            let automation_snapshot = match load_automation_config_if_exists(&self.config_path) {
                Ok(cfg) => cfg,
                Err(e) if encrypted => {
                    return Err(anyhow!(
                        "无法读取或解析 Wi-Fi 自动化配置 (automation.json)，已中止完整备份导出以防数据丢失: {e}"
                    ));
                }
                Err(e) => {
                    warn!("Failed reading automation config during sanitized backup export: {}", e);
                    None
                }
            };
            let (mihomo_cfg, profiles_snapshot, templates_snapshot) = self
                .mihomo
                .export_backup_snapshot_locked(&mihomo_life, encrypted)?;
            (
                app_config,
                presets_snapshot,
                automation_snapshot,
                mihomo_cfg,
                profiles_snapshot,
                templates_snapshot,
            )
        };
        tokio::task::spawn_blocking(move || {
            crate::backup::build_backup_json_v3(
                &app_config,
                &mihomo_cfg,
                profiles_snapshot,
                templates_snapshot,
                Some(&presets_snapshot),
                automation_snapshot.as_ref(),
                ui_prefs,
                encrypted,
                passphrase.as_deref(),
            )
        })
        .await
        .map_err(|e| anyhow!("备份导出任务异常中止: {e}"))?
    }

    pub fn inspect_backup(&self, json_content: &str) -> Result<BackupEnvelopeInfo> {
        crate::backup::inspect_backup_json(json_content)
    }

    pub async fn preview_backup(
        &self,
        json_content: String,
        passphrase: Option<String>,
    ) -> Result<BackupPreview> {
        let relay_port = self
            .interceptor
            .lock()
            .await
            .as_ref()
            .map(|i| i.relay_port())
            .unwrap_or(DEFAULT_RELAY_PORT);
        let blocked_ports = self.mihomo.blocked_internal_loopback_ports();
        let active_mihomo_exe = self.mihomo.active_binary_path();
        tokio::task::spawn_blocking(move || {
            let prepared = crate::backup::prepare_backup_import(
                &json_content,
                passphrase.as_deref(),
                relay_port,
                &blocked_ports,
                active_mihomo_exe.as_deref(),
            )?;
            Ok(prepared.preview)
        })
        .await
        .map_err(|e| anyhow!("备份预览任务异常中止: {e}"))?
    }

    pub async fn import_backup(
        &self,
        json_content: String,
        passphrase: Option<String>,
    ) -> Result<BackupImportResult> {
        self.import_backup_with_automation(json_content, passphrase)
            .await
            .map(|(res, _)| res)
    }

    pub async fn import_backup_with_automation(
        &self,
        json_content: String,
        passphrase: Option<String>,
    ) -> Result<(BackupImportResult, AutomationConfig)> {
        // Deliberately do NOT call ensure_config_writable(): importing a valid backup recovers from corrupted config.json.
        let initial_relay_port = self
            .interceptor
            .lock()
            .await
            .as_ref()
            .map(|i| i.relay_port())
            .unwrap_or(DEFAULT_RELAY_PORT);
        let initial_blocked_ports = self.mihomo.blocked_internal_loopback_ports();
        let active_mihomo_exe = self.mihomo.active_binary_path();

        let mut prepared = tokio::task::spawn_blocking(move || {
            crate::backup::prepare_backup_import(
                &json_content,
                passphrase.as_deref(),
                initial_relay_port,
                &initial_blocked_ports,
                active_mihomo_exe.as_deref(),
            )
        })
        .await
        .map_err(|e| anyhow!("备份校验任务异常中止: {e}"))??;

        let _rule_guard = self.rule_mutation_lock.lock().await;
        // Hold Mihomo's lifecycle_lock across pre-import snapshot capture, journal staging, and
        // Mihomo restore so concurrent subscription refreshes cannot split profiles.json / YAML.
        let mihomo_life_guard = self.mihomo.lock_lifecycle().await;

        if prepared.profiles.is_none() || prepared.routing_templates.is_none() {
            let (mut local_profiles, mut local_templates) = self.mihomo.snapshot_local_registries();
            local_profiles
                .profiles
                .retain(|p| self.mihomo.profile_exists_and_non_empty(p.id).is_ok());
            let valid_local_profile_ids: HashSet<Uuid> =
                local_profiles.profiles.iter().map(|p| p.id).collect();
            local_profiles.active_profile_id = local_profiles
                .active_profile_id
                .filter(|id| valid_local_profile_ids.contains(id));

            local_templates
                .templates
                .retain(|t| self.mihomo.template_exists(t.id).is_ok());
            let valid_local_template_ids: HashSet<Uuid> =
                local_templates.templates.iter().map(|t| t.id).collect();
            local_templates.active_template_id = local_templates.active_template_id.filter(|id| {
                crate::mihomo_templates::is_builtin_template_id(*id)
                    || valid_local_template_ids.contains(id)
            });

            let reconcile_profiles = match prepared.profiles.as_ref() {
                Some(p) => crate::mihomo_profiles::MihomoProfileRegistry {
                    active_profile_id: p.active_profile_id,
                    profiles: p.items.clone(),
                },
                None => local_profiles,
            };
            let reconcile_templates = match prepared.routing_templates.as_ref() {
                Some(t) => crate::mihomo_templates::RoutingTemplateRegistry {
                    active_template_id: t.active_template_id,
                    templates: t.items.clone(),
                },
                None => local_templates,
            };

            crate::backup::reconcile_imported_presets_with_local_registries(
                &mut prepared.presets,
                &reconcile_profiles,
                &reconcile_templates,
                &mut prepared.preview.warnings,
            );
            if let Some(active_preset) = prepared
                .presets
                .presets
                .iter()
                .find(|p| p.id == prepared.presets.active_preset_id)
            {
                materialize_app_config_from_preset(&mut prepared.app_config, active_preset);
                let prof_name = active_preset.active_profile_id.and_then(|pid| {
                    prepared
                        .profiles
                        .as_ref()
                        .and_then(|p| p.items.iter().find(|item| item.id == pid))
                        .map(|item| item.name.clone())
                        .or_else(|| self.mihomo.profile_name_by_id(pid))
                });
                let tpl_name = active_preset.active_routing_template_id.and_then(|tid| {
                    prepared
                        .routing_templates
                        .as_ref()
                        .and_then(|t| t.items.iter().find(|item| item.id == tid))
                        .map(|item| item.name.clone())
                        .or_else(|| self.mihomo.template_name_by_id(tid))
                });
                materialize_mihomo_config_from_preset(
                    &mut prepared.mihomo_config,
                    active_preset,
                    prof_name,
                    tpl_name,
                );
            }
        }
        strip_pending_selection_auth_in_registry(&mut prepared.presets);

        let current_relay_port = self
            .interceptor
            .lock()
            .await
            .as_ref()
            .map(|i| i.relay_port())
            .unwrap_or(DEFAULT_RELAY_PORT);
        let current_blocked_ports = self.mihomo.blocked_internal_loopback_ports();
        if prepared.mihomo_config.mixed_port_enabled
            && (prepared.mihomo_config.mixed_port == current_relay_port
                || (prepared.mihomo_config.enabled
                    && current_blocked_ports.contains(&prepared.mihomo_config.mixed_port)))
        {
            return Err(anyhow!(
                "Mixed 端口（{}）与 Antlane 或内置内核内部监听端口冲突",
                prepared.mihomo_config.mixed_port
            ));
        }
        for proxy in &prepared.app_config.proxies {
            if is_loopback_host_str(&proxy.host)
                && (proxy.port == current_relay_port
                    || (prepared.mihomo_config.enabled
                        && current_blocked_ports.contains(&proxy.port))
                    || (prepared.mihomo_config.enabled
                        && prepared.mihomo_config.mixed_port_enabled
                        && proxy.port == prepared.mihomo_config.mixed_port))
            {
                return Err(anyhow!(
                    "独立代理「{}」的监听端口（{}）与 Antlane 或内置内核监听端口冲突",
                    proxy.name,
                    proxy.port
                ));
            }
        }

        let prev_app_config = self.state.config.read().unwrap().clone();
        let prev_mihomo_cfg = self.mihomo.config();
        let had_config_error = self.config_error.read().unwrap().is_some();
        let journal_path = pending_backup_import_journal_path(&self.config_path);
        let mihomo_snapshot_path = pending_backup_import_mihomo_snapshot_path(&self.config_path);
        let prev_active_profile_id = self.mihomo.list_profiles().1;
        let needs_profiles_snapshot = prepared.profiles.is_some()
            || prev_active_profile_id != prepared.mihomo_config.active_profile_id;
        let (baseline_raw, mut active_journal, created_new_journal, prefer_raw_from_prior_journal) =
            match prepare_backup_import_journal_and_snapshot(
                &self.config_path,
                &journal_path,
                &mihomo_snapshot_path,
                needs_profiles_snapshot,
                prepared.routing_templates.is_some(),
            ) {
                Ok(prepared_journal) => prepared_journal,
                Err(prep_err) => {
                    let detail = prep_err.to_string();
                    error!("{}", detail);
                    *self.config_error.write().unwrap() = Some(detail);
                    return Err(prep_err);
                }
            };

        let (prev_presets_raw, prev_automation_raw) = if active_journal.has_v3_preset_baseline {
            (
                decode_journal_prev_presets_raw(&active_journal, &journal_path)?,
                decode_journal_prev_automation_raw(&active_journal, &journal_path)?,
            )
        } else {
            (
                read_pre_import_config_bytes(&presets_path(&self.config_path))?,
                read_pre_import_config_bytes(&automation_config_path(&self.config_path))?,
            )
        };
        let prev_presets_snapshot = self.presets.read().unwrap().clone();
        let disk_prev_revision = prev_presets_raw
            .as_deref()
            .and_then(|bytes| serde_json::from_slice::<PresetRegistry>(bytes).ok())
            .map(|r| r.revision)
            .unwrap_or(0);
        prepared.presets.revision = prev_presets_snapshot
            .revision
            .max(disk_prev_revision)
            .saturating_add(1)
            .max(1);
        let prev_auto_snapshot = load_automation_config_if_exists(&self.config_path)
            .ok()
            .flatten();

        let rollback_backup_path = if had_config_error {
            None
        } else {
            match crate::backup::write_pre_import_rollback_snapshot_v3(
                &self.config_path,
                &prev_app_config,
                &prev_mihomo_cfg,
                Some(&prev_presets_snapshot),
                prev_auto_snapshot.as_ref(),
            ) {
                Ok(p) => Some(p.to_string_lossy().into_owned()),
                Err(e) => {
                    warn!("Failed writing pre-import rollback snapshot: {}", e);
                    None
                }
            }
        };

        let disabling_engine = prev_app_config.engine_enabled && !prepared.app_config.engine_enabled;
        let mut staged_app_config = prepared.app_config.clone();
        if disabling_engine {
            staged_app_config.engine_enabled = true;
        }
        if let Err(save_err) = save_config(&self.config_path, &staged_app_config) {
            if created_new_journal && std::fs::read(&self.config_path).ok() == baseline_raw {
                if remove_pending_backup_import_journal(&journal_path).is_ok() {
                    let _ = remove_pending_mihomo_snapshot(&mihomo_snapshot_path);
                }
            }
            return Err(save_err);
        }

        // Transition journal to MutatingMihomo BEFORE touching any Mihomo files so an abrupt
        // crash or kill mid-restore always knows both config.json and Mihomo require recovery.
        active_journal.stage = BackupImportJournalStage::MutatingMihomo;
        if let Err(stage_err) = write_pending_backup_import_journal(&journal_path, &active_journal) {
            let prefer_raw_restore = had_config_error
                || !created_new_journal
                || prefer_raw_from_prior_journal
                || baseline_raw.is_none();
            let (mut rollback_err, main_rollback_ok) =
                rollback_main_config_after_backup_failure_with_status(
                    &self.config_error,
                    had_config_error,
                    prefer_raw_restore,
                    &prev_app_config,
                    baseline_raw.as_deref(),
                    anyhow!(
                        "进入 Mihomo 还原阶段前更新恢复日志 ({}) 失败，已中止并回滚主配置: {stage_err}",
                        journal_path.display()
                    ),
                    |cfg| save_config(&self.config_path, cfg),
                    |raw| restore_raw_config_file_atomic(&self.config_path, raw),
                );
            if main_rollback_ok && !active_journal.mihomo_rollback_incomplete {
                if let Err(rm_err) = remove_pending_backup_import_journal(&journal_path) {
                    let rm_msg = format!(
                        "主配置已回滚，但清理恢复日志 ({}) 失败；已暂停后续写入以防重启误触发恢复: {rm_err}",
                        journal_path.display()
                    );
                    error!("{}", rm_msg);
                    *self.config_error.write().unwrap() = Some(rm_msg.clone());
                    rollback_err = anyhow!("{rollback_err}；{rm_msg}");
                } else {
                    let _ = remove_pending_mihomo_snapshot(&mihomo_snapshot_path);
                }
            }
            return Err(rollback_err);
        }

        let effective_rules = self.effective_mihomo_rules(&prepared.app_config.rules);
        let new_bindings = extract_mihomo_rule_bindings_with_default(
            &effective_rules,
            &prepared.app_config.default_app_policy,
        );
        let new_ks_rules = extract_mihomo_kill_switch_rules(&effective_rules);
        let new_non_ks_allow_quic_auto = has_non_ks_allow_quic_auto_with_default(
            &effective_rules,
            &prepared.app_config.default_app_policy,
        );
        let profiles_preserved_existing = prepared.profiles.is_none();
        let profiles_imported = prepared
            .profiles
            .as_ref()
            .map(|p| p.items.len())
            .unwrap_or(0);
        let profiles_arg = prepared
            .profiles
            .map(crate::backup::into_registry_and_yamls);
        let templates_arg = prepared
            .routing_templates
            .map(crate::backup::into_template_registry_and_yamls);

        let mihomo_restore_warnings = match self
            .mihomo
            .restore_from_backup_with_quic_locked(
                &mihomo_life_guard,
                prepared.mihomo_config,
                profiles_arg,
                templates_arg,
                prepared.app_config.proxies.clone(),
                new_bindings,
                new_ks_rules,
                new_non_ks_allow_quic_auto,
                prepared.app_config.system_updater.clone(),
                prepared.app_config.default_proxy_id,
                prepared.app_config.wsl_proxy.clone(),
                prepared.app_config.block_ipv6_on_proxy,
                prev_app_config.block_ipv6_on_proxy,
            )
            .await
        {
            Ok(w) => {
                self.clear_mihomo_policy_resync_pending();
                w
            }
            Err(e) => {
                self.sync_mihomo_runtime_to_state().await;
                let mihomo_rollback_incomplete = active_journal.mihomo_rollback_incomplete
                    || e.downcast_ref::<MihomoBackupRestoreError>()
                        .is_some_and(|m| m.rollback_incomplete);
                let prefer_raw_restore = had_config_error
                    || !created_new_journal
                    || prefer_raw_from_prior_journal
                    || baseline_raw.is_none();
                let (mut rollback_err, main_rollback_ok) =
                    rollback_main_config_after_backup_failure_with_status(
                        &self.config_error,
                        had_config_error,
                        prefer_raw_restore,
                        &prev_app_config,
                        baseline_raw.as_deref(),
                        e,
                        |cfg| save_config(&self.config_path, cfg),
                        |raw| restore_raw_config_file_atomic(&self.config_path, raw),
                    );
                if main_rollback_ok && !mihomo_rollback_incomplete {
                    if let Err(rm_err) = remove_pending_backup_import_journal(&journal_path) {
                        let rm_msg = format!(
                            "还原备份失败且主配置已回滚，但清理恢复日志 ({}) 失败；已暂停后续写入以防下次启动误触发旧基线恢复，请检查文件锁定/权限: {rm_err}",
                            journal_path.display()
                        );
                        error!("{}", rm_msg);
                        *self.config_error.write().unwrap() = Some(rm_msg.clone());
                        rollback_err = anyhow!("{rollback_err}；{rm_msg}");
                    } else {
                        let _ = remove_pending_mihomo_snapshot(&mihomo_snapshot_path);
                    }
                } else {
                    active_journal.mihomo_rollback_incomplete = mihomo_rollback_incomplete;
                    active_journal.detail = Some(rollback_err.to_string());
                    if mihomo_rollback_incomplete && self.config_error.read().unwrap().is_none() {
                        *self.config_error.write().unwrap() = Some(format!(
                            "备份导入失败且内置 Mihomo 回滚未完成，磁盘与内存规则可能不一致（已保留恢复日志并暂停后续配置写入，请检查文件锁定/权限后重新导入有效备份）: {rollback_err}"
                        ));
                    }
                    if let Err(j_err) =
                        write_pending_backup_import_journal(&journal_path, &active_journal)
                    {
                        let j_msg = format!(
                            "更新恢复日志 ({}) 状态失败（原导入前基线仍保留）: {j_err}",
                            journal_path.display()
                        );
                        error!("{}", j_msg);
                        rollback_err = anyhow!("{rollback_err}；{j_msg}");
                    }
                }
                return Err(rollback_err);
            }
        };

        let final_mihomo_cfg = self.mihomo.config();
        if let Some(active_preset) = prepared
            .presets
            .presets
            .iter_mut()
            .find(|p| p.id == prepared.presets.active_preset_id)
        {
            if active_preset.active_profile_id != final_mihomo_cfg.active_profile_id
                || active_preset.active_routing_template_id
                    != final_mihomo_cfg.active_routing_template_id
            {
                active_preset.active_profile_id = final_mihomo_cfg.active_profile_id;
                active_preset.active_routing_template_id =
                    final_mihomo_cfg.active_routing_template_id;
                active_preset.group_selections.clear();
                active_preset.group_selections_state = GroupSelectionsState::FreshBlank;
                active_preset.pending_unverified_groups.clear();
                active_preset.pending_selection_caller_elevated = None;
            } else if active_preset.group_selections_state
                != GroupSelectionsState::LegacyMigratedPendingCapture
            {
                active_preset.pending_unverified_groups =
                    vec![crate::presets::PENDING_FULL_SELECTOR_RESTORE_MARKER.to_string()];
                active_preset.pending_selection_caller_elevated = Some(true);
            }
        }

        let post_mihomo_err = if let Err(preset_save_err) =
            save_presets_registry(&presets_path(&self.config_path), &prepared.presets)
        {
            Some(anyhow!(
                "写入导入预设配置 (presets.json) 失败: {preset_save_err}"
            ))
        } else if let Err(auto_save_err) =
            save_automation_config_file(&self.config_path, &prepared.automation)
        {
            Some(anyhow!(
                "写入导入 Wi-Fi 自动化配置 (automation.json) 失败: {auto_save_err}"
            ))
        } else {
            None
        };
        if let Some(post_err) = post_mihomo_err {
            let presets_restore_res = restore_raw_config_file_atomic(
                &presets_path(&self.config_path),
                prev_presets_raw.as_deref(),
            );
            let auto_restore_res = restore_raw_config_file_atomic(
                &automation_config_path(&self.config_path),
                prev_automation_raw.as_deref(),
            );
            let prev_effective_rules = self.effective_mihomo_rules(&prev_app_config.rules);
            let prev_bindings = extract_mihomo_rule_bindings_with_default(
                &prev_effective_rules,
                &prev_app_config.default_app_policy,
            );
            let prev_ks_rules = extract_mihomo_kill_switch_rules(&prev_effective_rules);
            let prev_non_ks_allow_quic_auto = has_non_ks_allow_quic_auto_with_default(
                &prev_effective_rules,
                &prev_app_config.default_app_policy,
            );
            let mihomo_rollback_res = match active_journal.mihomo_snapshot_sha256.as_deref() {
                Some(expected_sha) => {
                    match read_and_verify_pending_mihomo_snapshot(
                        &mihomo_snapshot_path,
                        expected_sha,
                    ) {
                        Ok(snap) => {
                            self.mihomo
                                .rollback_from_pre_import_snapshot_locked(
                                    &mihomo_life_guard,
                                    &self.config_path,
                                    &snap,
                                    prev_app_config.proxies.clone(),
                                    prev_bindings,
                                    prev_ks_rules,
                                    prev_non_ks_allow_quic_auto,
                                    prev_app_config.system_updater.clone(),
                                    prev_app_config.default_proxy_id,
                                    prev_app_config.wsl_proxy.clone(),
                                    prev_app_config.block_ipv6_on_proxy,
                                )
                                .await
                        }
                        Err(e) => Err(e),
                    }
                }
                None => Err(anyhow!("恢复日志缺少导入前 Mihomo 磁盘快照，无法自动回滚")),
            };
            self.sync_mihomo_runtime_to_state().await;

            let mihomo_rollback_incomplete =
                active_journal.mihomo_rollback_incomplete || mihomo_rollback_res.is_err();
            let mut combined_err = post_err;
            if let Err(ref m_err) = mihomo_rollback_res {
                combined_err = anyhow!("{combined_err}；回滚内置 Mihomo 失败: {m_err}");
            }
            if let Err(ref p_err) = presets_restore_res {
                combined_err = anyhow!("{combined_err}；恢复 presets.json 失败: {p_err}");
            }
            if let Err(ref a_err) = auto_restore_res {
                combined_err = anyhow!("{combined_err}；恢复 automation.json 失败: {a_err}");
            }

            let prefer_raw_restore = had_config_error
                || !created_new_journal
                || prefer_raw_from_prior_journal
                || baseline_raw.is_none();
            let (mut rollback_err, main_rollback_ok) =
                rollback_main_config_after_backup_failure_with_status(
                    &self.config_error,
                    had_config_error,
                    prefer_raw_restore,
                    &prev_app_config,
                    baseline_raw.as_deref(),
                    combined_err,
                    |cfg| save_config(&self.config_path, cfg),
                    |raw| restore_raw_config_file_atomic(&self.config_path, raw),
                );
            if main_rollback_ok
                && !mihomo_rollback_incomplete
                && presets_restore_res.is_ok()
                && auto_restore_res.is_ok()
            {
                if let Err(rm_err) = remove_pending_backup_import_journal(&journal_path) {
                    let rm_msg = format!(
                        "写入预设/自动化配置失败且已全部回滚，但清理恢复日志 ({}) 失败；已暂停后续写入以防下次启动误触发旧基线恢复，请检查文件锁定/权限: {rm_err}",
                        journal_path.display()
                    );
                    error!("{}", rm_msg);
                    *self.config_error.write().unwrap() = Some(rm_msg.clone());
                    rollback_err = anyhow!("{rollback_err}；{rm_msg}");
                } else {
                    let _ = remove_pending_mihomo_snapshot(&mihomo_snapshot_path);
                }
            } else {
                active_journal.mihomo_rollback_incomplete = mihomo_rollback_incomplete;
                active_journal.detail = Some(rollback_err.to_string());
                if (mihomo_rollback_incomplete
                    || presets_restore_res.is_err()
                    || auto_restore_res.is_err())
                    && self.config_error.read().unwrap().is_none()
                {
                    *self.config_error.write().unwrap() = Some(format!(
                        "备份导入写入预设或自动化配置失败且回滚未完成，磁盘与内存状态可能不一致（已保留恢复日志并暂停后续配置写入，请检查文件锁定/权限后重新导入有效备份）: {rollback_err}"
                    ));
                }
                if let Err(j_err) =
                    write_pending_backup_import_journal(&journal_path, &active_journal)
                {
                    let j_msg = format!(
                        "更新恢复日志 ({}) 状态失败（原导入前基线仍保留）: {j_err}",
                        journal_path.display()
                    );
                    error!("{}", j_msg);
                    rollback_err = anyhow!("{rollback_err}；{j_msg}");
                }
            }
            return Err(rollback_err);
        }
        let pending_presets = Mutex::new(Some(prepared.presets));
        {
            let mut summary = self.automation_summary.write().unwrap();
            summary.enabled = prepared.automation.enabled;
        }
        let _ = remove_preset_switch_journal(&self.config_path);
        self.mihomo.clear_pending_deferred_post_apply();

        // Publish restored mihomo runtime snapshot (including strict direct-block status) BEFORE WFP sync
        apply_mihomo_runtime_snapshot_to_state(
            &self.state,
            self.mihomo.runtime_proxy(),
            self.mihomo.runtime_target_ports(),
            self.mihomo.runtime_quic_rules_port(),
            self.mihomo.runtime_ks_rules_port(),
            self.mihomo.runtime_ks_quic_rules_port(),
            self.mihomo.runtime_ks_target_ports(),
            self.mihomo.runtime_direct_blocked_rules(),
            self.mihomo.runtime_ks_strict_epoch(),
            self.mihomo.runtime_system_updater_port(),
            self.mihomo.runtime_system_updater_route(),
            self.mihomo.runtime_wsl_port(),
            self.mihomo.runtime_wsl_route(),
        );

        let rules_imported = prepared.app_config.rules.len();
        let custom_proxies_imported = prepared.app_config.proxies.len();
        let custom_rules_imported = prepared.preview.custom_rules_count;
        let mut warnings = prepared.preview.warnings;
        warnings.extend(mihomo_restore_warnings);

        let wfp_warnings = apply_backup_app_config_in_wfp_critical_section_with_presets(
            &self.wfp,
            &self.state,
            &self.config_error,
            Some((&self.presets, &pending_presets)),
            prepared.app_config,
            staged_app_config,
            disabling_engine,
            |wfp_guard| {
                if let Some(wfp) = wfp_guard.as_mut() {
                    wfp.revoke_dynamic_permits()?;
                }
                Ok(())
            },
            |cfg| save_config(&self.config_path, cfg),
            |wfp_guard| self.sync_wfp_state_locked(wfp_guard, current_relay_port),
            |e| {
                *self.wfp_error.write().unwrap() = Some(e.to_string());
            },
            terminate_strict_sessions_before_engine_disable,
        )
        .await;
        warnings.extend(wfp_warnings);

        self.github_bridges.lock().await.clear();

        drop(mihomo_life_guard);
        self.sync_mihomo_runtime_to_state().await;
        let _ = self.refresh_wsl_status().await;
        let _ = self.flush_dns_cache();

        if let Err(rm_err) = remove_pending_backup_import_journal(&journal_path) {
            // Both config.json and Mihomo are already committed; mark journal CommittedPendingCleanup
            // so a restart will clean it up instead of rolling back only config.json.
            let committed_marker = PendingBackupImportJournal {
                schema_version: 1,
                created_at_ms: now_unix_ms(),
                stage: BackupImportJournalStage::CommittedPendingCleanup,
                prev_config_present: false,
                prev_config_raw_b64: None,
                mihomo_snapshot_sha256: None,
                mihomo_rollback_incomplete: false,
                has_v3_preset_baseline: false,
                prev_presets_present: false,
                prev_presets_raw_b64: None,
                prev_automation_present: false,
                prev_automation_raw_b64: None,
                detail: Some(format!("清理恢复日志失败: {rm_err}")),
            };
            if write_pending_backup_import_journal(&journal_path, &committed_marker).is_ok() {
                let _ = remove_pending_mihomo_snapshot(&mihomo_snapshot_path);
            }
            let msg = format!(
                "配置已导入并应用，但清理备份导入恢复日志 ({}) 失败；已暂停后续配置写入，请检查文件锁定/权限后重新导入或确认处理恢复日志再继续: {rm_err}",
                journal_path.display()
            );
            error!("{}", msg);
            *self.config_error.write().unwrap() = Some(msg.clone());
            warnings.push(BackupWarning {
                code: "recovery_journal_cleanup_failed".to_string(),
                message: msg,
            });
        } else {
            let _ = remove_pending_mihomo_snapshot(&mihomo_snapshot_path);
        }

        drop(_rule_guard);
        let _ = self.reconcile_pending_preset_selections_if_needed().await;

        info!(
            "Configuration backup restored: rules={}, custom_proxies={}, custom_rules={}, profiles_imported={}, preserved_existing={}",
            rules_imported,
            custom_proxies_imported,
            custom_rules_imported,
            profiles_imported,
            profiles_preserved_existing
        );

        Ok((
            BackupImportResult {
                rules_imported,
                custom_proxies_imported,
                custom_rules_imported,
                profiles_imported,
                profiles_preserved_existing,
                ui_prefs: prepared.ui_prefs,
                rollback_backup_path,
                warnings,
            },
            prepared.automation,
        ))
    }

    fn collect_effective_privileged_proxy_ids(&self, cfg: &AppConfig) -> HashSet<Uuid> {
        let mut ids = collect_privileged_proxy_ids(cfg);
        let presets_reg = self.presets.read().unwrap();
        let mihomo_cfg = self.mihomo.config();
        let refs = collect_custom_proxy_references(&cfg, &mihomo_cfg, Some(&presets_reg));
        ids.extend(refs.all_ids);
        let (all_updater_custom_protected, updater_reachable_ids) = self
            .mihomo
            .collect_system_updater_reachable_custom_proxy_ids(&cfg.system_updater);
        let (all_wsl_custom_protected, wsl_reachable_ids) =
            self.mihomo.collect_wsl_reachable_custom_proxy_ids(&cfg.wsl_proxy);
        if all_updater_custom_protected {
            ids.extend(cfg.proxies.iter().map(|p| p.id));
        } else {
            ids.extend(updater_reachable_ids);
        }
        if all_wsl_custom_protected {
            ids.extend(cfg.proxies.iter().map(|p| p.id));
        } else {
            ids.extend(wsl_reachable_ids);
        }
        let wsl_target = cfg
            .wsl_proxy
            .target_override
            .as_deref()
            .and_then(parse_custom_proxy_mihomo_name);
        if let Some(id) = wsl_target {
            ids.insert(id);
        }
        if let Some(fb) = cfg.wsl_proxy.fallback_proxy_id {
            ids.insert(fb);
        }
        ids
    }

    pub async fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        for task in self.bg_tasks.lock().unwrap().drain(..) {
            task.abort();
        }
        let _rule_guard = self.rule_mutation_lock.lock().await;
        let strict_report = self.state.process_tree.terminate_strict_run_sessions();
        if strict_report.terminated_count > 0 {
            info!(
                "Terminated {} active strict CLI run session(s) before service shutdown",
                strict_report.terminated_count
            );
        }
        let had_active_dns = self.state.dns_state.read().unwrap().scope != DnsProxyScope::Off;
        *self.state.dns_state.write().unwrap() = RuntimeDnsState::default();
        self.mihomo.stop().await;
        self.state.mihomo_pid.store(0, Ordering::SeqCst);
        *self.state.mihomo_proxy.write().unwrap() = None;
        *self.state.mihomo_quic_rules_port.write().unwrap() = None;
        *self.state.mihomo_ks_quic_rules_port.write().unwrap() = None;
        if !strict_report.all_terminated() {
            warn!(
                "Retrying strict CLI run session termination before stopping interceptor (remaining={})",
                strict_report.failed_session_ids.len()
            );
            let retry_report = self
                .state
                .process_tree
                .terminate_strict_run_sessions_with_timeout(Duration::from_millis(1000));
            if !retry_report.all_terminated() {
                warn!(
                    "Force-dropping {} remaining strict CLI guard job handle(s) for shutdown",
                    retry_report.failed_session_ids.len()
                );
                let surviving = self
                    .state
                    .process_tree
                    .force_drop_strict_guard_jobs_for_shutdown();
                if !surviving.is_empty() {
                    error!(
                        "Stopping interceptor during service shutdown with {} strict CLI session(s) still unconfirmed after KILL_ON_JOB_CLOSE wait: {:?}",
                        surviving.len(),
                        surviving
                    );
                }
            }
        }
        if let Some(mut interceptor) = self.interceptor.lock().await.take() {
            interceptor.stop();
        }
        self.windivert_loaded.store(false, Ordering::Release);
        let _ = tokio::task::spawn_blocking(crate::firewall::remove_wsl_mixed_inbound_rules).await;
        *self.state.wsl.firewall_signature.write().unwrap() = None;
        if let Err(e) = self.traffic_stats.flush_now() {
            warn!("Traffic stats flush on shutdown failed: {}", e);
        }
        if had_active_dns {
            if let Err(e) = flush_windows_dns_cache() {
                warn!("DNS cache flush on shutdown failed: {}", e);
            }
        }
        // Dropping `wfp` closes the DYNAMIC session (releasing runtime permits) while preserving
        // PERSISTENT Kill Switch blocks!
        let _ = self.wfp.lock().await.take();
    }
}

/// Invokes `dnsapi.dll!DnsFlushResolverCache` to clear stale Windows DNS Client cache entries
/// (including leftover `198.18.x.x` Fake-IP entries after switching modes or shutting down).
pub fn flush_windows_dns_cache() -> Result<()> {
    let dll_name: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
    unsafe {
        let module = LoadLibraryW(dll_name.as_ptr());
        if module.is_null() {
            return Err(anyhow!(
                "加载 dnsapi.dll 失败 (error={})",
                GetLastError()
            ));
        }
        let proc_opt = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast());
        let res = if let Some(proc_fn) = proc_opt {
            let flush_fn: extern "system" fn() -> i32 = std::mem::transmute(proc_fn);
            if flush_fn() != 0 {
                Ok(())
            } else {
                Err(anyhow!(
                    "DnsFlushResolverCache 返回失败 (error={})",
                    GetLastError()
                ))
            }
        } else {
            Err(anyhow!("未能在 dnsapi.dll 中找到 DnsFlushResolverCache"))
        };
        FreeLibrary(module);
        res
    }
}

async fn run_engine_toggle_in_wfp_critical_section<W, FPre, FCommit, FRollback, FSync>(
    wfp_lock: &AsyncMutex<W>,
    pre_commit: FPre,
    commit_state: FCommit,
    rollback_on_commit_err: FRollback,
    sync_after_commit: FSync,
) -> Result<()>
where
    FPre: FnOnce(&mut W) -> Result<()>,
    FCommit: FnOnce() -> Result<()>,
    FRollback: FnOnce(&mut W) -> Result<()>,
    FSync: FnOnce(&mut W) -> Result<()>,
{
    let mut guard = wfp_lock.lock().await;
    pre_commit(&mut guard)?;
    if let Err(commit_err) = commit_state() {
        if let Err(rb_err) = rollback_on_commit_err(&mut guard) {
            return Err(anyhow!(
                "{commit_err}；且恢复原有 WFP 放行规则失败: {rb_err}"
            ));
        }
        return Err(commit_err);
    }
    sync_after_commit(&mut guard)
}

pub(crate) fn collect_privileged_proxy_ids(cfg: &AppConfig) -> HashSet<Uuid> {
    let mut ids = HashSet::new();
    for r in &cfg.rules {
        if let Some(id) = r
            .mihomo_target
            .as_deref()
            .and_then(parse_custom_proxy_mihomo_name)
        {
            ids.insert(id);
        }
        if let RuleAction::Proxy { proxy_id } = r.action {
            if proxy_id != BUILTIN_MIHOMO_PROXY_ID {
                ids.insert(proxy_id);
            }
        }
    }
    if let Some(id) = cfg
        .system_updater
        .target_override
        .as_deref()
        .and_then(parse_custom_proxy_mihomo_name)
    {
        ids.insert(id);
    }
    if let Some(fb_id) = cfg.system_updater.fallback_proxy_id {
        ids.insert(fb_id);
    }
    if cfg.system_updater.enabled {
        if let Some(def_id) = cfg.default_proxy_id {
            if cfg.proxies.iter().any(|p| p.id == def_id) {
                ids.insert(def_id);
            }
        }
        let has_override = cfg
            .system_updater
            .target_override
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !has_override {
            if let Some(active_fallback_id) = resolve_system_updater_fallback_proxy_id(
                &cfg.system_updater,
                cfg.default_proxy_id,
                &cfg.proxies,
            ) {
                ids.insert(active_fallback_id);
            }
        }
    }
    if let Some(id) = cfg
        .wsl_proxy
        .target_override
        .as_deref()
        .and_then(parse_custom_proxy_mihomo_name)
    {
        ids.insert(id);
    }
    if let Some(fb_id) = cfg.wsl_proxy.fallback_proxy_id {
        ids.insert(fb_id);
    }
    if cfg.wsl_proxy.enabled {
        if let Some(def_id) = cfg.default_proxy_id {
            if cfg.proxies.iter().any(|p| p.id == def_id) {
                ids.insert(def_id);
            }
        }
        let has_wsl_override = cfg
            .wsl_proxy
            .target_override
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !has_wsl_override {
            let wsl_view = SystemUpdaterProxyConfig {
                enabled: cfg.wsl_proxy.enabled,
                target_override: cfg.wsl_proxy.target_override.clone(),
                fallback_proxy_id: cfg.wsl_proxy.fallback_proxy_id,
                bypass_microsoft_update: false,
            };
            if let Some(active_fallback_id) = resolve_system_updater_fallback_proxy_id(
                &wsl_view,
                cfg.default_proxy_id,
                &cfg.proxies,
            ) {
                ids.insert(active_fallback_id);
            }
        }
    }
    ids
}

fn proxy_referenced_by_privileged_policy(
    cfg: &AppConfig,
    proxy_id: Uuid,
    action_verb: &str,
) -> Option<String> {
    let target_name = custom_proxy_mihomo_name(proxy_id);
    if let Some(rule) = cfg.rules.iter().find(|r| {
        r.mihomo_target
            .as_deref()
            .and_then(parse_custom_proxy_mihomo_name)
            == Some(proxy_id)
            || r.mihomo_target
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case(&target_name))
            || matches!(r.action, RuleAction::Proxy { proxy_id: pid } if pid == proxy_id)
    }) {
        warn!(
            "Standard user attempted to {} proxy {} referenced by admin app rule '{}' (rule_id={})",
            action_verb, proxy_id, rule.name, rule.id
        );
        return Some(format!(
            "该独立代理正被管理员应用规则引用，非管理员模式禁止{}，请以管理员身份重启 Antlane 后{}",
            action_verb, action_verb
        ));
    }
    if collect_privileged_proxy_ids(cfg).contains(&proxy_id) {
        return Some(format!(
            "该独立代理正被「系统应用更新通道」或「WSL 代理」引用，或作为其默认/回退代理，非管理员模式禁止{}，请以管理员身份重启 Antlane 后{}",
            action_verb, action_verb
        ));
    }
    None
}

fn ensure_backup_export_authorized(encrypted: bool, caller_elevated: bool) -> Result<()> {
    if encrypted && !caller_elevated {
        return Err(anyhow!(
            "导出包含代理密码与订阅内容的加密完整备份需要管理员权限（UAC 提权确认）"
        ));
    }
    Ok(())
}

fn read_pre_import_config_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!(
            "还原备份前读取现有主配置文件（{}）失败，为避免回滚快照不完整已中止操作: {e}",
            path.display()
        )),
    }
}

fn restore_raw_config_file_atomic(target: &Path, raw: Option<&[u8]>) -> Result<()> {
    match raw {
        Some(bytes) => {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
                harden_program_data_dir(parent);
            }
            let file_name = target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("config.json");
            let tmp = target.with_file_name(format!(
                "{file_name}.rollback.{}.tmp",
                Uuid::new_v4().simple()
            ));
            if let Err(e) = std::fs::write(&tmp, bytes) {
                let _ = std::fs::remove_file(&tmp);
                return Err(e.into());
            }
            if let Err(e) = std::fs::rename(&tmp, target) {
                let _ = std::fs::remove_file(&tmp);
                return Err(e.into());
            }
            harden_program_data_path(target);
            Ok(())
        }
        None => match std::fs::remove_file(target) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        },
    }
}

fn rollback_main_config_after_backup_failure_with_status<FSave, FRestoreRaw>(
    config_error: &RwLock<Option<String>>,
    had_config_error: bool,
    prefer_raw_restore: bool,
    prev_app_config: &AppConfig,
    prev_config_raw: Option<&[u8]>,
    primary_err: anyhow::Error,
    save_prev_cfg: FSave,
    restore_raw_cfg: FRestoreRaw,
) -> (anyhow::Error, bool)
where
    FSave: FnOnce(&AppConfig) -> Result<()>,
    FRestoreRaw: FnOnce(Option<&[u8]>) -> Result<()>,
{
    let rb_res = if had_config_error || prefer_raw_restore {
        restore_raw_cfg(prev_config_raw)
    } else {
        save_prev_cfg(prev_app_config)
    };
    match rb_res {
        Ok(()) => (primary_err, true),
        Err(rb_err) => {
            let full_msg = format!(
                "还原备份失败: {primary_err}；且自动回滚主配置 (config.json) 失败（磁盘与内存规则可能不一致，已保留恢复日志并暂停后续配置写入，请检查文件锁定/权限后重新导入；重启服务将重新尝试恢复旧配置，请在恢复后核实配置状态）: {rb_err}"
            );
            error!("{}", full_msg);
            let prev_err = config_error.read().unwrap().clone();
            let err_state = match prev_err {
                Some(old) if had_config_error => format!(
                    "备份导入失败后主配置回滚写入失败，磁盘与内存状态可能不一致: {rb_err}（原加载错误: {old}）"
                ),
                _ => format!(
                    "备份导入失败后主配置回滚写入失败，磁盘与内存状态可能不一致: {rb_err}"
                ),
            };
            *config_error.write().unwrap() = Some(err_state);
            (anyhow!(full_msg), false)
        }
    }
}

#[cfg(test)]
fn rollback_main_config_after_backup_failure<FSave, FRestoreRaw>(
    config_error: &RwLock<Option<String>>,
    had_config_error: bool,
    prev_app_config: &AppConfig,
    prev_config_raw: Option<&[u8]>,
    primary_err: anyhow::Error,
    save_prev_cfg: FSave,
    restore_raw_cfg: FRestoreRaw,
) -> anyhow::Error
where
    FSave: FnOnce(&AppConfig) -> Result<()>,
    FRestoreRaw: FnOnce(Option<&[u8]>) -> Result<()>,
{
    rollback_main_config_after_backup_failure_with_status(
        config_error,
        had_config_error,
        false,
        prev_app_config,
        prev_config_raw,
        primary_err,
        save_prev_cfg,
        restore_raw_cfg,
    )
    .0
}

fn terminate_strict_sessions_before_engine_disable(
    state: &SharedInterceptorState,
    context: &str,
) -> Result<usize> {
    let report = state.process_tree.terminate_strict_run_sessions();
    state.clear_caches();
    if report.terminated_count > 0 {
        info!(
            "Terminated {} active strict CLI run session(s) before {}",
            report.terminated_count, context
        );
    }
    if !report.all_terminated() {
        return Err(anyhow!(
            "{} 个严格防泄漏 CLI 会话未能确认退出（{}），已保持引擎启用以防直连泄漏",
            report.failed_session_ids.len(),
            context
        ));
    }
    Ok(report.terminated_count)
}

#[cfg(test)]
fn commit_restored_app_state(
    state: &SharedInterceptorState,
    config_error: &RwLock<Option<String>>,
    app_config: AppConfig,
) {
    commit_restored_app_state_with_presets(state, config_error, None, app_config);
}

fn commit_restored_app_state_with_presets(
    state: &SharedInterceptorState,
    config_error: &RwLock<Option<String>>,
    presets_commit: Option<(&RwLock<PresetRegistry>, &Mutex<Option<PresetRegistry>>)>,
    app_config: AppConfig,
) {
    let rules_snapshot = app_config.rules.clone();
    let block_ipv6 = app_config.block_ipv6_on_proxy;
    let compiled_lan_targets =
        compile_valid_lan_targets(&app_config.direct_bypass.lan_targets);
    if let Some((presets_lock, pending_presets)) = presets_commit {
        let next_presets = pending_presets.lock().unwrap().take();
        if let Some(presets_reg) = next_presets {
            let mut presets_guard = presets_lock.write().unwrap();
            let mut cfg_guard = state.config.write().unwrap();
            *presets_guard = presets_reg;
            *cfg_guard = app_config;
        } else {
            *state.config.write().unwrap() = app_config;
        }
    } else {
        *state.config.write().unwrap() = app_config;
    }
    *config_error.write().unwrap() = None;
    state.update_compiled_lan_targets(compiled_lan_targets);
    state.process_tree.set_block_ipv6_on_proxy(block_ipv6);
    state.process_tree.update_rules(&rules_snapshot);
    state.clear_caches();
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn apply_backup_app_config_in_wfp_critical_section<
    W,
    FRevoke,
    FSave,
    FSync,
    FOnRevokeErr,
>(
    wfp_lock: &AsyncMutex<W>,
    state: &SharedInterceptorState,
    config_error: &RwLock<Option<String>>,
    target_app_config: AppConfig,
    staged_keep_enabled_config: AppConfig,
    disabling_engine: bool,
    revoke_permits: FRevoke,
    save_disk: FSave,
    sync_wfp: FSync,
    on_revoke_err: FOnRevokeErr,
) -> Vec<BackupWarning>
where
    FRevoke: FnMut(&mut W) -> Result<()>,
    FSave: FnMut(&AppConfig) -> Result<()>,
    FSync: Fn(&mut W) -> Result<()>,
    FOnRevokeErr: FnMut(&anyhow::Error),
{
    apply_backup_app_config_in_wfp_critical_section_with(
        wfp_lock,
        state,
        config_error,
        target_app_config,
        staged_keep_enabled_config,
        disabling_engine,
        revoke_permits,
        save_disk,
        sync_wfp,
        on_revoke_err,
        terminate_strict_sessions_before_engine_disable,
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn apply_backup_app_config_in_wfp_critical_section_with<
    W,
    FRevoke,
    FSave,
    FSync,
    FOnRevokeErr,
    FTerminate,
>(
    wfp_lock: &AsyncMutex<W>,
    state: &SharedInterceptorState,
    config_error: &RwLock<Option<String>>,
    target_app_config: AppConfig,
    staged_keep_enabled_config: AppConfig,
    disabling_engine: bool,
    revoke_permits: FRevoke,
    save_disk: FSave,
    sync_wfp: FSync,
    on_revoke_err: FOnRevokeErr,
    terminate_strict: FTerminate,
) -> Vec<BackupWarning>
where
    FRevoke: FnMut(&mut W) -> Result<()>,
    FSave: FnMut(&AppConfig) -> Result<()>,
    FSync: Fn(&mut W) -> Result<()>,
    FOnRevokeErr: FnMut(&anyhow::Error),
    FTerminate: FnMut(&SharedInterceptorState, &str) -> Result<usize>,
{
    apply_backup_app_config_in_wfp_critical_section_with_presets(
        wfp_lock,
        state,
        config_error,
        None,
        target_app_config,
        staged_keep_enabled_config,
        disabling_engine,
        revoke_permits,
        save_disk,
        sync_wfp,
        on_revoke_err,
        terminate_strict,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn apply_backup_app_config_in_wfp_critical_section_with_presets<
    W,
    FRevoke,
    FSave,
    FSync,
    FOnRevokeErr,
    FTerminate,
>(
    wfp_lock: &AsyncMutex<W>,
    state: &SharedInterceptorState,
    config_error: &RwLock<Option<String>>,
    presets_commit: Option<(&RwLock<PresetRegistry>, &Mutex<Option<PresetRegistry>>)>,
    target_app_config: AppConfig,
    staged_keep_enabled_config: AppConfig,
    disabling_engine: bool,
    mut revoke_permits: FRevoke,
    mut save_disk: FSave,
    sync_wfp: FSync,
    mut on_revoke_err: FOnRevokeErr,
    mut terminate_strict: FTerminate,
) -> Vec<BackupWarning>
where
    FRevoke: FnMut(&mut W) -> Result<()>,
    FSave: FnMut(&AppConfig) -> Result<()>,
    FSync: Fn(&mut W) -> Result<()>,
    FOnRevokeErr: FnMut(&anyhow::Error),
    FTerminate: FnMut(&SharedInterceptorState, &str) -> Result<usize>,
{
    let mut warnings = Vec::new();
    if disabling_engine {
        let mut post_sync_err: Option<anyhow::Error> = None;
        let toggle_res = run_engine_toggle_in_wfp_critical_section(
            wfp_lock,
            |wfp_guard| {
                if let Err(e) = revoke_permits(wfp_guard) {
                    on_revoke_err(&e);
                    return Err(anyhow!(
                        "撤销 WFP 动态放行失败，已保持引擎启用以防直连泄漏: {e}"
                    ));
                }
                Ok(())
            },
            || {
                terminate_strict(state, "backup restore disabling engine")?;
                save_disk(&target_app_config)?;
                commit_restored_app_state_with_presets(
                    state,
                    config_error,
                    presets_commit,
                    target_app_config.clone(),
                );
                Ok(())
            },
            |wfp_guard| sync_wfp(wfp_guard),
            |wfp_guard| {
                if let Err(e) = sync_wfp(wfp_guard) {
                    post_sync_err = Some(e);
                }
                Ok(())
            },
        )
        .await;

        if let Err(disable_err) = toggle_res {
            let mut wfp_guard = wfp_lock.lock().await;
            commit_restored_app_state_with_presets(
                state,
                config_error,
                presets_commit,
                staged_keep_enabled_config,
            );
            if let Err(sync_err) = sync_wfp(&mut wfp_guard) {
                warn!(
                    "WFP sync failed while keeping engine enabled after backup import: {}",
                    sync_err
                );
            }
            warnings.push(BackupWarning {
                code: "wfp_sync_failed".to_string(),
                message: format!(
                    "配置已导入，但未能安全关闭代理引擎（已保持引擎启用以防直连泄漏）：{disable_err}"
                ),
            });
        } else if let Some(sync_err) = post_sync_err {
            warn!("WFP sync failed after backup import: {}", sync_err);
            warnings.push(BackupWarning {
                code: "wfp_sync_failed".to_string(),
                message: format!("配置已导入并保存，但 WFP 内核规则同步失败：{sync_err}"),
            });
        }
    } else {
        let final_config = if !target_app_config.engine_enabled
            && state.process_tree.has_active_strict_run_sessions()
        {
            if let Err(disable_err) = terminate_strict(state, "backup restore disabling engine") {
                let mut keep_enabled_cfg = staged_keep_enabled_config;
                keep_enabled_cfg.engine_enabled = true;
                match save_disk(&keep_enabled_cfg) {
                    Ok(()) => {
                        warnings.push(BackupWarning {
                            code: "wfp_sync_failed".to_string(),
                            message: format!(
                                "配置已导入，但未能安全关闭代理引擎（已保持引擎启用以防直连泄漏）：{disable_err}"
                            ),
                        });
                    }
                    Err(save_err) => {
                        warn!(
                            "Failed to persist forced engine_enabled=true fallback config after strict termination failure: {}",
                            save_err
                        );
                        warnings.push(BackupWarning {
                            code: "wfp_sync_failed".to_string(),
                            message: format!(
                                "配置已导入但写回保持启用状态失败（{save_err}），内存中已保持代理引擎启用以防直连泄漏：{disable_err}"
                            ),
                        });
                    }
                }
                keep_enabled_cfg
            } else {
                target_app_config
            }
        } else {
            target_app_config
        };
        let mut wfp_guard = wfp_lock.lock().await;
        commit_restored_app_state_with_presets(
            state,
            config_error,
            presets_commit,
            final_config,
        );
        if let Err(e) = sync_wfp(&mut wfp_guard) {
            warn!("WFP sync failed after backup import: {}", e);
            warnings.push(BackupWarning {
                code: "wfp_sync_failed".to_string(),
                message: format!("配置已导入并保存，但 WFP 内核规则同步失败：{e}"),
            });
        }
    }
    warnings
}

#[allow(clippy::too_many_arguments)]
fn apply_mihomo_runtime_snapshot_to_state(
    state: &SharedInterceptorState,
    next_proxy: Option<ProxyServerConfig>,
    next_target_ports: HashMap<String, u16>,
    next_quic_rules_port: Option<u16>,
    next_ks_rules_port: Option<u16>,
    next_ks_quic_rules_port: Option<u16>,
    next_ks_target_ports: HashMap<String, u16>,
    next_direct_blocked_rules: Vec<RuleDirectBlockInfo>,
    next_ks_strict_epoch: u64,
    next_updater_port: Option<u16>,
    next_updater_route: Option<SystemUpdaterRuntimeRoute>,
    next_wsl_port: Option<u16>,
    next_wsl_route: Option<crate::mihomo::WslRuntimeRoute>,
) -> bool {
    let proxy_changed = {
        let mut guard = state.mihomo_proxy.write().unwrap();
        let changed = *guard != next_proxy;
        *guard = next_proxy;
        changed
    };
    let target_ports_changed = {
        let mut guard = state.mihomo_target_ports.write().unwrap();
        let changed = *guard != next_target_ports;
        *guard = next_target_ports;
        changed
    };
    let quic_rules_port_changed = {
        let mut guard = state.mihomo_quic_rules_port.write().unwrap();
        let changed = *guard != next_quic_rules_port;
        *guard = next_quic_rules_port;
        changed
    };
    let ks_rules_port_changed = {
        let mut guard = state.mihomo_ks_rules_port.write().unwrap();
        let changed = *guard != next_ks_rules_port;
        *guard = next_ks_rules_port;
        changed
    };
    let ks_quic_rules_port_changed = {
        let mut guard = state.mihomo_ks_quic_rules_port.write().unwrap();
        let changed = *guard != next_ks_quic_rules_port;
        *guard = next_ks_quic_rules_port;
        changed
    };
    let ks_target_ports_changed = {
        let mut guard = state.mihomo_ks_target_ports.write().unwrap();
        let changed = *guard != next_ks_target_ports;
        *guard = next_ks_target_ports;
        changed
    };
    let next_direct_blocked_map: HashMap<Uuid, String> = next_direct_blocked_rules
        .into_iter()
        .map(|item| (item.rule_id, item.detail))
        .collect();
    let direct_blocked_changed = {
        let mut guard = state.mihomo_direct_blocked_rules.write().unwrap();
        let changed = *guard != next_direct_blocked_map;
        *guard = next_direct_blocked_map;
        changed
    };
    let ks_epoch_changed =
        state.mihomo_ks_strict_epoch.swap(next_ks_strict_epoch, Ordering::AcqRel) != next_ks_strict_epoch;
    let updater_port_changed = {
        let mut guard = state.mihomo_system_updater_port.write().unwrap();
        let changed = *guard != next_updater_port;
        *guard = next_updater_port;
        changed
    };
    let updater_route_changed = {
        let mut guard = state.mihomo_system_updater_route.write().unwrap();
        let changed = *guard != next_updater_route;
        *guard = next_updater_route;
        changed
    };
    let wsl_port_changed = {
        let mut guard = state.wsl.mihomo_port.write().unwrap();
        let changed = *guard != next_wsl_port;
        *guard = next_wsl_port;
        changed
    };
    let wsl_route_changed = {
        let mut guard = state.wsl.mihomo_route.write().unwrap();
        let changed = *guard != next_wsl_route;
        *guard = next_wsl_route;
        changed
    };

    let changed = proxy_changed
        || target_ports_changed
        || quic_rules_port_changed
        || ks_rules_port_changed
        || ks_quic_rules_port_changed
        || ks_target_ports_changed
        || direct_blocked_changed
        || ks_epoch_changed
        || updater_port_changed
        || updater_route_changed
        || wsl_port_changed
        || wsl_route_changed;
    if changed {
        state.clear_caches();
    }
    changed
}

fn collect_protected_package_family_rules(cfg: &AppConfig) -> Vec<(Uuid, String)> {
    let mut out: Vec<(Uuid, String)> = cfg
        .rules
        .iter()
        .filter(|rule| {
            rule.enabled
                && rule.match_mode == MatchMode::PackageFamily
                && (rule.kill_switch || matches!(rule.action, RuleAction::Block))
        })
        .map(|rule| (rule.id, rule.pattern.clone()))
        .collect();
    out.sort_by_key(|(id, _)| *id);
    out
}

fn resolve_protected_package_family_exes(
    rules: Vec<(Uuid, String)>,
    extra_protected_exe: Option<PathBuf>,
) -> Vec<(Uuid, Vec<String>)> {
    let mut out = Vec::with_capacity(rules.len());
    for (id, pattern) in rules {
        let exes = crate::wfp::snapshot_package_family_executables(
            &pattern,
            extra_protected_exe.as_deref(),
        );
        out.push((id, exes));
    }
    out.sort_by_key(|(id, _)| *id);
    out
}

fn compute_actual_wsl_transparent_active(
    desired_transparent: bool,
    forward_actually_running: bool,
    mihomo_wsl_port_ready: bool,
    mihomo_healthy: bool,
    has_forward_error: bool,
) -> bool {
    desired_transparent
        && forward_actually_running
        && mihomo_wsl_port_ready
        && mihomo_healthy
        && !has_forward_error
}

fn should_poll_mihomo_connections(
    has_active_flows: bool,
    mixed_port_enabled: bool,
    wsl_mixed_port_active: bool,
    has_active_mixed_conns: bool,
) -> bool {
    has_active_flows || mixed_port_enabled || wsl_mixed_port_active || has_active_mixed_conns
}

fn wsl_firewall_cache_matches(
    previous: &Option<(String, u16, Vec<String>)>,
    desired: &Option<(String, u16, Vec<String>)>,
    previously_synced: bool,
) -> bool {
    previous == desired && previously_synced
}

fn wsl_transparent_active(
    _engine_enabled: bool,
    _wsl_enabled: bool,
    _effective: antlane_common::ipc::WslEffectiveMode,
) -> bool {
    false
}

fn config_references_builtin_mihomo(cfg: &AppConfig) -> bool {
    cfg.system_updater.enabled
        || cfg.wsl_proxy.enabled
        || matches!(cfg.default_app_policy, DefaultAppPolicy::Proxy { .. })
        || cfg.rules.iter().any(|r| {
            r.enabled
                && matches!(
                    r.action,
                    RuleAction::Proxy { proxy_id } if proxy_id == BUILTIN_MIHOMO_PROXY_ID
                )
        })
}

fn config_needs_wfp(cfg: &AppConfig, extra_protected_exe: Option<&Path>) -> bool {
    crate::wfp::config_has_persistent_wfp_targets_with_extra(cfg, extra_protected_exe)
}

pub(crate) fn validate_run_target_process(
    exe_path: &str,
    exe_name: &str,
    extra_protected_exe: Option<&Path>,
) -> Result<()> {
    const PROTECTED_RUN_PROCS: &[&str] = &[
        "antlane-service.exe",
        "antlane.exe",
        "antlane.com",
        "mihomo.exe",
        "agentwall-service.exe",
        "agentwall.exe",
        "svchost.exe",
        "lsass.exe",
        "services.exe",
        "csrss.exe",
        "wininit.exe",
    ];
    let norm_name = exe_name.trim().to_ascii_lowercase();
    let path_name = Path::new(exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let matches_custom_mihomo = extra_protected_exe
        .map(|p| {
            crate::wfp::normalize_win_path(p)
                == crate::wfp::normalize_win_path(Path::new(exe_path))
        })
        .unwrap_or(false);
    if PROTECTED_RUN_PROCS.contains(&norm_name.as_str())
        || PROTECTED_RUN_PROCS.contains(&path_name.as_str())
        || matches_custom_mihomo
    {
        let display_name = if !norm_name.is_empty() {
            norm_name
        } else {
            path_name
        };
        return Err(anyhow!(
            "为防止系统或代理自身死锁，禁止通过 antlane run 启动关键进程 '{}'",
            display_name
        ));
    }
    Ok(())
}

pub(crate) fn validate_rule_target(
    mode: MatchMode,
    norm_pattern: &str,
    extra_protected_exe: Option<&Path>,
) -> Result<()> {
    const PROTECTED_PROCS: &[&str] = &[
        "antlane-service.exe",
        "antlane.exe",
        "antlane.com",
        "mihomo.exe",
        "agentwall-service.exe",
        "agentwall.exe",
        "svchost.exe",
        "lsass.exe",
        "services.exe",
        "csrss.exe",
        "wininit.exe",
    ];
    let target_path = Path::new(norm_pattern);
    let file_name = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(norm_pattern);
    let matches_custom_mihomo = extra_protected_exe
        .map(|p| crate::wfp::normalize_win_path(p) == crate::wfp::normalize_win_path(target_path))
        .unwrap_or(false);
    if !matches!(mode, MatchMode::PackageFamily)
        && (PROTECTED_PROCS.contains(&file_name)
            || matches_custom_mihomo
            || (matches!(mode, MatchMode::ExecutablePath | MatchMode::DirectoryPrefix)
                && crate::wfp::is_protected_executable(target_path)))
    {
        return Err(anyhow!(
            "为防止系统或代理自身断网死锁，禁止对关键进程 '{}' 添加规则",
            file_name
        ));
    }
    match mode {
        MatchMode::ExecutablePath => {
            if !crate::wfp::is_absolute_win_path(target_path)
                || crate::wfp::has_parent_traversal(target_path)
            {
                return Err(anyhow!(
                    "程序路径规则 '{}' 必须是无 '..' 的完整绝对路径",
                    norm_pattern
                ));
            }
            let lower_target = norm_pattern.trim().to_ascii_lowercase();
            if lower_target.ends_with(".lnk")
                || lower_target.ends_with(".msix")
                || lower_target.ends_with(".msixbundle")
                || lower_target.ends_with(".appx")
                || lower_target.ends_with(".appxbundle")
            {
                return Err(anyhow!(
                    "不能直接将快捷方式或安装包 '{}' 作为可执行文件路径规则，请先解析为实际 .exe 路径或改用 package_family 模式",
                    norm_pattern
                ));
            }
        }
        MatchMode::DirectoryPrefix => {
            if crate::wfp::is_unsafe_scan_dir(target_path)
                || crate::wfp::has_parent_traversal(target_path)
            {
                return Err(anyhow!(
                    "禁止对系统目录、磁盘根目录或公共文件夹 '{}' 设置目录前缀规则，请指定具体应用子目录",
                    norm_pattern
                ));
            }
        }
        MatchMode::ProcessName => {}
        MatchMode::PackageFamily => {
            if !is_valid_package_family_name(norm_pattern) {
                return Err(anyhow!(
                    "MSIX 应用包名 '{}' 格式无效，应形如 Name_PublisherId（如 claude_pzs8sxrjxfjjc）",
                    norm_pattern
                ));
            }
        }
    }
    Ok(())
}

const PENDING_BACKUP_IMPORT_JOURNAL_NAME: &str = "pending-backup-import.json";
const PENDING_BACKUP_IMPORT_MIHOMO_SNAPSHOT_NAME: &str = "pending-backup-import-mihomo.json";

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
enum BackupImportJournalStage {
    #[default]
    StagingMainConfig,
    MutatingMihomo,
    CommittedPendingCleanup,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct PendingBackupImportJournal {
    schema_version: u32,
    created_at_ms: u64,
    #[serde(default)]
    stage: BackupImportJournalStage,
    prev_config_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_config_raw_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mihomo_snapshot_sha256: Option<String>,
    #[serde(default)]
    mihomo_rollback_incomplete: bool,
    #[serde(default)]
    has_v3_preset_baseline: bool,
    #[serde(default)]
    prev_presets_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_presets_raw_b64: Option<String>,
    #[serde(default)]
    prev_automation_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_automation_raw_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

fn pending_backup_import_journal_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name(PENDING_BACKUP_IMPORT_JOURNAL_NAME)
}

fn pending_backup_import_mihomo_snapshot_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name(PENDING_BACKUP_IMPORT_MIHOMO_SNAPSHOT_NAME)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn write_pending_mihomo_snapshot(
    path: &Path,
    snapshot: &MihomoPreImportDiskSnapshot,
) -> Result<String> {
    let json = serde_json::to_vec(snapshot)?;
    let hash = sha256_hex(&json);
    restore_raw_config_file_atomic(path, Some(&json))?;
    Ok(hash)
}

fn read_and_verify_pending_mihomo_snapshot(
    path: &Path,
    expected_sha256: &str,
) -> Result<MihomoPreImportDiskSnapshot> {
    let bytes = std::fs::read(path).map_err(|e| {
        anyhow!(
            "读取 Mihomo 导入前恢复快照 ({}) 失败: {e}",
            path.display()
        )
    })?;
    let actual_sha = sha256_hex(&bytes);
    if !actual_sha.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(anyhow!(
            "Mihomo 导入前恢复快照 ({}) 完整性校验失败（SHA-256 不匹配）",
            path.display()
        ));
    }
    let snapshot: MihomoPreImportDiskSnapshot = serde_json::from_slice(&bytes).map_err(|e| {
        anyhow!(
            "解析 Mihomo 导入前恢复快照 ({}) 失败: {e}",
            path.display()
        )
    })?;
    if snapshot.schema_version != 1 {
        return Err(anyhow!(
            "Mihomo 导入前恢复快照 ({}) 版本不受支持: schema_version={}",
            path.display(),
            snapshot.schema_version
        ));
    }
    Ok(snapshot)
}

fn remove_pending_mihomo_snapshot(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow!(
            "清理 Mihomo 导入前恢复快照 ({}) 失败: {e}",
            path.display()
        )),
    }
}

fn write_pending_backup_import_journal(
    path: &Path,
    journal: &PendingBackupImportJournal,
) -> Result<()> {
    let json = serde_json::to_vec_pretty(journal)?;
    restore_raw_config_file_atomic(path, Some(&json))
}

fn read_pending_backup_import_journal(path: &Path) -> Result<Option<PendingBackupImportJournal>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(anyhow!(
                "读取备份导入恢复日志 ({}) 失败: {e}",
                path.display()
            ))
        }
    };
    let journal: PendingBackupImportJournal = serde_json::from_str(&text).map_err(|e| {
        anyhow!("解析备份导入恢复日志 ({}) 失败: {e}", path.display())
    })?;
    if journal.schema_version != 1 {
        return Err(anyhow!(
            "备份导入恢复日志 ({}) 版本不受支持: schema_version={}",
            path.display(),
            journal.schema_version
        ));
    }
    if journal.stage != BackupImportJournalStage::CommittedPendingCleanup
        && journal.prev_config_present
        && journal.prev_config_raw_b64.is_none()
    {
        return Err(anyhow!(
            "备份导入恢复日志 ({}) 缺少备份前主配置原始内容",
            path.display()
        ));
    }
    if journal.stage != BackupImportJournalStage::CommittedPendingCleanup
        && journal.has_v3_preset_baseline
    {
        if journal.prev_presets_present && journal.prev_presets_raw_b64.is_none() {
            return Err(anyhow!(
                "备份导入恢复日志 ({}) 缺少备份前预设配置 (presets.json) 原始内容",
                path.display()
            ));
        }
        if journal.prev_automation_present && journal.prev_automation_raw_b64.is_none() {
            return Err(anyhow!(
                "备份导入恢复日志 ({}) 缺少备份前自动化配置 (automation.json) 原始内容",
                path.display()
            ));
        }
    }
    Ok(Some(journal))
}

fn encode_journal_optional_raw(raw: Option<&[u8]>) -> (bool, Option<String>) {
    match raw {
        Some(bytes) => (true, Some(base64_encode(bytes))),
        None => (false, None),
    }
}

fn decode_journal_optional_raw(
    present: bool,
    b64: Option<&str>,
    label: &str,
    journal_path: &Path,
) -> Result<Option<Vec<u8>>> {
    if !present {
        return Ok(None);
    }
    let Some(b64) = b64 else {
        return Err(anyhow!(
            "备份导入恢复日志 ({}) 缺少{label}数据",
            journal_path.display()
        ));
    };
    let bytes = base64_decode(b64).ok_or_else(|| {
        anyhow!(
            "备份导入恢复日志 ({}) 中的{label}编码损坏，无法安全解码",
            journal_path.display()
        )
    })?;
    Ok(Some(bytes))
}

fn decode_journal_prev_config_raw(
    journal: &PendingBackupImportJournal,
    journal_path: &Path,
) -> Result<Option<Vec<u8>>> {
    decode_journal_optional_raw(
        journal.prev_config_present,
        journal.prev_config_raw_b64.as_deref(),
        "备份前主配置",
        journal_path,
    )
}

fn decode_journal_prev_presets_raw(
    journal: &PendingBackupImportJournal,
    journal_path: &Path,
) -> Result<Option<Vec<u8>>> {
    decode_journal_optional_raw(
        journal.prev_presets_present,
        journal.prev_presets_raw_b64.as_deref(),
        "备份前预设配置 (presets.json)",
        journal_path,
    )
}

fn decode_journal_prev_automation_raw(
    journal: &PendingBackupImportJournal,
    journal_path: &Path,
) -> Result<Option<Vec<u8>>> {
    decode_journal_optional_raw(
        journal.prev_automation_present,
        journal.prev_automation_raw_b64.as_deref(),
        "备份前自动化配置 (automation.json)",
        journal_path,
    )
}

fn remove_pending_backup_import_journal(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow!(
            "清理备份导入恢复日志 ({}) 失败: {e}",
            path.display()
        )),
    }
}

/// Prepares (reuses, safely recovers+widens, or creates) the crash-recovery journal and full
/// Mihomo pre-import disk snapshot before writing any backup files.
///
/// Returns `(baseline_raw, active_journal, created_new_journal, prefer_raw_from_prior_journal)`.
fn prepare_backup_import_journal_and_snapshot(
    config_path: &Path,
    journal_path: &Path,
    mihomo_snapshot_path: &Path,
    needs_profiles: bool,
    needs_template_yamls: bool,
) -> Result<(Option<Vec<u8>>, PendingBackupImportJournal, bool, bool)> {
    let existing_journal = read_pending_backup_import_journal(journal_path).map_err(|journal_err| {
        anyhow!(
            "检测到未完成备份导入恢复日志 ({})，但读取或校验失败；为防覆盖导入前基线配置已中止操作，请检查文件权限/完整性后重新导入（若确认旧配置已无需恢复，可先手工核查并清理该日志后再重试）: {journal_err}",
            journal_path.display()
        )
    })?;

    let reusable_journal = match existing_journal {
        Some(prev) if prev.stage == BackupImportJournalStage::CommittedPendingCleanup => None,
        other => other,
    };

    if let Some(prev_journal) = reusable_journal {
        let decoded_raw = decode_journal_prev_config_raw(&prev_journal, journal_path)?;
        let (decoded_prev_presets_raw, decoded_prev_automation_raw) =
            if prev_journal.has_v3_preset_baseline {
                (
                    decode_journal_prev_presets_raw(&prev_journal, journal_path)?,
                    decode_journal_prev_automation_raw(&prev_journal, journal_path)?,
                )
            } else {
                (None, None)
            };
        match prev_journal.mihomo_snapshot_sha256.as_deref() {
            Some(expected_sha) => {
                let prev_snapshot = read_and_verify_pending_mihomo_snapshot(
                    mihomo_snapshot_path,
                    expected_sha,
                )
                .map_err(|snap_err| {
                    anyhow!(
                        "检测到未完成备份导入的 Mihomo 恢复快照 ({}) 缺失或校验失败；为防覆盖导入前基线已中止操作，请核查后重试: {snap_err}",
                        mihomo_snapshot_path.display()
                    )
                })?;

                if prev_snapshot.covers_import_scope(needs_profiles, true, needs_template_yamls) {
                    return Ok((decoded_raw, prev_journal, false, true));
                }

                // Existing snapshot was captured for a narrower import scope than this retry.
                // First recover and verify the old narrow transaction completely back to baseline
                // on disk BEFORE removing the old journal and creating a full-baseline snapshot.
                restore_raw_config_file_atomic(config_path, decoded_raw.as_deref()).map_err(
                    |e| {
                        anyhow!(
                            "检测到旧恢复日志快照范围小于本次备份导入，尝试先恢复旧主配置基线 ({}) 失败，已中止操作以保留原恢复快照: {e}",
                            config_path.display()
                        )
                    },
                )?;
                if prev_journal.has_v3_preset_baseline {
                    restore_raw_config_file_atomic(
                        &presets_path(config_path),
                        decoded_prev_presets_raw.as_deref(),
                    )
                    .map_err(|e| {
                        anyhow!(
                            "检测到旧恢复日志快照范围小于本次备份导入，尝试先恢复旧 presets.json 基线失败，已中止操作以保留原恢复快照: {e}"
                        )
                    })?;
                    restore_raw_config_file_atomic(
                        &automation_config_path(config_path),
                        decoded_prev_automation_raw.as_deref(),
                    )
                    .map_err(|e| {
                        anyhow!(
                            "检测到旧恢复日志快照范围小于本次备份导入，尝试先恢复旧 automation.json 基线失败，已中止操作以保留原恢复快照: {e}"
                        )
                    })?;
                }
                restore_mihomo_pre_import_disk_snapshot(config_path, &prev_snapshot).map_err(
                    |e| {
                        anyhow!(
                            "检测到旧恢复日志快照范围小于本次备份导入，尝试先恢复旧 Mihomo 基线快照失败，已中止操作以保留原恢复快照: {e}"
                        )
                    },
                )?;

                // Disk is now verified at pre-import baseline; capture full baseline in memory
                // before retiring the narrow journal so we never overwrite mihomo_snapshot_path
                // while the old journal still references its previous SHA-256.
                let full_snapshot =
                    capture_mihomo_pre_import_disk_snapshot(config_path, true, true, true)?;
                let (
                    prev_presets_present,
                    prev_presets_raw_b64,
                    prev_automation_present,
                    prev_automation_raw_b64,
                ) = if prev_journal.has_v3_preset_baseline {
                    (
                        prev_journal.prev_presets_present,
                        prev_journal.prev_presets_raw_b64,
                        prev_journal.prev_automation_present,
                        prev_journal.prev_automation_raw_b64,
                    )
                } else {
                    let presets_raw = read_pre_import_config_bytes(&presets_path(config_path))?;
                    let auto_raw =
                        read_pre_import_config_bytes(&automation_config_path(config_path))?;
                    let (pp, pb) = encode_journal_optional_raw(presets_raw.as_deref());
                    let (ap, ab) = encode_journal_optional_raw(auto_raw.as_deref());
                    (pp, pb, ap, ab)
                };
                remove_pending_backup_import_journal(journal_path).map_err(|e| {
                    anyhow!(
                        "旧窄范围恢复事务已回滚至基线，但清理旧恢复日志 ({}) 失败，无法安全扩展快照范围: {e}",
                        journal_path.display()
                    )
                })?;
                let full_snapshot_sha256 =
                    write_pending_mihomo_snapshot(mihomo_snapshot_path, &full_snapshot).map_err(
                        |e| {
                            anyhow!(
                                "旧窄范围恢复事务已回滚至基线，但写入全量 Mihomo 导入前快照 ({}) 失败，已中止本次导入: {e}",
                                mihomo_snapshot_path.display()
                            )
                        },
                    )?;
                let (prev_config_present, prev_config_raw_b64) =
                    encode_journal_optional_raw(decoded_raw.as_deref());
                let widened_journal = PendingBackupImportJournal {
                    schema_version: 1,
                    created_at_ms: now_unix_ms(),
                    stage: BackupImportJournalStage::StagingMainConfig,
                    prev_config_present,
                    prev_config_raw_b64,
                    mihomo_snapshot_sha256: Some(full_snapshot_sha256),
                    mihomo_rollback_incomplete: prev_journal.mihomo_rollback_incomplete,
                    has_v3_preset_baseline: true,
                    prev_presets_present,
                    prev_presets_raw_b64,
                    prev_automation_present,
                    prev_automation_raw_b64,
                    detail: prev_journal.detail,
                };
                if let Err(e) = write_pending_backup_import_journal(journal_path, &widened_journal)
                {
                    let _ = remove_pending_mihomo_snapshot(mihomo_snapshot_path);
                    return Err(anyhow!(
                        "写入扩展后的恢复日志 ({}) 失败，为避免中断后状态不可恢复已中止操作: {e}",
                        journal_path.display()
                    ));
                }
                let created_new_journal = !widened_journal.mihomo_rollback_incomplete;
                return Ok((decoded_raw, widened_journal, created_new_journal, true));
            }
            None => {
                if prev_journal.mihomo_rollback_incomplete
                    || prev_journal.stage == BackupImportJournalStage::MutatingMihomo
                {
                    return Err(anyhow!(
                        "检测到未完成备份导入恢复日志 ({}) 缺少 Mihomo 基线快照校验信息，无法确认同版本基线范围，已中止操作以防状态分裂",
                        journal_path.display()
                    ));
                }
                // StagingMainConfig without Mihomo snapshot: Mihomo was not mutated yet.
                // Recover config.json (and presets/automation if present in journal) to baseline
                // and retire the old journal before creating a fresh full-baseline snapshot.
                restore_raw_config_file_atomic(config_path, decoded_raw.as_deref())?;
                if prev_journal.has_v3_preset_baseline {
                    restore_raw_config_file_atomic(
                        &presets_path(config_path),
                        decoded_prev_presets_raw.as_deref(),
                    )?;
                    restore_raw_config_file_atomic(
                        &automation_config_path(config_path),
                        decoded_prev_automation_raw.as_deref(),
                    )?;
                }
                remove_pending_backup_import_journal(journal_path)?;
                let _ = remove_pending_mihomo_snapshot(mihomo_snapshot_path);
            }
        }
    }

    let disk_raw = read_pre_import_config_bytes(config_path)?;
    let presets_raw = read_pre_import_config_bytes(&presets_path(config_path))?;
    let automation_raw = read_pre_import_config_bytes(&automation_config_path(config_path))?;
    // Always capture the full Mihomo baseline (mihomo.json + profiles + routing templates) on
    // initial import so any future retry with a wider backup is already covered without widening.
    let mihomo_snapshot = capture_mihomo_pre_import_disk_snapshot(config_path, true, true, true)?;
    let mihomo_snapshot_sha256 =
        write_pending_mihomo_snapshot(mihomo_snapshot_path, &mihomo_snapshot).map_err(|e| {
            anyhow!(
                "还原备份前持久化 Mihomo 导入前快照 ({}) 失败，为避免中断后主配置与内核版本分裂已中止操作: {e}",
                mihomo_snapshot_path.display()
            )
        })?;
    let (prev_config_present, prev_config_raw_b64) =
        encode_journal_optional_raw(disk_raw.as_deref());
    let (prev_presets_present, prev_presets_raw_b64) =
        encode_journal_optional_raw(presets_raw.as_deref());
    let (prev_automation_present, prev_automation_raw_b64) =
        encode_journal_optional_raw(automation_raw.as_deref());
    let journal = PendingBackupImportJournal {
        schema_version: 1,
        created_at_ms: now_unix_ms(),
        stage: BackupImportJournalStage::StagingMainConfig,
        prev_config_present,
        prev_config_raw_b64,
        mihomo_snapshot_sha256: Some(mihomo_snapshot_sha256),
        mihomo_rollback_incomplete: false,
        has_v3_preset_baseline: true,
        prev_presets_present,
        prev_presets_raw_b64,
        prev_automation_present,
        prev_automation_raw_b64,
        detail: None,
    };
    if let Err(e) = write_pending_backup_import_journal(journal_path, &journal) {
        let _ = remove_pending_mihomo_snapshot(mihomo_snapshot_path);
        return Err(anyhow!(
            "还原备份前持久化恢复日志 ({}) 失败，为避免中断后状态不可恢复已中止操作: {e}",
            journal_path.display()
        ));
    }
    Ok((disk_raw, journal, true, false))
}

fn load_config_state_with_recovery(path: &Path) -> ConfigLoadState {
    let journal_path = pending_backup_import_journal_path(path);
    let snapshot_path = pending_backup_import_mihomo_snapshot_path(path);
    let journal = match read_pending_backup_import_journal(&journal_path) {
        Ok(Some(j)) => j,
        Ok(None) => {
            let _ = remove_pending_mihomo_snapshot(&snapshot_path);
            return load_config_state(path);
        }
        Err(err) => {
            return ConfigLoadState::Failed(format!(
                "检测到未完成或回滚失败的备份导入恢复日志 ({}) 但读取/校验失败，已拒绝加载可能未提交的 {} 并暂停后续写入；请检查文件锁定/权限后重新导入有效备份: {}",
                journal_path.display(),
                path.display(),
                err
            ));
        }
    };

    if journal.stage == BackupImportJournalStage::CommittedPendingCleanup {
        if let Err(rm_err) = remove_pending_backup_import_journal(&journal_path) {
            return ConfigLoadState::Failed(format!(
                "上次备份导入已提交，但启动时清理恢复日志 ({}) 仍失败；已暂停后续配置写入，请检查文件锁定/权限后处理恢复日志: {}",
                journal_path.display(),
                rm_err
            ));
        }
        let _ = remove_pending_mihomo_snapshot(&snapshot_path);
        return load_config_state(path);
    }

    let prev_raw = match decode_journal_prev_config_raw(&journal, &journal_path) {
        Ok(raw) => raw,
        Err(err) => {
            return ConfigLoadState::Failed(format!(
                "检测到备份导入恢复日志 ({}) 数据损坏，已拒绝加载可能未提交的 {} 并暂停后续写入；请核查后重新导入有效备份: {}",
                journal_path.display(),
                path.display(),
                err
            ));
        }
    };
    let (prev_presets_raw, prev_automation_raw) = if journal.has_v3_preset_baseline {
        let p = match decode_journal_prev_presets_raw(&journal, &journal_path) {
            Ok(raw) => raw,
            Err(err) => {
                return ConfigLoadState::Failed(format!(
                    "检测到备份导入恢复日志 ({}) 预设基线数据损坏，已拒绝加载可能未提交的 {} 并暂停后续写入；请核查后重新导入有效备份: {}",
                    journal_path.display(),
                    path.display(),
                    err
                ));
            }
        };
        let a = match decode_journal_prev_automation_raw(&journal, &journal_path) {
            Ok(raw) => raw,
            Err(err) => {
                return ConfigLoadState::Failed(format!(
                    "检测到备份导入恢复日志 ({}) 自动化基线数据损坏，已拒绝加载可能未提交的 {} 并暂停后续写入；请核查后重新导入有效备份: {}",
                    journal_path.display(),
                    path.display(),
                    err
                ));
            }
        };
        (p, a)
    } else {
        (None, None)
    };

    let restore_res = restore_raw_config_file_atomic(path, prev_raw.as_deref());
    let (presets_restore_res, auto_restore_res) = if journal.has_v3_preset_baseline {
        (
            restore_raw_config_file_atomic(&presets_path(path), prev_presets_raw.as_deref()),
            restore_raw_config_file_atomic(
                &automation_config_path(path),
                prev_automation_raw.as_deref(),
            ),
        )
    } else {
        (Ok(()), Ok(()))
    };
    let needs_mihomo_recovery = journal.mihomo_rollback_incomplete
        || journal.stage == BackupImportJournalStage::MutatingMihomo;

    if needs_mihomo_recovery {
        let mihomo_restore_res = match journal.mihomo_snapshot_sha256.as_deref() {
            Some(expected_sha) => {
                read_and_verify_pending_mihomo_snapshot(&snapshot_path, expected_sha)
                    .and_then(|snap| restore_mihomo_pre_import_disk_snapshot(path, &snap))
            }
            None => Err(anyhow!(
                "恢复日志 ({}) 未包含导入前 Mihomo 磁盘快照，无法自动核验并恢复同版本内核配置",
                journal_path.display()
            )),
        };

        let detail_suffix = journal
            .detail
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| format!("（原失败详情: {s}）"))
            .unwrap_or_default();
        let extra_v3_err = || -> String {
            let mut parts = Vec::new();
            if let Err(ref p_err) = presets_restore_res {
                parts.push(format!("presets.json={p_err}"));
            }
            if let Err(ref a_err) = auto_restore_res {
                parts.push(format!("automation.json={a_err}"));
            }
            if parts.is_empty() {
                String::new()
            } else {
                format!("；预设/自动化配置恢复失败: {}", parts.join("；"))
            }
        };

        if journal.mihomo_rollback_incomplete {
            let v3_suffix = extra_v3_err();
            return match (&restore_res, &mihomo_restore_res) {
                (Ok(()), Ok(())) => ConfigLoadState::Failed(format!(
                    "检测到上次备份导入在回滚内置 Mihomo 内核配置时未完成；启动时已将主配置 ({}) 与 Mihomo 快照优先恢复至导入前同一版本，但仍保持恢复写暂停限制，请确认配置状态无误后重新导入有效备份{v3_suffix}{detail_suffix}",
                    path.display()
                )),
                (Ok(()), Err(m_err)) => ConfigLoadState::Failed(format!(
                    "检测到上次备份导入在回滚内置 Mihomo 内核配置时未完成，磁盘与内核运行状态可能不一致；已恢复主配置 ({}) 至导入前基线，但自动恢复 Mihomo 快照失败（仍暂停后续配置写入，请检查文件锁定/权限后重新导入有效备份）: {m_err}{v3_suffix}{detail_suffix}",
                    path.display()
                )),
                (Err(restore_err), Ok(())) => ConfigLoadState::Failed(format!(
                    "检测到上次备份导入回滚失败且内置 Mihomo 回滚未完成；启动自动恢复 Mihomo 快照成功，但恢复主配置 ({}) 失败（已拒绝加载未提交配置并暂停后续写入，请检查文件锁定/权限后重新导入有效备份）: {restore_err}{v3_suffix}{detail_suffix}",
                    path.display()
                )),
                (Err(restore_err), Err(m_err)) => ConfigLoadState::Failed(format!(
                    "检测到上次备份导入回滚失败且内置 Mihomo 回滚未完成；启动自动恢复主配置 ({}) 与 Mihomo 快照均失败（已拒绝加载未提交配置并暂停后续写入，请检查文件锁定/权限后重新导入有效备份）: 主配置={restore_err}；Mihomo={m_err}{v3_suffix}{detail_suffix}",
                    path.display()
                )),
            };
        }

        if let Err(restore_err) = restore_res {
            let m_suffix = match mihomo_restore_res {
                Ok(()) => "（Mihomo 快照已恢复至导入前基线）".to_string(),
                Err(m_err) => format!("；且恢复 Mihomo 快照失败: {m_err}"),
            };
            let v3_suffix = extra_v3_err();
            return ConfigLoadState::Failed(format!(
                "检测到导入中途中断的备份恢复日志，启动自动恢复主配置 ({}) 失败（已拒绝加载未提交配置并暂停后续写入，请检查文件锁定/权限后重新导入有效备份）: {restore_err}{m_suffix}{v3_suffix}",
                path.display()
            ));
        }

        if let Err(m_err) = mihomo_restore_res {
            let v3_suffix = extra_v3_err();
            return ConfigLoadState::Failed(format!(
                "检测到导入中途中断的备份恢复日志，已恢复主配置 ({}) 至导入前基线，但恢复同版本 Mihomo 快照失败（已拒绝解除写暂停限制，请检查文件锁定/权限后重新导入有效备份）: {m_err}{v3_suffix}",
                path.display()
            ));
        }

        let v3_suffix = extra_v3_err();
        if !v3_suffix.is_empty() {
            return ConfigLoadState::Failed(format!(
                "检测到导入中途中断的备份恢复日志，已恢复主配置 ({}) 与 Mihomo 快照，但恢复 presets.json / automation.json 基线失败（已拒绝解除写暂停限制，请检查文件锁定/权限后重新导入有效备份）{v3_suffix}",
                path.display()
            ));
        }

        if let Err(rm_err) = remove_pending_backup_import_journal(&journal_path) {
            return ConfigLoadState::Failed(format!(
                "已从恢复日志与快照将主配置 ({}) 及 Mihomo 恢复至导入前同一版本，但清理恢复日志 ({}) 失败；为防重启再次误触发回滚已暂停后续写入，请检查文件锁定/权限: {}",
                path.display(),
                journal_path.display(),
                rm_err
            ));
        }
        let _ = remove_pending_mihomo_snapshot(&snapshot_path);
        warn!(
            "Recovered same-version pre-import config ({}) and Mihomo snapshot from interrupted backup import journal ({})",
            path.display(),
            journal_path.display()
        );
        return load_config_state(path);
    }

    if let Err(restore_err) = restore_res {
        return ConfigLoadState::Failed(format!(
            "检测到未完成或回滚失败的备份导入，启动自动恢复主配置 ({}) 失败（已拒绝加载可能未提交的配置并暂停后续写入，请检查文件锁定/权限后重新导入有效备份）: {}",
            path.display(),
            restore_err
        ));
    }
    if let Err(p_err) = presets_restore_res {
        return ConfigLoadState::Failed(format!(
            "检测到未完成的备份导入，已恢复主配置 ({})，但恢复 presets.json 基线失败（已拒绝解除写暂停限制，请检查文件锁定/权限后重新导入有效备份）: {p_err}",
            path.display()
        ));
    }
    if let Err(a_err) = auto_restore_res {
        return ConfigLoadState::Failed(format!(
            "检测到未完成的备份导入，已恢复主配置 ({})，但恢复 automation.json 基线失败（已拒绝解除写暂停限制，请检查文件锁定/权限后重新导入有效备份）: {a_err}",
            path.display()
        ));
    }

    if let Err(rm_err) = remove_pending_backup_import_journal(&journal_path) {
        return ConfigLoadState::Failed(format!(
            "已从恢复日志还原导入前主配置 ({})，但清理恢复日志 ({}) 失败；为防重启再次误触发回滚已暂停后续写入，请检查文件锁定/权限: {}",
            path.display(),
            journal_path.display(),
            rm_err
        ));
    }
    let _ = remove_pending_mihomo_snapshot(&snapshot_path);

    warn!(
        "Recovered pre-import config ({}) from pending backup import journal ({})",
        path.display(),
        journal_path.display()
    );
    load_config_state(path)
}

#[derive(Debug)]
enum ConfigLoadState {
    NotFound,
    Loaded {
        config: AppConfig,
        has_dpapi_decrypt_failure: bool,
    },
    Failed(String),
}

fn should_sweep_wfp_on_startup(config_load_failed: bool, needs_wfp: bool) -> bool {
    !config_load_failed && !needs_wfp
}

fn should_persist_startup_migration(
    config_load_failed: bool,
    has_dpapi_decrypt_failure: bool,
) -> bool {
    !config_load_failed && !has_dpapi_decrypt_failure
}

fn load_config_state(path: &Path) -> ConfigLoadState {
    match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<AppConfig>(&text) {
            Ok(mut cfg) => {
                let mut has_dpapi_decrypt_failure = false;
                for proxy in &mut cfg.proxies {
                    if let Some(stored) = proxy.password.as_deref() {
                        if stored.starts_with("dpapi:") {
                            let decrypted = dpapi_decrypt_local_machine(stored);
                            if decrypted.is_none() {
                                has_dpapi_decrypt_failure = true;
                            }
                            proxy.password = decrypted;
                        }
                    }
                }
                ConfigLoadState::Loaded {
                    config: cfg,
                    has_dpapi_decrypt_failure,
                }
            }
            Err(e) => ConfigLoadState::Failed(format!("解析配置文件 {} 失败: {}", path.display(), e)),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConfigLoadState::NotFound,
        Err(e) => ConfigLoadState::Failed(format!("读取配置文件 {} 失败: {}", path.display(), e)),
    }
}

fn redact_config_passwords(mut cfg: AppConfig) -> AppConfig {
    for proxy in &mut cfg.proxies {
        if proxy
            .password
            .as_deref()
            .map(|p| !p.is_empty())
            .unwrap_or(false)
        {
            proxy.password = Some(PASSWORD_MASK.to_string());
        }
    }
    cfg
}

fn proxy_endpoint_identity_matches(a: &ProxyServerConfig, b: &ProxyServerConfig) -> bool {
    a.protocol == b.protocol
        && a.host.trim().eq_ignore_ascii_case(b.host.trim())
        && a.port == b.port
        && a.tls == b.tls
        && normalized_tls_server_name(a) == normalized_tls_server_name(b)
}

fn proxy_credential_identity_matches(a: &ProxyServerConfig, b: &ProxyServerConfig) -> bool {
    let norm_user = |u: &Option<String>| {
        u.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    proxy_endpoint_identity_matches(a, b) && norm_user(&a.username) == norm_user(&b.username)
}

fn resolve_masked_credentials(
    incoming: &mut ProxyServerConfig,
    existing: &[ProxyServerConfig],
) -> Result<()> {
    if incoming.username.as_deref().map(str::trim) == Some(PASSWORD_MASK) {
        let found = existing
            .iter()
            .find(|p| p.id == incoming.id)
            .ok_or_else(|| anyhow!("未找到原有代理用户名凭据，请重新输入用户名"))?;
        if !proxy_endpoint_identity_matches(incoming, found) {
            return Err(anyhow!(
                "代理协议、地址、端口或 TLS 设置已变更，为防止旧凭据发送到新节点，请重新输入用户名与密码"
            ));
        }
        incoming.username = found.username.clone();
    }
    resolve_masked_password(incoming, existing)
}

fn resolve_masked_password(
    incoming: &mut ProxyServerConfig,
    existing: &[ProxyServerConfig],
) -> Result<()> {
    if incoming.password.as_deref() == Some(PASSWORD_MASK) {
        let found = existing
            .iter()
            .find(|p| p.id == incoming.id)
            .ok_or_else(|| anyhow!("未找到原有代理凭据，请重新输入密码"))?;
        if !proxy_credential_identity_matches(incoming, found) {
            return Err(anyhow!(
                "代理协议、地址、端口、TLS 设置或用户名已变更，为防止旧凭据发送到新节点，请重新输入密码"
            ));
        }
        incoming.password = found.password.clone();
    }
    Ok(())
}

fn validate_custom_proxy_fields(proxy: &ProxyServerConfig) -> Result<()> {
    if proxy.id == BUILTIN_MIHOMO_PROXY_ID {
        return Err(anyhow!("内置 mihomo 代理 ID 为系统保留，不可用于独立服务器"));
    }
    if proxy.host.chars().any(|c| c.is_control()) {
        return Err(anyhow!("代理服务器地址不能包含控制字符"));
    }
    let host = proxy.host.trim();
    if host.is_empty() {
        return Err(anyhow!("代理服务器地址不能为空"));
    }
    if host.len() > 255 {
        return Err(anyhow!("代理服务器地址长度不能超过 255 字符"));
    }
    if host.chars().any(|c| c.is_whitespace()) {
        return Err(anyhow!("代理服务器地址不能包含空白字符"));
    }
    if host.contains("://") || host.contains('/') || host.contains('\\') {
        return Err(anyhow!("代理服务器地址请填写主机名或 IP，不要包含协议或路径"));
    }
    let stripped_ipv6 = host.trim_start_matches('[').trim_end_matches(']');
    let valid_ipv6 = stripped_ipv6.parse::<std::net::Ipv6Addr>().is_ok();
    if (host.starts_with('[') || host.ends_with(']'))
        && !(host.starts_with('[') && host.ends_with(']') && valid_ipv6)
    {
        return Err(anyhow!("代理服务器 IPv6 地址格式无效"));
    }
    if !valid_ipv6 && host.contains(':') {
        return Err(anyhow!("服务器地址请勿包含端口号，请在端口栏填写"));
    }
    if proxy.port == 0 {
        return Err(anyhow!("代理端口必须在 1..=65535 之间"));
    }
    if proxy.name.chars().any(|c| c.is_control()) {
        return Err(anyhow!("代理服务器名称包含非法控制字符"));
    }
    if proxy
        .tls_server_name
        .as_deref()
        .is_some_and(|s| s.chars().any(|c| c.is_control()))
    {
        return Err(anyhow!("TLS SNI 域名包含非法控制字符"));
    }
    if proxy.tls {
        if let Some(sni) = proxy
            .tls_server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if proxy.protocol == ProxyProtocol::Socks5 {
                return Err(anyhow!(
                    "内置内核的 SOCKS5 over TLS 暂不支持自定义 SNI，请直接将证书域名填写在服务器地址中"
                ));
            }
            if !is_valid_tls_sni(sni) {
                return Err(anyhow!(
                    "TLS SNI 域名 \"{}\" 格式无效，请填写纯域名（不含协议、路径、端口或 IP）",
                    sni
                ));
            }
        }
    }
    if proxy
        .username
        .as_deref()
        .is_some_and(|u| u.chars().any(|c| c.is_control()))
    {
        return Err(anyhow!("代理用户名包含非法控制字符"));
    }
    if proxy
        .password
        .as_deref()
        .is_some_and(|p| p.chars().any(|c| c.is_control()))
    {
        return Err(anyhow!("代理密码包含非法控制字符"));
    }
    let has_user = proxy
        .username
        .as_deref()
        .map(|u| !u.trim().is_empty())
        .unwrap_or(false);
    let has_pass = proxy
        .password
        .as_deref()
        .map(|p| !p.is_empty())
        .unwrap_or(false);
    if has_pass && !has_user {
        return Err(anyhow!("填写密码时必须同时填写用户名"));
    }
    Ok(())
}

pub(crate) fn normalize_and_validate_custom_proxy(
    mut proxy: ProxyServerConfig,
) -> Result<ProxyServerConfig> {
    validate_custom_proxy_fields(&proxy)?;
    proxy.host = proxy.host.trim().to_string();
    proxy.name = proxy.name.trim().to_string();
    proxy.username = proxy
        .username
        .take()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());
    proxy.probe_target = if proxy.protocol == ProxyProtocol::Http {
        crate::proxy_client::normalize_and_validate_probe_target(proxy.probe_target.as_deref())?
    } else {
        None
    };
    proxy.tls_server_name = normalized_tls_server_name(&proxy);
    Ok(proxy)
}

pub(crate) fn is_reserved_rule_id(id: Uuid) -> bool {
    id == DEFAULT_POLICY_RULE_ID || id == SYSTEM_UPDATER_RULE_ID || is_run_session_id(id)
}

pub(crate) fn sanitize_reserved_rule_ids_in_rules(rules: &mut [AppRule]) -> usize {
    let mut used_ids: HashSet<Uuid> = rules
        .iter()
        .map(|r| r.id)
        .filter(|id| !is_reserved_rule_id(*id))
        .collect();
    let mut sanitized = 0usize;
    for rule in rules.iter_mut() {
        if is_reserved_rule_id(rule.id) {
            let mut replacement = Uuid::new_v4();
            while is_reserved_rule_id(replacement) || !used_ids.insert(replacement) {
                replacement = Uuid::new_v4();
            }
            warn!(
                "Rule '{}' used reserved system rule ID; reassigning to {}",
                rule.name, replacement
            );
            rule.id = replacement;
            sanitized += 1;
        }
    }
    sanitized
}

pub(crate) fn sanitize_reserved_rule_ids(cfg: &mut AppConfig) -> usize {
    sanitize_reserved_rule_ids_in_rules(&mut cfg.rules)
}

pub(crate) fn migrate_legacy_external_proxy_rules(cfg: &mut AppConfig) -> (usize, usize) {
    let mut total_changes = 0usize;
    let mut enabled_migrated = 0usize;
    for rule in &mut cfg.rules {
        if let RuleAction::Proxy { proxy_id } = rule.action {
            if proxy_id != BUILTIN_MIHOMO_PROXY_ID {
                rule.action = RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                };
                rule.mihomo_target = Some(custom_proxy_mihomo_name(proxy_id));
                total_changes += 1;
                if rule.enabled {
                    enabled_migrated += 1;
                }
            }
        }
    }
    if let Some(def_id) = cfg.default_proxy_id.take() {
        if cfg.system_updater.fallback_proxy_id.is_none()
            && cfg.proxies.iter().any(|p| p.id == def_id)
        {
            cfg.system_updater.fallback_proxy_id = Some(def_id);
        }
        total_changes += 1;
    }
    (total_changes, enabled_migrated)
}

fn is_loopback_tcp_udp_port_bindable(port: u16) -> bool {
    port != 0
        && std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
        && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
}

pub(crate) fn migrate_wsl_proxy_startup_config(
    config: &mut AppConfig,
    mihomo_cfg: &MihomoConfig,
    relay_port: u16,
    detected_network_mode: antlane_common::ipc::WslNetworkMode,
) -> bool {
    migrate_wsl_proxy_startup_config_with(
        config,
        mihomo_cfg,
        relay_port,
        detected_network_mode,
        is_loopback_tcp_udp_port_bindable,
        crate::mihomo::allocate_loopback_tcp_udp_port,
    )
}

fn migrate_wsl_proxy_startup_config_with<F, A>(
    config: &mut AppConfig,
    mihomo_cfg: &MihomoConfig,
    relay_port: u16,
    detected_network_mode: antlane_common::ipc::WslNetworkMode,
    mut is_port_bindable: F,
    mut allocate_fallback: A,
) -> bool
where
    F: FnMut(u16) -> bool,
    A: FnMut(&HashSet<u16>) -> Result<u16>,
{
    let mut changed = false;
    if config.wsl_proxy.port == 0 {
        config.wsl_proxy.port = 7898;
        changed = true;
    }
    if config.wsl_proxy.enabled {
        let legacy_mixed_port_was_enabled = config.wsl_proxy.port_enabled
            || config.wsl_proxy.mode == antlane_common::WslProxyMode::Port
            || (config.wsl_proxy.mode == antlane_common::WslProxyMode::Auto
                && detected_network_mode == antlane_common::ipc::WslNetworkMode::Mirrored);
        let migrated_from_legacy_without_mixed_port = !legacy_mixed_port_was_enabled;
        if config.wsl_proxy.mode != antlane_common::WslProxyMode::Port {
            config.wsl_proxy.mode = antlane_common::WslProxyMode::Port;
            changed = true;
        }
        if !config.wsl_proxy.port_enabled {
            config.wsl_proxy.port_enabled = true;
            changed = true;
        }
        let mut reserved: HashSet<u16> = HashSet::new();
        if relay_port > 0 {
            reserved.insert(relay_port);
        }
        if mihomo_cfg.mixed_port_enabled && mihomo_cfg.mixed_port > 0 {
            reserved.insert(mihomo_cfg.mixed_port);
        }
        for proxy in &config.proxies {
            if proxy.port > 0 && is_loopback_host_str(&proxy.host) {
                reserved.insert(proxy.port);
            }
        }
        let needs_port_reassignment = reserved.contains(&config.wsl_proxy.port)
            || (migrated_from_legacy_without_mixed_port
                && !is_port_bindable(config.wsl_proxy.port));
        if needs_port_reassignment {
            let original = config.wsl_proxy.port;
            reserved.insert(original);
            let mut replacement = 7898u16;
            let mut found = None;
            for _ in 0..128 {
                if replacement != 0
                    && !reserved.contains(&replacement)
                    && is_port_bindable(replacement)
                {
                    found = Some(replacement);
                    break;
                }
                replacement = replacement.wrapping_add(1);
                if replacement == 0 {
                    replacement = 1;
                }
            }
            if found.is_none() {
                found = allocate_fallback(&reserved).ok();
            }
            if let Some(new_port) = found {
                warn!(
                    "Migrated legacy WSL proxy config: reassigned conflicting mixed port {} -> {}",
                    original, new_port
                );
                config.wsl_proxy.port = new_port;
                changed = true;
            }
        }
    }
    changed
}

fn is_program_data_path(path: &Path) -> bool {
    let Ok(pd) = std::env::var("ProgramData") else {
        return false;
    };
    let norm_pd = crate::wfp::normalize_win_path(Path::new(&pd));
    let norm_path = crate::wfp::normalize_win_path(path);
    !norm_pd.is_empty() && (norm_path == norm_pd || norm_path.starts_with(&format!("{norm_pd}\\")))
}

fn apply_sddl_dacl(target: &Path, sddl: &str) -> Result<()> {
    let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            1, // SDDL_REVISION_1
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        let err = unsafe { GetLastError() };
        return Err(anyhow!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            err
        ));
    }

    let wide_target: Vec<u16> = target
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let set_ok = unsafe {
        SetFileSecurityW(
            wide_target.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd,
        )
    };
    unsafe {
        LocalFree(sd as *mut c_void);
    }
    if set_ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(anyhow!("SetFileSecurityW failed: {}", err));
    }
    Ok(())
}

pub fn harden_admin_only_dir(dir: &Path) -> Result<()> {
    apply_sddl_dacl(dir, "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

pub fn harden_program_data_dir(dir: &Path) {
    if is_program_data_path(dir) {
        if let Err(e) = apply_sddl_dacl(dir, "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)") {
            warn!("Failed hardening ACL on {}: {}", dir.display(), e);
        }
    }
}

pub fn harden_program_data_path(file: &Path) {
    if is_program_data_path(file) {
        if let Err(e) = apply_sddl_dacl(file, "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)") {
            warn!("Failed hardening ACL on {}: {}", file.display(), e);
        }
    }
}

fn save_config(path: &Path, config: &AppConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        harden_program_data_dir(parent);
    }
    let mut disk_cfg = config.clone();
    for proxy in &mut disk_cfg.proxies {
        if let Some(plain) = proxy.password.as_deref().filter(|p| !p.is_empty()) {
            if !plain.starts_with("dpapi:") {
                proxy.password = Some(dpapi_encrypt_local_machine(plain)?);
            }
        }
    }
    let tmp = path.with_extension(format!("{}.json.tmp", std::process::id()));
    let json = serde_json::to_string_pretty(&disk_cfg)?;
    std::fs::write(&tmp, json)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    harden_program_data_path(path);
    Ok(())
}

fn dpapi_encrypt_local_machine(plain: &str) -> Result<String> {
    let bytes = plain.as_bytes();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_LOCAL_MACHINE,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        let err = unsafe { GetLastError() };
        return Err(anyhow!("CryptProtectData failed (win32 error {})", err));
    }
    let encrypted = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let copy = slice.to_vec();
        LocalFree(out_blob.pbData as *mut c_void);
        copy
    };
    Ok(format!("dpapi:{}", base64_encode(&encrypted)))
}

fn dpapi_decrypt_local_machine(stored: &str) -> Option<String> {
    let b64 = stored.strip_prefix("dpapi:")?;
    let cipher = base64_decode(b64)?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cipher.len() as u32,
        pbData: cipher.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        warn!("CryptUnprotectData failed for stored proxy password");
        return None;
    }
    let plain_bytes = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let copy = slice.to_vec();
        LocalFree(out_blob.pbData as *mut c_void);
        copy
    };
    String::from_utf8(plain_bytes).ok()
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'\r' | b'\n' | b' ' => continue,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn should_refresh_dns_caches_after_runtime_dns_change(
    prev_dns_port: Option<u16>,
    next_dns_port: Option<u16>,
    prev_applied_dns: Option<&(MihomoDnsConfig, bool)>,
    next_applied_dns: Option<&(MihomoDnsConfig, bool)>,
) -> bool {
    let dns_port_changed = prev_dns_port != next_dns_port;
    let applied_dns_yaml_changed = match (prev_applied_dns, next_applied_dns) {
        (Some((prev_dns, prev_ipv6)), Some((next_dns, next_ipv6))) => {
            crate::mihomo::dns_affects_runtime_yaml(prev_dns, next_dns)
                || (next_dns.scope != antlane_common::DnsProxyScope::Off && prev_ipv6 != next_ipv6)
        }
        (None, Some((next_dns, _))) => next_dns.scope != antlane_common::DnsProxyScope::Off,
        (Some((prev_dns, _)), None) => prev_dns.scope != antlane_common::DnsProxyScope::Off,
        (None, None) => false,
    };
    dns_port_changed || applied_dns_yaml_changed
}

fn should_refresh_dns_caches_after_mihomo_save(
    prev_cfg: &MihomoConfig,
    next_cfg: &MihomoConfig,
    prev_dns_port: Option<u16>,
    next_dns_port: Option<u16>,
    prev_applied_dns: Option<&(MihomoDnsConfig, bool)>,
    next_applied_dns: Option<&(MihomoDnsConfig, bool)>,
) -> (bool, bool) {
    let dns_yaml_changed = prev_cfg.enabled != next_cfg.enabled
        || crate::mihomo::dns_affects_runtime_yaml(&prev_cfg.dns, &next_cfg.dns);
    let dns_changed = prev_cfg.dns != next_cfg.dns;
    let runtime_dns_changed = should_refresh_dns_caches_after_runtime_dns_change(
        prev_dns_port,
        next_dns_port,
        prev_applied_dns,
        next_applied_dns,
    );
    (
        dns_yaml_changed || dns_changed || runtime_dns_changed,
        dns_yaml_changed || runtime_dns_changed,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use antlane_common::ProxyProtocol;

    #[test]
    fn dpapi_encrypt_decrypt_roundtrip() {
        let secret = "mihomo-in-user-pass-!@#";
        let encrypted = dpapi_encrypt_local_machine(secret).expect("dpapi encrypt");
        assert!(encrypted.starts_with("dpapi:"));
        assert!(!encrypted.contains(secret));
        let decrypted = dpapi_decrypt_local_machine(&encrypted).expect("dpapi decrypt");
        assert_eq!(decrypted, secret);
    }

    #[test]
    fn password_mask_redacts_and_restores_stored_secret() {
        let proxy_id = Uuid::new_v4();
        let stored = ProxyServerConfig {
            id: proxy_id,
            name: "Local".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 7890,
            username: Some("agent".into()),
            password: Some("super-secret-password".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let mut cfg = AppConfig::default();
        cfg.proxies.push(stored.clone());

        let redacted = redact_config_passwords(cfg.clone());
        assert_eq!(redacted.proxies[0].password.as_deref(), Some(PASSWORD_MASK));

        // Same identity (changing non-credential fields like name/udp_enabled) restores password
        let mut same_identity = redacted.proxies[0].clone();
        same_identity.name = "Renamed".into();
        same_identity.udp_enabled = false;
        resolve_masked_password(&mut same_identity, &cfg.proxies).unwrap();
        assert_eq!(
            same_identity.password.as_deref(),
            Some("super-secret-password")
        );

        // Changing host, port, protocol, or username must reject mask reuse
        let mut diff_host = redacted.proxies[0].clone();
        diff_host.host = "10.0.0.2".into();
        assert!(resolve_masked_password(&mut diff_host, &cfg.proxies).is_err());

        let mut diff_port = redacted.proxies[0].clone();
        diff_port.port = 7891;
        assert!(resolve_masked_password(&mut diff_port, &cfg.proxies).is_err());

        let mut diff_proto = redacted.proxies[0].clone();
        diff_proto.protocol = ProxyProtocol::Http;
        assert!(resolve_masked_password(&mut diff_proto, &cfg.proxies).is_err());

        let mut diff_user = redacted.proxies[0].clone();
        diff_user.username = Some("other".into());
        assert!(resolve_masked_password(&mut diff_user, &cfg.proxies).is_err());

        // TLS downgrade (or enabling TLS / changing HTTP SNI) must also reject mask reuse
        let mut socks_tls_stored = stored.clone();
        socks_tls_stored.tls = true;
        let socks_tls_redacted = redact_config_passwords(AppConfig {
            proxies: vec![socks_tls_stored.clone()],
            ..AppConfig::default()
        });
        let mut socks_downgraded = socks_tls_redacted.proxies[0].clone();
        socks_downgraded.tls = false;
        assert!(resolve_masked_password(&mut socks_downgraded, &[socks_tls_stored]).is_err());

        let mut tls_stored = stored;
        tls_stored.protocol = ProxyProtocol::Http;
        tls_stored.tls = true;
        tls_stored.tls_server_name = Some("Edge.Example.Com".into());
        let tls_redacted = redact_config_passwords(AppConfig {
            proxies: vec![tls_stored.clone()],
            ..AppConfig::default()
        });
        let mut same_tls_case = tls_redacted.proxies[0].clone();
        same_tls_case.tls_server_name = Some("  edge.example.com  ".into());
        resolve_masked_password(&mut same_tls_case, &[tls_stored.clone()]).unwrap();
        assert_eq!(
            same_tls_case.password.as_deref(),
            Some("super-secret-password")
        );

        let mut downgraded_tls = tls_redacted.proxies[0].clone();
        downgraded_tls.tls = false;
        downgraded_tls.tls_server_name = None;
        assert!(resolve_masked_password(&mut downgraded_tls, &[tls_stored.clone()]).is_err());

        let mut changed_sni = tls_redacted.proxies[0].clone();
        changed_sni.tls_server_name = Some("other.example.com".into());
        assert!(resolve_masked_password(&mut changed_sni, &[tls_stored]).is_err());

        // Unknown proxy ID with mask must also reject
        let mut unknown_id = redacted.proxies[0].clone();
        unknown_id.id = Uuid::new_v4();
        assert!(resolve_masked_password(&mut unknown_id, &cfg.proxies).is_err());
    }

    #[test]
    fn load_config_distinguishes_not_found_valid_empty_and_corrupted() {
        let dir = std::env::temp_dir().join(format!("antlane_cfg_state_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("missing.json");
        assert!(matches!(
            load_config_state(&missing),
            ConfigLoadState::NotFound
        ));

        let empty_valid = dir.join("empty.json");
        std::fs::write(&empty_valid, "{}").unwrap();
        assert!(matches!(
            load_config_state(&empty_valid),
            ConfigLoadState::Loaded {
                has_dpapi_decrypt_failure: false,
                ..
            }
        ));

        let dpapi_fail = dir.join("dpapi_fail.json");
        let proxy_id = Uuid::new_v4();
        std::fs::write(
            &dpapi_fail,
            serde_json::json!({
                "proxies": [{
                    "id": proxy_id,
                    "name": "Encrypted",
                    "protocol": "socks5",
                    "host": "127.0.0.1",
                    "port": 7898,
                    "password": "dpapi:not-valid-base64",
                    "udp_enabled": true
                }]
            })
            .to_string(),
        )
        .unwrap();
        assert!(matches!(
            load_config_state(&dpapi_fail),
            ConfigLoadState::Loaded {
                has_dpapi_decrypt_failure: true,
                ..
            }
        ));
        assert!(!should_persist_startup_migration(false, true));
        assert!(!should_persist_startup_migration(true, false));
        assert!(should_persist_startup_migration(false, false));

        let corrupted = dir.join("corrupted.json");
        std::fs::write(&corrupted, "{not valid json").unwrap();
        assert!(matches!(
            load_config_state(&corrupted),
            ConfigLoadState::Failed(_)
        ));

        assert!(!should_sweep_wfp_on_startup(true, false));
        assert!(!should_sweep_wfp_on_startup(true, true));
        assert!(!should_sweep_wfp_on_startup(false, true));
        assert!(should_sweep_wfp_on_startup(false, false));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_proxy_does_not_mutate_production_health() {
        let dir = std::env::temp_dir().join(format!("antlane_test_proxy_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let proxy_id = Uuid::new_v4();
        let stored_proxy = ProxyServerConfig {
            id: proxy_id,
            name: "Prod".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 1,
            username: None,
            password: None,
            udp_enabled: false,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let mut cfg = AppConfig::default();
        cfg.proxies.push(stored_proxy.clone());
        save_config(&cfg_path, &cfg).unwrap();

        let process_tree = Arc::new(ProcessTreeTracker::new());
        let events = Arc::new(RingEventSink::new(10));
        let mut initial_health = HashMap::new();
        initial_health.insert(
            proxy_id,
            ProxyHealthStatus {
                proxy_id,
                healthy: true,
                latency_ms: Some(12),
                last_checked_ms: 100,
                last_error: None,
            },
        );
        let mihomo_pid = Arc::new(AtomicU32::new(0));
        let mihomo = MihomoManager::new(&cfg_path, Arc::clone(&mihomo_pid));
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(initial_health),
            process_tree,
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: events.clone(),
            next_event_id: std::sync::atomic::AtomicU64::new(0),
            next_flow_id: std::sync::atomic::AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid,
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        });
        let engine = AntlaneEngine {
            config_path: cfg_path,
            state: Arc::clone(&state),
            mihomo,
            traffic_stats: Arc::clone(&state.traffic_stats),
            events,
            windivert_loaded: AtomicBool::new(false),
            windivert_error: RwLock::new(None),
            config_error: RwLock::new(None),
            interceptor: AsyncMutex::new(None),
            wfp: AsyncMutex::new(None),
            wfp_sync_backend: WfpSyncBackend::Mock {
                next_error: RwLock::new(None),
            },
            wfp_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            wfp_error: RwLock::new(None),
            wfp_filters: RwLock::new(Vec::new()),
            wfp_applied_default_gateways: RwLock::new(WfpAppliedGatewayState::Unsynced),
            github_bridges: AsyncMutex::new(HashMap::new()),
            mixed_events: Arc::new(RingEventSink::new(1000)),
            next_mixed_event_id: AtomicU64::new(0),
            seen_mixed_event_ids: Mutex::new(HashSet::new()),
            rule_mutation_lock: AsyncMutex::new(()),
            wsl_runtime_lock: AsyncMutex::new(()),
            shutting_down: AtomicBool::new(false),
            mihomo_policy_resync: Mutex::new(MihomoPolicyResyncState::default()),
            mihomo_core_update_progress: Arc::new(RwLock::new(MihomoCoreUpdateProgress::default())),
            mihomo_core_update_running: Arc::new(AtomicBool::new(false)),
            started_at_ms: 0,
            presets: RwLock::new(default_fallback_preset_registry()),
            automation_summary: RwLock::new(AutomationRuntimeSummary::default()),
            emergency_unlock_in_progress: AtomicBool::new(false),
            bg_tasks: Mutex::new(Vec::new()),
        };

        let probe = engine.test_proxy(&stored_proxy).await.unwrap();
        assert!(!probe.healthy);

        let prod_health = engine.state.health.read().unwrap().get(&proxy_id).cloned().unwrap();
        assert!(prod_health.healthy);
        assert_eq!(prod_health.latency_ms, Some(12));
        assert_eq!(prod_health.last_error, None);

        let mut bad_http = stored_proxy.clone();
        bad_http.protocol = ProxyProtocol::Http;
        bad_http.probe_target = Some("invalid-no-port".into());
        assert!(engine.test_proxy(&bad_http).await.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_rule_target_rejects_self_and_system_dirs() {
        assert!(validate_rule_target(MatchMode::ProcessName, "antlane-service.exe", None).is_err());
        assert!(validate_rule_target(MatchMode::ProcessName, "antlane.exe", None).is_err());
        assert!(validate_rule_target(MatchMode::ProcessName, "mihomo.exe", None).is_err());
        assert!(validate_rule_target(
            MatchMode::ExecutablePath,
            r"d:\tools\custom-core.exe",
            Some(Path::new(r"D:\Tools\custom-core.exe"))
        )
        .is_err());
        assert!(validate_rule_target(MatchMode::ExecutablePath, "foo.exe", None).is_err());
        assert!(validate_rule_target(MatchMode::ExecutablePath, "c:foo.exe", None).is_err());
        assert!(validate_rule_target(MatchMode::ExecutablePath, r"c:\apps\..\antlane.exe", None).is_err());
        assert!(validate_rule_target(MatchMode::ExecutablePath, r"C:\B.msix", None).is_err());
        assert!(validate_rule_target(MatchMode::ExecutablePath, r"C:\A.msixbundle", None).is_err());
        assert!(validate_rule_target(MatchMode::ExecutablePath, r"C:\App.lnk", None).is_err());
        assert!(validate_rule_target(MatchMode::ExecutablePath, r"d:\apps\cursor\cursor.exe", None).is_ok());
        assert!(validate_rule_target(MatchMode::DirectoryPrefix, "c:\\windows\\system32\\", None).is_err());
        assert!(validate_rule_target(MatchMode::DirectoryPrefix, "d:\\", None).is_err());
        assert!(validate_rule_target(MatchMode::DirectoryPrefix, ".", None).is_err());
        assert!(validate_rule_target(MatchMode::DirectoryPrefix, r"relative\dir\", None).is_err());
        assert!(validate_rule_target(MatchMode::DirectoryPrefix, r"c:foo\", None).is_err());
        assert!(validate_rule_target(MatchMode::DirectoryPrefix, r"\\?\c:\", None).is_err());
        assert!(validate_rule_target(MatchMode::DirectoryPrefix, r"c:\apps\..\windows\system32\", None).is_err());
        assert!(validate_rule_target(MatchMode::DirectoryPrefix, "c:\\users\\alice\\desktop\\", None).is_err());
        assert!(validate_rule_target(MatchMode::DirectoryPrefix, "d:\\apps\\cursor\\", None).is_ok());
        assert!(validate_rule_target(MatchMode::ProcessName, "curl.exe", None).is_ok());
    }

    #[test]
    fn config_needs_wfp_keeps_missing_configured_targets_protected() {
        let proxy_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "ProcOnly".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "curl.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy { proxy_id },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        });
        assert!(!config_needs_wfp(&cfg, None));

        let dir = std::env::temp_dir().join(format!("antlane_needs_wfp_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("app.exe");
        std::fs::write(&exe, b"").unwrap();

        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "ExeRule".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: exe.to_string_lossy().into_owned(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Proxy { proxy_id },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        });
        assert!(config_needs_wfp(&cfg, None));
        assert!(!config_needs_wfp(&cfg, Some(&exe)));

        // Even when the configured EXE temporarily disappears (e.g. during an app upgrade),
        // config_needs_wfp must stay true so startup/sync preserves old persistent WFP filters.
        std::fs::remove_file(&exe).unwrap();
        assert!(config_needs_wfp(&cfg, None));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disable_all_kill_switches_in_config_disables_locks_and_blocks_preserving_dpapi() {
        let dir = std::env::temp_dir().join(format!("antlane_cfg_unlock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let proxy_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        cfg.proxies.push(ProxyServerConfig {
            id: proxy_id,
            name: "Local".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 7890,
            username: None,
            password: Some("dpapi:ZmFrZWNpcGhlcg==".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        });
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "ProxyLocked".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"d:\apps\tool.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy { proxy_id },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        });
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "HardBlock".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"d:\apps\blocked.exe".into(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        });
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "DirectRule".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "curl.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        });

        save_config(&cfg_path, &cfg).unwrap();
        let modified = AntlaneEngine::disable_all_kill_switches_in_config(Some(cfg_path.clone())).unwrap();
        assert_eq!(modified, 2);

        let updated: AppConfig =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(updated.proxies[0].password.as_deref(), Some("dpapi:ZmFrZWNpcGhlcg=="));
        assert!(updated.rules[0].enabled);
        assert!(!updated.rules[0].kill_switch);
        assert!(!updated.rules[1].enabled);
        assert!(!updated.rules[1].kill_switch);
        assert!(updated.rules[2].enabled);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sddl_descriptor_parses_cleanly() {
        let temp_dir = std::env::temp_dir().join(format!("antlane_acl_test_{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let test_file = temp_dir.join("acl_check.json");
        std::fs::write(&test_file, b"{}").unwrap();
        // Verify SDDL string compiles cleanly in Windows API (even if non-admin lacks WRITE_DAC on temp)
        let wide_sddl: Vec<u16> = "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0);
        assert!(!sd.is_null());
        unsafe { LocalFree(sd as *mut c_void) };
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn program_data_path_enforces_directory_boundary() {
        if let Ok(pd) = std::env::var("ProgramData") {
            let inside = PathBuf::from(&pd).join("Antlane").join("config.json");
            let sibling = PathBuf::from(format!("{pd}Backup")).join("config.json");
            assert!(is_program_data_path(&inside));
            assert!(!is_program_data_path(&sibling));
        }
    }

    #[test]
    fn builtin_mihomo_rule_keeps_v01_app_config_schema_compatible() {
        let mut cfg = AppConfig::default();
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "Cursor".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"d:\apps\cursor\cursor.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        });
        assert!(config_references_builtin_mihomo(&cfg));
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(!json.contains("mihomo_target"));
        let parsed: AppConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, cfg);
        assert!(crate::wfp::is_protected_executable(Path::new(
            r"C:\Program Files\Antlane\mihomo.exe"
        )));

        let bound_id = Uuid::new_v4();
        let rules = vec![
            AppRule {
                id: bound_id,
                name: "Claude".into(),
                enabled: true,
                match_mode: MatchMode::ExecutablePath,
                pattern: r"d:\apps\claude\claude.exe".into(),
                include_children: true,
                kill_switch: true,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: Some("🇺🇸 美国节点".into()),
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
            },
            AppRule {
                id: Uuid::new_v4(),
                name: "Disabled".into(),
                enabled: false,
                match_mode: MatchMode::ProcessName,
                pattern: "disabled.exe".into(),
                include_children: false,
                kill_switch: true,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: Some("DIRECT".into()),
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
            },
        ];
        let bindings = extract_mihomo_rule_bindings(&rules);
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].rule_id, bound_id);
        assert_eq!(bindings[0].target, "🇺🇸 美国节点");
    }

    #[tokio::test]
    async fn pause_transition_holds_wfp_lock_blocking_concurrent_sync_from_repermitting() {
        #[derive(Default)]
        struct FakeWfp {
            permits_installed: bool,
            fail_revoke: bool,
        }

        let wfp_lock = Arc::new(AsyncMutex::new(FakeWfp {
            permits_installed: true,
            fail_revoke: false,
        }));
        let engine_enabled = Arc::new(RwLock::new(true));
        let (start_tx, start_rx) = std::sync::mpsc::channel::<()>();
        let (contending_tx, contending_rx) = std::sync::mpsc::channel::<()>();
        let observed_permits_history = Arc::new(Mutex::new(Vec::new()));

        let sync_wfp = Arc::clone(&wfp_lock);
        let sync_enabled = Arc::clone(&engine_enabled);
        let sync_history = Arc::clone(&observed_permits_history);

        // Real OS thread contending on the same AsyncMutex so an early unlock fails deterministically
        // regardless of Tokio runtime flavor.
        let concurrent_sync = std::thread::spawn(move || {
            start_rx.recv().unwrap();
            assert!(
                sync_wfp.try_lock().is_err(),
                "wfp_lock must still be held while pause commits state"
            );
            contending_tx.send(()).unwrap();
            let mut guard = sync_wfp.blocking_lock();
            let enabled_seen = *sync_enabled.read().unwrap();
            guard.permits_installed = enabled_seen;
            sync_history.lock().unwrap().push((enabled_seen, guard.permits_installed));
        });

        let commit_enabled = Arc::clone(&engine_enabled);
        let commit_wfp_check = Arc::clone(&wfp_lock);
        run_engine_toggle_in_wfp_critical_section(
            &wfp_lock,
            |wfp| {
                wfp.permits_installed = false;
                start_tx.send(()).unwrap();
                Ok(())
            },
            || {
                contending_rx.recv().unwrap();
                std::thread::sleep(Duration::from_millis(20));
                assert!(
                    commit_wfp_check.try_lock().is_err(),
                    "wfp_lock must not be released before engine_enabled=false is committed"
                );
                *commit_enabled.write().unwrap() = false;
                Ok(())
            },
            |_| Ok(()),
            |wfp| {
                wfp.permits_installed = *commit_enabled.read().unwrap();
                Ok(())
            },
        )
        .await
        .unwrap();

        concurrent_sync.join().unwrap();

        let history = observed_permits_history.lock().unwrap();
        assert_eq!(history.as_slice(), &[(false, false)]);
        assert!(!wfp_lock.lock().await.permits_installed);

        // If pre_commit revocation fails, engine_enabled must stay true (fail-closed).
        *engine_enabled.write().unwrap() = true;
        wfp_lock.lock().await.permits_installed = true;
        wfp_lock.lock().await.fail_revoke = true;
        let commit_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let commit_flag = Arc::clone(&commit_called);
        let err = run_engine_toggle_in_wfp_critical_section(
            &wfp_lock,
            |wfp| {
                if wfp.fail_revoke {
                    Err(anyhow!("simulated revoke failure"))
                } else {
                    Ok(())
                }
            },
            || {
                commit_flag.store(true, Ordering::SeqCst);
                *engine_enabled.write().unwrap() = false;
                Ok(())
            },
            |_| Ok(()),
            |_| Ok(()),
        )
        .await;
        assert!(err.is_err());
        assert!(!commit_called.load(Ordering::SeqCst));
        assert!(*engine_enabled.read().unwrap());
    }

    #[tokio::test]
    async fn pause_save_failure_restores_dynamic_permits_and_surfaces_recovery_error() {
        #[derive(Default)]
        struct FakeWfp {
            permits_installed: bool,
        }

        let wfp_lock = Arc::new(AsyncMutex::new(FakeWfp {
            permits_installed: true,
        }));
        let engine_enabled = Arc::new(RwLock::new(true));

        // 1. save_config fails after permits are revoked -> rollback_on_commit_err restores permits inside same critical section
        let check_lock = Arc::clone(&wfp_lock);
        let err1 = run_engine_toggle_in_wfp_critical_section(
            &wfp_lock,
            |wfp| {
                wfp.permits_installed = false;
                Ok(())
            },
            || Err(anyhow!("disk full saving config")),
            |wfp| {
                assert!(
                    check_lock.try_lock().is_err(),
                    "wfp_lock must still be held while restoring permits"
                );
                wfp.permits_installed = *engine_enabled.read().unwrap();
                Ok(())
            },
            |_| panic!("sync_after_commit must not run when commit failed"),
        )
        .await
        .unwrap_err();
        assert!(err1.to_string().contains("disk full saving config"));
        assert!(*engine_enabled.read().unwrap());
        assert!(wfp_lock.lock().await.permits_installed);

        // 2. Both save_config AND permit restoration fail -> error carries both failures so UI shows WFP mismatch
        let err2 = run_engine_toggle_in_wfp_critical_section(
            &wfp_lock,
            |wfp| {
                wfp.permits_installed = false;
                Ok(())
            },
            || Err(anyhow!("disk full saving config")),
            |_| Err(anyhow!("BFE busy restoring permits")),
            |_| Ok(()),
        )
        .await
        .unwrap_err();
        let msg2 = err2.to_string();
        assert!(msg2.contains("disk full saving config"));
        assert!(msg2.contains("BFE busy restoring permits"));
    }

    #[tokio::test]
    async fn engine_toggle_records_state_change_even_if_post_commit_wfp_sync_fails() {
        #[derive(Default)]
        struct FakeWfp {
            permits_installed: bool,
        }

        let wfp_lock = Arc::new(AsyncMutex::new(FakeWfp {
            permits_installed: true,
        }));
        let engine_enabled = Arc::new(RwLock::new(true));

        // 1. commit_state succeeds (true -> false), but sync_after_commit fails:
        //    cur_enabled != prev_enabled must still hold so DNS cache flush still fires.
        let prev_enabled = *engine_enabled.read().unwrap();
        let toggle_res = run_engine_toggle_in_wfp_critical_section(
            &wfp_lock,
            |wfp| {
                wfp.permits_installed = false;
                Ok(())
            },
            || {
                *engine_enabled.write().unwrap() = false;
                Ok(())
            },
            |_| Ok(()),
            |_| Err(anyhow!("配置已保存，但 WFP 内核同步失败: missing target.exe")),
        )
        .await;
        let cur_enabled = *engine_enabled.read().unwrap();
        assert!(toggle_res.is_err());
        assert_ne!(cur_enabled, prev_enabled);
        assert!(!cur_enabled);

        // 2. commit_state fails -> cur_enabled == prev_enabled (no spurious DNS flush).
        *engine_enabled.write().unwrap() = true;
        let prev_enabled_2 = *engine_enabled.read().unwrap();
        let err_commit = run_engine_toggle_in_wfp_critical_section(
            &wfp_lock,
            |wfp| {
                wfp.permits_installed = false;
                Ok(())
            },
            || Err(anyhow!("disk full")),
            |wfp| {
                wfp.permits_installed = true;
                Ok(())
            },
            |_| Ok(()),
        )
        .await;
        let cur_enabled_2 = *engine_enabled.read().unwrap();
        assert!(err_commit.is_err());
        assert_eq!(cur_enabled_2, prev_enabled_2);
        assert!(cur_enabled_2);
    }

    #[test]
    fn migrate_legacy_external_proxy_rules_rewrites_rules_and_clears_default_proxy() {
        let ext_id = Uuid::new_v4();
        let disabled_ext_id = Uuid::new_v4();
        let mut cfg = AppConfig {
            default_proxy_id: Some(ext_id),
            rules: vec![
                AppRule {
                    id: Uuid::new_v4(),
                    name: "LegacyEnabled".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "curl.exe".into(),
                    include_children: true,
                    kill_switch: true,
                    action: RuleAction::Proxy { proxy_id: ext_id },
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
                AppRule {
                    id: Uuid::new_v4(),
                    name: "LegacyDisabled".into(),
                    enabled: false,
                    match_mode: MatchMode::ProcessName,
                    pattern: "wget.exe".into(),
                    include_children: false,
                    kill_switch: false,
                    action: RuleAction::Proxy {
                        proxy_id: disabled_ext_id,
                    },
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
                AppRule {
                    id: Uuid::new_v4(),
                    name: "AlreadyBuiltin".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "node.exe".into(),
                    include_children: true,
                    kill_switch: true,
                    action: RuleAction::Proxy {
                        proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    },
                    mihomo_target: Some("HK-Group".into()),
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
                AppRule {
                    id: Uuid::new_v4(),
                    name: "DirectRule".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "ping.exe".into(),
                    include_children: false,
                    kill_switch: false,
                    action: RuleAction::Direct,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
                AppRule {
                    id: Uuid::new_v4(),
                    name: "BlockRule".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "telemetry.exe".into(),
                    include_children: true,
                    kill_switch: true,
                    action: RuleAction::Block,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
            ],
            ..AppConfig::default()
        };

        let (total, enabled_migrated) = migrate_legacy_external_proxy_rules(&mut cfg);
        assert_eq!(total, 3);
        assert_eq!(enabled_migrated, 1);
        assert_eq!(cfg.default_proxy_id, None);
        assert_eq!(cfg.system_updater.target_override, None);
        assert_eq!(cfg.system_updater.fallback_proxy_id, None);
        assert_eq!(
            cfg.rules[0].action,
            RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID
            }
        );
        assert_eq!(
            cfg.rules[0].mihomo_target,
            Some(custom_proxy_mihomo_name(ext_id))
        );
        assert_eq!(
            cfg.rules[1].action,
            RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID
            }
        );
        assert_eq!(
            cfg.rules[1].mihomo_target,
            Some(custom_proxy_mihomo_name(disabled_ext_id))
        );
        assert_eq!(cfg.rules[2].mihomo_target.as_deref(), Some("HK-Group"));
        assert_eq!(cfg.rules[3].action, RuleAction::Direct);
        assert_eq!(cfg.rules[4].action, RuleAction::Block);

        // Idempotent second run
        assert_eq!(migrate_legacy_external_proxy_rules(&mut cfg), (0, 0));
    }

    #[test]
    fn validate_custom_proxy_fields_rejects_malformed_and_reserved_inputs() {
        let valid_v4 = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "US Residential".into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.10".into(),
            port: 1080,
            username: Some("alice".into()),
            password: Some("pass".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        assert!(validate_custom_proxy_fields(&valid_v4).is_ok());

        let valid_v6 = ProxyServerConfig {
            host: "[2001:db8::1]".into(),
            username: None,
            password: None,
            ..valid_v4.clone()
        };
        assert!(validate_custom_proxy_fields(&valid_v6).is_ok());

        let valid_domain = ProxyServerConfig {
            host: "proxy.example.com".into(),
            username: None,
            password: None,
            ..valid_v4.clone()
        };
        assert!(validate_custom_proxy_fields(&valid_domain).is_ok());

        let reserved_id = ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            ..valid_v4.clone()
        };
        assert!(validate_custom_proxy_fields(&reserved_id).is_err());

        let with_port = ProxyServerConfig {
            host: "1.2.3.4:1080".into(),
            ..valid_v4.clone()
        };
        assert!(validate_custom_proxy_fields(&with_port).is_err());

        let with_scheme = ProxyServerConfig {
            host: "socks5://1.2.3.4".into(),
            ..valid_v4.clone()
        };
        assert!(validate_custom_proxy_fields(&with_scheme).is_err());

        let ctrl_host = ProxyServerConfig {
            host: "1.2.3.4\n".into(),
            ..valid_v4.clone()
        };
        assert!(validate_custom_proxy_fields(&ctrl_host).is_err());

        let pass_without_user = ProxyServerConfig {
            username: Some("   ".into()),
            password: Some("secret".into()),
            ..valid_v4.clone()
        };
        assert!(validate_custom_proxy_fields(&pass_without_user).is_err());

        let leading_ctrl_host = ProxyServerConfig {
            host: "\r\n198.51.100.10".into(),
            ..valid_v4.clone()
        };
        assert!(normalize_and_validate_custom_proxy(leading_ctrl_host).is_err());

        let trailing_ctrl_name = ProxyServerConfig {
            name: "MyServer\n".into(),
            ..valid_v4.clone()
        };
        assert!(normalize_and_validate_custom_proxy(trailing_ctrl_name).is_err());

        let spaces_trimmed = ProxyServerConfig {
            host: "  198.51.100.10  ".into(),
            name: "  MyServer  ".into(),
            username: Some("  alice  ".into()),
            ..valid_v4.clone()
        };
        let normalized = normalize_and_validate_custom_proxy(spaces_trimmed).unwrap();
        assert_eq!(normalized.host, "198.51.100.10");
        assert_eq!(normalized.name, "MyServer");
        assert_eq!(normalized.username.as_deref(), Some("alice"));

        let http_tls_normalized = normalize_and_validate_custom_proxy(ProxyServerConfig {
            protocol: ProxyProtocol::Http,
            tls: true,
            tls_server_name: Some("  Edge.Example.COM  ".into()),
            ..valid_v4.clone()
        })
        .unwrap();
        assert!(http_tls_normalized.tls);
        assert_eq!(
            http_tls_normalized.tls_server_name.as_deref(),
            Some("edge.example.com")
        );

        let socks_tls_custom_sni = ProxyServerConfig {
            protocol: ProxyProtocol::Socks5,
            tls: true,
            tls_server_name: Some("Edge.Example.COM".into()),
            ..valid_v4.clone()
        };
        assert!(
            normalize_and_validate_custom_proxy(socks_tls_custom_sni).is_err(),
            "SOCKS5 over TLS must reject custom SNI because mihomo ignores it"
        );

        let socks_tls_host_only = normalize_and_validate_custom_proxy(ProxyServerConfig {
            protocol: ProxyProtocol::Socks5,
            host: "socks.example.com".into(),
            tls: true,
            tls_server_name: Some("   ".into()),
            ..valid_v4.clone()
        })
        .unwrap();
        assert!(socks_tls_host_only.tls);
        assert_eq!(socks_tls_host_only.tls_server_name, None);

        let tls_disabled_clears_sni = normalize_and_validate_custom_proxy(ProxyServerConfig {
            protocol: ProxyProtocol::Http,
            tls: false,
            tls_server_name: Some("ignored.example.com".into()),
            ..valid_v4.clone()
        })
        .unwrap();
        assert!(!tls_disabled_clears_sni.tls);
        assert_eq!(tls_disabled_clears_sni.tls_server_name, None);

        for bad_sni in [
            "1.2.3.4",
            "https://edge.example.com",
            "edge.example.com:443",
            "edge.example.com/path",
            "edge example.com",
            "-bad.example.com",
            "bad\n.example.com",
        ] {
            let candidate = ProxyServerConfig {
                protocol: ProxyProtocol::Http,
                tls: true,
                tls_server_name: Some(bad_sni.into()),
                ..valid_v4.clone()
            };
            assert!(
                normalize_and_validate_custom_proxy(candidate).is_err(),
                "expected invalid SNI {bad_sni:?} to fail validation"
            );
        }

        let b_plain = ProxyServerConfig {
            protocol: ProxyProtocol::Http,
            ..valid_v4.clone()
        };
        let b_tls = ProxyServerConfig {
            tls: true,
            tls_server_name: Some("Edge.Example.Com".into()),
            ..b_plain.clone()
        };
        let b_tls_norm = ProxyServerConfig {
            tls: true,
            tls_server_name: Some("  edge.example.com ".into()),
            ..b_plain.clone()
        };
        assert!(!proxy_bridge_config_eq(&b_plain, &b_tls));
        assert!(proxy_bridge_config_eq(&b_tls, &b_tls_norm));
    }

    fn make_test_shared_state(initial_cfg: AppConfig) -> Arc<SharedInterceptorState> {
        let process_tree = Arc::new(ProcessTreeTracker::new());
        process_tree.update_rules(&initial_cfg.rules);
        let compiled_lan_targets =
            compile_valid_lan_targets(&initial_cfg.direct_bypass.lan_targets);
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        Arc::new(SharedInterceptorState {
            config: RwLock::new(initial_cfg),
            health: RwLock::new(HashMap::new()),
            process_tree,
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: Arc::new(RingEventSink::new(32)),
            next_event_id: std::sync::atomic::AtomicU64::new(0),
            next_flow_id: std::sync::atomic::AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid: Arc::new(AtomicU32::new(0)),
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(compiled_lan_targets),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        })
    }

    #[tokio::test]
    async fn backup_restore_updates_process_tree_and_enforces_wfp_revoke_guard() {
        #[derive(Default)]
        struct FakeWfp {
            permits_installed: bool,
            fail_revoke: bool,
        }

        let restored_rule = AppRule {
            id: Uuid::new_v4(),
            name: "CurlProxy".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "antlane-backup-test-proc.exe".into(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        };
        let test_proc = crate::process_tree::ProcessRecord {
            pid: 999901,
            creation_time: 12345,
            parent_pid: 4,
            exe_path: "c:\\tools\\antlane-backup-test-proc.exe".into(),
            exe_name: "antlane-backup-test-proc.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            matched_rule_id: None,
            strict_conflict_blocked: false,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: std::time::Instant::now(),
            exited: false,
        };

        // 1. Disabling engine via restore when revoke_dynamic_permits fails:
        //    engine_enabled must remain true, while restored rules still update process_tree.
        let state1 = make_test_shared_state(AppConfig::default());
        assert!(state1
            .process_tree
            .resolve_record(test_proc.clone())
            .is_none());
        let wfp1 = AsyncMutex::new(FakeWfp {
            permits_installed: true,
            fail_revoke: true,
        });
        let err_slot1 = RwLock::new(Some("old config error".to_string()));
        let target1 = AppConfig {
            engine_enabled: false,
            rules: vec![restored_rule.clone()],
            ..AppConfig::default()
        };
        let staged1 = AppConfig {
            engine_enabled: true,
            ..target1.clone()
        };
        let disk_cfg1 = Mutex::new(staged1.clone());
        let policy_rx1 = state1.policy_tx.subscribe();

        let warnings1 = apply_backup_app_config_in_wfp_critical_section(
            &wfp1,
            &state1,
            &err_slot1,
            target1,
            staged1,
            true,
            |wfp| {
                if wfp.fail_revoke {
                    return Err(anyhow!("BFE revoke error"));
                }
                wfp.permits_installed = false;
                Ok(())
            },
            |cfg| {
                *disk_cfg1.lock().unwrap() = cfg.clone();
                Ok(())
            },
            |wfp| {
                wfp.permits_installed = state1.config.read().unwrap().engine_enabled;
                Ok(())
            },
            |_| {},
        )
        .await;

        assert!(state1.config.read().unwrap().engine_enabled);
        assert!(disk_cfg1.lock().unwrap().engine_enabled);
        assert!(err_slot1.read().unwrap().is_none());
        assert!(policy_rx1.has_changed().unwrap());
        assert_eq!(
            state1
                .process_tree
                .resolve_record(test_proc.clone())
                .map(|r| r.rule.id),
            Some(restored_rule.id)
        );
        assert!(warnings1.iter().any(|w| w.code == "wfp_sync_failed"));

        // 2. Disabling engine via restore when revoke_dynamic_permits succeeds:
        //    engine_enabled transitions to false and process_tree updates.
        let state2 = make_test_shared_state(AppConfig::default());
        let wfp2 = AsyncMutex::new(FakeWfp {
            permits_installed: true,
            fail_revoke: false,
        });
        let err_slot2 = RwLock::new(None);
        let target2 = AppConfig {
            engine_enabled: false,
            rules: vec![restored_rule.clone()],
            ..AppConfig::default()
        };
        let staged2 = AppConfig {
            engine_enabled: true,
            ..target2.clone()
        };
        let disk_cfg2 = Mutex::new(staged2.clone());

        let warnings2 = apply_backup_app_config_in_wfp_critical_section(
            &wfp2,
            &state2,
            &err_slot2,
            target2,
            staged2,
            true,
            |wfp| {
                wfp.permits_installed = false;
                Ok(())
            },
            |cfg| {
                *disk_cfg2.lock().unwrap() = cfg.clone();
                Ok(())
            },
            |wfp| {
                wfp.permits_installed = state2.config.read().unwrap().engine_enabled;
                Ok(())
            },
            |_| {},
        )
        .await;

        assert!(warnings2.is_empty());
        assert!(!state2.config.read().unwrap().engine_enabled);
        assert!(!disk_cfg2.lock().unwrap().engine_enabled);
        assert!(!wfp2.lock().await.permits_installed);
        assert_eq!(
            state2
                .process_tree
                .resolve_record(test_proc)
                .map(|r| r.rule.id),
            Some(restored_rule.id)
        );
    }

    #[test]
    fn backup_export_authorization_requires_elevation_only_for_encrypted_backup() {
        assert!(ensure_backup_export_authorized(true, false).is_err());
        assert!(ensure_backup_export_authorized(true, true).is_ok());
        assert!(ensure_backup_export_authorized(false, false).is_ok());
        assert!(ensure_backup_export_authorized(false, true).is_ok());
    }

    #[tokio::test]
    async fn rule_mutation_lock_serializes_engine_toggle_and_backup_restore() {
        let lock = Arc::new(AsyncMutex::new(()));
        let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let g1 = lock.lock().await;
        log.lock().unwrap().push("restore_begin");

        let lock2 = Arc::clone(&lock);
        let log2 = Arc::clone(&log);
        let toggle_task = tokio::spawn(async move {
            let _g2 = lock2.lock().await;
            log2.lock().unwrap().push("toggle_begin");
            log2.lock().unwrap().push("toggle_end");
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(*log.lock().unwrap(), vec!["restore_begin"]);
        log.lock().unwrap().push("restore_end");
        drop(g1);

        toggle_task.await.unwrap();
        assert_eq!(
            *log.lock().unwrap(),
            vec!["restore_begin", "restore_end", "toggle_begin", "toggle_end"]
        );
    }

    #[test]
    fn should_refresh_dns_caches_detects_dns_port_change_on_identical_retry_config() {
        let mut off_cfg = MihomoConfig::default();
        off_cfg.enabled = true;
        off_cfg.dns.scope = antlane_common::DnsProxyScope::Off;

        // Manual retry succeeds with identical Off config while retiring active DNS port 19053 -> None
        assert_eq!(
            should_refresh_dns_caches_after_mihomo_save(
                &off_cfg,
                &off_cfg,
                Some(19053),
                None,
                None,
                None,
            ),
            (true, true)
        );

        // Same-port manual retry switches controller from FakeIp -> RedirHost -> must flush Fake-IP cache
        let mut fake_ip_dns = MihomoDnsConfig::default();
        fake_ip_dns.scope = antlane_common::DnsProxyScope::SystemTransparent;
        fake_ip_dns.enhanced_mode = antlane_common::DnsEnhancedMode::FakeIp;

        let mut redir_host_dns = fake_ip_dns.clone();
        redir_host_dns.enhanced_mode = antlane_common::DnsEnhancedMode::RedirHost;

        let mut redir_cfg = MihomoConfig::default();
        redir_cfg.enabled = true;
        redir_cfg.dns = redir_host_dns.clone();

        let prev_fake_state = (fake_ip_dns, true);
        let next_redir_state = (redir_host_dns.clone(), true);
        let next_redir_ipv6_off = (redir_host_dns, false);

        assert_eq!(
            should_refresh_dns_caches_after_mihomo_save(
                &redir_cfg,
                &redir_cfg,
                Some(19053),
                Some(19053),
                Some(&prev_fake_state),
                Some(&next_redir_state),
            ),
            (true, true)
        );

        // Explicit reload_mihomo recovering FakeIp -> RedirHost or flipping block_ipv6_on_proxy also triggers cache flush
        assert!(should_refresh_dns_caches_after_runtime_dns_change(
            Some(19053),
            Some(19053),
            Some(&prev_fake_state),
            Some(&next_redir_state),
        ));
        assert!(should_refresh_dns_caches_after_runtime_dns_change(
            Some(19053),
            Some(19053),
            Some(&next_redir_state),
            Some(&next_redir_ipv6_off),
        ));
        assert!(!should_refresh_dns_caches_after_runtime_dns_change(
            Some(19053),
            Some(19053),
            Some(&next_redir_state),
            Some(&next_redir_state),
        ));

        // Identical config, port, and applied DNS state -> nothing to flush
        assert_eq!(
            should_refresh_dns_caches_after_mihomo_save(
                &redir_cfg,
                &redir_cfg,
                Some(19053),
                Some(19053),
                Some(&next_redir_state),
                Some(&next_redir_state),
            ),
            (false, false)
        );

        // No config diff and no runtime port change -> nothing to flush
        assert_eq!(
            should_refresh_dns_caches_after_mihomo_save(
                &off_cfg, &off_cfg, None, None, None, None
            ),
            (false, false)
        );
    }

    #[test]
    fn migrate_legacy_preserves_default_custom_proxy_for_system_updater_when_no_subscription() {
        let p1_id = Uuid::new_v4();
        let p2_id = Uuid::new_v4();
        let proxies = vec![
            ProxyServerConfig {
                id: p1_id,
                name: "First".into(),
                protocol: ProxyProtocol::Socks5,
                host: "198.51.100.1".into(),
                port: 1080,
                username: None,
                password: None,
                udp_enabled: true,
                probe_target: None,
                tls: false,
                tls_server_name: None,
            },
            ProxyServerConfig {
                id: p2_id,
                name: "SecondDefault".into(),
                protocol: ProxyProtocol::Http,
                host: "198.51.100.2".into(),
                port: 8080,
                username: None,
                password: None,
                udp_enabled: false,
                probe_target: None,
                tls: false,
                tls_server_name: None,
            },
        ];

        let mut cfg = AppConfig {
            default_proxy_id: Some(p2_id),
            proxies: proxies.clone(),
            ..AppConfig::default()
        };
        let (changes, _) = migrate_legacy_external_proxy_rules(&mut cfg);
        assert_eq!(changes, 1);
        assert_eq!(cfg.default_proxy_id, None);
        assert_eq!(cfg.system_updater.target_override, None);
        assert_eq!(cfg.system_updater.fallback_proxy_id, Some(p2_id));
    }

    #[test]
    fn sanitize_reserved_rule_ids_reassigns_system_updater_id_and_keeps_others() {
        let normal_id = Uuid::new_v4();
        let mut cfg = AppConfig {
            rules: vec![
                AppRule {
                    id: SYSTEM_UPDATER_RULE_ID,
                    name: "Hijack".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "curl.exe".into(),
                    include_children: false,
                    kill_switch: false,
                    action: RuleAction::Direct,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
                AppRule {
                    id: normal_id,
                    name: "Normal".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "git.exe".into(),
                    include_children: true,
                    kill_switch: true,
                    action: RuleAction::Block,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
            ],
            ..AppConfig::default()
        };

        let sanitized = sanitize_reserved_rule_ids(&mut cfg);
        assert_eq!(sanitized, 1);
        assert_ne!(cfg.rules[0].id, SYSTEM_UPDATER_RULE_ID);
        assert_ne!(cfg.rules[0].id, normal_id);
        assert_eq!(cfg.rules[1].id, normal_id);
        assert_eq!(sanitize_reserved_rule_ids(&mut cfg), 0);
    }

    #[test]
    fn apply_mihomo_runtime_snapshot_notifies_policy_tx_on_subscription_switch_with_same_ports() {
        let state = make_test_shared_state(AppConfig::default());
        let rx = state.policy_tx.subscribe();
        let p0 = *rx.borrow();

        let proxy = Some(ProxyServerConfig {
            id: BUILTIN_MIHOMO_PROXY_ID,
            name: "BuiltIn".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 19080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        });
        let ports = HashMap::from([("GroupA".to_string(), 31001)]);

        // Initial apply changes proxy/ports -> notifies policy_tx.
        assert!(apply_mihomo_runtime_snapshot_to_state(
            &state,
            proxy.clone(),
            ports.clone(),
            None,
            None,
            None,
            HashMap::new(),
            Vec::new(),
            0,
            Some(31020),
            None,
            None,
            None,
        ));
        let p1 = *rx.borrow();
        assert_ne!(p1, p0);

        // Identical snapshot -> does not spuriously bump policy_tx.
        assert!(!apply_mihomo_runtime_snapshot_to_state(
            &state,
            proxy.clone(),
            ports.clone(),
            None,
            None,
            None,
            HashMap::new(),
            Vec::new(),
            0,
            Some(31020),
            None,
            None,
            None,
        ));
        assert_eq!(*rx.borrow(), p1);

        // Activating subscription A changes runtime route None -> ProfileRules(A) with identical ports -> notifies policy_tx.
        assert!(apply_mihomo_runtime_snapshot_to_state(
            &state,
            proxy.clone(),
            ports.clone(),
            None,
            None,
            None,
            HashMap::new(),
            Vec::new(),
            0,
            Some(31020),
            Some(SystemUpdaterRuntimeRoute::ProfileRules(0x1111)),
            None,
            None,
        ));
        let p2 = *rx.borrow();
        assert_ne!(p2, p1);

        // Switching subscription A -> B while reusing the exact same ports & proxy endpoint must STILL notify policy_tx!
        assert!(apply_mihomo_runtime_snapshot_to_state(
            &state,
            proxy.clone(),
            ports.clone(),
            None,
            None,
            None,
            HashMap::new(),
            Vec::new(),
            0,
            Some(31020),
            Some(SystemUpdaterRuntimeRoute::ProfileRules(0x2222)),
            None,
            None,
        ));
        let p3 = *rx.borrow();
        assert_ne!(p3, p2);

        // Switching Global -> Rule or switching subscription under a pinned subscription node HK must ALSO notify policy_tx!
        assert!(apply_mihomo_runtime_snapshot_to_state(
            &state,
            proxy.clone(),
            ports.clone(),
            None,
            None,
            None,
            HashMap::new(),
            Vec::new(),
            0,
            Some(31020),
            Some(SystemUpdaterRuntimeRoute::PinnedSubscriptionTarget(0xaaaa)),
            None,
            None,
        ));
        let p4 = *rx.borrow();
        assert_ne!(p4, p3);
        assert!(apply_mihomo_runtime_snapshot_to_state(
            &state,
            proxy.clone(),
            ports.clone(),
            None,
            None,
            None,
            HashMap::new(),
            Vec::new(),
            0,
            Some(31020),
            Some(SystemUpdaterRuntimeRoute::PinnedSubscriptionTarget(0xbbbb)),
            None,
            None,
        ));
        let p5 = *rx.borrow();
        assert_ne!(p5, p4);

        // Publishing non-KS and KS QUIC rules ports must also notify policy_tx and update state.
        assert!(apply_mihomo_runtime_snapshot_to_state(
            &state,
            proxy.clone(),
            ports.clone(),
            Some(31031),
            None,
            None,
            HashMap::new(),
            Vec::new(),
            0,
            Some(31020),
            Some(SystemUpdaterRuntimeRoute::PinnedSubscriptionTarget(0xbbbb)),
            None,
            None,
        ));
        assert_eq!(*state.mihomo_quic_rules_port.read().unwrap(), Some(31031));
        let p6 = *rx.borrow();
        assert_ne!(p6, p5);

        assert!(apply_mihomo_runtime_snapshot_to_state(
            &state,
            proxy,
            ports,
            Some(31031),
            None,
            Some(31032),
            HashMap::new(),
            Vec::new(),
            0,
            Some(31020),
            Some(SystemUpdaterRuntimeRoute::PinnedSubscriptionTarget(0xbbbb)),
            None,
            None,
        ));
        assert_eq!(*state.mihomo_ks_quic_rules_port.read().unwrap(), Some(31032));
        let p7 = *rx.borrow();
        assert_ne!(p7, p6);
    }

    #[tokio::test]
    async fn save_rule_rejects_direct_target_on_kill_switch_proxy_rule() {
        let dir = std::env::temp_dir().join(format!("antlane-ks-save-rule-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let cfg = AppConfig::default();
        save_config(&cfg_path, &cfg).unwrap();

        let process_tree = Arc::new(ProcessTreeTracker::new());
        let events = Arc::new(RingEventSink::new(10));
        let mihomo_pid = Arc::new(AtomicU32::new(0));
        let mihomo = MihomoManager::new(&cfg_path, Arc::clone(&mihomo_pid));
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(HashMap::new()),
            process_tree,
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: events.clone(),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid,
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        });
        let engine = AntlaneEngine {
            config_path: cfg_path,
            traffic_stats: Arc::clone(&state.traffic_stats),
            state,
            mihomo,
            events,
            windivert_loaded: AtomicBool::new(false),
            windivert_error: RwLock::new(None),
            config_error: RwLock::new(None),
            interceptor: AsyncMutex::new(None),
            wfp: AsyncMutex::new(None),
            wfp_sync_backend: WfpSyncBackend::Mock {
                next_error: RwLock::new(None),
            },
            wfp_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            wfp_error: RwLock::new(None),
            wfp_filters: RwLock::new(Vec::new()),
            wfp_applied_default_gateways: RwLock::new(WfpAppliedGatewayState::Unsynced),
            github_bridges: AsyncMutex::new(HashMap::new()),
            mixed_events: Arc::new(RingEventSink::new(1000)),
            next_mixed_event_id: AtomicU64::new(0),
            seen_mixed_event_ids: Mutex::new(HashSet::new()),
            rule_mutation_lock: AsyncMutex::new(()),
            wsl_runtime_lock: AsyncMutex::new(()),
            shutting_down: AtomicBool::new(false),
            mihomo_policy_resync: Mutex::new(MihomoPolicyResyncState::default()),
            mihomo_core_update_progress: Arc::new(RwLock::new(MihomoCoreUpdateProgress::default())),
            mihomo_core_update_running: Arc::new(AtomicBool::new(false)),
            started_at_ms: 0,
            presets: RwLock::new(default_fallback_preset_registry()),
            automation_summary: RwLock::new(AutomationRuntimeSummary::default()),
            emergency_unlock_in_progress: AtomicBool::new(false),
            bg_tasks: Mutex::new(Vec::new()),
        };

        for direct_target in ["DIRECT", " direct ", "PASS", "COMPATIBLE"] {
            let ks_rule = AppRule {
                id: Uuid::new_v4(),
                name: "BadKS".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "curl.exe".into(),
                include_children: true,
                kill_switch: true,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: Some(direct_target.into()),
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
            };
            let err = engine
                .save_rule(ks_rule)
                .await
                .expect_err("KS rule must reject direct-like outbound target");
            assert!(err.to_string().contains("DIRECT"));
        }
        assert!(engine.state.config.read().unwrap().rules.is_empty());

        // Non-KS rule is still allowed to target DIRECT if explicitly desired (only un-elevated WFP sync may fail without Admin)
        let non_ks_rule = AppRule {
            id: Uuid::new_v4(),
            name: "NonKS".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "curl.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some("DIRECT".into()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        };
        match engine.save_rule(non_ks_rule).await {
            Ok(()) => {}
            Err(e) => assert!(
                e.to_string().contains("WFP"),
                "unexpected error saving non-KS rule: {e}"
            ),
        }
        let saved_rules = engine.state.config.read().unwrap().rules.clone();
        assert_eq!(saved_rules.len(), 1);
        assert_eq!(saved_rules[0].mihomo_target.as_deref(), Some("DIRECT"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_and_delete_rule_with_result_report_persistence_on_wfp_failure_and_reject_invalid_rules() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-engine-rule-result-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        save_config(&cfg_path, &AppConfig::default()).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(cfg_path);

        // Reserved rule IDs are rejected before persistence.
        let invalid_rule = AppRule {
            id: SYSTEM_UPDATER_RULE_ID,
            name: "InvalidReserved".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "demo.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        };
        assert!(engine.save_rule_with_result(invalid_rule).await.is_err());
        assert!(engine.state.config.read().unwrap().rules.is_empty());

        // Case 1: Mock WFP sync succeeds -> persisted = true, apply_error = None.
        engine.set_mock_wfp_sync_error_for_test(None);
        let rule_id = Uuid::new_v4();
        let valid_rule = AppRule {
            id: rule_id,
            name: "".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "  DemoApp.exe  ".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some("".into()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        };
        let save_ok = engine
            .save_rule_with_result(valid_rule.clone())
            .await
            .expect("save_rule_with_result should succeed with mock WFP");
        assert!(save_ok.persisted);
        assert!(save_ok.apply_error.is_none());
        assert_eq!(save_ok.rule.id, rule_id);
        assert_eq!(save_ok.rule.pattern, "demoapp.exe");
        assert_eq!(save_ok.rule.name, "demoapp.exe");
        assert_eq!(save_ok.rule.mihomo_target, None);
        assert_eq!(engine.state.config.read().unwrap().rules.len(), 1);

        let del_ok = engine
            .delete_rule_with_result(rule_id)
            .await
            .expect("delete_rule_with_result should succeed with mock WFP");
        assert!(del_ok.persisted);
        assert!(del_ok.apply_error.is_none());
        assert_eq!(del_ok.rule_id, rule_id);
        assert!(engine.state.config.read().unwrap().rules.is_empty());

        // Case 2: Mock WFP sync fails -> persisted = true, apply_error = Some(...).
        engine.set_mock_wfp_sync_error_for_test(Some("simulated bfe failure".into()));
        let save_partial = engine
            .save_rule_with_result(valid_rule.clone())
            .await
            .expect("save_rule_with_result should preserve persistence on WFP error");
        assert!(save_partial.persisted);
        let save_err_msg = save_partial
            .apply_error
            .as_deref()
            .expect("apply_error should be Some when mock WFP fails");
        assert!(save_err_msg.contains("WFP"), "unexpected apply_error: {save_err_msg}");
        assert!(
            save_err_msg.contains("simulated bfe failure"),
            "unexpected apply_error: {save_err_msg}"
        );
        assert_eq!(engine.state.config.read().unwrap().rules.len(), 1);

        let del_partial = engine
            .delete_rule_with_result(rule_id)
            .await
            .expect("delete_rule_with_result should preserve persistence on WFP error");
        assert!(del_partial.persisted);
        let del_err_msg = del_partial
            .apply_error
            .as_deref()
            .expect("apply_error should be Some when mock WFP fails");
        assert!(del_err_msg.contains("WFP"), "unexpected apply_error: {del_err_msg}");
        assert!(
            del_err_msg.contains("simulated bfe failure"),
            "unexpected apply_error: {del_err_msg}"
        );
        assert!(engine.state.config.read().unwrap().rules.is_empty());

        // Legacy save_rule still returns Err while having persisted the rule.
        let legacy_err = engine
            .save_rule(valid_rule)
            .await
            .expect_err("legacy save_rule should surface WFP failure as Err");
        assert!(
            legacy_err.to_string().contains("simulated bfe failure"),
            "unexpected legacy error: {legacy_err}"
        );
        assert_eq!(engine.state.config.read().unwrap().rules.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn legacy_proxy_ipc_cannot_downgrade_existing_tls_proxy() {
        let dir = std::env::temp_dir().join(format!("antlane-engine-tls-policy-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let tls_id = Uuid::new_v4();
        let plain_id = Uuid::new_v4();
        let initial_tls = ProxyServerConfig {
            id: tls_id,
            name: "TLS Proxy".into(),
            protocol: ProxyProtocol::Http,
            host: "198.51.100.10".into(),
            port: 8443,
            username: Some("alice".into()),
            password: None,
            udp_enabled: false,
            probe_target: None,
            tls: true,
            tls_server_name: Some("proxy.example.com".into()),
        };
        let initial_plain = ProxyServerConfig {
            id: plain_id,
            name: "Plain Proxy".into(),
            protocol: ProxyProtocol::Http,
            host: "198.51.100.11".into(),
            port: 8080,
            username: None,
            password: None,
            udp_enabled: false,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };

        let mut cfg = AppConfig::default();
        cfg.proxies = vec![initial_tls.clone(), initial_plain.clone()];
        save_config(&cfg_path, &cfg).unwrap();

        let process_tree = Arc::new(ProcessTreeTracker::new());
        let events = Arc::new(RingEventSink::new(10));
        let mihomo_pid = Arc::new(AtomicU32::new(0));
        let mihomo = MihomoManager::new(&cfg_path, Arc::clone(&mihomo_pid));
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(HashMap::new()),
            process_tree,
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: events.clone(),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid,
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        });
        let engine = AntlaneEngine {
            config_path: cfg_path,
            traffic_stats: Arc::clone(&state.traffic_stats),
            state,
            mihomo,
            events,
            windivert_loaded: AtomicBool::new(false),
            windivert_error: RwLock::new(None),
            config_error: RwLock::new(None),
            interceptor: AsyncMutex::new(None),
            wfp: AsyncMutex::new(None),
            wfp_sync_backend: WfpSyncBackend::Mock {
                next_error: RwLock::new(None),
            },
            wfp_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            wfp_error: RwLock::new(None),
            wfp_filters: RwLock::new(Vec::new()),
            wfp_applied_default_gateways: RwLock::new(WfpAppliedGatewayState::Unsynced),
            github_bridges: AsyncMutex::new(HashMap::new()),
            mixed_events: Arc::new(RingEventSink::new(1000)),
            next_mixed_event_id: AtomicU64::new(0),
            seen_mixed_event_ids: Mutex::new(HashSet::new()),
            rule_mutation_lock: AsyncMutex::new(()),
            wsl_runtime_lock: AsyncMutex::new(()),
            shutting_down: AtomicBool::new(false),
            mihomo_policy_resync: Mutex::new(MihomoPolicyResyncState::default()),
            mihomo_core_update_progress: Arc::new(RwLock::new(MihomoCoreUpdateProgress::default())),
            mihomo_core_update_running: Arc::new(AtomicBool::new(false)),
            started_at_ms: 0,
            presets: RwLock::new(default_fallback_preset_registry()),
            automation_summary: RwLock::new(AutomationRuntimeSummary::default()),
            emergency_unlock_in_progress: AtomicBool::new(false),
            bg_tasks: Mutex::new(Vec::new()),
        };

        // Simulates old GUI deserializing SaveProxy with tls defaulted to false and re-entered password
        let legacy_downgrade_edit = ProxyServerConfig {
            name: "Renamed TLS Proxy".into(),
            password: Some("retyped-secret".into()),
            tls: false,
            tls_server_name: None,
            ..initial_tls.clone()
        };
        let save_err = engine
            .save_proxy_with_tls_policy(legacy_downgrade_edit.clone(), false)
            .await
            .expect_err("legacy SaveProxy must be rejected on existing TLS proxy");
        assert!(save_err.to_string().contains("TLS"));
        let still_tls = engine
            .state
            .config
            .read()
            .unwrap()
            .proxies
            .iter()
            .find(|p| p.id == tls_id)
            .unwrap()
            .clone();
        assert!(still_tls.tls);
        assert_eq!(still_tls.name, "TLS Proxy");

        let test_err = engine
            .test_proxy_with_tls_policy(&legacy_downgrade_edit, false)
            .await
            .expect_err("legacy TestProxy must be rejected on existing TLS proxy");
        assert!(test_err.to_string().contains("TLS"));

        // Legacy GUI can still edit an existing non-TLS proxy
        let legacy_plain_edit = ProxyServerConfig {
            name: "Plain Proxy Edited".into(),
            ..initial_plain
        };
        engine
            .save_proxy_with_tls_policy(legacy_plain_edit, false)
            .await
            .expect("legacy SaveProxy should work for existing plain proxy");

        // V2 GUI can explicitly disable TLS on an existing TLS proxy
        engine
            .save_proxy_with_tls_policy(legacy_downgrade_edit, true)
            .await
            .expect("V2 SaveProxyV2 should allow explicit TLS disable");
        let disabled_tls = engine
            .state
            .config
            .read()
            .unwrap()
            .proxies
            .iter()
            .find(|p| p.id == tls_id)
            .unwrap()
            .clone();
        assert!(!disabled_tls.tls);
        assert_eq!(disabled_tls.name, "Renamed TLS Proxy");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_standard_user_mihomo_config_change_allows_user_fields_and_blocks_admin_fields() {
        let mut base = MihomoConfig::default();
        base.enabled = true;
        base.custom_binary_path = Some(r"C:\ProgramData\Antlane\mihomo\custom-mihomo.exe".into());

        // User-mutable fields pass (even with normalized path casing/slashes unchanged)
        let mut allowed = base.clone();
        allowed.mode = MihomoMode::Global;
        allowed.mixed_port_enabled = true;
        allowed.mixed_port = 7899;
        allowed.mixed_default_policy = antlane_common::MixedDefaultPolicy::Direct;
        allowed.delay_test_url = "https://cp.cloudflare.com/generate_204".into();
        allowed.delay_test_timeout_ms = 3000;
        allowed.unified_delay = false;
        allowed.custom_rules = vec!["DOMAIN-SUFFIX,example.com,DIRECT".into()];
        allowed.custom_binary_path =
            Some(r"\\?\c:/programdata/antlane/mihomo/custom-mihomo.exe".into());
        validate_standard_user_mihomo_config_change(&base, &allowed)
            .expect("standard user fields should be permitted");

        let mut toggle_enabled = base.clone();
        toggle_enabled.enabled = false;
        assert!(validate_standard_user_mihomo_config_change(&base, &toggle_enabled).is_err());

        let mut set_binary = base.clone();
        set_binary.custom_binary_path = Some(r"C:\Tools\other-mihomo.exe".into());
        assert!(validate_standard_user_mihomo_config_change(&base, &set_binary).is_err());

        let mut clear_binary = base.clone();
        clear_binary.custom_binary_path = None;
        assert!(validate_standard_user_mihomo_config_change(&base, &clear_binary).is_err());

        let mut change_dns = base.clone();
        change_dns.dns.scope = DnsProxyScope::Off;
        change_dns.dns.fail_closed = !base.dns.fail_closed;
        assert!(validate_standard_user_mihomo_config_change(&base, &change_dns).is_err());

        let mut change_log_level = base.clone();
        change_log_level.log_level = antlane_common::MihomoLogLevel::Debug;
        assert!(validate_standard_user_mihomo_config_change(&base, &change_log_level).is_err());
    }

    #[tokio::test]
    async fn standard_user_cannot_mutate_existing_rule_or_updater_bound_custom_proxy() {
        let dir = std::env::temp_dir().join(format!("antlane-user-proxy-guard-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let bound_id = Uuid::new_v4();
        let updater_id = Uuid::new_v4();
        let free_id = Uuid::new_v4();
        let make_proxy = |id: Uuid, name: &str, port: u16| ProxyServerConfig {
            id,
            name: name.into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.10".into(),
            port,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };

        let mut cfg = AppConfig::default();
        cfg.proxies = vec![
            make_proxy(bound_id, "Rule Bound", 1080),
            make_proxy(updater_id, "Updater Bound", 1081),
            make_proxy(free_id, "Standalone", 1082),
        ];
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "Browser".into(),
            enabled: false,
            match_mode: MatchMode::ProcessName,
            pattern: "browser.exe".into(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some(custom_proxy_mihomo_name(bound_id)),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        });
        cfg.system_updater = SystemUpdaterProxyConfig {
            enabled: true,
            target_override: Some(custom_proxy_mihomo_name(updater_id)),
            fallback_proxy_id: None,
            bypass_microsoft_update: true,
        };
        save_config(&cfg_path, &cfg).unwrap();

        let process_tree = Arc::new(ProcessTreeTracker::new());
        let events = Arc::new(RingEventSink::new(10));
        let mihomo_pid = Arc::new(AtomicU32::new(0));
        let mihomo = MihomoManager::new(&cfg_path, Arc::clone(&mihomo_pid));
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(HashMap::new()),
            process_tree,
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: events.clone(),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid,
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        });
        let engine = AntlaneEngine {
            config_path: cfg_path,
            traffic_stats: Arc::clone(&state.traffic_stats),
            state,
            mihomo,
            events,
            windivert_loaded: AtomicBool::new(false),
            windivert_error: RwLock::new(None),
            config_error: RwLock::new(None),
            interceptor: AsyncMutex::new(None),
            wfp: AsyncMutex::new(None),
            wfp_sync_backend: WfpSyncBackend::Mock {
                next_error: RwLock::new(None),
            },
            wfp_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            wfp_error: RwLock::new(None),
            wfp_filters: RwLock::new(Vec::new()),
            wfp_applied_default_gateways: RwLock::new(WfpAppliedGatewayState::Unsynced),
            github_bridges: AsyncMutex::new(HashMap::new()),
            mixed_events: Arc::new(RingEventSink::new(1000)),
            next_mixed_event_id: AtomicU64::new(0),
            seen_mixed_event_ids: Mutex::new(HashSet::new()),
            rule_mutation_lock: AsyncMutex::new(()),
            wsl_runtime_lock: AsyncMutex::new(()),
            shutting_down: AtomicBool::new(false),
            mihomo_policy_resync: Mutex::new(MihomoPolicyResyncState::default()),
            mihomo_core_update_progress: Arc::new(RwLock::new(MihomoCoreUpdateProgress::default())),
            mihomo_core_update_running: Arc::new(AtomicBool::new(false)),
            started_at_ms: 0,
            presets: RwLock::new(default_fallback_preset_registry()),
            automation_summary: RwLock::new(AutomationRuntimeSummary::default()),
            emergency_unlock_in_progress: AtomicBool::new(false),
            bg_tasks: Mutex::new(Vec::new()),
        };

        let mut bound_edit = make_proxy(bound_id, "Hijacked Rule Proxy", 1999);
        bound_edit.host = "203.0.113.99".into();
        let err = engine
            .save_proxy_with_tls_policy_for_caller(bound_edit.clone(), true, false)
            .await
            .expect_err("non-elevated save on rule-bound proxy must fail");
        assert!(err.to_string().contains("应用规则"));

        let updater_edit = make_proxy(updater_id, "Hijacked Updater Proxy", 1999);
        let err_upd = engine
            .save_proxy_with_tls_policy_for_caller(updater_edit, true, false)
            .await
            .expect_err("non-elevated save on updater-bound proxy must fail");
        assert!(err_upd.to_string().contains("系统应用更新通道"));

        // Elevated caller CAN still update the rule-bound proxy
        engine
            .save_proxy_with_tls_policy_for_caller(bound_edit, true, true)
            .await
            .expect("elevated save on rule-bound proxy must succeed");

        // Standard user CAN edit unbound standalone proxy AND create new proxies
        let free_edit = make_proxy(free_id, "Standalone Edited", 2082);
        engine
            .save_proxy_with_tls_policy_for_caller(free_edit, true, false)
            .await
            .expect("non-elevated edit on unbound proxy should succeed");

        let new_proxy = make_proxy(Uuid::new_v4(), "Brand New User Proxy", 3080);
        engine
            .save_proxy_with_tls_policy_for_caller(new_proxy, true, false)
            .await
            .expect("non-elevated creation of new proxy should succeed");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn engine_status_reflects_windivert_error_and_reload_state_transitions() {
        let dir = std::env::temp_dir().join(format!("antlane-wd-status-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let cfg = AppConfig::default();
        save_config(&cfg_path, &cfg).unwrap();

        let process_tree = Arc::new(ProcessTreeTracker::new());
        let events = Arc::new(RingEventSink::new(10));
        let mihomo_pid = Arc::new(AtomicU32::new(0));
        let mihomo = MihomoManager::new(&cfg_path, Arc::clone(&mihomo_pid));
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(HashMap::new()),
            process_tree,
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: events.clone(),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid,
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        });
        let engine = AntlaneEngine {
            config_path: cfg_path,
            traffic_stats: Arc::clone(&state.traffic_stats),
            events,
            mihomo,
            state,
            windivert_loaded: AtomicBool::new(false),
            windivert_error: RwLock::new(Some(
                "WinDivertOpen failed (layer=3, filter='!loopback and (tcp or udp)', win32 error=1450)".into(),
            )),
            config_error: RwLock::new(None),
            interceptor: AsyncMutex::new(None),
            wfp: AsyncMutex::new(None),
            wfp_sync_backend: WfpSyncBackend::Mock {
                next_error: RwLock::new(None),
            },
            wfp_active: Arc::new(AtomicBool::new(false)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            wfp_error: RwLock::new(None),
            wfp_filters: RwLock::new(Vec::new()),
            wfp_applied_default_gateways: RwLock::new(WfpAppliedGatewayState::Unsynced),
            github_bridges: AsyncMutex::new(HashMap::new()),
            mixed_events: Arc::new(RingEventSink::new(1000)),
            next_mixed_event_id: AtomicU64::new(0),
            seen_mixed_event_ids: Mutex::new(HashSet::new()),
            rule_mutation_lock: AsyncMutex::new(()),
            wsl_runtime_lock: AsyncMutex::new(()),
            shutting_down: AtomicBool::new(false),
            mihomo_policy_resync: Mutex::new(MihomoPolicyResyncState::default()),
            mihomo_core_update_progress: Arc::new(RwLock::new(MihomoCoreUpdateProgress::default())),
            mihomo_core_update_running: Arc::new(AtomicBool::new(false)),
            started_at_ms: 42,
            presets: RwLock::new(default_fallback_preset_registry()),
            automation_summary: RwLock::new(AutomationRuntimeSummary::default()),
            emergency_unlock_in_progress: AtomicBool::new(false),
            bg_tasks: Mutex::new(Vec::new()),
        };

        let initial_full = engine.get_status().await;
        let initial_min = engine.get_minimal_status().await;
        assert!(!initial_full.windivert_loaded);
        assert!(!initial_min.windivert_loaded);
        assert!(initial_full
            .windivert_error
            .as_deref()
            .unwrap_or_default()
            .contains("1450"));

        engine.windivert_loaded.store(true, Ordering::Release);
        *engine.windivert_error.write().unwrap() = None;

        let recovered_full = engine.get_status().await;
        let recovered_min = engine.get_minimal_status().await;
        assert!(recovered_full.windivert_loaded);
        assert!(recovered_min.windivert_loaded);
        assert_eq!(recovered_full.windivert_error, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn standard_user_cannot_delete_or_hijack_system_updater_fallback_or_default_proxy() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-user-updater-fallback-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let first_id = Uuid::new_v4();
        let fallback_id = Uuid::new_v4();
        let default_id = Uuid::new_v4();
        let free_id = Uuid::new_v4();
        let make_proxy = |id: Uuid, name: &str, port: u16| ProxyServerConfig {
            id,
            name: name.into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.20".into(),
            port,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };

        let mut cfg = AppConfig::default();
        cfg.proxies = vec![
            make_proxy(first_id, "First Auto Proxy", 2101),
            make_proxy(fallback_id, "Updater Fallback", 2102),
            make_proxy(default_id, "Default Proxy", 2103),
            make_proxy(free_id, "Secondary Free Proxy", 2104),
        ];
        cfg.default_proxy_id = Some(default_id);
        // Even with system_updater.enabled == false, explicit fallback_proxy_id stays protected
        cfg.system_updater = SystemUpdaterProxyConfig {
            enabled: false,
            target_override: None,
            fallback_proxy_id: Some(fallback_id),
            bypass_microsoft_update: true,
        };
        save_config(&cfg_path, &cfg).unwrap();

        let process_tree = Arc::new(ProcessTreeTracker::new());
        let events = Arc::new(RingEventSink::new(10));
        let mihomo_pid = Arc::new(AtomicU32::new(0));
        let mihomo = MihomoManager::new(&cfg_path, Arc::clone(&mihomo_pid));
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(HashMap::new()),
            process_tree,
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: events.clone(),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid,
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        });
        let engine = AntlaneEngine {
            config_path: cfg_path,
            traffic_stats: Arc::clone(&state.traffic_stats),
            state,
            mihomo,
            events,
            windivert_loaded: AtomicBool::new(false),
            windivert_error: RwLock::new(None),
            config_error: RwLock::new(None),
            interceptor: AsyncMutex::new(None),
            wfp: AsyncMutex::new(None),
            wfp_sync_backend: WfpSyncBackend::Mock {
                next_error: RwLock::new(None),
            },
            wfp_active: Arc::new(AtomicBool::new(false)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            wfp_error: RwLock::new(None),
            wfp_filters: RwLock::new(Vec::new()),
            wfp_applied_default_gateways: RwLock::new(WfpAppliedGatewayState::Unsynced),
            github_bridges: AsyncMutex::new(HashMap::new()),
            mixed_events: Arc::new(RingEventSink::new(1000)),
            next_mixed_event_id: AtomicU64::new(0),
            seen_mixed_event_ids: Mutex::new(HashSet::new()),
            rule_mutation_lock: AsyncMutex::new(()),
            wsl_runtime_lock: AsyncMutex::new(()),
            shutting_down: AtomicBool::new(false),
            mihomo_policy_resync: Mutex::new(MihomoPolicyResyncState::default()),
            mihomo_core_update_progress: Arc::new(RwLock::new(MihomoCoreUpdateProgress::default())),
            mihomo_core_update_running: Arc::new(AtomicBool::new(false)),
            started_at_ms: 0,
            presets: RwLock::new(default_fallback_preset_registry()),
            automation_summary: RwLock::new(AutomationRuntimeSummary::default()),
            emergency_unlock_in_progress: AtomicBool::new(false),
            bg_tasks: Mutex::new(Vec::new()),
        };

        // 1. Explicit fallback_proxy_id is protected from both save AND delete even when updater is disabled
        assert!(engine
            .save_proxy_with_tls_policy_for_caller(
                make_proxy(fallback_id, "Hijack", 9999),
                true,
                false
            )
            .await
            .is_err());
        assert!(engine
            .delete_proxy_for_caller(fallback_id, false)
            .await
            .is_err());

        // 2. Enable system_updater without target_override -> default_proxy_id is protected
        {
            let mut w = engine.state.config.write().unwrap();
            w.system_updater.enabled = true;
            w.system_updater.fallback_proxy_id = None;
        }
        assert!(engine
            .save_proxy_with_tls_policy_for_caller(
                make_proxy(default_id, "Hijack Default", 9998),
                true,
                false
            )
            .await
            .is_err());
        assert!(engine
            .delete_proxy_for_caller(default_id, false)
            .await
            .is_err());

        // 3. Elevated caller CAN delete default_proxy_id; next fallback becomes proxies.first() (first_id)
        engine
            .delete_proxy_for_caller(default_id, true)
            .await
            .expect("admin should be able to delete default_proxy_id");
        // Clear explicit fallback_proxy_id (Admin already deleted default_id), now first_id is list fallback!
        assert!(engine
            .save_proxy_with_tls_policy_for_caller(
                make_proxy(first_id, "Hijack First", 9997),
                true,
                false
            )
            .await
            .is_err());
        assert!(engine
            .delete_proxy_for_caller(first_id, false)
            .await
            .is_err());

        // 4. Secondary unbound proxy CAN still be edited and deleted by standard user
        engine
            .save_proxy_with_tls_policy_for_caller(
                make_proxy(free_id, "Edited Free Proxy", 2199),
                true,
                false,
            )
            .await
            .expect("standard user should edit unbound secondary proxy");
        engine
            .delete_proxy_for_caller(free_id, false)
            .await
            .expect("standard user should delete unbound secondary proxy");

        // 5. Once empty, standard user cannot insert a new first proxy when auto system updater is enabled
        engine
            .delete_proxy_for_caller(fallback_id, true)
            .await
            .unwrap();
        engine
            .delete_proxy_for_caller(first_id, true)
            .await
            .unwrap();
        let insert_first_err = engine
            .save_proxy_with_tls_policy_for_caller(
                make_proxy(Uuid::new_v4(), "Hijack Empty Slot", 3333),
                true,
                false,
            )
            .await
            .expect_err("non-elevated user must not claim empty first-proxy updater slot");
        assert!(insert_first_err.to_string().contains("系统应用更新通道"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn get_user_status_omits_rules_credentials_wfp_and_machine_diagnostics() {
        let dir = std::env::temp_dir().join(format!("antlane-user-status-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let bound_proxy_id = Uuid::new_v4();
        let unbound_proxy_id = Uuid::new_v4();
        let rule_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        cfg.proxies = vec![
            ProxyServerConfig {
                id: bound_proxy_id,
                name: "Corp Proxy".into(),
                protocol: ProxyProtocol::Socks5,
                host: "10.0.0.50".into(),
                port: 1080,
                username: Some("alice-secret-user".into()),
                password: Some("top-secret-pass".into()),
                udp_enabled: true,
                probe_target: None,
                tls: false,
                tls_server_name: None,
            },
            ProxyServerConfig {
                id: unbound_proxy_id,
                name: "User Proxy".into(),
                protocol: ProxyProtocol::Http,
                host: "proxy.example.com".into(),
                port: 443,
                username: None,
                password: None,
                udp_enabled: false,
                probe_target: None,
                tls: true,
                tls_server_name: Some("proxy.example.com".into()),
            },
        ];
        cfg.rules.push(AppRule {
            id: rule_id,
            name: "Cursor Secret Workspace".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"c:\users\alice\secret-tool.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: bound_proxy_id,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        });
        save_config(&cfg_path, &cfg).unwrap();

        let process_tree = Arc::new(ProcessTreeTracker::new());
        let events = Arc::new(RingEventSink::new(10));
        let mihomo_pid = Arc::new(AtomicU32::new(0));
        let mut mihomo_cfg = MihomoConfig::default();
        mihomo_cfg.custom_binary_path = Some(r"C:\ProgramData\Antlane\custom-secret-core.exe".into());
        mihomo_cfg.bundled_binary_name = Some("abc.exe".into());
        mihomo_cfg.dns.scope = DnsProxyScope::SystemTransparent;
        mihomo_cfg.dns.default_nameservers = vec!["192.0.2.53".into()];
        mihomo_cfg.dns.fake_ip_filter = vec!["internal.corp.secret".into()];
        crate::mihomo::save_mihomo_config_file(&crate::mihomo::mihomo_config_path(&cfg_path), &mihomo_cfg)
            .unwrap();
        let mihomo = MihomoManager::new(&cfg_path, Arc::clone(&mihomo_pid));

        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(HashMap::new()),
            process_tree,
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: events.clone(),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid,
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        });
        let engine = AntlaneEngine {
            config_path: cfg_path,
            traffic_stats: Arc::clone(&state.traffic_stats),
            state,
            mihomo,
            events,
            windivert_loaded: AtomicBool::new(true),
            windivert_error: RwLock::new(None),
            config_error: RwLock::new(None),
            interceptor: AsyncMutex::new(None),
            wfp: AsyncMutex::new(None),
            wfp_sync_backend: WfpSyncBackend::Mock {
                next_error: RwLock::new(None),
            },
            wfp_active: Arc::new(AtomicBool::new(true)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(2)),
            wfp_error: RwLock::new(Some(r"WFP failed at C:\Secret\bin.exe".into())),
            wfp_filters: RwLock::new(vec![WfpFilterRecord {
                filter_id: 99,
                name: "SecretWfpFilterName".into(),
                layer: "ALE".into(),
                action: "BLOCK".into(),
                persistent: true,
                boottime: false,
                dynamic: false,
                weight: Some(1),
                legacy: false,
            }]),
            wfp_applied_default_gateways: RwLock::new(WfpAppliedGatewayState::Unsynced),
            github_bridges: AsyncMutex::new(HashMap::new()),
            mixed_events: Arc::new(RingEventSink::new(1000)),
            next_mixed_event_id: AtomicU64::new(0),
            seen_mixed_event_ids: Mutex::new(HashSet::new()),
            rule_mutation_lock: AsyncMutex::new(()),
            wsl_runtime_lock: AsyncMutex::new(()),
            shutting_down: AtomicBool::new(false),
            mihomo_policy_resync: Mutex::new(MihomoPolicyResyncState::default()),
            mihomo_core_update_progress: Arc::new(RwLock::new(MihomoCoreUpdateProgress::default())),
            mihomo_core_update_running: Arc::new(AtomicBool::new(false)),
            started_at_ms: 999,
            presets: RwLock::new(default_fallback_preset_registry()),
            automation_summary: RwLock::new(AutomationRuntimeSummary::default()),
            emergency_unlock_in_progress: AtomicBool::new(false),
            bg_tasks: Mutex::new(Vec::new()),
        };

        let user_status = engine.get_user_status().await;
        let json = serde_json::to_string(&user_status).unwrap();
        for forbidden in [
            "Cursor Secret Workspace",
            "secret-tool.exe",
            "alice-secret-user",
            "top-secret-pass",
            "SecretWfpFilterName",
            "C:\\\\Secret\\\\bin.exe",
            "custom-secret-core.exe",
            "192.0.2.53",
            "internal.corp.secret",
            "relay_port",
            "nat_entries",
            "udp_flows",
            "active_jobs",
            "wfp_filters",
        ] {
            assert!(
                !json.contains(forbidden),
                "UserEngineStatus must omit sensitive string '{forbidden}', got: {json}"
            );
        }
        assert_eq!(user_status.rules_count, 1);
        assert_eq!(user_status.enabled_rules_count, 1);
        assert_eq!(user_status.kill_switch_rules_count, 1);
        assert_eq!(
            user_status.active_tracked_pids,
            engine.state.process_tree.tracked_count()
        );
        assert_eq!(user_status.active_connections, Some(0));
        assert_eq!(user_status.active_apps, Some(0));
        assert_eq!(user_status.total_connections, 0);
        assert_eq!(user_status.total_proxied, 0);
        assert_eq!(user_status.total_blocked, 0);
        assert!(user_status.has_wfp_error);
        assert!(user_status.mihomo.has_custom_binary);
        assert_eq!(
            user_status.mihomo.bundled_binary_name.as_deref(),
            Some("abc.exe")
        );
        assert_eq!(user_status.proxies.len(), 2);
        assert!(user_status.proxies[0].has_username);
        assert!(user_status.proxies[0].has_password);
        assert!(user_status.proxies[0].privileged_bound);
        assert!(!user_status.proxies[1].has_username);
        assert!(!user_status.proxies[1].privileged_bound);

        // Mapping into EngineStatus preserves safe masked placeholders, aggregate counters & privileged bounds
        let mapped = EngineStatus::from_user_status(user_status);
        assert_eq!(mapped.active_connections, Some(0));
        assert_eq!(mapped.active_apps, Some(0));
        assert!(mapped.user_scoped);
        assert_eq!(mapped.rules_count, Some(1));
        assert_eq!(mapped.enabled_rules_count, Some(1));
        assert_eq!(mapped.kill_switch_rules_count, Some(1));
        assert_eq!(mapped.total_connections, Some(0));
        assert_eq!(mapped.total_proxied, Some(0));
        assert_eq!(mapped.total_blocked, Some(0));
        assert!(mapped.config.rules.is_empty());
        assert!(mapped.wfp_filters.is_empty());
        assert!(mapped.diagnostics.is_none());
        assert_eq!(
            mapped.mihomo.config.bundled_binary_name.as_deref(),
            Some("abc.exe")
        );
        assert_eq!(mapped.mihomo.binary_path, None);
        assert_eq!(mapped.mihomo.config.custom_binary_path, None);
        assert_eq!(mapped.privileged_proxy_ids, vec![bound_proxy_id]);
        assert_eq!(
            mapped.config.proxies[0].username.as_deref(),
            Some(PASSWORD_MASK)
        );
        assert_eq!(
            mapped.config.proxies[0].password.as_deref(),
            Some(PASSWORD_MASK)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_masked_credentials_restores_username_and_password_safely() {
        let proxy_id = Uuid::new_v4();
        let existing = vec![ProxyServerConfig {
            id: proxy_id,
            name: "AuthProxy".into(),
            protocol: ProxyProtocol::Http,
            host: "proxy.example.com".into(),
            port: 8443,
            username: Some("alice".into()),
            password: Some("s3cr3t".into()),
            udp_enabled: false,
            probe_target: None,
            tls: true,
            tls_server_name: Some("sni.example.com".into()),
        }];

        // Editing name on same endpoint with both username & password masked restores both secrets
        let mut same = ProxyServerConfig {
            id: proxy_id,
            name: "Renamed".into(),
            protocol: ProxyProtocol::Http,
            host: "PROXY.EXAMPLE.COM".into(),
            port: 8443,
            username: Some(PASSWORD_MASK.into()),
            password: Some(PASSWORD_MASK.into()),
            udp_enabled: false,
            probe_target: Some("http://www.gstatic.com/generate_204".into()),
            tls: true,
            tls_server_name: Some("sni.example.com".into()),
        };
        resolve_masked_credentials(&mut same, &existing).expect("matching endpoint restores both");
        assert_eq!(same.username.as_deref(), Some("alice"));
        assert_eq!(same.password.as_deref(), Some("s3cr3t"));

        // Changing host with masked username must reject reuse
        let mut diff_host = same.clone();
        diff_host.host = "evil.example.com".into();
        diff_host.username = Some(PASSWORD_MASK.into());
        diff_host.password = Some(PASSWORD_MASK.into());
        assert!(resolve_masked_credentials(&mut diff_host, &existing).is_err());

        // Changing username while leaving password masked must reject password reuse
        let mut diff_user = same.clone();
        diff_user.username = Some("mallory".into());
        diff_user.password = Some(PASSWORD_MASK.into());
        assert!(resolve_masked_credentials(&mut diff_user, &existing).is_err());
    }

    #[tokio::test]
    async fn engine_template_caller_guards_serialize_with_rule_mutation_lock() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_engine_tpl_guard_{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let events = Arc::new(RingEventSink::new(64));
        let cfg = AppConfig {
            system_updater: SystemUpdaterProxyConfig {
                enabled: true,
                target_override: None,
                fallback_proxy_id: None,
                bypass_microsoft_update: true,
            },
            ..AppConfig::default()
        };
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let mihomo_pid = Arc::new(AtomicU32::new(0));
        let mihomo = MihomoManager::new(&cfg_path, Arc::clone(&mihomo_pid));
        mihomo.set_initial_system_updater(cfg.system_updater.clone(), None);
        let sensitive_sub = r#"
proxies:
  - name: "US-01"
    type: ss
    server: 198.51.100.3
    port: 8388
proxy-groups:
  - name: "SubGroup"
    type: select
    proxies: ["US-01", "DIRECT"]
rule-providers:
  SubPrivate:
    type: http
    behavior: domain
    url: "https://sub.example.com/private.yaml?token=enginetoken"
    header:
      Authorization:
        - "Bearer enginejwt"
rules:
  - RULE-SET,SubPrivate,SubGroup
  - MATCH,SubGroup
"#;
        mihomo
            .import_local_yaml("sub".into(), sensitive_sub.into(), true)
            .await
            .unwrap();

        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: events.clone(),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid,
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        });
        let engine = AntlaneEngine {
            config_path: cfg_path,
            traffic_stats: Arc::clone(&state.traffic_stats),
            state,
            mihomo,
            events,
            windivert_loaded: AtomicBool::new(false),
            windivert_error: RwLock::new(None),
            config_error: RwLock::new(None),
            interceptor: AsyncMutex::new(None),
            wfp: AsyncMutex::new(None),
            wfp_sync_backend: WfpSyncBackend::Mock {
                next_error: RwLock::new(None),
            },
            wfp_active: Arc::new(AtomicBool::new(false)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            wfp_error: RwLock::new(None),
            wfp_filters: RwLock::new(Vec::new()),
            wfp_applied_default_gateways: RwLock::new(WfpAppliedGatewayState::Unsynced),
            github_bridges: AsyncMutex::new(HashMap::new()),
            mixed_events: Arc::new(RingEventSink::new(1000)),
            next_mixed_event_id: AtomicU64::new(0),
            seen_mixed_event_ids: Mutex::new(HashSet::new()),
            rule_mutation_lock: AsyncMutex::new(()),
            wsl_runtime_lock: AsyncMutex::new(()),
            shutting_down: AtomicBool::new(false),
            mihomo_policy_resync: Mutex::new(MihomoPolicyResyncState::default()),
            mihomo_core_update_progress: Arc::new(RwLock::new(MihomoCoreUpdateProgress::default())),
            mihomo_core_update_running: Arc::new(AtomicBool::new(false)),
            started_at_ms: 0,
            presets: RwLock::new(default_fallback_preset_registry()),
            automation_summary: RwLock::new(AutomationRuntimeSummary::default()),
            emergency_unlock_in_progress: AtomicBool::new(false),
            bg_tasks: Mutex::new(Vec::new()),
        };

        let std_view = engine.get_routing_template_for_caller(None, false).unwrap();
        assert!(std_view.redacted);
        assert!(!std_view.yaml_content.contains("enginetoken"));
        assert!(!std_view.yaml_content.contains("enginejwt"));

        assert!(engine
            .duplicate_routing_template_for_caller(None, Some("Steal".into()), false)
            .await
            .is_err());
        assert!(engine
            .apply_routing_template_for_caller(
                Some(antlane_common::BUILTIN_TEMPLATE_CLASH_MINIMAL_ID),
                false,
            )
            .await
            .is_err());
        assert!(engine
            .apply_routing_template_for_caller(
                Some(antlane_common::BUILTIN_TEMPLATE_CLASH_MINIMAL_ID),
                true,
            )
            .await
            .is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn standard_user_events_only_expose_mixed_port_with_isolated_ids_and_scoped_traffic_stats() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_std_user_monitor_{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let events = Arc::new(RingEventSink::new(64));
        let mut cfg = AppConfig::default();
        let secret_rule_id = Uuid::new_v4();
        cfg.rules.push(AppRule {
            id: secret_rule_id,
            name: "HiddenRuleApp".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"C:\Users\bob\hidden-app.exe".into(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some("HK-01".into()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        });
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let mihomo_pid = Arc::new(AtomicU32::new(0));
        let mihomo = MihomoManager::new(&cfg_path, Arc::clone(&mihomo_pid));
        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(HashMap::new()),
            process_tree: Arc::new(ProcessTreeTracker::new()),
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: events.clone(),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid,
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        });
        let engine = AntlaneEngine {
            config_path: cfg_path,
            traffic_stats: Arc::clone(&state.traffic_stats),
            state,
            mihomo,
            events,
            mixed_events: Arc::new(RingEventSink::new(64)),
            next_mixed_event_id: AtomicU64::new(0),
            seen_mixed_event_ids: Mutex::new(HashSet::new()),
            windivert_loaded: AtomicBool::new(true),
            windivert_error: RwLock::new(None),
            config_error: RwLock::new(None),
            interceptor: AsyncMutex::new(None),
            wfp: AsyncMutex::new(None),
            wfp_sync_backend: WfpSyncBackend::Mock {
                next_error: RwLock::new(None),
            },
            wfp_active: Arc::new(AtomicBool::new(false)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(1)),
            wfp_error: RwLock::new(None),
            wfp_filters: RwLock::new(Vec::new()),
            wfp_applied_default_gateways: RwLock::new(WfpAppliedGatewayState::Unsynced),
            github_bridges: AsyncMutex::new(HashMap::new()),
            rule_mutation_lock: AsyncMutex::new(()),
            wsl_runtime_lock: AsyncMutex::new(()),
            shutting_down: AtomicBool::new(false),
            mihomo_policy_resync: Mutex::new(MihomoPolicyResyncState::default()),
            mihomo_core_update_progress: Arc::new(RwLock::new(MihomoCoreUpdateProgress::default())),
            mihomo_core_update_running: Arc::new(AtomicBool::new(false)),
            started_at_ms: 0,
            presets: RwLock::new(default_fallback_preset_registry()),
            automation_summary: RwLock::new(AutomationRuntimeSummary::default()),
            emergency_unlock_in_progress: AtomicBool::new(false),
            bg_tasks: Mutex::new(Vec::new()),
        };

        // Simulate 2 secret WinDivert AppRule events
        let secret_id_1 = engine.state.next_event_id.fetch_add(1, Ordering::Relaxed) + 1;
        engine.events.emit(ConnectionEvent {
            id: secret_id_1,
            timestamp_ms: 1000,
            pid: 4321,
            process_name: "hidden-app.exe".into(),
            process_path: r"C:\Users\bob\hidden-app.exe".into(),
            root_process_name: None,
            protocol: "TCP".into(),
            dst_ip: "93.184.216.34".into(),
            dst_port: 443,
            domain_sni: Some("secret-app-domain.example".into()),
            decision: "proxy".into(),
            rule_name: Some("HiddenRuleApp".into()),
            error: None,
        });
        engine
            .state
            .counters
            .total_connections
            .fetch_add(1, Ordering::Relaxed);
        engine
            .state
            .counters
            .total_proxied
            .fetch_add(1, Ordering::Relaxed);

        // Ingest Mixed Port + internal WinDivert/updater Mihomo connections
        let snap = MihomoConnectionsSnapshot {
            connections: vec![
                crate::mihomo::MihomoConnectionItem {
                    id: "mix-proxy".into(),
                    upload: 120,
                    download: 600,
                    chains: vec!["HK-01".into(), "Proxy".into()],
                    metadata: crate::mihomo::MihomoConnectionMetadata {
                        network: "tcp".into(),
                        inbound_name: MIXED_PORT_LISTENER_NAME.into(),
                        host: "mixed.example.com".into(),
                        destination_ip: "198.51.100.5".into(),
                        destination_port: Some(443),
                        ..Default::default()
                    },
                },
                crate::mihomo::MihomoConnectionItem {
                    id: "internal-ks".into(),
                    upload: 50,
                    download: 90,
                    chains: vec!["HK-01".into()],
                    metadata: crate::mihomo::MihomoConnectionMetadata {
                        network: "tcp".into(),
                        inbound_name: "antlane-ks-rules".into(),
                        host: "secret-internal.example".into(),
                        destination_ip: "198.51.100.6".into(),
                        destination_port: Some(443),
                        ..Default::default()
                    },
                },
                crate::mihomo::MihomoConnectionItem {
                    id: "mix-reject".into(),
                    upload: 0,
                    download: 0,
                    chains: vec!["REJECT".into()],
                    metadata: crate::mihomo::MihomoConnectionMetadata {
                        network: "udp".into(),
                        inbound_name: MIXED_PORT_LISTENER_NAME.into(),
                        host: "ads.example.net".into(),
                        destination_ip: "203.0.113.10".into(),
                        destination_port: Some(443),
                        ..Default::default()
                    },
                },
            ],
        };
        engine.ingest_mixed_port_connections(&snap, None, &[]);
        // Duplicate poll of same active IDs must not double-emit
        engine.ingest_mixed_port_connections(&snap, None, &[]);

        // Admin sees WinDivert event + both Mixed Port events
        let admin_events = engine.get_recent_events_for_caller(0, 100, true);
        assert_eq!(admin_events.len(), 3);
        assert!(admin_events.iter().any(|e| e.process_name == "hidden-app.exe"));

        // Standard user sees ONLY the 2 Mixed Port events with contiguous IDs 1, 2
        let user_events = engine.get_recent_events_for_caller(0, 100, false);
        assert_eq!(user_events.len(), 2);
        assert_eq!(user_events[0].id, 1);
        assert_eq!(user_events[1].id, 2);
        assert_eq!(user_events[0].process_name, TRAFFIC_MIXED_PORT_KEY);
        assert_eq!(user_events[0].domain_sni.as_deref(), Some("mixed.example.com"));
        assert_eq!(user_events[0].decision, "proxy");
        assert_eq!(user_events[0].rule_name.as_deref(), Some("HK-01"));
        assert_eq!(user_events[1].decision, "block");
        assert_eq!(user_events[1].rule_name.as_deref(), Some("REJECT"));
        let events_json = serde_json::to_string(&user_events).unwrap();
        for forbidden in ["hidden-app.exe", "HiddenRuleApp", "secret-app-domain", "secret-internal"] {
            assert!(!events_json.contains(forbidden), "leaked '{forbidden}': {events_json}");
        }

        // Aggregate counters include both WinDivert + Mixed Port connections
        let user_status = engine.get_user_status().await;
        assert_eq!(user_status.rules_count, 1);
        assert_eq!(user_status.enabled_rules_count, 1);
        assert_eq!(user_status.kill_switch_rules_count, 1);
        assert_eq!(user_status.total_connections, 3);
        assert_eq!(user_status.total_proxied, 2);
        assert_eq!(user_status.total_blocked, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn standard_user_proxy_rejection_does_not_leak_app_rule_name() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-proxy-rule-redaction-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let proxy_id = Uuid::new_v4();
        let proxy = ProxyServerConfig {
            id: proxy_id,
            name: "Bound Proxy".into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.30".into(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let mut cfg = AppConfig::default();
        cfg.proxies.push(proxy.clone());
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "SecretCorpAppRule".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "secret-corp.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some(custom_proxy_mihomo_name(proxy_id)),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        });
        save_config(&cfg_path, &cfg).unwrap();

        let process_tree = Arc::new(ProcessTreeTracker::new());
        let events = Arc::new(RingEventSink::new(10));
        let mihomo_pid = Arc::new(AtomicU32::new(0));
        let mihomo = MihomoManager::new(&cfg_path, Arc::clone(&mihomo_pid));
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(cfg),
            health: RwLock::new(HashMap::new()),
            process_tree,
            service_resolver: Arc::new(ServicePidResolver::new()),
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            udp_flow_pids: dashmap::DashMap::new(),
            flow_layer_active: AtomicBool::new(false),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            udp_relays: dashmap::DashMap::new(),
            policy_tx,
            counters: InterceptorCounters::default(),
            event_sink: events.clone(),
            next_event_id: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(0),
            self_pid: std::process::id(),
            mihomo_pid,
            mihomo_proxy: RwLock::new(None),
            mihomo_target_ports: RwLock::new(HashMap::new()),
            mihomo_quic_rules_port: RwLock::new(None),
            mihomo_ks_rules_port: RwLock::new(None),
            mihomo_ks_quic_rules_port: RwLock::new(None),
            mihomo_ks_target_ports: RwLock::new(HashMap::new()),
            mihomo_direct_blocked_rules: RwLock::new(HashMap::new()),
            mihomo_ks_strict_epoch: AtomicU64::new(0),
            mihomo_system_updater_port: RwLock::new(None),
            mihomo_system_updater_route: RwLock::new(None),
            default_gateways: RwLock::new(Some(Vec::new())),
            compiled_lan_targets: RwLock::new(Vec::new()),
            direct_bypass_log_last: dashmap::DashMap::new(),
            ipv6_log_last: dashmap::DashMap::new(),
            dns_state: RwLock::new(RuntimeDnsState::default()),
            dns_inflight: dashmap::DashMap::new(),
            next_dns_tx_id: AtomicU16::new(1),
            dns_log_last: dashmap::DashMap::new(),
            dns_forward_tx: RwLock::new(None),
            wsl: WslState::default(),
            traffic_stats: TrafficStatsCollector::new_in_memory(),
        });
        let engine = AntlaneEngine {
            config_path: cfg_path,
            traffic_stats: Arc::clone(&state.traffic_stats),
            state,
            mihomo,
            events,
            windivert_loaded: AtomicBool::new(false),
            windivert_error: RwLock::new(None),
            config_error: RwLock::new(None),
            interceptor: AsyncMutex::new(None),
            wfp: AsyncMutex::new(None),
            wfp_sync_backend: WfpSyncBackend::Mock {
                next_error: RwLock::new(None),
            },
            wfp_active: Arc::new(AtomicBool::new(false)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            wfp_error: RwLock::new(None),
            wfp_filters: RwLock::new(Vec::new()),
            wfp_applied_default_gateways: RwLock::new(WfpAppliedGatewayState::Unsynced),
            github_bridges: AsyncMutex::new(HashMap::new()),
            mixed_events: Arc::new(RingEventSink::new(1000)),
            next_mixed_event_id: AtomicU64::new(0),
            seen_mixed_event_ids: Mutex::new(HashSet::new()),
            rule_mutation_lock: AsyncMutex::new(()),
            wsl_runtime_lock: AsyncMutex::new(()),
            shutting_down: AtomicBool::new(false),
            mihomo_policy_resync: Mutex::new(MihomoPolicyResyncState::default()),
            mihomo_core_update_progress: Arc::new(RwLock::new(MihomoCoreUpdateProgress::default())),
            mihomo_core_update_running: Arc::new(AtomicBool::new(false)),
            started_at_ms: 0,
            presets: RwLock::new(default_fallback_preset_registry()),
            automation_summary: RwLock::new(AutomationRuntimeSummary::default()),
            emergency_unlock_in_progress: AtomicBool::new(false),
            bg_tasks: Mutex::new(Vec::new()),
        };

        let mut modified_proxy = proxy.clone();
        modified_proxy.port = 2080;
        let save_err = engine
            .save_proxy_with_tls_policy_for_caller(modified_proxy, true, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            !save_err.contains("SecretCorpAppRule"),
            "save rejection leaked rule name: {save_err}"
        );
        assert!(save_err.contains("管理员应用规则"));

        let del_user_err = engine
            .delete_proxy_for_caller(proxy_id, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            !del_user_err.contains("SecretCorpAppRule"),
            "delete rejection leaked rule name: {del_user_err}"
        );
        assert!(del_user_err.contains("管理员应用规则"));

        let del_admin_err = engine
            .delete_proxy_for_caller(proxy_id, true)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            del_admin_err.contains("SecretCorpAppRule"),
            "admin delete rejection should retain rule name: {del_admin_err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_main_config_rollback_reports_write_and_read_failures_and_marks_config_error() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-backup-main-rollback-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let prev_cfg = AppConfig::default();

        // 1. Normal config where write-back succeeds -> preserves original error and keeps config_error = None
        let err_slot_ok = RwLock::new(None);
        let returned_ok = rollback_main_config_after_backup_failure(
            &err_slot_ok,
            false,
            &prev_cfg,
            None,
            anyhow!("mihomo restore failed"),
            |_| Ok(()),
            |_| unreachable!("corrupted path should not run"),
        );
        assert_eq!(returned_ok.to_string(), "mihomo restore failed");
        assert!(err_slot_ok.read().unwrap().is_none());

        // 2. Normal config where write-back FAILS -> merges primary + rollback errors & marks config_error
        let err_slot_write_fail = RwLock::new(None);
        let returned_write_fail = rollback_main_config_after_backup_failure(
            &err_slot_write_fail,
            false,
            &prev_cfg,
            None,
            anyhow!("mihomo restore failed"),
            |_| Err(anyhow!("disk write denied")),
            |_| unreachable!(),
        );
        let msg_write_fail = returned_write_fail.to_string();
        assert!(msg_write_fail.contains("mihomo restore failed"), "got: {msg_write_fail}");
        assert!(msg_write_fail.contains("自动回滚主配置 (config.json) 失败"), "got: {msg_write_fail}");
        assert!(msg_write_fail.contains("disk write denied"), "got: {msg_write_fail}");
        let recorded_err = err_slot_write_fail.read().unwrap().clone().unwrap();
        assert!(recorded_err.contains("disk write denied"), "got: {recorded_err}");

        // 3. Corrupted config where real filesystem raw restore fails (target replaced with non-empty dir)
        let blocked_cfg_path = dir.join("blocked-config.json");
        std::fs::create_dir_all(blocked_cfg_path.join("lock-entry")).unwrap();
        let err_slot_corrupt = RwLock::new(Some("parse syntax error".into()));
        let returned_corrupt = rollback_main_config_after_backup_failure(
            &err_slot_corrupt,
            true,
            &prev_cfg,
            Some(br#"{broken json"#),
            anyhow!("mihomo restore failed"),
            |_| unreachable!(),
            |raw| restore_raw_config_file_atomic(&blocked_cfg_path, raw),
        );
        let msg_corrupt = returned_corrupt.to_string();
        assert!(msg_corrupt.contains("mihomo restore failed"), "got: {msg_corrupt}");
        assert!(msg_corrupt.contains("自动回滚主配置 (config.json) 失败"), "got: {msg_corrupt}");
        let corrupt_state = err_slot_corrupt.read().unwrap().clone().unwrap();
        assert!(corrupt_state.contains("回滚写入失败"), "got: {corrupt_state}");
        assert!(corrupt_state.contains("parse syntax error"), "got: {corrupt_state}");

        // 4. Corrupted config where pre-import config.json did not exist -> removes staged file;
        //    and fails cleanly if removal is blocked (non-empty dir at target path)
        let staged_path = dir.join("missing-before.json");
        std::fs::write(&staged_path, b"staged").unwrap();
        assert!(staged_path.exists());
        let err_slot_missing = RwLock::new(Some("missing".into()));
        let returned_missing_ok = rollback_main_config_after_backup_failure(
            &err_slot_missing,
            true,
            &prev_cfg,
            None,
            anyhow!("mihomo restore failed"),
            |_| unreachable!(),
            |raw| restore_raw_config_file_atomic(&staged_path, raw),
        );
        assert_eq!(returned_missing_ok.to_string(), "mihomo restore failed");
        assert!(!staged_path.exists(), "staged config.json must be removed on rollback");

        // 5. Unreadable pre-import file (directory instead of file) fails fast before overwrite
        let unreadable_err = read_pre_import_config_bytes(&blocked_cfg_path)
            .unwrap_err()
            .to_string();
        assert!(
            unreadable_err.contains("读取现有主配置文件"),
            "got: {unreadable_err}"
        );

        let absent_path = dir.join("absent-config.json");
        assert_eq!(read_pre_import_config_bytes(&absent_path).unwrap(), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_rollback_error_message_avoids_direct_restart_claim() {
        let err_slot = RwLock::new(None);
        let prev_cfg = AppConfig::default();
        let err = rollback_main_config_after_backup_failure(
            &err_slot,
            false,
            &prev_cfg,
            None,
            anyhow!("mihomo failed"),
            |_| Err(anyhow!("access denied")),
            |_| unreachable!(),
        );
        let msg = err.to_string();
        assert!(!msg.contains("或重启服务"), "unexpected restart advice: {msg}");
        assert!(msg.contains("恢复日志"), "expected journal note: {msg}");
    }

    #[tokio::test]
    async fn pending_backup_import_journal_recovers_or_blocks_uncommitted_config_on_restart() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-backup-recovery-journal-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let old_proxy_id = Uuid::new_v4();
        let new_proxy_id = Uuid::new_v4();
        let mut old_cfg = AppConfig::default();
        old_cfg.default_proxy_id = Some(old_proxy_id);
        let mut new_staged_cfg = AppConfig::default();
        new_staged_cfg.default_proxy_id = Some(new_proxy_id);

        // 1. Parseable uncommitted config.json on disk, corrupt/unreadable journal -> MUST refuse new config, keep config_error & keep journal
        let blocked_dir = dir.join("blocked-dir");
        std::fs::create_dir_all(&blocked_dir).unwrap();
        let blocked_cfg_path = blocked_dir.join("config.json");
        let blocked_journal_path = pending_backup_import_journal_path(&blocked_cfg_path);
        let old_bytes = serde_json::to_vec_pretty(&old_cfg).unwrap();
        let journal = PendingBackupImportJournal {
            schema_version: 1,
            created_at_ms: 123,
            stage: BackupImportJournalStage::StagingMainConfig,
            prev_config_present: true,
            prev_config_raw_b64: Some(base64_encode(&old_bytes)),
            mihomo_snapshot_sha256: None,
            mihomo_rollback_incomplete: false,
            has_v3_preset_baseline: false,
            prev_presets_present: false,
            prev_presets_raw_b64: None,
            prev_automation_present: false,
            prev_automation_raw_b64: None,
            detail: Some("rollback denied".to_string()),
        };
        write_pending_backup_import_journal(&blocked_journal_path, &journal).unwrap();
        save_config(&blocked_cfg_path, &new_staged_cfg).unwrap();
        std::fs::write(&blocked_journal_path, b"{corrupt json").unwrap();
        let restarted_corrupt_journal = AntlaneEngine::new_offline_for_test(blocked_cfg_path.clone());
        assert_ne!(
            restarted_corrupt_journal.state.config.read().unwrap().default_proxy_id,
            Some(new_proxy_id),
            "corrupt journal must block loading uncommitted new config.json"
        );
        assert!(
            restarted_corrupt_journal.config_error.read().unwrap().is_some(),
            "corrupt journal must keep config_error / write pause active"
        );
        assert!(blocked_journal_path.exists());

        // (1b) mihomo_rollback_incomplete = true + parseable new config.json on disk -> restores old config bytes on disk, keeps journal, keeps config_error & refuses clean load!
        let mihomo_dir = dir.join("mihomo-incomplete");
        std::fs::create_dir_all(&mihomo_dir).unwrap();
        let mihomo_cfg_path = mihomo_dir.join("config.json");
        let mihomo_journal_path = pending_backup_import_journal_path(&mihomo_cfg_path);
        save_config(&mihomo_cfg_path, &new_staged_cfg).unwrap();
        let mihomo_journal = PendingBackupImportJournal {
            schema_version: 1,
            created_at_ms: 456,
            stage: BackupImportJournalStage::MutatingMihomo,
            prev_config_present: true,
            prev_config_raw_b64: Some(base64_encode(&old_bytes)),
            mihomo_snapshot_sha256: None,
            mihomo_rollback_incomplete: true,
            has_v3_preset_baseline: false,
            prev_presets_present: false,
            prev_presets_raw_b64: None,
            prev_automation_present: false,
            prev_automation_raw_b64: None,
            detail: Some("自动回滚恢复失败: mihomo locked".to_string()),
        };
        write_pending_backup_import_journal(&mihomo_journal_path, &mihomo_journal).unwrap();
        let restarted_mihomo = AntlaneEngine::new_offline_for_test(mihomo_cfg_path.clone());
        assert_ne!(
            restarted_mihomo.state.config.read().unwrap().default_proxy_id,
            Some(new_proxy_id),
            "incomplete mihomo rollback must not activate uncommitted new config"
        );
        assert!(
            restarted_mihomo.config_error.read().unwrap().is_some(),
            "incomplete mihomo rollback must keep write pause active after restart"
        );
        assert!(
            mihomo_journal_path.exists(),
            "journal must stay until manually reconciled or fresh import completes"
        );
        assert_eq!(std::fs::read(&mihomo_cfg_path).unwrap(), old_bytes);

        // Write pause (config_error) MUST also block Mihomo mutations (mode, user config, local yaml, etc.)
        assert!(
            restarted_mihomo
                .set_mihomo_mode_for_caller(MihomoMode::Direct, false)
                .await
                .is_err(),
            "write pause must block standard-user Mihomo mode switch"
        );
        assert!(
            restarted_mihomo
                .save_user_mihomo_config(UserMihomoConfigPatch {
                    mode: Some(MihomoMode::Direct),
                    ..UserMihomoConfigPatch::default()
                })
                .await
                .is_err(),
            "write pause must block SaveUserMihomoConfig"
        );
        assert!(
            restarted_mihomo
                .select_mihomo_proxy_for_caller("Proxy", "Node1", false)
                .await
                .is_err(),
            "write pause must block SelectMihomoProxy"
        );
        assert!(
            restarted_mihomo
                .import_mihomo_local_yaml_for_caller("x".into(), "proxies: []\n".into(), false)
                .await
                .is_err(),
            "write pause must block ImportMihomoLocalYaml"
        );

        // (1c) Valid journal + parseable uncommitted new config.json, overwrite blocked (readonly target) ->
        // MUST refuse loading uncommitted new config.json, keep config_error, keep journal!
        let ro_dir = dir.join("readonly-cfg");
        std::fs::create_dir_all(&ro_dir).unwrap();
        let ro_cfg_path = ro_dir.join("config.json");
        let ro_journal_path = pending_backup_import_journal_path(&ro_cfg_path);
        save_config(&ro_cfg_path, &new_staged_cfg).unwrap();
        write_pending_backup_import_journal(&ro_journal_path, &journal).unwrap();
        let mut perms = std::fs::metadata(&ro_cfg_path).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&ro_cfg_path, perms).unwrap();
        let restarted_ro = AntlaneEngine::new_offline_for_test(ro_cfg_path.clone());
        // Always restore writable flag immediately so cleanup succeeds even if assertions fail
        let mut clear_perms = std::fs::metadata(&ro_cfg_path).unwrap().permissions();
        clear_perms.set_readonly(false);
        let _ = std::fs::set_permissions(&ro_cfg_path, clear_perms);
        assert_ne!(
            restarted_ro.state.config.read().unwrap().default_proxy_id,
            Some(new_proxy_id),
            "readonly blocked restore must not activate uncommitted new config.json"
        );
        assert!(
            restarted_ro.config_error.read().unwrap().is_some(),
            "readonly blocked restore must keep config_error / write pause active"
        );
        assert!(
            ro_journal_path.exists(),
            "readonly blocked restore must keep recovery journal on disk"
        );

        // 2. Clean recovery on restart when only config.json was left uncommitted and rollback succeeds -> restores old_cfg and cleans journal!
        let clean_dir = dir.join("clean-recover");
        std::fs::create_dir_all(&clean_dir).unwrap();
        let clean_cfg_path = clean_dir.join("config.json");
        let clean_journal_path = pending_backup_import_journal_path(&clean_cfg_path);
        save_config(&clean_cfg_path, &new_staged_cfg).unwrap();
        let clean_journal = PendingBackupImportJournal {
            schema_version: 1,
            created_at_ms: 789,
            stage: BackupImportJournalStage::StagingMainConfig,
            prev_config_present: true,
            prev_config_raw_b64: Some(base64_encode(&old_bytes)),
            mihomo_snapshot_sha256: None,
            mihomo_rollback_incomplete: false,
            has_v3_preset_baseline: false,
            prev_presets_present: false,
            prev_presets_raw_b64: None,
            prev_automation_present: false,
            prev_automation_raw_b64: None,
            detail: None,
        };
        write_pending_backup_import_journal(&clean_journal_path, &clean_journal).unwrap();
        let restarted_clean = AntlaneEngine::new_offline_for_test(clean_cfg_path.clone());
        assert_eq!(
            restarted_clean.state.config.read().unwrap().default_proxy_id,
            Some(old_proxy_id),
            "restart must roll back uncommitted new config.json back to old_cfg"
        );
        assert!(
            restarted_clean.config_error.read().unwrap().is_none(),
            "clean restart recovery should clear config_error: {:?}",
            *restarted_clean.config_error.read().unwrap()
        );
        assert!(!clean_journal_path.exists(), "clean recovery removes journal");

        // (2b) Crash mid-MutatingMihomo with valid SHA-256 Mihomo snapshot -> restores BOTH config.json AND
        //      Mihomo (mihomo.json, profiles.json, baseline profile YAML) to the exact same pre-import version
        //      and deletes newly added orphan profile YAMLs!
        let crash_dir = dir.join("crash-mutating-mihomo");
        std::fs::create_dir_all(&crash_dir).unwrap();
        let crash_cfg_path = crash_dir.join("config.json");
        let crash_home = crate::mihomo::mihomo_home_dir(&crash_cfg_path);
        let crash_mihomo_cfg_path = crate::mihomo::mihomo_config_path(&crash_cfg_path);
        let old_prof_id = Uuid::new_v4();
        let orphan_prof_id = Uuid::new_v4();
        save_config(&crash_cfg_path, &old_cfg).unwrap();
        let mut old_mcfg = MihomoConfig::default();
        old_mcfg.mode = MihomoMode::Rule;
        old_mcfg.active_profile_id = Some(old_prof_id);
        std::fs::write(
            &crash_mihomo_cfg_path,
            serde_json::to_vec_pretty(&old_mcfg).unwrap(),
        )
        .unwrap();
        let old_prof_dir = crate::mihomo_profiles::profiles_dir(&crash_home);
        std::fs::create_dir_all(&old_prof_dir).unwrap();
        let old_prof_yaml = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n";
        std::fs::write(
            crate::mihomo_profiles::profile_file_path(&crash_home, old_prof_id),
            old_prof_yaml,
        )
        .unwrap();
        let mut old_reg = crate::mihomo_profiles::MihomoProfileRegistry::default();
        old_reg.active_profile_id = Some(old_prof_id);
        crate::mihomo_profiles::save_registry(&crash_home, &old_reg).unwrap();

        let snap = capture_mihomo_pre_import_disk_snapshot(&crash_cfg_path, true, true, true).unwrap();
        let crash_snap_path = pending_backup_import_mihomo_snapshot_path(&crash_cfg_path);
        let snap_sha = write_pending_mihomo_snapshot(&crash_snap_path, &snap).unwrap();
        let crash_journal_path = pending_backup_import_journal_path(&crash_cfg_path);
        let crash_journal = PendingBackupImportJournal {
            schema_version: 1,
            created_at_ms: 888,
            stage: BackupImportJournalStage::MutatingMihomo,
            prev_config_present: true,
            prev_config_raw_b64: Some(base64_encode(&old_bytes)),
            mihomo_snapshot_sha256: Some(snap_sha.clone()),
            mihomo_rollback_incomplete: false,
            has_v3_preset_baseline: false,
            prev_presets_present: false,
            prev_presets_raw_b64: None,
            prev_automation_present: false,
            prev_automation_raw_b64: None,
            detail: None,
        };
        write_pending_backup_import_journal(&crash_journal_path, &crash_journal).unwrap();

        // Simulate abrupt crash AFTER both config.json and Mihomo were overwritten with new/partial data!
        save_config(&crash_cfg_path, &new_staged_cfg).unwrap();
        let mut new_mcfg = MihomoConfig::default();
        new_mcfg.mode = MihomoMode::Direct;
        new_mcfg.active_profile_id = Some(orphan_prof_id);
        std::fs::write(
            &crash_mihomo_cfg_path,
            serde_json::to_vec_pretty(&new_mcfg).unwrap(),
        )
        .unwrap();
        std::fs::write(
            crate::mihomo_profiles::profile_file_path(&crash_home, orphan_prof_id),
            "proxies: []\nrules:\n  - MATCH,REJECT\n",
        )
        .unwrap();
        std::fs::remove_file(crate::mihomo_profiles::profile_file_path(&crash_home, old_prof_id))
            .unwrap();

        let restarted_crash = AntlaneEngine::new_offline_for_test(crash_cfg_path.clone());
        assert_eq!(
            restarted_crash.state.config.read().unwrap().default_proxy_id,
            Some(old_proxy_id),
            "crash mid-MutatingMihomo must restore pre-import config.json"
        );
        assert_eq!(
            restarted_crash.mihomo.config().mode,
            MihomoMode::Rule,
            "crash mid-MutatingMihomo must restore pre-import mihomo.json to same version"
        );
        assert_eq!(
            restarted_crash.mihomo.config().active_profile_id,
            Some(old_prof_id)
        );
        assert_eq!(
            std::fs::read_to_string(crate::mihomo_profiles::profile_file_path(
                &crash_home,
                old_prof_id
            ))
            .unwrap(),
            old_prof_yaml
        );
        assert!(
            !crate::mihomo_profiles::profile_file_path(&crash_home, orphan_prof_id).exists(),
            "orphan profile YAML added during interrupted import must be removed on recovery"
        );
        assert!(restarted_crash.config_error.read().unwrap().is_none());
        assert!(!crash_journal_path.exists());
        assert!(!crash_snap_path.exists());

        // (2c) Crash mid-MutatingMihomo with tampered/missing Mihomo snapshot MUST NOT silently boot
        //      mismatched old config.json + new Mihomo; it must stay in write-pause recovery lock!
        let tamper_dir = dir.join("crash-tampered-snap");
        std::fs::create_dir_all(&tamper_dir).unwrap();
        let tamper_cfg_path = tamper_dir.join("config.json");
        let tamper_journal_path = pending_backup_import_journal_path(&tamper_cfg_path);
        let tamper_snap_path = pending_backup_import_mihomo_snapshot_path(&tamper_cfg_path);
        save_config(&tamper_cfg_path, &new_staged_cfg).unwrap();
        std::fs::write(&tamper_snap_path, b"{\"tampered\":true}").unwrap();
        write_pending_backup_import_journal(&tamper_journal_path, &crash_journal).unwrap();
        let restarted_tamper = AntlaneEngine::new_offline_for_test(tamper_cfg_path.clone());
        assert!(
            restarted_tamper.config_error.read().unwrap().is_some(),
            "tampered Mihomo snapshot must keep write pause active instead of booting split-brain state"
        );
        assert!(tamper_journal_path.exists());
        assert_ne!(
            restarted_tamper.state.config.read().unwrap().default_proxy_id,
            Some(new_proxy_id)
        );

        // (2d) CommittedPendingCleanup journal after a completed import MUST NOT roll back new config.json
        //      back to old version on restart; it cleans up the marker and loads the committed new config!
        let committed_dir = dir.join("committed-cleanup");
        std::fs::create_dir_all(&committed_dir).unwrap();
        let committed_cfg_path = committed_dir.join("config.json");
        let committed_journal_path = pending_backup_import_journal_path(&committed_cfg_path);
        save_config(&committed_cfg_path, &new_staged_cfg).unwrap();
        let committed_journal = PendingBackupImportJournal {
            schema_version: 1,
            created_at_ms: 901,
            stage: BackupImportJournalStage::CommittedPendingCleanup,
            prev_config_present: false,
            prev_config_raw_b64: None,
            mihomo_snapshot_sha256: None,
            mihomo_rollback_incomplete: false,
            has_v3_preset_baseline: false,
            prev_presets_present: false,
            prev_presets_raw_b64: None,
            prev_automation_present: false,
            prev_automation_raw_b64: None,
            detail: Some("transient lock".into()),
        };
        write_pending_backup_import_journal(&committed_journal_path, &committed_journal).unwrap();
        let restarted_committed = AntlaneEngine::new_offline_for_test(committed_cfg_path.clone());
        assert_eq!(
            restarted_committed
                .state
                .config
                .read()
                .unwrap()
                .default_proxy_id,
            Some(new_proxy_id),
            "CommittedPendingCleanup must preserve committed new config.json instead of rolling back"
        );
        assert!(restarted_committed.config_error.read().unwrap().is_none());
        assert!(!committed_journal_path.exists());

        // 3. Recovery when pre-import config.json did not exist -> removes uncommitted staged config.json and clears journal
        let absent_dir = dir.join("absent-before");
        std::fs::create_dir_all(&absent_dir).unwrap();
        let absent_cfg_path = absent_dir.join("config.json");
        let absent_journal_path = pending_backup_import_journal_path(&absent_cfg_path);
        save_config(&absent_cfg_path, &new_staged_cfg).unwrap();
        let absent_journal = PendingBackupImportJournal {
            schema_version: 1,
            created_at_ms: 999,
            stage: BackupImportJournalStage::StagingMainConfig,
            prev_config_present: false,
            prev_config_raw_b64: None,
            mihomo_snapshot_sha256: None,
            mihomo_rollback_incomplete: false,
            has_v3_preset_baseline: false,
            prev_presets_present: false,
            prev_presets_raw_b64: None,
            prev_automation_present: false,
            prev_automation_raw_b64: None,
            detail: None,
        };
        write_pending_backup_import_journal(&absent_journal_path, &absent_journal).unwrap();
        let restarted_absent = AntlaneEngine::new_offline_for_test(absent_cfg_path.clone());
        assert_eq!(
            restarted_absent.state.config.read().unwrap().default_proxy_id,
            None
        );
        assert!(!absent_cfg_path.exists());
        assert!(!absent_journal_path.exists());

        // 4. End-to-end import_backup fails on mihomo.restore_from_backup (blocked profiles.json dir) -> preserves pre-import config & cleans journal cleanly
        let pass = "antlane-test-pass-12345";
        let e2e_dir = dir.join("e2e-import");
        std::fs::create_dir_all(&e2e_dir).unwrap();
        let e2e_cfg_path = e2e_dir.join("config.json");
        save_config(&e2e_cfg_path, &old_cfg).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(e2e_cfg_path.clone());
        std::fs::create_dir_all(
            crate::mihomo_profiles::registry_path(&crate::mihomo::mihomo_home_dir(&e2e_cfg_path))
                .join("lock-entry"),
        )
        .unwrap();
        let mut failing_backup_cfg = old_cfg.clone();
        failing_backup_cfg.default_proxy_id = Some(new_proxy_id);
        let raw_envelope = crate::backup::build_backup_json(
            &failing_backup_cfg,
            &MihomoConfig::default(),
            Some((
                crate::mihomo_profiles::MihomoProfileRegistry::default(),
                HashMap::new(),
            )),
            None,
            None,
            true,
            Some(pass),
        )
        .unwrap();
        let imported_res = engine.import_backup(raw_envelope, Some(pass.to_string())).await;
        assert!(imported_res.is_err(), "blocked profiles.json should fail backup import");
        let e2e_journal_path = pending_backup_import_journal_path(&e2e_cfg_path);
        assert!(
            !e2e_journal_path.exists(),
            "clean rollback after mihomo failure should remove recovery journal"
        );
        let disk_after_fail: AppConfig =
            serde_json::from_slice(&std::fs::read(&e2e_cfg_path).unwrap()).unwrap();
        assert_eq!(disk_after_fail.default_proxy_id, Some(old_proxy_id));

        // 5. Repeat-import preserves existing journal baseline when previous attempt left journal behind
        let repeat_dir = dir.join("repeat-preserve-baseline");
        std::fs::create_dir_all(&repeat_dir).unwrap();
        let repeat_cfg_path = repeat_dir.join("config.json");
        save_config(&repeat_cfg_path, &new_staged_cfg).unwrap();
        let repeat_engine = AntlaneEngine::new_offline_for_test(repeat_cfg_path.clone());
        let repeat_journal_path = pending_backup_import_journal_path(&repeat_cfg_path);
        // Simulate an active interrupted state leaving uncommitted new_staged_cfg on disk + clean_journal holding old_bytes
        save_config(&repeat_cfg_path, &new_staged_cfg).unwrap();
        write_pending_backup_import_journal(&repeat_journal_path, &clean_journal).unwrap();
        std::fs::create_dir_all(
            crate::mihomo_profiles::registry_path(&crate::mihomo::mihomo_home_dir(&repeat_cfg_path))
                .join("lock-entry"),
        )
        .unwrap();
        let repeat_envelope = crate::backup::build_backup_json(
            &new_staged_cfg,
            &MihomoConfig::default(),
            Some((
                crate::mihomo_profiles::MihomoProfileRegistry::default(),
                HashMap::new(),
            )),
            None,
            None,
            true,
            Some(pass),
        )
        .unwrap();
        let _ = repeat_engine
            .import_backup(repeat_envelope, Some(pass.to_string()))
            .await
            .unwrap_err();
        assert!(!repeat_journal_path.exists());
        let disk_after_repeat: AppConfig =
            serde_json::from_slice(&std::fs::read(&repeat_cfg_path).unwrap()).unwrap();
        assert_eq!(
            disk_after_repeat.default_proxy_id,
            Some(old_proxy_id),
            "re-import after interrupted backup must restore original baseline from journal, not staged config"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_direct_bypass_config_validates_persists_compiles_and_enforces_admin_only() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-direct-bypass-save-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        save_config(&cfg_path, &AppConfig::default()).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());

        // 1. Standard user is rejected immediately before validation or disk mutation.
        let std_err = engine
            .save_direct_bypass_config_for_caller(
                DirectBypassConfig {
                    lan_targets: vec!["192.168.1.100".into()],
                    exclude_default_gateway: true,
                    allow_during_kill_switch: false,
                },
                false,
            )
            .await
            .expect_err("standard user must be rejected on SaveDirectBypassConfig");
        assert!(std_err.to_string().contains("管理员权限"), "got: {std_err}");
        assert!(engine.state.compiled_lan_targets.read().unwrap().is_empty());

        // 2. Public IP, non-zero host bits CIDR, and DNS ports 53/853 are rejected without modifying config or compiled targets.
        for bad_target in [
            "8.8.8.8",
            "192.168.1.50:53",
            "192.168.1.50:853",
            "10.0.0.1:53-53",
            "10.0.50.25/24",
        ] {
            let err = engine
                .save_direct_bypass_config(DirectBypassConfig {
                    lan_targets: vec![bad_target.into()],
                    exclude_default_gateway: true,
                    allow_during_kill_switch: false,
                })
                .await
                .expect_err(&format!("expected invalid LAN target '{bad_target}' to fail"));
            assert!(!err.to_string().is_empty());
        }
        assert!(engine.state.config.read().unwrap().direct_bypass.lan_targets.is_empty());
        assert!(engine.state.compiled_lan_targets.read().unwrap().is_empty());

        // 3. Valid NAS IP, CIDR, and port targets normalize, persist to disk, and update compiled runtime state.
        let policy_rx = engine.state.policy_tx.subscribe();
        let valid_cfg = DirectBypassConfig {
            lan_targets: vec![
                " 192.168.1.100 ".into(),
                "192.168.1.100/32".into(), // canonicalizes to 192.168.1.100 and dedupes
                "10.0.50.0/24".into(),
                "192.168.1.100:5000".into(),
                "[fd00::10]:445".into(),
            ],
            exclude_default_gateway: false,
            allow_during_kill_switch: true,
        };
        match engine.save_direct_bypass_config(valid_cfg).await {
            Ok(()) => {}
            Err(e) => assert!(
                e.to_string().contains("WFP"),
                "unexpected non-WFP error saving valid direct_bypass config: {e}"
            ),
        }
        assert!(
            policy_rx.has_changed().unwrap(),
            "save_direct_bypass_config must clear caches / bump policy_tx"
        );

        let mem_cfg = engine.state.config.read().unwrap().direct_bypass.clone();
        assert_eq!(
            mem_cfg.lan_targets,
            vec![
                "192.168.1.100",
                "10.0.50.0/24",
                "192.168.1.100:5000",
                "[fd00::10]:445",
            ]
        );
        assert!(!mem_cfg.exclude_default_gateway);
        assert!(mem_cfg.allow_during_kill_switch);

        let disk_cfg: AppConfig =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(disk_cfg.direct_bypass, mem_cfg);

        let compiled = engine.state.compiled_lan_targets.read().unwrap().clone();
        assert_eq!(compiled.len(), 4);
        assert!(compiled
            .iter()
            .any(|t| t.matches_v4(std::net::Ipv4Addr::new(192, 168, 1, 100), 445)));
        assert!(compiled
            .iter()
            .any(|t| t.matches_v4(std::net::Ipv4Addr::new(10, 0, 50, 99), 8080)));
        assert!(!compiled
            .iter()
            .any(|t| t.matches_v4(std::net::Ipv4Addr::new(192, 168, 1, 100), 53)));

        // 4. Reloading from disk initializes compiled_lan_targets automatically.
        let reloaded = AntlaneEngine::new_offline_for_test(cfg_path);
        assert_eq!(reloaded.state.compiled_lan_targets.read().unwrap().len(), 4);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_rule_normalizes_direct_block_flags_preserves_proxy_flags_and_tracks_quic_policies() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-rule-flags-quic-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        save_config(&cfg_path, &AppConfig::default()).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(cfg_path);

        let allow_wfp_err = |res: Result<()>| match res {
            Ok(()) => {}
            Err(e) => assert!(
                e.to_string().contains("WFP"),
                "unexpected non-WFP error: {e}"
            ),
        };

        // Direct and Block rules must force allow_quic / bypass_tailscale / bypass_lan_direct to false.
        let direct_id = Uuid::new_v4();
        allow_wfp_err(
            engine
                .save_rule(AppRule {
                    id: direct_id,
                    name: "DirectWithFlags".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "direct-app.exe".into(),
                    include_children: false,
                    kill_switch: false,
                    action: RuleAction::Direct,
                    mihomo_target: Some("Proxy".into()),
                    allow_quic: true,
                    bypass_tailscale: true,
                    bypass_lan_direct: true,
                })
                .await,
        );
        let block_id = Uuid::new_v4();
        allow_wfp_err(
            engine
                .save_rule(AppRule {
                    id: block_id,
                    name: "BlockWithFlags".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "block-app.exe".into(),
                    include_children: false,
                    kill_switch: true,
                    action: RuleAction::Block,
                    mihomo_target: Some("Proxy".into()),
                    allow_quic: true,
                    bypass_tailscale: true,
                    bypass_lan_direct: true,
                })
                .await,
        );

        // Proxy rules preserve all 3 flags and drive QUIC policy extraction.
        let auto_quic_id = Uuid::new_v4();
        allow_wfp_err(
            engine
                .save_rule(AppRule {
                    id: auto_quic_id,
                    name: "BrowserAutoQuic".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "chrome.exe".into(),
                    include_children: true,
                    kill_switch: false,
                    action: RuleAction::Proxy {
                        proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    },
                    mihomo_target: None,
                    allow_quic: true,
                    bypass_tailscale: true,
                    bypass_lan_direct: true,
                })
                .await,
        );
        let ks_quic_id = Uuid::new_v4();
        allow_wfp_err(
            engine
                .save_rule(AppRule {
                    id: ks_quic_id,
                    name: "StrictQuicApp".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "strict-app.exe".into(),
                    include_children: true,
                    kill_switch: true,
                    action: RuleAction::Proxy {
                        proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    },
                    mihomo_target: None,
                    allow_quic: true,
                    bypass_tailscale: true,
                    bypass_lan_direct: false,
                })
                .await,
        );

        let rules = engine.state.config.read().unwrap().rules.clone();
        let direct_saved = rules.iter().find(|r| r.id == direct_id).unwrap();
        assert_eq!(direct_saved.mihomo_target, None);
        assert!(!direct_saved.allow_quic);
        assert!(!direct_saved.bypass_tailscale);
        assert!(!direct_saved.bypass_lan_direct);

        let block_saved = rules.iter().find(|r| r.id == block_id).unwrap();
        assert_eq!(block_saved.mihomo_target, None);
        assert!(!block_saved.allow_quic);
        assert!(!block_saved.bypass_tailscale);
        assert!(!block_saved.bypass_lan_direct);

        let auto_saved = rules.iter().find(|r| r.id == auto_quic_id).unwrap();
        assert!(auto_saved.allow_quic);
        assert!(auto_saved.bypass_tailscale);
        assert!(auto_saved.bypass_lan_direct);

        assert!(has_non_ks_allow_quic_auto_rules(&rules));
        let ks_policies = extract_mihomo_kill_switch_rules(&rules);
        assert_eq!(ks_policies.len(), 1);
        assert_eq!(ks_policies[0].rule_id, ks_quic_id);
        assert!(ks_policies[0].allow_quic);

        // Targeting an explicit mihomo_target or disabling the auto rule turns has_non_ks_allow_quic_auto_rules off.
        let mut targeted_auto = auto_saved.clone();
        targeted_auto.mihomo_target = Some("US-01".into());
        assert!(!has_non_ks_allow_quic_auto_rules(&[targeted_auto]));
        let mut disabled_auto = auto_saved.clone();
        disabled_auto.enabled = false;
        assert!(!has_non_ks_allow_quic_auto_rules(&[disabled_auto]));
        let mut sys_updater_quic = auto_saved.clone();
        sys_updater_quic.id = SYSTEM_UPDATER_RULE_ID;
        assert!(!has_non_ks_allow_quic_auto_rules(&[sys_updater_quic]));

        // Deleting the non-KS auto QUIC rule clears has_non_ks_allow_quic_auto_rules.
        allow_wfp_err(engine.delete_rule(auto_quic_id).await);
        let remaining_rules = engine.state.config.read().unwrap().rules.clone();
        assert!(!has_non_ks_allow_quic_auto_rules(&remaining_rules));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn status_exposes_detected_gateways_to_admin_only_and_hides_direct_bypass_from_user_status() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-status-gateways-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let mut cfg = AppConfig::default();
        cfg.direct_bypass = DirectBypassConfig {
            lan_targets: vec!["192.168.50.10:5000".into()],
            exclude_default_gateway: false,
            allow_during_kill_switch: true,
        };
        save_config(&cfg_path, &cfg).unwrap();

        let engine = AntlaneEngine::new_offline_for_test(cfg_path);
        assert!(engine.state.update_default_gateways(vec![
            std::net::Ipv4Addr::new(192, 168, 50, 1),
            std::net::Ipv4Addr::new(10, 0, 0, 1),
        ]));

        let admin_status = engine.get_status().await;
        assert_eq!(
            admin_status.detected_default_gateways,
            vec!["10.0.0.1".to_string(), "192.168.50.1".to_string()]
        );
        assert_eq!(admin_status.config.direct_bypass, cfg.direct_bypass);

        let user_status = engine.get_user_status().await;
        let user_json = serde_json::to_string(&user_status).unwrap();
        assert!(!user_json.contains("192.168.50.1"));
        assert!(!user_json.contains("192.168.50.10:5000"));
        assert!(!user_json.contains("detected_default_gateways"));

        let mapped = EngineStatus::from_user_status(user_status);
        assert!(mapped.detected_default_gateways.is_empty());
        assert_eq!(mapped.config.direct_bypass, DirectBypassConfig::default());

        // commit_restored_app_state updates compiled_lan_targets while preserving current_default_gateways.
        let mut restored_cfg = AppConfig::default();
        restored_cfg.direct_bypass.lan_targets = vec!["172.16.10.20:8443".into()];
        commit_restored_app_state(&engine.state, &engine.config_error, restored_cfg);
        assert_eq!(
            engine.state.current_default_gateways(),
            vec![
                std::net::Ipv4Addr::new(10, 0, 0, 1),
                std::net::Ipv4Addr::new(192, 168, 50, 1),
            ]
        );
        let compiled = engine.state.compiled_lan_targets.read().unwrap().clone();
        assert_eq!(compiled.len(), 1);
        assert!(compiled[0].matches_v4(std::net::Ipv4Addr::new(172, 16, 10, 20), 8443));

        // commit_restored_app_state also preserves startup-unknown None gateway state instead of coercing to Some([])
        *engine.state.default_gateways.write().unwrap() = None;
        commit_restored_app_state(&engine.state, &engine.config_error, AppConfig::default());
        assert_eq!(engine.state.current_default_gateways_opt(), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_retry_widens_narrow_snapshot_after_recovering_prior_transaction_and_fresh_import_captures_full() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-backup-widen-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let journal_path = pending_backup_import_journal_path(&cfg_path);
        let snap_path = pending_backup_import_mihomo_snapshot_path(&cfg_path);
        let home_dir = crate::mihomo::mihomo_home_dir(&cfg_path);
        let mihomo_cfg_path = crate::mihomo::mihomo_config_path(&cfg_path);

        // Baseline V0 on disk: config.json + mihomo.json + profile V0 + routing template V0
        let v0_proxy_id = Uuid::new_v4();
        let v0_prof_id = Uuid::new_v4();
        let v0_tpl_id = Uuid::new_v4();
        let mut v0_cfg = AppConfig::default();
        v0_cfg.default_proxy_id = Some(v0_proxy_id);
        save_config(&cfg_path, &v0_cfg).unwrap();
        let v0_cfg_bytes = std::fs::read(&cfg_path).unwrap();

        let mut v0_mcfg = MihomoConfig::default();
        v0_mcfg.mode = MihomoMode::Rule;
        v0_mcfg.active_profile_id = Some(v0_prof_id);
        v0_mcfg.active_routing_template_id = Some(v0_tpl_id);
        std::fs::create_dir_all(mihomo_cfg_path.parent().unwrap()).unwrap();
        std::fs::write(&mihomo_cfg_path, serde_json::to_vec_pretty(&v0_mcfg).unwrap()).unwrap();

        let v0_prof_yaml = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n";
        let prof_dir = crate::mihomo_profiles::profiles_dir(&home_dir);
        std::fs::create_dir_all(&prof_dir).unwrap();
        std::fs::write(
            crate::mihomo_profiles::profile_file_path(&home_dir, v0_prof_id),
            v0_prof_yaml,
        )
        .unwrap();
        let mut v0_prof_reg = crate::mihomo_profiles::MihomoProfileRegistry::default();
        v0_prof_reg.active_profile_id = Some(v0_prof_id);
        crate::mihomo_profiles::save_registry(&home_dir, &v0_prof_reg).unwrap();
        let v0_prof_reg_bytes =
            std::fs::read(crate::mihomo_profiles::registry_path(&home_dir)).unwrap();

        let v0_tpl_yaml = "rules:\n  - DOMAIN,v0.example,DIRECT\n";
        let tpl_dir = crate::mihomo_templates::templates_dir(&home_dir);
        std::fs::create_dir_all(&tpl_dir).unwrap();
        std::fs::write(
            crate::mihomo_templates::template_file_path(&home_dir, v0_tpl_id),
            v0_tpl_yaml,
        )
        .unwrap();
        let mut v0_tpl_reg = crate::mihomo_templates::RoutingTemplateRegistry::default();
        v0_tpl_reg.active_template_id = Some(v0_tpl_id);
        crate::mihomo_templates::save_template_registry(&home_dir, &v0_tpl_reg).unwrap();
        let v0_tpl_reg_bytes =
            std::fs::read(crate::mihomo_templates::template_registry_path(&home_dir)).unwrap();

        // Simulate Attempt 1 (narrow import: profiles=false, templates_yamls=false) leaving a
        // narrow pending journal on disk with mutated config.json & mihomo.json (V1).
        let narrow_snap =
            capture_mihomo_pre_import_disk_snapshot(&cfg_path, false, true, false).unwrap();
        assert!(!narrow_snap.profiles_captured);
        assert!(narrow_snap.templates_registry_captured);
        assert!(!narrow_snap.templates_yamls_captured);
        assert!(!narrow_snap.covers_import_scope(true, true, false));
        assert!(!narrow_snap.covers_import_scope(false, true, true));
        assert!(narrow_snap.covers_import_scope(false, true, false));

        let narrow_sha = write_pending_mihomo_snapshot(&snap_path, &narrow_snap).unwrap();
        let narrow_journal = PendingBackupImportJournal {
            schema_version: 1,
            created_at_ms: 1000,
            stage: BackupImportJournalStage::MutatingMihomo,
            prev_config_present: true,
            prev_config_raw_b64: Some(base64_encode(&v0_cfg_bytes)),
            mihomo_snapshot_sha256: Some(narrow_sha),
            mihomo_rollback_incomplete: false,
            has_v3_preset_baseline: false,
            prev_presets_present: false,
            prev_presets_raw_b64: None,
            prev_automation_present: false,
            prev_automation_raw_b64: None,
            detail: None,
        };
        write_pending_backup_import_journal(&journal_path, &narrow_journal).unwrap();

        // Attempt 1 overwrote config.json & mihomo.json to V1 before failing/interrupting
        let mut v1_cfg = AppConfig::default();
        v1_cfg.default_proxy_id = Some(Uuid::new_v4());
        save_config(&cfg_path, &v1_cfg).unwrap();
        let mut v1_mcfg = MihomoConfig::default();
        v1_mcfg.mode = MihomoMode::Direct;
        std::fs::write(&mihomo_cfg_path, serde_json::to_vec_pretty(&v1_mcfg).unwrap()).unwrap();

        // Attempt 2 retries with a WIDER backup (profiles=true, routing_templates=true)!
        // prepare_backup_import_journal_and_snapshot must FIRST recover V1 -> V0, then persist a
        // FULL baseline snapshot covering profiles + templates!
        let (baseline_raw, mut widened_journal, _, prefer_raw) =
            prepare_backup_import_journal_and_snapshot(&cfg_path, &journal_path, &snap_path, true, true)
                .expect("widening narrow pending journal must succeed");
        assert!(prefer_raw);
        assert_eq!(baseline_raw.as_deref(), Some(v0_cfg_bytes.as_slice()));
        let widened_sha = widened_journal
            .mihomo_snapshot_sha256
            .clone()
            .expect("widened journal must have full Mihomo snapshot hash");
        let widened_snap =
            read_and_verify_pending_mihomo_snapshot(&snap_path, &widened_sha).unwrap();
        assert!(widened_snap.covers_import_scope(true, true, true));

        // Transition Attempt 2 to MutatingMihomo and simulate Attempt 2 overwriting config, mihomo,
        // profiles, and routing templates to V2, then abruptly crashing before commit!
        widened_journal.stage = BackupImportJournalStage::MutatingMihomo;
        write_pending_backup_import_journal(&journal_path, &widened_journal).unwrap();

        let v2_proxy_id = Uuid::new_v4();
        let v2_prof_id = Uuid::new_v4();
        let v2_tpl_id = Uuid::new_v4();
        let mut v2_cfg = AppConfig::default();
        v2_cfg.default_proxy_id = Some(v2_proxy_id);
        save_config(&cfg_path, &v2_cfg).unwrap();
        let mut v2_mcfg = MihomoConfig::default();
        v2_mcfg.mode = MihomoMode::Global;
        v2_mcfg.active_profile_id = Some(v2_prof_id);
        v2_mcfg.active_routing_template_id = Some(v2_tpl_id);
        std::fs::write(&mihomo_cfg_path, serde_json::to_vec_pretty(&v2_mcfg).unwrap()).unwrap();

        std::fs::remove_file(crate::mihomo_profiles::profile_file_path(&home_dir, v0_prof_id))
            .unwrap();
        std::fs::write(
            crate::mihomo_profiles::profile_file_path(&home_dir, v2_prof_id),
            "proxies: []\nrules:\n  - MATCH,REJECT\n",
        )
        .unwrap();
        let mut v2_prof_reg = crate::mihomo_profiles::MihomoProfileRegistry::default();
        v2_prof_reg.active_profile_id = Some(v2_prof_id);
        crate::mihomo_profiles::save_registry(&home_dir, &v2_prof_reg).unwrap();

        std::fs::remove_file(crate::mihomo_templates::template_file_path(&home_dir, v0_tpl_id))
            .unwrap();
        std::fs::write(
            crate::mihomo_templates::template_file_path(&home_dir, v2_tpl_id),
            "rules:\n  - DOMAIN,v2.example,REJECT\n",
        )
        .unwrap();
        let mut v2_tpl_reg = crate::mihomo_templates::RoutingTemplateRegistry::default();
        v2_tpl_reg.active_template_id = Some(v2_tpl_id);
        crate::mihomo_templates::save_template_registry(&home_dir, &v2_tpl_reg).unwrap();

        // Restart recovery MUST restore EVERY artifact (config.json, mihomo.json, profiles.json,
        // profile YAML, routing_templates.json, template YAML) back to exact V0 and delete V2 orphans!
        let restarted = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        assert!(restarted.config_error.read().unwrap().is_none());
        assert_eq!(
            restarted.state.config.read().unwrap().default_proxy_id,
            Some(v0_proxy_id)
        );
        assert_eq!(restarted.mihomo.config().mode, MihomoMode::Rule);
        assert_eq!(restarted.mihomo.config().active_profile_id, Some(v0_prof_id));
        assert_eq!(
            restarted.mihomo.config().active_routing_template_id,
            Some(v0_tpl_id)
        );
        assert_eq!(
            std::fs::read(crate::mihomo_profiles::registry_path(&home_dir)).unwrap(),
            v0_prof_reg_bytes
        );
        assert_eq!(
            std::fs::read_to_string(crate::mihomo_profiles::profile_file_path(
                &home_dir, v0_prof_id
            ))
            .unwrap(),
            v0_prof_yaml
        );
        assert!(!crate::mihomo_profiles::profile_file_path(&home_dir, v2_prof_id).exists());
        assert_eq!(
            std::fs::read(crate::mihomo_templates::template_registry_path(&home_dir)).unwrap(),
            v0_tpl_reg_bytes
        );
        assert_eq!(
            std::fs::read_to_string(crate::mihomo_templates::template_file_path(
                &home_dir, v0_tpl_id
            ))
            .unwrap(),
            v0_tpl_yaml
        );
        assert!(!crate::mihomo_templates::template_file_path(&home_dir, v2_tpl_id).exists());
        assert!(!journal_path.exists());
        assert!(!snap_path.exists());

        // Fresh narrow import (no prior journal) now ALWAYS captures the full baseline upfront!
        let (_, fresh_journal, fresh_created, _) = prepare_backup_import_journal_and_snapshot(
            &cfg_path,
            &journal_path,
            &snap_path,
            false,
            false,
        )
        .unwrap();
        assert!(fresh_created);
        let fresh_snap = read_and_verify_pending_mihomo_snapshot(
            &snap_path,
            fresh_journal.mihomo_snapshot_sha256.as_deref().unwrap(),
        )
        .unwrap();
        assert!(fresh_snap.covers_import_scope(true, true, true));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn gateway_poll_preserves_last_valid_on_failure_and_retries_wfp_until_converged() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-gw-convergence-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let mut cfg = AppConfig::default();
        cfg.direct_bypass = DirectBypassConfig {
            lan_targets: vec!["192.168.8.0/24".into()],
            exclude_default_gateway: true,
            allow_during_kill_switch: true,
        };
        cfg.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "KsLanApp".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "app.exe".into(),
            include_children: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            kill_switch: true,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: true,
        });
        save_config(&cfg_path, &cfg).unwrap();

        let engine = AntlaneEngine::new_offline_for_test(cfg_path);
        // Simulate startup route-table failure (unknown gateways = None)
        *engine.state.default_gateways.write().unwrap() = None;
        *engine.wfp_applied_default_gateways.write().unwrap() = WfpAppliedGatewayState::Unsynced;

        // 1. Poll fails at startup -> stays None, wide-CIDR LAN bypass remains deferred
        let sync_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sc = Arc::clone(&sync_calls);
        let attempted = engine
            .apply_default_gateway_poll_result(Err("Win32 error 122".into()), || async move {
                sc.fetch_add(1, Ordering::SeqCst);
                Err(anyhow!("WFP unavailable"))
            })
            .await;
        assert!(attempted);
        assert_eq!(sync_calls.load(Ordering::SeqCst), 1);
        assert_eq!(engine.state.current_default_gateways_opt(), None);

        // 2. Poll detects gateway 192.168.8.1, but WFP sync fails -> state records gateway,
        //    wfp_applied_default_gateways stays Unsynced!
        let gw1 = std::net::Ipv4Addr::new(192, 168, 8, 1);
        let sc = Arc::clone(&sync_calls);
        let attempted = engine
            .apply_default_gateway_poll_result(Ok(vec![gw1]), || async move {
                sc.fetch_add(1, Ordering::SeqCst);
                Err(anyhow!("transient BFE failure"))
            })
            .await;
        assert!(attempted);
        assert_eq!(sync_calls.load(Ordering::SeqCst), 2);
        assert_eq!(engine.state.current_default_gateways_opt(), Some(vec![gw1]));
        assert_eq!(
            *engine.wfp_applied_default_gateways.read().unwrap(),
            WfpAppliedGatewayState::Unsynced
        );

        // 3. Next poll returns the SAME gateway [192.168.8.1] -> MUST STILL retry WFP sync
        //    and converge once WFP succeeds!
        let eng_ref = Arc::clone(&engine);
        let sc = Arc::clone(&sync_calls);
        let attempted = engine
            .apply_default_gateway_poll_result(Ok(vec![gw1]), move || async move {
                sc.fetch_add(1, Ordering::SeqCst);
                let cur = eng_ref.state.current_default_gateways_opt();
                *eng_ref.wfp_applied_default_gateways.write().unwrap() =
                    WfpAppliedGatewayState::Applied(cur);
                Ok(())
            })
            .await;
        assert!(attempted);
        assert_eq!(sync_calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            *engine.wfp_applied_default_gateways.read().unwrap(),
            WfpAppliedGatewayState::Applied(Some(vec![gw1]))
        );

        // 4. Subsequent poll returns same gateway [192.168.8.1] -> already converged, NO redundant sync!
        let sc = Arc::clone(&sync_calls);
        let attempted = engine
            .apply_default_gateway_poll_result(Ok(vec![gw1]), || async move {
                sc.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .await;
        assert!(!attempted);
        assert_eq!(sync_calls.load(Ordering::SeqCst), 3);

        // 5. Transient route-table failure -> MUST retain [192.168.8.1], NEVER revoke to []!
        let sc = Arc::clone(&sync_calls);
        let attempted = engine
            .apply_default_gateway_poll_result(Err("Win32 error 122".into()), || async move {
                sc.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .await;
        assert!(!attempted);
        assert_eq!(sync_calls.load(Ordering::SeqCst), 3);
        assert_eq!(engine.state.current_default_gateways_opt(), Some(vec![gw1]));

        // 6. Confirmed empty route table Ok([]) -> clears gateway exclusion and resyncs WFP to Some([])!
        let eng_ref = Arc::clone(&engine);
        let sc = Arc::clone(&sync_calls);
        let attempted = engine
            .apply_default_gateway_poll_result(Ok(Vec::new()), move || async move {
                sc.fetch_add(1, Ordering::SeqCst);
                let cur = eng_ref.state.current_default_gateways_opt();
                *eng_ref.wfp_applied_default_gateways.write().unwrap() =
                    WfpAppliedGatewayState::Applied(cur);
                Ok(())
            })
            .await;
        assert!(attempted);
        assert_eq!(sync_calls.load(Ordering::SeqCst), 4);
        assert_eq!(engine.state.current_default_gateways_opt(), Some(Vec::new()));
        assert_eq!(
            *engine.wfp_applied_default_gateways.read().unwrap(),
            WfpAppliedGatewayState::Applied(Some(Vec::new()))
        );

        // 7. While config_error write-pause is active, gateway poll skips WFP sync (avoiding log spam)
        //    and immediately converges once config_error clears.
        *engine.config_error.write().unwrap() = Some("recovery paused".into());
        let sc = Arc::clone(&sync_calls);
        let attempted = engine
            .apply_default_gateway_poll_result(Ok(vec![gw1]), || async move {
                sc.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .await;
        assert!(!attempted);
        assert_eq!(sync_calls.load(Ordering::SeqCst), 4);
        assert_eq!(engine.state.current_default_gateways_opt(), Some(vec![gw1]));

        *engine.config_error.write().unwrap() = None;
        let eng_ref = Arc::clone(&engine);
        let sc = Arc::clone(&sync_calls);
        let attempted = engine
            .apply_default_gateway_poll_result(Ok(vec![gw1]), move || async move {
                sc.fetch_add(1, Ordering::SeqCst);
                let cur = eng_ref.state.current_default_gateways_opt();
                *eng_ref.wfp_applied_default_gateways.write().unwrap() =
                    WfpAppliedGatewayState::Applied(cur);
                Ok(())
            })
            .await;
        assert!(attempted);
        assert_eq!(sync_calls.load(Ordering::SeqCst), 5);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn standard_user_cannot_mutate_custom_proxy_indirectly_referenced_by_system_updater_profile() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-indirect-custom-proxy-guard-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let chained_id = Uuid::new_v4();
        let free_id = Uuid::new_v4();
        let make_proxy = |id: Uuid, name: &str, port: u16| ProxyServerConfig {
            id,
            name: name.into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.10".into(),
            port,
            username: None,
            password: None,
            udp_enabled: false,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };

        let mut cfg = AppConfig::default();
        cfg.proxies = vec![
            make_proxy(chained_id, "Chained Custom", 1081),
            make_proxy(free_id, "Free Custom", 1082),
        ];
        cfg.system_updater = SystemUpdaterProxyConfig {
            enabled: true,
            target_override: Some("UpdaterGroup".into()),
            fallback_proxy_id: None,
            bypass_microsoft_update: true,
        };
        save_config(&cfg_path, &cfg).unwrap();

        let engine = AntlaneEngine::new_offline_for_test(cfg_path);
        let chained_mihomo_name = custom_proxy_mihomo_name(chained_id);
        let yaml = format!(
            r#"
proxies:
  - name: "ExitNode"
    type: ss
    server: 198.51.100.20
    port: 8388
    cipher: aes-128-gcm
    password: secret
    dialer-proxy: "{chained_mihomo_name}"
  - name: "PlainNode"
    type: ss
    server: 198.51.100.21
    port: 8388
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: "UpdaterGroup"
    type: select
    proxies: ["ExitNode"]
  - name: "AllProxiesUpdater"
    type: url-test
    url: "http://www.gstatic.com/generate_204"
    interval: 300
    include-all-proxies: true
rules:
  - MATCH,UpdaterGroup
"#
        );
        let prof = engine
            .mihomo
            .import_local_yaml_for_caller("indirect-custom".into(), yaml, true, true)
            .await
            .unwrap();
        engine
            .mihomo
            .activate_profile_for_caller(prof.id, true, true)
            .await
            .unwrap();

        // 1. Custom proxy reachable via UpdaterGroup -> ExitNode -> dialer-proxy MUST be protected
        //    from standard-user edit/delete AND flagged in user_status privileged_bound!
        let user_status = engine.get_user_status().await;
        assert!(
            user_status
                .proxies
                .iter()
                .find(|p| p.id == chained_id)
                .unwrap()
                .privileged_bound
        );
        assert!(
            !user_status
                .proxies
                .iter()
                .find(|p| p.id == free_id)
                .unwrap()
                .privileged_bound
        );
        assert!(engine
            .save_proxy_with_tls_policy_for_caller(
                make_proxy(chained_id, "Hijack Chained", 9999),
                true,
                false,
            )
            .await
            .is_err());
        assert!(engine
            .delete_proxy_for_caller(chained_id, false)
            .await
            .is_err());

        // 2. Unrelated free custom proxy stays editable & deletable by standard user
        engine
            .save_proxy_with_tls_policy_for_caller(
                make_proxy(free_id, "Free Custom Edited", 1099),
                true,
                false,
            )
            .await
            .expect("standard user should edit unrelated custom proxy");

        // 3. When SystemUpdater targets an `include-all-proxies: true` group, standard user MUST NOT
        //    mutate free proxies OR insert a brand-new custom proxy that would enter that group!
        {
            let mut w = engine.state.config.write().unwrap();
            w.system_updater.target_override = Some("AllProxiesUpdater".into());
        }
        assert!(engine
            .save_proxy_with_tls_policy_for_caller(
                make_proxy(free_id, "Hijack AllProxies", 8888),
                true,
                false,
            )
            .await
            .is_err());
        assert!(engine
            .save_proxy_with_tls_policy_for_caller(
                make_proxy(Uuid::new_v4(), "Inject Into AllProxies", 7777),
                true,
                false,
            )
            .await
            .is_err());
        assert!(engine
            .delete_proxy_for_caller(free_id, false)
            .await
            .is_err());
        // Admin still succeeds
        engine
            .delete_proxy_for_caller(free_id, true)
            .await
            .expect("admin should still delete custom proxy");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn import_backup_acquires_mihomo_lifecycle_lock_before_snapshot_capture() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-backup-mihomo-lock-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        save_config(&cfg_path, &AppConfig::default()).unwrap();

        let engine = std::sync::Arc::new(AntlaneEngine::new_offline_for_test(cfg_path.clone()));
        let backup_json = crate::backup::build_backup_json(
            &AppConfig::default(),
            &MihomoConfig::default(),
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();

        let life_guard = engine.mihomo.lock_lifecycle().await;
        let engine_clone = std::sync::Arc::clone(&engine);
        let import_handle =
            tokio::spawn(async move { engine_clone.import_backup(backup_json, None).await });

        tokio::time::sleep(Duration::from_millis(80)).await;
        let mihomo_snapshot_path = pending_backup_import_mihomo_snapshot_path(&cfg_path);
        assert!(
            !mihomo_snapshot_path.exists(),
            "import_backup must wait on mihomo lifecycle_lock before capturing Mihomo disk snapshot"
        );
        assert!(
            !import_handle.is_finished(),
            "import_backup must block while mihomo lifecycle_lock is held"
        );

        drop(life_guard);
        import_handle
            .await
            .expect("import task should not panic")
            .expect("import_backup should succeed after lifecycle_lock is released");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn actual_wsl_transparent_state_requires_forward_port_and_healthy_core() {
        assert!(compute_actual_wsl_transparent_active(
            true, true, true, true, false
        ));
        assert!(!compute_actual_wsl_transparent_active(
            true, false, true, true, false
        ));
        assert!(!compute_actual_wsl_transparent_active(
            true, true, false, true, false
        ));
        assert!(!compute_actual_wsl_transparent_active(
            true, true, true, false, false
        ));
        assert!(!compute_actual_wsl_transparent_active(
            true, true, true, true, true
        ));
        assert!(!compute_actual_wsl_transparent_active(
            false, true, true, true, false
        ));
    }

    #[test]
    fn mihomo_connections_are_polled_when_wsl_mixed_port_is_active() {
        assert!(should_poll_mihomo_connections(
            false, false, true, false
        ));
        assert!(should_poll_mihomo_connections(
            false, true, false, false
        ));
        assert!(should_poll_mihomo_connections(
            false, false, false, true
        ));
        assert!(should_poll_mihomo_connections(
            true, false, false, false
        ));
        assert!(!should_poll_mihomo_connections(
            false, false, false, false
        ));
    }

    #[test]
    fn wsl_firewall_cache_reuses_only_identical_successful_signatures() {
        let sig = Some((
            "C:\\Antlane\\mihomo.exe".to_string(),
            7898u16,
            vec!["172.20.112.0/20".to_string()],
        ));
        assert!(wsl_firewall_cache_matches(&sig, &sig, true));
        assert!(!wsl_firewall_cache_matches(&sig, &sig, false));
        let changed = Some((
            "C:\\Antlane\\mihomo.exe".to_string(),
            7899u16,
            vec!["172.20.112.0/20".to_string()],
        ));
        assert!(!wsl_firewall_cache_matches(&sig, &changed, true));
        assert!(!wsl_firewall_cache_matches(&None, &sig, true));
    }

    #[test]
    fn wsl_transparent_active_is_always_disabled_in_mixed_port_mode() {
        use antlane_common::ipc::WslEffectiveMode;
        assert!(!wsl_transparent_active(
            true,
            true,
            WslEffectiveMode::TransparentNat
        ));
        assert!(!wsl_transparent_active(
            true,
            true,
            WslEffectiveMode::TransparentAndPort
        ));
        assert!(!wsl_transparent_active(
            false,
            true,
            WslEffectiveMode::TransparentNat
        ));
        assert!(!wsl_transparent_active(
            true,
            false,
            WslEffectiveMode::TransparentNat
        ));
        assert!(!wsl_transparent_active(
            true,
            true,
            WslEffectiveMode::PortOnly
        ));
    }

    #[tokio::test]
    async fn concurrent_wsl_refresh_and_save_cannot_reapply_stale_config() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-wsl-concurrency-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        save_config(&cfg_path, &AppConfig::default()).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(cfg_path);
        let mut enabled = antlane_common::WslProxyConfig::default();
        enabled.enabled = true;
        enabled.mode = antlane_common::WslProxyMode::Transparent;
        enabled.port = 17898;
        {
            let mut cfg = engine.state.config.write().unwrap();
            cfg.wsl_proxy = enabled.clone();
        }
        engine.mihomo.set_initial_wsl_proxy(
            enabled,
            Vec::new(),
            antlane_common::WslNetworkMode::NotDetected,
        );

        let guard = engine.wsl_runtime_lock.lock().await;
        let refresh_engine = Arc::clone(&engine);
        let refresh =
            tokio::spawn(async move { refresh_engine.refresh_wsl_status().await });
        let save_engine = Arc::clone(&engine);
        let save = tokio::spawn(async move {
            let mut disabled = antlane_common::WslProxyConfig::default();
            disabled.enabled = false;
            disabled.port = 17898;
            save_engine.save_wsl_proxy_config(disabled).await
        });

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if !engine.state.config.read().unwrap().wsl_proxy.enabled {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("save should persist disabled config while waiting for the WSL runtime lock");
        drop(guard);

        refresh.await.unwrap().unwrap();
        save.await.unwrap().unwrap();
        assert!(!engine.state.config.read().unwrap().wsl_proxy.enabled);
        assert_eq!(
            engine.state.wsl.status.read().unwrap().effective_mode,
            antlane_common::ipc::WslEffectiveMode::Disabled
        );
        assert!(!engine.mihomo.wsl_proxy_config().enabled);
        assert!(engine.mihomo.runtime_wsl_mixed_port().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wsl_port_collision_checks_only_apply_when_mixed_port_is_reserved() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-wsl-reserve-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        save_config(&cfg_path, &AppConfig::default()).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(cfg_path);
        {
            let mut cfg = engine.state.config.write().unwrap();
            cfg.proxies = vec![ProxyServerConfig {
                id: Uuid::new_v4(),
                name: "Loopback".into(),
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".into(),
                port: 7898,
                username: None,
                password: None,
                udp_enabled: true,
                probe_target: None,
                tls: false,
                tls_server_name: None,
            }];
        }
        let mut wsl = antlane_common::WslProxyConfig::default();
        wsl.port = 7898;
        wsl.enabled = false;
        wsl.mode = antlane_common::WslProxyMode::Transparent;
        wsl.port_enabled = false;
        engine
            .save_wsl_proxy_config(wsl.clone())
            .await
            .expect("disabled WSL must save even when a loopback proxy uses the port");

        wsl.enabled = true;
        wsl.mode = antlane_common::WslProxyMode::Transparent;
        wsl.port_enabled = false;
        assert!(engine
            .save_wsl_proxy_config(wsl.clone())
            .await
            .is_err());

        wsl.mode = antlane_common::WslProxyMode::Auto;
        assert!(engine
            .save_wsl_proxy_config(wsl.clone())
            .await
            .is_err());
        wsl.mode = antlane_common::WslProxyMode::Port;
        assert!(engine
            .save_wsl_proxy_config(wsl.clone())
            .await
            .is_err());
        wsl.mode = antlane_common::WslProxyMode::Transparent;
        wsl.port_enabled = true;
        assert!(engine.save_wsl_proxy_config(wsl).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn backup_import_accepts_disabled_wsl_with_loopback_proxy_on_old_mixed_port() {
        let dir =
            std::env::temp_dir().join(format!("antlane-wsl-import-{}", Uuid::new_v4().simple()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let mut current = AppConfig::default();
        current.wsl_proxy = antlane_common::WslProxyConfig {
            enabled: true,
            mode: antlane_common::WslProxyMode::Port,
            port_enabled: true,
            port: 17897,
            ..antlane_common::WslProxyConfig::default()
        };
        save_config(&cfg_path, &current).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine.mihomo.set_test_custom_binary_path(Some(
            dir.join("missing-test-mihomo.exe")
                .to_string_lossy()
                .into_owned(),
        ));

        let mut imported = current.clone();
        imported.wsl_proxy = antlane_common::WslProxyConfig {
            enabled: false,
            mode: antlane_common::WslProxyMode::Port,
            port_enabled: true,
            port: 17897,
            ..antlane_common::WslProxyConfig::default()
        };
        imported.proxies = vec![ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "Loopback Old WSL Port".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 17897,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        }];
        let mihomo_cfg = MihomoConfig {
            enabled: true,
            ..MihomoConfig::default()
        };
        let profile_id = Uuid::new_v4();
        let profile_yaml = r#"proxies:
  - name: "Import Node"
    type: socks5
    server: 127.0.0.1
    port: 1080
rules:
  - MATCH,DIRECT
"#
        .to_string();
        let mut profile_registry = crate::mihomo_profiles::MihomoProfileRegistry::default();
        profile_registry.active_profile_id = Some(profile_id);
        profile_registry.profiles = vec![MihomoProfile {
            id: profile_id,
            name: "Import Profile".into(),
            source_type: antlane_common::ProfileSourceType::Remote,
            url: Some("https://example.com/import.yaml".into()),
            user_agent: None,
            update_interval_minutes: 0,
            use_proxy_for_update: false,
            updated_at_ms: 1,
            subscription_info: None,
            home_page: None,
            last_error: None,
        }];
        let backup_pass = "test-backup-pass";
        let backup_json = crate::backup::build_backup_json(
            &imported,
            &mihomo_cfg,
            Some((
                profile_registry,
                HashMap::from([(profile_id, profile_yaml)]),
            )),
            None,
            None,
            true,
            Some(backup_pass),
        )
        .unwrap();

        engine
            .preview_backup(backup_json.clone(), Some(backup_pass.to_string()))
            .await
            .expect("backup preview should succeed for a disabled-WSL backup");
        let import_res = engine
            .import_backup(backup_json, Some(backup_pass.to_string()))
            .await;
        assert!(
            import_res.is_ok(),
            "backup import must not reuse the old enabled WSL proxy for validation: {:?}",
            import_res.err()
        );
        assert!(
            engine.mihomo.candidate_yaml_validation_count() >= 1,
            "candidate YAML validation must execute during backup import"
        );
        assert!(engine.mihomo.config().enabled);
        assert!(!engine.state.config.read().unwrap().wsl_proxy.enabled);
        assert!(!engine.mihomo.wsl_proxy_config().enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn standard_user_wsl_proxy_outbound_guard_covers_explicit_and_auto_selection() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-wsl-proxy-guard-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        save_config(&cfg_path, &AppConfig::default()).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(cfg_path);
        let proxy_id = Uuid::new_v4();
        let proxy = ProxyServerConfig {
            id: proxy_id,
            name: "WSL Outbound".into(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.30".into(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        {
            let mut cfg = engine.state.config.write().unwrap();
            cfg.proxies = vec![proxy.clone()];
            cfg.wsl_proxy.enabled = true;
            cfg.wsl_proxy.target_override = Some(custom_proxy_mihomo_name(proxy_id));
        }
        let delete_err = engine
            .delete_proxy_for_caller(proxy_id, false)
            .await
            .unwrap_err();
        assert!(delete_err.to_string().contains("WSL 代理"));
        let modify_err = engine
            .save_proxy_with_tls_policy_for_caller(proxy.clone(), false, false)
            .await
            .unwrap_err();
        assert!(modify_err.to_string().contains("WSL 代理"));

        {
            let mut cfg = engine.state.config.write().unwrap();
            cfg.proxies = vec![proxy.clone()];
            cfg.wsl_proxy.target_override = None;
            cfg.wsl_proxy.fallback_proxy_id = Some(proxy_id);
        }
        assert!(engine
            .collect_effective_privileged_proxy_ids(&engine.state.config.read().unwrap())
            .contains(&proxy_id));
        assert!(engine
            .delete_proxy_for_caller(proxy_id, false)
            .await
            .unwrap_err()
            .to_string()
            .contains("WSL 代理"));
        assert!(engine
            .save_proxy_with_tls_policy_for_caller(proxy.clone(), false, false)
            .await
            .unwrap_err()
            .to_string()
            .contains("WSL 代理"));

        {
            let mut cfg = engine.state.config.write().unwrap();
            cfg.wsl_proxy.target_override = None;
            cfg.wsl_proxy.fallback_proxy_id = None;
        }
        assert!(engine
            .collect_effective_privileged_proxy_ids(&engine.state.config.read().unwrap())
            .contains(&proxy_id));
        assert!(engine
            .delete_proxy_for_caller(proxy_id, false)
            .await
            .unwrap_err()
            .to_string()
            .contains("WSL 代理"));
        assert!(engine
            .save_proxy_with_tls_policy_for_caller(proxy.clone(), false, false)
            .await
            .unwrap_err()
            .to_string()
            .contains("WSL 代理"));

        {
            let mut cfg = engine.state.config.write().unwrap();
            cfg.proxies.clear();
            cfg.wsl_proxy.target_override = None;
            cfg.wsl_proxy.fallback_proxy_id = None;
        }
        let add_err = engine
            .save_proxy_with_tls_policy_for_caller(proxy, false, false)
            .await
            .unwrap_err();
        assert!(
            add_err.to_string().contains("WSL 代理"),
            "unexpected add error: {add_err}"
        );

        let loopback_id = Uuid::new_v4();
        let loopback_proxy = ProxyServerConfig {
            id: loopback_id,
            name: "Loopback Proxy".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 17898,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        {
            let mut cfg = engine.state.config.write().unwrap();
            cfg.proxies = vec![loopback_proxy];
        }
        let mut wsl = antlane_common::WslProxyConfig::default();
        wsl.enabled = true;
        wsl.mode = antlane_common::WslProxyMode::Transparent;
        wsl.port_enabled = true;
        wsl.port = 17898;
        let collision_err = engine.save_wsl_proxy_config(wsl).await.unwrap_err();
        assert!(
            collision_err.to_string().contains("本机独立代理服务器端口冲突"),
            "unexpected port collision error: {collision_err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wsl_mixed_port_collision_validation_rejects_conflicting_mihomo_mixed_port() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-wsl-collision-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        save_config(&cfg_path, &AppConfig::default()).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(cfg_path);
        {
            let mut cfg = engine.state.config.write().unwrap();
            cfg.wsl_proxy.enabled = true;
            cfg.wsl_proxy.mode = antlane_common::WslProxyMode::Transparent;
            cfg.wsl_proxy.port_enabled = true;
            cfg.wsl_proxy.port = 17898;
        }
        let mut mihomo = MihomoConfig::default();
        mihomo.mixed_port_enabled = true;
        mihomo.mixed_port = 17898;
        assert!(engine.validate_wsl_mixed_port_collision(&mihomo).is_err());
        mihomo.mixed_port = 17899;
        assert!(engine.validate_wsl_mixed_port_collision(&mihomo).is_ok());
        mihomo.mixed_port_enabled = false;
        mihomo.mixed_port = 17898;
        assert!(engine.validate_wsl_mixed_port_collision(&mihomo).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_wsl_proxy_startup_config_reassigns_legacy_port_collision_and_normalizes_fields() {
        let mut cfg = AppConfig::default();
        cfg.proxies.push(ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "Local Loopback".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 7898,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        });
        cfg.wsl_proxy = WslProxyConfig {
            enabled: true,
            mode: antlane_common::WslProxyMode::Transparent,
            port_enabled: false,
            port: 7898,
            ..WslProxyConfig::default()
        };
        let mut mihomo_cfg = MihomoConfig::default();
        mihomo_cfg.mixed_port_enabled = true;
        mihomo_cfg.mixed_port = 7899;

        assert!(migrate_wsl_proxy_startup_config_with(
            &mut cfg,
            &mihomo_cfg,
            19081,
            antlane_common::ipc::WslNetworkMode::Nat,
            |port| port != 7900,
            |_| unreachable!("nearby port should succeed"),
        ));
        assert_eq!(cfg.wsl_proxy.mode, antlane_common::WslProxyMode::Port);
        assert!(cfg.wsl_proxy.port_enabled);
        assert_eq!(cfg.wsl_proxy.port, 7901);
        assert!(!migrate_wsl_proxy_startup_config_with(
            &mut cfg,
            &mihomo_cfg,
            19081,
            antlane_common::ipc::WslNetworkMode::Nat,
            |_| true,
            |_| unreachable!(),
        ));

        let mut fallback_cfg = AppConfig::default();
        fallback_cfg.proxies = cfg.proxies.clone();
        fallback_cfg.wsl_proxy = WslProxyConfig {
            enabled: true,
            mode: antlane_common::WslProxyMode::Transparent,
            port_enabled: false,
            port: 7898,
            ..WslProxyConfig::default()
        };
        assert!(migrate_wsl_proxy_startup_config_with(
            &mut fallback_cfg,
            &mihomo_cfg,
            19081,
            antlane_common::ipc::WslNetworkMode::Nat,
            |_| false,
            |used| {
                assert!(used.contains(&7898));
                assert!(used.contains(&7899));
                assert!(used.contains(&19081));
                Ok(31042)
            },
        ));
        assert_eq!(fallback_cfg.wsl_proxy.port, 31042);

        assert!(!is_loopback_tcp_udp_port_bindable(0));

        let tcp_guard = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_port = tcp_guard.local_addr().unwrap().port();
        assert!(!is_loopback_tcp_udp_port_bindable(tcp_port));
        drop(tcp_guard);

        let udp_guard = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_port = udp_guard.local_addr().unwrap().port();
        assert!(!is_loopback_tcp_udp_port_bindable(udp_port));
        drop(udp_guard);

        // Verify a port that is free on both TCP and UDP is detected as bindable.
        // Allocate UDP first (avoiding Windows UDP excluded port ranges) and hold
        // rejected UDP sockets so the OS advances to fresh ephemeral ports; retry
        // if a parallel test grabs the port between drop and re-check.
        let mut verified_free_port = false;
        let mut held_udp = Vec::new();
        for _ in 0..16 {
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let port = udp.local_addr().unwrap().port();
            let Ok(tcp) = std::net::TcpListener::bind(("127.0.0.1", port)) else {
                held_udp.push(udp);
                continue;
            };
            assert!(!is_loopback_tcp_udp_port_bindable(port));
            drop((tcp, udp));
            if is_loopback_tcp_udp_port_bindable(port) {
                verified_free_port = true;
                break;
            }
        }
        drop(held_udp);
        if !verified_free_port {
            for _ in 0..4 {
                if let Ok(port) = crate::mihomo::allocate_loopback_tcp_udp_port(&HashSet::new()) {
                    if is_loopback_tcp_udp_port_bindable(port) {
                        verified_free_port = true;
                        break;
                    }
                }
            }
        }
        assert!(
            verified_free_port,
            "failed to verify a free loopback TCP+UDP port"
        );

        let mut disabled_cfg = AppConfig::default();
        disabled_cfg.proxies = cfg.proxies.clone();
        disabled_cfg.wsl_proxy.enabled = false;
        disabled_cfg.wsl_proxy.port = 7898;
        assert!(!migrate_wsl_proxy_startup_config_with(
            &mut disabled_cfg,
            &mihomo_cfg,
            19081,
            antlane_common::ipc::WslNetworkMode::Nat,
            |_| true,
            |_| unreachable!(),
        ));
        assert_eq!(disabled_cfg.wsl_proxy.port, 7898);

        // First-time legacy migration must check OS bindability even without config conflicts.
        let mut legacy_os_conflict = AppConfig::default();
        legacy_os_conflict.wsl_proxy = WslProxyConfig {
            enabled: true,
            mode: antlane_common::WslProxyMode::Transparent,
            port_enabled: false,
            port: 7898,
            ..WslProxyConfig::default()
        };
        assert!(migrate_wsl_proxy_startup_config_with(
            &mut legacy_os_conflict,
            &MihomoConfig::default(),
            19081,
            antlane_common::ipc::WslNetworkMode::Nat,
            |port| port != 7898,
            |_| unreachable!("7899 should be chosen first"),
        ));
        assert_eq!(
            legacy_os_conflict.wsl_proxy.mode,
            antlane_common::WslProxyMode::Port
        );
        assert!(legacy_os_conflict.wsl_proxy.port_enabled);
        assert_eq!(legacy_os_conflict.wsl_proxy.port, 7899);

        // Verify all (mode, port_enabled, detected_network_mode) combinations including Auto+Mirrored
        // when original port 17898 is temporarily unbindable.
        for (mode, port_enabled, detected_mode, expect_reassigned) in [
            (
                antlane_common::WslProxyMode::Transparent,
                false,
                antlane_common::ipc::WslNetworkMode::Nat,
                true,
            ),
            (
                antlane_common::WslProxyMode::Transparent,
                false,
                antlane_common::ipc::WslNetworkMode::Mirrored,
                true,
            ),
            (
                antlane_common::WslProxyMode::Auto,
                false,
                antlane_common::ipc::WslNetworkMode::Nat,
                true,
            ),
            (
                antlane_common::WslProxyMode::Auto,
                false,
                antlane_common::ipc::WslNetworkMode::Mirrored,
                false,
            ),
            (
                antlane_common::WslProxyMode::Transparent,
                true,
                antlane_common::ipc::WslNetworkMode::Nat,
                false,
            ),
            (
                antlane_common::WslProxyMode::Auto,
                true,
                antlane_common::ipc::WslNetworkMode::Nat,
                false,
            ),
            (
                antlane_common::WslProxyMode::Port,
                true,
                antlane_common::ipc::WslNetworkMode::Nat,
                false,
            ),
            (
                antlane_common::WslProxyMode::Port,
                false,
                antlane_common::ipc::WslNetworkMode::Nat,
                false,
            ),
        ] {
            let mut case_cfg = AppConfig::default();
            case_cfg.wsl_proxy = WslProxyConfig {
                enabled: true,
                mode,
                port_enabled,
                port: 17898,
                ..WslProxyConfig::default()
            };
            let mut mihomo_no_conflict = MihomoConfig::default();
            mihomo_no_conflict.mixed_port_enabled = false;
            let expected_changed =
                mode != antlane_common::WslProxyMode::Port || !port_enabled || expect_reassigned;
            let changed = migrate_wsl_proxy_startup_config_with(
                &mut case_cfg,
                &mihomo_no_conflict,
                19081,
                detected_mode,
                |port| port != 17898,
                |_| unreachable!("nearby 7898 should succeed"),
            );
            assert_eq!(
                changed, expected_changed,
                "mode={mode:?}, port_enabled={port_enabled}, detected={detected_mode:?}"
            );
            assert_eq!(case_cfg.wsl_proxy.mode, antlane_common::WslProxyMode::Port);
            assert!(case_cfg.wsl_proxy.port_enabled);
            if expect_reassigned {
                assert_ne!(
                    case_cfg.wsl_proxy.port, 17898,
                    "legacy without mixed port must reassign occupied original port"
                );
            } else {
                assert_eq!(
                    case_cfg.wsl_proxy.port, 17898,
                    "mode={mode:?}, port_enabled={port_enabled}, detected={detected_mode:?} must preserve user port 17898"
                );
            }
        }
    }

    #[tokio::test]
    async fn sync_mihomo_runtime_to_state_clears_stale_wsl_port_and_ips() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-wsl-sync-clear-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        save_config(&cfg_path, &AppConfig::default()).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(cfg_path);
        {
            let mut status = engine.state.wsl.status.write().unwrap();
            status.active_port = Some(7898);
            status.active_listen_ips = vec!["127.0.0.1".into(), "172.18.176.1".into()];
        }

        engine.sync_mihomo_runtime_to_state().await;

        let status = engine.state.wsl.status.read().unwrap().clone();
        assert_eq!(status.active_port, None);
        assert!(status.active_listen_ips.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn run_policy_resolution_and_protected_process_validation() {
        let dir = std::env::temp_dir().join(format!("antlane_run_policy_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(dir.join("config.json"));

        // Standard Windows CLI tools under System32 are explicitly allowed for `antlane run`,
        // while Antlane/Mihomo/OS-core daemons are blocked.
        assert!(validate_run_target_process(
            r"c:\windows\system32\curl.exe",
            "curl.exe",
            None
        )
        .is_ok());
        assert!(validate_run_target_process(
            r"c:\windows\system32\cmd.exe",
            "cmd.exe",
            None
        )
        .is_ok());
        for forbidden in [
            "antlane-service.exe",
            "antlane.exe",
            "antlane.com",
            "mihomo.exe",
            "svchost.exe",
            "lsass.exe",
        ] {
            assert!(
                validate_run_target_process(&format!(r"c:\tools\{forbidden}"), forbidden, None)
                    .is_err(),
                "{forbidden} must be rejected"
            );
        }
        let custom_mihomo = Path::new(r"d:\custom\my-core.exe");
        assert!(validate_run_target_process(
            r"d:\custom\my-core.exe",
            "my-core.exe",
            Some(custom_mihomo)
        )
        .is_err());

        // Custom proxy resolution (by UUID & case-insensitive name, rejecting ambiguity)
        let proxy_a = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "Tokyo-SOCKS".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        let proxy_b1 = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "DupName".into(),
            ..proxy_a.clone()
        };
        let proxy_b2 = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "dupname".into(),
            ..proxy_a.clone()
        };
        let cfg = AppConfig {
            proxies: vec![proxy_a.clone(), proxy_b1.clone(), proxy_b2.clone()],
            ..AppConfig::default()
        };

        // Mutually exclusive --target and --proxy
        assert!(engine
            .resolve_run_session_policy(
                &RunSessionPolicy {
                    mihomo_target: Some("Japan".into()),
                    proxy_selector: Some("Tokyo-SOCKS".into()),
                    ..Default::default()
                },
                &cfg,
                MihomoMode::Rule,
                false,
            )
            .await
            .is_err());

        // Case-insensitive unique name lookup
        let by_name = engine
            .resolve_run_session_policy(
                &RunSessionPolicy {
                    proxy_selector: Some("tokyo-socks".into()),
                    ..Default::default()
                },
                &cfg,
                MihomoMode::Rule,
                false,
            )
            .await
            .expect("resolve custom proxy by name");
        assert_eq!(
            by_name.mihomo_target.as_deref(),
            Some(custom_proxy_mihomo_name(proxy_a.id).as_str())
        );
        assert_eq!(by_name.display_target.as_deref(), Some("Tokyo-SOCKS"));

        // Ambiguous name rejected, UUID succeeds
        assert!(engine
            .resolve_run_session_policy(
                &RunSessionPolicy {
                    proxy_selector: Some("DupName".into()),
                    ..Default::default()
                },
                &cfg,
                MihomoMode::Rule,
                false,
            )
            .await
            .is_err());
        let by_uuid = engine
            .resolve_run_session_policy(
                &RunSessionPolicy {
                    proxy_selector: Some(proxy_b2.id.to_string()),
                    ..Default::default()
                },
                &cfg,
                MihomoMode::Rule,
                false,
            )
            .await
            .expect("resolve custom proxy by UUID");
        assert_eq!(
            by_uuid.mihomo_target.as_deref(),
            Some(custom_proxy_mihomo_name(proxy_b2.id).as_str())
        );

        // Fail-closed rejects DIRECT target and Direct mode
        assert!(engine
            .resolve_run_session_policy(
                &RunSessionPolicy {
                    mihomo_target: Some("DIRECT".into()),
                    fail_closed: true,
                    ..Default::default()
                },
                &cfg,
                MihomoMode::Rule,
                false,
            )
            .await
            .is_err());
        assert!(engine
            .resolve_run_session_policy(
                &RunSessionPolicy {
                    fail_closed: true,
                    ..Default::default()
                },
                &cfg,
                MihomoMode::Direct,
                false,
            )
            .await
            .is_err());

        // Reserved run session IDs are rejected by save_rule and sanitized on load
        let run_id = new_run_session_id();
        assert!(engine
            .save_rule(AppRule {
                id: run_id,
                name: "Bad".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "curl.exe".into(),
                include_children: true,
                kill_switch: false,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
            })
            .await
            .is_err());

        let mut dirty_cfg = AppConfig {
            rules: vec![AppRule {
                id: run_id,
                name: "DirtyRunId".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "curl.exe".into(),
                include_children: true,
                kill_switch: false,
                action: RuleAction::Direct,
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
            }],
            ..AppConfig::default()
        };
        assert_eq!(sanitize_reserved_rule_ids(&mut dirty_cfg), 1);
        assert!(!is_run_session_id(dirty_cfg.rules[0].id));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reap_exited_run_sessions_retries_mihomo_resync_with_backoff_and_preserves_new_session() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_resync_retry_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(dir.join("config.json"));

        let session_a = new_run_session_id();
        engine
            .state
            .process_tree
            .register_run_session(EphemeralRunSession {
                session_id: session_a,
                root_pid: 999_811,
                root_creation_time: 12_345,
                root_exe_path: r"c:\tools\gone_a.exe".into(),
                root_exe_name: "gone_a.exe".into(),
                rule: AppRule {
                    id: session_a,
                    name: "run: gone_a.exe".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "gone_a.exe".into(),
                    include_children: true,
                    kill_switch: true,
                    action: RuleAction::Proxy {
                        proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    },
                    mihomo_target: Some("Japan".into()),
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
                owner_client_pid: 1,
                owner_client_creation_time: 1,
                owner_sid: vec![1, 2],
                detached: false,
                created_at: std::time::Instant::now(),
            });

        let t0 = std::time::Instant::now();
        let mut calls: Vec<Vec<Uuid>> = Vec::new();

        // 1. Session A is dead -> pruned immediately; simulated Mihomo reload error schedules retry (+2s backoff)
        engine
            .reap_exited_run_sessions_with(t0, |bindings, _ks, _quic, _v6| {
                let ids: Vec<Uuid> = bindings.iter().map(|b| b.rule_id).collect();
                async move {
                    Err(anyhow!("simulated mihomo reload failure for {ids:?}"))
                }
            })
            .await;
        {
            let resync = engine.mihomo_policy_resync.lock().unwrap();
            assert!(resync.dirty);
            assert_eq!(resync.consecutive_failures, 1);
            assert!(resync.next_retry_at.is_some());
        }

        // 2. Immediate call (+500ms, before 2s backoff expires) must NOT invoke apply_fn
        let mut called_before_backoff = false;
        engine
            .reap_exited_run_sessions_with(
                t0 + Duration::from_millis(500),
                |_bindings, _ks, _quic, _v6| {
                    called_before_backoff = true;
                    async move { Ok(true) }
                },
            )
            .await;
        assert!(
            !called_before_backoff,
            "resync must respect exponential backoff before retrying"
        );

        // 3. Register a live Session B (pointing at current test process so it is not pruned) while retry is pending
        let session_b = new_run_session_id();
        let self_pid = std::process::id();
        let self_rec =
            crate::process_tree::query_live_process(self_pid).expect("query self process");
        engine
            .state
            .process_tree
            .register_run_session(EphemeralRunSession {
                session_id: session_b,
                root_pid: self_pid,
                root_creation_time: self_rec.creation_time,
                root_exe_path: self_rec.exe_path.clone(),
                root_exe_name: self_rec.exe_name.clone(),
                rule: AppRule {
                    id: session_b,
                    name: "run: live_b.exe".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: self_rec.exe_name.clone(),
                    include_children: false,
                    kill_switch: true,
                    action: RuleAction::Proxy {
                        proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    },
                    mihomo_target: Some("Singapore".into()),
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
                owner_client_pid: self_pid,
                owner_client_creation_time: self_rec.creation_time,
                owner_sid: vec![1, 2],
                detached: false,
                created_at: std::time::Instant::now(),
            });

        // 4. Call after backoff (+3s): prune_exited_run_sessions returns empty, yet dirty flag triggers retry
        //    with recomputed rules containing live Session B and excluding reaped Session A.
        engine
            .reap_exited_run_sessions_with(t0 + Duration::from_secs(3), |bindings, ks, _quic, _v6| {
                let ids: Vec<Uuid> = bindings.iter().map(|b| b.rule_id).collect();
                let ks_ids: Vec<Uuid> = ks.iter().map(|k| k.rule_id).collect();
                calls.push(ids.clone());
                async move {
                    assert!(
                        !ids.contains(&session_a),
                        "reaped session A must not be present in retried bindings"
                    );
                    assert!(
                        ids.contains(&session_b),
                        "live session B must be preserved in retried bindings"
                    );
                    assert!(
                        ks_ids.contains(&session_b) && !ks_ids.contains(&session_a),
                        "kill switch policy must reflect only active session B"
                    );
                    Ok(true)
                }
            })
            .await;
        assert_eq!(calls.len(), 1);
        {
            let resync = engine.mihomo_policy_resync.lock().unwrap();
            assert!(!resync.dirty);
            assert_eq!(resync.consecutive_failures, 0);
            assert_eq!(resync.next_retry_at, None);
        }

        let _ = engine
            .state
            .process_tree
            .remove_run_session_internal(session_b);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_run_rejects_incompatible_persistent_rules_and_redacts_name_for_standard_user() {
        let make_rule = |name: &str, action: RuleAction, kill_switch: bool| AppRule {
            id: Uuid::new_v4(),
            name: name.into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "curl.exe".into(),
            include_children: true,
            kill_switch,
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        };
        let strict_policy = RunSessionPolicy {
            fail_closed: true,
            ..Default::default()
        };
        let non_strict_policy = RunSessionPolicy::default();

        // 1. DIRECT rule blocks --strict for both elevated (with rule name) and standard user (without rule name)
        let direct_rule = make_rule("CorpDirect", RuleAction::Direct, false);
        let err_elev = check_strict_run_persistent_rule_conflict(
            Some(&direct_rule),
            &strict_policy,
            true,
            true,
        )
        .unwrap_err()
        .to_string();
        assert!(err_elev.contains("CorpDirect"));
        let err_std = check_strict_run_persistent_rule_conflict(
            Some(&direct_rule),
            &strict_policy,
            true,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(!err_std.contains("CorpDirect"));
        assert!(check_strict_run_persistent_rule_conflict(
            Some(&direct_rule),
            &non_strict_policy,
            true,
            false,
        )
        .is_ok());

        // 2. Proxy rule without Kill Switch blocks --strict
        let proxy_no_ks = make_rule(
            "NoKsProxy",
            RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            false,
        );
        assert!(check_strict_run_persistent_rule_conflict(
            Some(&proxy_no_ks),
            &strict_policy,
            true,
            true,
        )
        .is_err());

        // 3. Proxy rule with Kill Switch still blocks --strict if global IPv6 blocking is disabled
        let proxy_ks = make_rule(
            "KsProxy",
            RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            true,
        );
        assert!(check_strict_run_persistent_rule_conflict(
            Some(&proxy_ks),
            &strict_policy,
            false,
            true,
        )
        .is_err());

        // 4. Proxy rule with extra direct bypass or DIRECT mihomo_target blocks --strict
        let mut proxy_lan = proxy_ks.clone();
        proxy_lan.bypass_lan_direct = true;
        assert!(check_strict_run_persistent_rule_conflict(
            Some(&proxy_lan),
            &strict_policy,
            true,
            true,
        )
        .is_err());
        let mut proxy_direct_target = proxy_ks.clone();
        proxy_direct_target.mihomo_target = Some("DIRECT".into());
        assert!(check_strict_run_persistent_rule_conflict(
            Some(&proxy_direct_target),
            &strict_policy,
            true,
            true,
        )
        .is_err());

        // 5. Compatible Proxy+KillSwitch+IPv6-block and Block rules allow --strict
        assert!(check_strict_run_persistent_rule_conflict(
            Some(&proxy_ks),
            &strict_policy,
            true,
            true,
        )
        .is_ok());
        let block_rule = make_rule("DenyApp", RuleAction::Block, true);
        assert!(check_strict_run_persistent_rule_conflict(
            Some(&block_rule),
            &strict_policy,
            false,
            false,
        )
        .is_ok());
    }

    #[tokio::test]
    async fn backup_restore_disabling_engine_terminates_active_strict_run_sessions_before_disabling() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_backup_disable_strict_{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine.state.config.write().unwrap().engine_enabled = true;

        let child =
            crate::process_tree::test_support::IsolatedTestExe::spawn_idle("backup_disable_strict");
        let pid = child.pid();
        let live = query_live_process(pid).expect("query live child");
        let sid = new_run_session_id();
        engine
            .state
            .process_tree
            .attach_strict_run_session_guard_job(sid, pid, live.creation_time, true)
            .expect("attach strict guard job");
        engine
            .state
            .process_tree
            .register_run_session(EphemeralRunSession {
                session_id: sid,
                root_pid: pid,
                root_creation_time: live.creation_time,
                root_exe_path: live.exe_path.clone(),
                root_exe_name: live.exe_name.clone(),
                rule: AppRule {
                    id: sid,
                    name: "run: strict".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: live.exe_name.clone(),
                    include_children: true,
                    kill_switch: true,
                    action: RuleAction::Proxy {
                        proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    },
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
                owner_client_pid: std::process::id(),
                owner_client_creation_time: 1,
                owner_sid: vec![1, 2],
                detached: false,
                created_at: std::time::Instant::now(),
            });
        assert!(engine.state.process_tree.active_run_protection().has_strict);

        let staged_keep_enabled = AppConfig {
            engine_enabled: true,
            ..AppConfig::default()
        };
        let target_disabled = AppConfig {
            engine_enabled: false,
            ..AppConfig::default()
        };
        let wfp_lock = AsyncMutex::new(());
        let warnings = apply_backup_app_config_in_wfp_critical_section(
            &wfp_lock,
            &engine.state,
            &engine.config_error,
            target_disabled,
            staged_keep_enabled,
            true,
            |_| Ok(()),
            |cfg| {
                // While writing to disk, engine_enabled in memory has not flipped to false yet
                assert!(engine.state.config.read().unwrap().engine_enabled);
                save_config(&cfg_path, cfg)
            },
            |_| Ok(()),
            |_| {},
        )
        .await;
        assert!(warnings.is_empty());
        assert!(!engine.state.config.read().unwrap().engine_enabled);
        assert!(!engine.state.process_tree.active_run_protection().has_strict);
        assert!(
            !is_process_alive_with_creation_time(pid, live.creation_time),
            "strict process must be terminated before backup restore commits engine_enabled=false"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_is_mutually_exclusive_with_rule_mutation_lock_and_rejects_new_run_sessions() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_shutdown_race_{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(dir.join("config.json"));

        // 1. Holding rule_mutation_lock blocks shutdown() until the in-flight mutation finishes,
        //    while setting shutting_down=true immediately rejects concurrent ensure_run_ready().
        let guard = engine.rule_mutation_lock.lock().await;
        let eng_for_shutdown = Arc::clone(&engine);
        let shutdown_handle = tokio::spawn(async move {
            eng_for_shutdown.shutdown().await;
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !shutdown_handle.is_finished(),
            "shutdown must wait for in-flight rule_mutation_lock holder"
        );
        let err = engine
            .ensure_run_ready()
            .await
            .expect_err("ensure_run_ready must fail immediately once shutdown starts");
        assert!(err.to_string().contains("正在关闭"));

        drop(guard);
        shutdown_handle.await.expect("shutdown completes cleanly");

        // 2. Post-shutdown validation / registration remains rejected
        let err_after = engine
            .validate_run_policy(RunSessionPolicy::default())
            .await
            .expect_err("validate_run_policy must fail after shutdown");
        assert!(err_after.to_string().contains("正在关闭"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn engine_disable_aborts_and_keeps_engine_enabled_when_strict_termination_fails() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_strict_disable_abort_{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let initial_cfg = AppConfig {
            engine_enabled: true,
            ..AppConfig::default()
        };
        save_config(&cfg_path, &initial_cfg).unwrap();
        engine.state.config.write().unwrap().engine_enabled = true;

        let err = engine
            .set_engine_enabled_with_strict_terminator(false, |_, _| {
                Err(anyhow!("simulated strict session termination failure"))
            })
            .await
            .expect_err("engine disable must abort when strict termination fails");
        assert!(err
            .to_string()
            .contains("simulated strict session termination failure"));
        assert!(
            engine.state.config.read().unwrap().engine_enabled,
            "in-memory engine_enabled must stay true"
        );
        let disk_cfg: AppConfig =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert!(disk_cfg.engine_enabled, "disk engine_enabled must stay true");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn backup_restore_keeps_engine_enabled_when_strict_termination_fails() {
        let state = make_test_shared_state(AppConfig {
            engine_enabled: true,
            ..AppConfig::default()
        });
        let config_error = RwLock::new(None);
        let wfp_lock = AsyncMutex::new(false);
        let staged_keep_enabled = AppConfig {
            engine_enabled: true,
            ..AppConfig::default()
        };
        let target_disabled = AppConfig {
            engine_enabled: false,
            ..AppConfig::default()
        };
        let disk_cfg = Mutex::new(staged_keep_enabled.clone());
        let wfp_sync_calls = std::sync::atomic::AtomicUsize::new(0);

        let warnings = apply_backup_app_config_in_wfp_critical_section_with(
            &wfp_lock,
            &state,
            &config_error,
            target_disabled,
            staged_keep_enabled,
            true,
            |permits| {
                *permits = false;
                Ok(())
            },
            |cfg| {
                *disk_cfg.lock().unwrap() = cfg.clone();
                Ok(())
            },
            |permits| {
                wfp_sync_calls.fetch_add(1, Ordering::SeqCst);
                *permits = state.config.read().unwrap().engine_enabled;
                Ok(())
            },
            |_| {},
            |_, _| Err(anyhow!("strict termination timeout")),
        )
        .await;

        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, "wfp_sync_failed");
        assert!(
            state.config.read().unwrap().engine_enabled,
            "engine_enabled must remain true after strict termination failure"
        );
        assert!(
            disk_cfg.lock().unwrap().engine_enabled,
            "disk config must not be overwritten with engine_enabled=false"
        );
        assert!(*wfp_lock.lock().await, "WFP permits must be restored");
        assert!(wfp_sync_calls.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn set_block_ipv6_on_proxy_preserves_memory_and_process_tree_on_save_failure() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_ipv6_atomic_cfg_{}",
            Uuid::new_v4()
        ));
        // Point config_path to an existing directory so save_config() fails on atomic rename.
        let bad_cfg_path = dir.join("config_dir");
        std::fs::create_dir_all(&bad_cfg_path).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(bad_cfg_path);
        assert!(engine.state.config.read().unwrap().block_ipv6_on_proxy);
        assert!(engine.state.process_tree.block_ipv6_on_proxy());

        let err = engine
            .set_block_ipv6_on_proxy(false)
            .await
            .expect_err("save_config against directory must fail");
        let _ = err;
        assert!(
            engine.state.config.read().unwrap().block_ipv6_on_proxy,
            "in-memory block_ipv6_on_proxy must remain unchanged after save_config failure"
        );
        assert!(
            engine.state.process_tree.block_ipv6_on_proxy(),
            "process_tree block_ipv6_on_proxy must remain unchanged after save_config failure"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn backup_restore_else_branch_forces_engine_enabled_and_reports_save_error() {
        let state = make_test_shared_state(AppConfig {
            engine_enabled: false,
            ..AppConfig::default()
        });
        let sid = antlane_common::new_run_session_id();
        state.process_tree.register_run_session(
            crate::process_tree::EphemeralRunSession {
                session_id: sid,
                root_pid: 888_888,
                root_creation_time: 1,
                root_exe_path: r"c:\tools\curl.exe".into(),
                root_exe_name: "curl.exe".into(),
                rule: AppRule {
                    id: sid,
                    name: "StrictTest".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "curl.exe".into(),
                    include_children: true,
                    kill_switch: true,
                    action: RuleAction::Proxy {
                        proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                    },
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
                owner_client_pid: std::process::id(),
                owner_client_creation_time: 1,
                owner_sid: vec![1, 2],
                detached: false,
                created_at: std::time::Instant::now(),
            },
        );
        let config_error = RwLock::new(None);
        let wfp_lock = AsyncMutex::new(false);
        let target_disabled = AppConfig {
            engine_enabled: false,
            ..AppConfig::default()
        };
        let staged_also_disabled = AppConfig {
            engine_enabled: false,
            ..AppConfig::default()
        };

        let warnings = apply_backup_app_config_in_wfp_critical_section_with(
            &wfp_lock,
            &state,
            &config_error,
            target_disabled,
            staged_also_disabled,
            false,
            |_| Ok(()),
            |cfg| {
                assert!(
                    cfg.engine_enabled,
                    "fallback writeback must force engine_enabled=true"
                );
                Err(anyhow!("disk readonly"))
            },
            |_| Ok(()),
            |_| {},
            |_, _| Err(anyhow!("strict termination failed")),
        )
        .await;

        assert!(
            state.config.read().unwrap().engine_enabled,
            "in-memory engine_enabled must be forced true"
        );
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, "wfp_sync_failed");
        assert!(warnings[0].message.contains("strict termination failed"));
        assert!(warnings[0].message.contains("disk readonly"));
    }

    fn write_test_profile(dir: &Path, profile_id: Uuid, name: &str, yaml: &str) {
        let mihomo_dir = dir.join("mihomo");
        let profiles_dir = mihomo_dir.join("profiles");
        std::fs::create_dir_all(&profiles_dir).unwrap();
        std::fs::write(profiles_dir.join(format!("{profile_id}.yaml")), yaml).unwrap();
        let reg_path = mihomo_dir.join("profiles.json");
        let mut reg: crate::mihomo_profiles::MihomoProfileRegistry = if reg_path.exists() {
            serde_json::from_str(&std::fs::read_to_string(&reg_path).unwrap()).unwrap()
        } else {
            crate::mihomo_profiles::MihomoProfileRegistry::default()
        };
        reg.profiles.push(MihomoProfile {
            id: profile_id,
            name: name.to_string(),
            source_type: antlane_common::ProfileSourceType::Local,
            url: None,
            user_agent: None,
            update_interval_minutes: 0,
            use_proxy_for_update: false,
            updated_at_ms: 100,
            subscription_info: None,
            home_page: None,
            last_error: None,
        });
        if reg.active_profile_id.is_none() {
            reg.active_profile_id = Some(profile_id);
        }
        std::fs::write(reg_path, serde_json::to_string_pretty(&reg).unwrap()).unwrap();
    }

    #[tokio::test]
    async fn preset_crud_clone_delete_guards_and_default_policy_bindings() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_presets_crud_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let initial = engine.list_presets();
        assert_eq!(initial.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(initial.presets.len(), 1);
        assert!(!initial.presets[0].allow_standard_user_switch);

        // Save a new preset "Work"
        let saved = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "Work".to_string(),
                    default_app_policy: DefaultAppPolicy::Proxy {
                        mihomo_target: Some("HK-01".to_string()),
                        allow_quic: false,
                    },
                    active_profile_id: None,
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let work_id = saved.preset.id;

        // Attach pending auth on Work, then verify DuplicatePreset / SavePreset(clone_from_id) strips ONLY the copy!
        {
            let mut reg = engine.presets.write().unwrap();
            let work = reg.presets.iter_mut().find(|p| p.id == work_id).unwrap();
            work.pending_selection_caller_elevated = Some(false);
            work.pending_unverified_groups = vec!["Proxy".to_string()];
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        let dup = engine
            .duplicate_preset(work_id, "Work Copy".to_string())
            .await
            .unwrap();
        {
            let reg = engine.presets.read().unwrap();
            let src = reg.presets.iter().find(|p| p.id == work_id).unwrap();
            let copy = reg.presets.iter().find(|p| p.id == dup.preset.id).unwrap();
            assert_eq!(src.pending_selection_caller_elevated, Some(false));
            assert_eq!(src.pending_unverified_groups, vec!["Proxy".to_string()]);
            assert_eq!(copy.pending_selection_caller_elevated, None);
            assert!(copy.pending_unverified_groups.is_empty());
        }

        // DeletePreset guards: Default forbidden, active forbidden, automation wifi_rule target forbidden
        assert!(engine.delete_preset(DEFAULT_PRESET_ID).await.is_err());
        engine
            .save_automation_config(AutomationConfig {
                enabled: true,
                fallback: antlane_common::AutomationFallback::KeepCurrent,
                wifi_rules: vec![antlane_common::WifiAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    ssid: "CorpWiFi".to_string(),
                    target_preset_id: work_id,
                }],
            })
            .await
            .unwrap();
        let err = engine.delete_preset(work_id).await.unwrap_err();
        assert!(err.to_string().contains("Wi-Fi 自动化规则"));

        // Removing automation ref allows deleting non-active Work preset
        engine
            .save_automation_config(AutomationConfig::default())
            .await
            .unwrap();
        engine.delete_preset(work_id).await.unwrap();

        // DefaultAppPolicy::Proxy bindings & allow_quic auto helper check
        let bindings = extract_mihomo_rule_bindings_with_default(
            &[],
            &DefaultAppPolicy::Proxy {
                mihomo_target: Some("HK-Select".to_string()),
                allow_quic: false,
            },
        );
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].rule_id, DEFAULT_POLICY_RULE_ID);
        assert_eq!(bindings[0].target, "HK-Select");
        assert!(has_non_ks_allow_quic_auto_with_default(
            &[],
            &DefaultAppPolicy::Proxy {
                mihomo_target: None,
                allow_quic: true,
            }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn custom_proxy_references_across_active_and_inactive_presets_and_switch_integrity() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_proxy_refs_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let proxy_a = ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "ProxyA".to_string(),
            protocol: ProxyProtocol::Socks5,
            host: "198.51.100.11".to_string(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        };
        engine.save_proxy(proxy_a.clone()).await.unwrap();

        // Create an INACTIVE preset "InactiveCustom" whose DefaultAppPolicy points to ProxyA
        let inactive_res = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "InactiveCustom".to_string(),
                    default_app_policy: DefaultAppPolicy::Proxy {
                        mihomo_target: Some(custom_proxy_mihomo_name(proxy_a.id)),
                        allow_quic: false,
                    },
                    active_profile_id: None,
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();

        // Admin delete of ProxyA is blocked by the INACTIVE preset!
        let del_err = engine.delete_proxy(proxy_a.id).await.unwrap_err();
        assert!(del_err.to_string().contains("InactiveCustom"));

        // Standard user status exposes ProxyA in privileged_proxy_ids + privileged_bound
        let user_st = engine.get_user_status().await;
        assert!(user_st
            .proxies
            .iter()
            .find(|p| p.id == proxy_a.id)
            .unwrap()
            .privileged_bound);
        let admin_st = engine.get_status().await;
        assert!(admin_st.privileged_proxy_ids.contains(&proxy_a.id));

        // Removing the ref allows deleting ProxyA; then SwitchPreset to a preset with missing profile/template/custom proxy hard-fails!
        let bad_preset_id = Uuid::new_v4();
        {
            let mut reg = engine.presets.write().unwrap();
            let inactive = reg
                .presets
                .iter_mut()
                .find(|p| p.id == inactive_res.preset.id)
                .unwrap();
            inactive.default_app_policy = DefaultAppPolicy::Direct;
            reg.presets.push(ConfigPreset {
                id: bad_preset_id,
                name: "Dangling".to_string(),
                default_app_policy: DefaultAppPolicy::Proxy {
                    mihomo_target: Some(custom_proxy_mihomo_name(Uuid::new_v4())),
                    allow_quic: false,
                },
                rules: Vec::new(),
                active_profile_id: Some(Uuid::new_v4()),
                active_routing_template_id: Some(Uuid::new_v4()),
                mihomo_mode: MihomoMode::Rule,
                group_selections: HashMap::new(),
                group_selections_state: GroupSelectionsState::FreshBlank,
                allow_standard_user_switch: true,
                pending_selection_caller_elevated: None,
                pending_unverified_groups: Vec::new(),
                created_at_ms: 1,
                updated_at_ms: 1,
            });
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        engine.delete_proxy(proxy_a.id).await.unwrap();
        assert!(engine.switch_preset(bad_preset_id).await.is_err());

        // Switching to a valid preset referencing an unknown non-custom YAML node succeeds with non-blocking warnings!
        let prof_id = Uuid::new_v4();
        write_test_profile(
            &dir,
            prof_id,
            "BasicSub",
            "proxies:\n  - name: JP\n    type: ss\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - JP\n",
        );
        let m_path = dir.join("mihomo");
        {
            let mut mcfg = engine.mihomo.config();
            mcfg.enabled = false;
            crate::mihomo::save_mihomo_config_file(&m_path.join("mihomo.json"), &mcfg).unwrap();
        }
        let engine2 = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let warn_preset = engine2
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "MissingStaticNode".to_string(),
                    default_app_policy: DefaultAppPolicy::Proxy {
                        mihomo_target: Some("NonExistentNode".to_string()),
                        allow_quic: false,
                    },
                    active_profile_id: Some(prof_id),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let sw = engine2.switch_preset(warn_preset.preset.id).await.unwrap();
        assert!(sw.committed);
        assert!(
            !sw.warnings.is_empty(),
            "missing non-custom target should warn without blocking switch"
        );
        assert_eq!(engine2.list_presets().active_preset_id, warn_preset.preset.id);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn optimistic_concurrency_conflict_and_unresolved_journal_guard() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_presets_conflict_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let rev1 = engine.list_presets().revision;

        // Bump revision via set_default_app_policy
        let res = engine
            .set_default_app_policy(DefaultAppPolicy::Block, Some(DEFAULT_PRESET_ID), Some(rev1))
            .await
            .unwrap();
        assert!(res.revision > rev1);

        // Stale revision or wrong preset_id triggers PRESET_CHANGED_CONFLICT across mutating endpoints
        let err_rule = engine
            .save_rule_with_result_expected(
                AppRule {
                    id: Uuid::new_v4(),
                    name: "r1".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "curl.exe".into(),
                    include_children: false,
                    kill_switch: false,
                    action: RuleAction::Direct,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
                Some(DEFAULT_PRESET_ID),
                Some(rev1),
            )
            .await
            .unwrap_err();
        assert!(antlane_common::ipc::is_preset_changed_conflict(&err_rule.to_string()));

        let err_pol = engine
            .set_default_app_policy(DefaultAppPolicy::Direct, Some(Uuid::new_v4()), None)
            .await
            .unwrap_err();
        assert!(antlane_common::ipc::is_preset_changed_conflict(&err_pol.to_string()));

        let err_mode = engine
            .set_mihomo_mode_for_caller_expected(
                MihomoMode::Global,
                true,
                Some(DEFAULT_PRESET_ID),
                Some(rev1),
            )
            .await
            .unwrap_err();
        assert!(antlane_common::ipc::is_preset_changed_conflict(&err_mode.to_string()));

        // Unresolved switch journal blocks subsequent mutations with PENDING_RECOVERY_REQUIRED
        let unresolved_journal = PresetSwitchJournal {
            schema_version: 1,
            from_id: DEFAULT_PRESET_ID,
            to_id: Uuid::new_v4(),
            from_revision: res.revision,
            to_revision: res.revision + 1,
            stage: PresetSwitchStage::RuntimePrepared,
            pre_switch_snapshot: PresetSwitchRollbackSnapshot {
                prev_default_app_policy: DefaultAppPolicy::Direct,
                prev_rules: Vec::new(),
                prev_mihomo_config: MihomoConfig::default(),
                prev_active_profile_id: None,
                prev_active_template_id: None,
                prev_group_selections: HashMap::new(),
                prev_group_selections_state: GroupSelectionsState::FreshBlank,
            },
        };
        write_preset_switch_journal(&cfg_path, &unresolved_journal).unwrap();
        let err_guard = engine
            .set_default_app_policy(DefaultAppPolicy::Direct, None, None)
            .await
            .unwrap_err();
        assert!(antlane_common::ipc::is_pending_recovery_required(&err_guard.to_string()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preset_switch_journal_startup_recovery_rollback_rollforward_and_diverged() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_switch_journal_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let work_id = Uuid::new_v4();
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        write_test_profile(&dir, p1, "Sub1", "proxies: []\n");
        write_test_profile(&dir, p2, "Sub2", "proxies: []\n");

        let reg = PresetRegistry {
            active_preset_id: DEFAULT_PRESET_ID,
            revision: 2,
            presets: vec![
                ConfigPreset {
                    id: DEFAULT_PRESET_ID,
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    rules: Vec::new(),
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: false,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: 1,
                    updated_at_ms: 1,
                },
                ConfigPreset {
                    id: work_id,
                    name: "Work".into(),
                    default_app_policy: DefaultAppPolicy::Block,
                    rules: Vec::new(),
                    active_profile_id: Some(p2),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Global,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: true,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: 2,
                    updated_at_ms: 2,
                },
            ],
        };
        save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        save_config(&cfg_path, &AppConfig::default()).unwrap();

        // Case 1: UncommittedRollback -> presets.json still at (DEFAULT, 2), projections stay/revert to p1
        let journal = PresetSwitchJournal {
            schema_version: 1,
            from_id: DEFAULT_PRESET_ID,
            to_id: work_id,
            from_revision: 2,
            to_revision: 3,
            stage: PresetSwitchStage::RuntimePrepared,
            pre_switch_snapshot: PresetSwitchRollbackSnapshot {
                prev_default_app_policy: DefaultAppPolicy::Direct,
                prev_rules: Vec::new(),
                prev_mihomo_config: MihomoConfig::default(),
                prev_active_profile_id: Some(p1),
                prev_active_template_id: None,
                prev_group_selections: HashMap::new(),
                prev_group_selections_state: GroupSelectionsState::FreshBlank,
            },
        };
        write_preset_switch_journal(&cfg_path, &journal).unwrap();
        let eng1 = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        assert!(eng1.config_error.read().unwrap().is_none());
        assert!(!pending_preset_switch_journal_path(&cfg_path).exists());
        assert_eq!(eng1.mihomo.config().active_profile_id, Some(p1));
        assert_eq!(eng1.list_presets().active_preset_id, DEFAULT_PRESET_ID);

        // Case 2: CommittedRollForward -> presets.json already at (work_id, 3), projections roll forward to Work (Block, Global, p2)
        let mut committed_reg = reg.clone();
        committed_reg.active_preset_id = work_id;
        committed_reg.revision = 3;
        save_presets_registry(&presets_path(&cfg_path), &committed_reg).unwrap();
        let mut committed_journal = journal.clone();
        committed_journal.stage = PresetSwitchStage::Committed;
        write_preset_switch_journal(&cfg_path, &committed_journal).unwrap();

        let eng2 = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        assert!(eng2.config_error.read().unwrap().is_none());
        assert!(!pending_preset_switch_journal_path(&cfg_path).exists());
        assert_eq!(
            eng2.state.config.read().unwrap().default_app_policy,
            DefaultAppPolicy::Block
        );
        assert_eq!(eng2.mihomo.config().active_profile_id, Some(p2));
        assert_eq!(eng2.mihomo.config().mode, MihomoMode::Global);

        // Case 3: CorruptOrDiverged -> presets.json has revision=99 != from/to -> fail-closed config_error & journal kept
        committed_reg.revision = 99;
        save_presets_registry(&presets_path(&cfg_path), &committed_reg).unwrap();
        write_preset_switch_journal(&cfg_path, &committed_journal).unwrap();
        let eng3 = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let cfg_err = eng3.config_error.read().unwrap().clone().unwrap();
        assert!(antlane_common::ipc::is_pending_recovery_required(&cfg_err));
        assert!(pending_preset_switch_journal_path(&cfg_path).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn three_class_commit_failure_rollbacks() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_3class_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        // Class B: when presets.json is a directory (write fails), saving a new routing template with apply=true
        // must roll back routing_templates.json & template YAML without leaving dangling active template!
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let p_path = presets_path(&cfg_path);
        let orig_presets_bytes = std::fs::read(&p_path).unwrap();
        std::fs::remove_file(&p_path).unwrap();
        std::fs::create_dir_all(&p_path).unwrap();

        let tpl_yaml = "proxy-groups:\n  - name: TplGrp\n    type: select\n    proxies:\n      - DIRECT\nrules:\n  - MATCH,TplGrp\n";
        assert!(engine
            .save_routing_template(None, "WillRollback".into(), "".into(), tpl_yaml.into(), true)
            .await
            .is_err());
        let (tpls, active_tpl) = engine.list_routing_templates();
        assert!(
            !tpls.iter().any(|t| t.name == "WillRollback"),
            "Class B must roll back template registry on presets.json failure"
        );
        assert_eq!(active_tpl, None);

        // Class C (Mixed global + preset): save_mihomo_config while presets.json fails when mode changes:
        // global field (`unified_delay`) persists while `mode` rolls back to original!
        let mut new_mcfg = engine.mihomo.config();
        let prev_mode = new_mcfg.mode;
        new_mcfg.unified_delay = !new_mcfg.unified_delay;
        let expected_global_unified_delay = new_mcfg.unified_delay;
        new_mcfg.mode = if prev_mode == MihomoMode::Rule {
            MihomoMode::Global
        } else {
            MihomoMode::Rule
        };
        assert!(engine.save_mihomo_config(new_mcfg, true).await.is_err());
        let after_mcfg = engine.mihomo.config();
        assert_eq!(after_mcfg.unified_delay, expected_global_unified_delay);
        assert_eq!(after_mcfg.mode, prev_mode);

        // Restore presets.json cleanly before deleting dir
        std::fs::remove_dir_all(&p_path).unwrap();
        std::fs::write(&p_path, orig_presets_bytes).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn emergency_unlock_releases_wfp_unlocks_all_presets_disables_automation_and_handles_backup_journal() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_emerg_presets_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let second_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "LockedPreset".into(),
                    default_app_policy: DefaultAppPolicy::Block,
                    active_profile_id: None,
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;

        // Add locked KS + Block rule to both presets and enable automation + switch journal
        {
            let mut reg = engine.presets.write().unwrap();
            for p in &mut reg.presets {
                p.default_app_policy = DefaultAppPolicy::Block;
                p.rules.push(AppRule {
                    id: Uuid::new_v4(),
                    name: "blocked".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "app.exe".into(),
                    include_children: false,
                    kill_switch: true,
                    action: RuleAction::Block,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                });
            }
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        engine
            .save_automation_config(AutomationConfig {
                enabled: true,
                fallback: antlane_common::AutomationFallback::KeepCurrent,
                wifi_rules: vec![antlane_common::WifiAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    ssid: "TestNet".into(),
                    target_preset_id: second_id,
                }],
            })
            .await
            .unwrap();
        engine.wfp_active.store(true, Ordering::SeqCst);
        engine.persistent_rules.store(2, Ordering::SeqCst);

        engine.emergency_unlock().await.unwrap();
        assert!(!has_emergency_unlock_marker(&cfg_path));
        assert!(!engine.wfp_active.load(Ordering::SeqCst));
        assert_eq!(engine.persistent_rules.load(Ordering::SeqCst), 0);
        assert!(!engine.load_automation_config().unwrap().enabled);
        assert!(!engine.get_automation_runtime_summary().enabled);

        let disk_reg = load_presets_registry(&presets_path(&cfg_path))
            .unwrap()
            .unwrap();
        for p in &disk_reg.presets {
            assert_ne!(p.default_app_policy, DefaultAppPolicy::Block);
            for r in &p.rules {
                assert!(!r.kill_switch);
                assert!(!r.enabled);
            }
        }
        assert_ne!(
            engine.state.config.read().unwrap().default_app_policy,
            DefaultAppPolicy::Block
        );

        // Simulate crash mid-emergency-unlock while pending-backup-import.json exists:
        // backup recovery must run BEFORE final preset unlock & automation disable & marker removal!
        let mut locked_backup_app = AppConfig {
            default_app_policy: DefaultAppPolicy::Block,
            ..AppConfig::default()
        };
        locked_backup_app.rules.push(AppRule {
            id: Uuid::new_v4(),
            name: "ks-rule".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "foo.exe".into(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        });
        let backup_bytes = serde_json::to_vec(&locked_backup_app).unwrap();
        let b_journal = PendingBackupImportJournal {
            schema_version: 1,
            created_at_ms: 1,
            stage: BackupImportJournalStage::StagingMainConfig,
            prev_config_present: true,
            prev_config_raw_b64: Some(base64_encode(&backup_bytes)),
            mihomo_snapshot_sha256: None,
            mihomo_rollback_incomplete: false,
            has_v3_preset_baseline: false,
            prev_presets_present: false,
            prev_presets_raw_b64: None,
            prev_automation_present: false,
            prev_automation_raw_b64: None,
            detail: None,
        };
        write_pending_backup_import_journal(
            &pending_backup_import_journal_path(&cfg_path),
            &b_journal,
        )
        .unwrap();
        engine
            .save_automation_config(AutomationConfig {
                enabled: true,
                ..AutomationConfig::default()
            })
            .await
            .unwrap();
        write_emergency_unlock_marker(&cfg_path).unwrap();

        let eng_resumed = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        assert!(!has_emergency_unlock_marker(&cfg_path));
        assert!(!pending_backup_import_journal_path(&cfg_path).exists());
        assert!(!eng_resumed.load_automation_config().unwrap().enabled);
        let resumed_cfg = eng_resumed.state.config.read().unwrap();
        assert_eq!(resumed_cfg.default_app_policy, DefaultAppPolicy::Direct);
        assert!(!resumed_cfg.rules[0].kill_switch);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn delete_profile_blocks_other_preset_and_allows_active_preset_fallback() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_prof_del_presets_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let p3 = Uuid::new_v4();
        let sample_yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n";
        write_test_profile(&dir, p1, "Sub1", sample_yaml);
        write_test_profile(&dir, p2, "Sub2", sample_yaml);
        write_test_profile(&dir, p3, "Sub3", sample_yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        // Create other preset referencing p2
        engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "OtherPreset".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p2),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: false,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();

        // Deleting p2 must be blocked because OtherPreset references it!
        let err = engine.delete_mihomo_profile(p2).await.unwrap_err();
        assert!(err.to_string().contains("OtherPreset"));

        // Deleting p1 (only referenced by active Default preset) falls back cleanly to first remaining profile + FreshBlank!
        {
            let mut reg = engine.presets.write().unwrap();
            let def = reg.presets.iter_mut().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
            def.group_selections.insert("Proxy".into(), "NodeA".into());
            def.group_selections_state = GroupSelectionsState::Snapshot;
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        engine.delete_mihomo_profile(p1).await.unwrap();
        let reg = engine.presets.read().unwrap();
        let def = reg.presets.iter().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
        assert_eq!(def.active_profile_id, Some(p2));
        assert_eq!(def.group_selections_state, GroupSelectionsState::FreshBlank);
        assert!(def.group_selections.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn switch_preset_for_caller_enforces_static_auth_on_protected_profile_template_and_mode() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_switch_static_auth_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let sample_yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n";
        write_test_profile(&dir, p1, "Sub1", sample_yaml);
        write_test_profile(&dir, p2, "Sub2", sample_yaml);

        let mut init_cfg = AppConfig::default();
        init_cfg.system_updater.enabled = true;
        init_cfg.system_updater.target_override = None;
        save_config(&cfg_path, &init_cfg).unwrap();

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let (tpl, _) = engine
            .save_routing_template(
                None,
                "Tpl1".into(),
                "".into(),
                "proxy-groups:\n  - name: TplGrp\n    type: select\n    proxies:\n      - DIRECT\nrules:\n  - MATCH,TplGrp\n".into(),
                false,
            )
            .await
            .unwrap();

        // Mark Default preset as allow_standard_user_switch = true so only static auth gates it.
        engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();

        let profile_change_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "ProfileChange".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p2),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;

        let template_change_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "TemplateChange".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: Some(tpl.id),
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;

        let mode_change_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "ModeChange".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Global,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;

        let policy_only_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "PolicyOnly".into(),
                    default_app_policy: DefaultAppPolicy::Block,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;

        // 1. Protected by system_updater (follow-subscription): standard user must be denied
        // for profile, template, and mode changes even with allow_standard_user_switch = true.
        assert!(engine
            .switch_preset_for_caller(profile_change_id, false, None)
            .await
            .is_err());
        assert!(engine
            .switch_preset_for_caller(template_change_id, false, None)
            .await
            .is_err());
        assert!(engine
            .switch_preset_for_caller(mode_change_id, false, None)
            .await
            .is_err());
        assert_eq!(engine.list_presets().active_preset_id, DEFAULT_PRESET_ID);

        // 2. Disable system_updater, enable wsl_proxy (follow-subscription): standard user must
        // still be denied for profile, template, and mode changes.
        engine
            .mihomo
            .set_initial_system_updater(Default::default(), None);
        {
            let mut cfg = engine.state.config.write().unwrap();
            cfg.system_updater.enabled = false;
            cfg.wsl_proxy.enabled = true;
            cfg.wsl_proxy.target_override = None;
            save_config(&cfg_path, &cfg).unwrap();
        }
        assert!(engine
            .switch_preset_for_caller(profile_change_id, false, None)
            .await
            .is_err());
        assert!(engine
            .switch_preset_for_caller(template_change_id, false, None)
            .await
            .is_err());
        assert!(engine
            .switch_preset_for_caller(mode_change_id, false, None)
            .await
            .is_err());

        // 3. Preset that keeps profile/template/mode unchanged succeeds for standard user.
        let ok_res = engine
            .switch_preset_for_caller(policy_only_id, false, None)
            .await
            .expect("non-protected policy-only preset switch should succeed for standard user");
        assert!(ok_res.committed);
        assert_eq!(engine.list_presets().active_preset_id, policy_only_id);

        // 4. Elevated caller can switch protected mode change preset.
        let admin_res = engine
            .switch_preset_for_caller(mode_change_id, true, None)
            .await
            .expect("elevated caller should bypass standard-user restriction");
        assert!(admin_res.committed);
        assert_eq!(engine.list_presets().active_preset_id, mode_change_id);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn class_a_projection_failure_and_class_b_profile_add_rollback() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_class_ab_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let sample_yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n";
        write_test_profile(&dir, p1, "Sub1", sample_yaml);

        save_config(&cfg_path, &AppConfig::default()).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());

        // Class A: edit active preset (mode & default policy) while config.json projection write
        // fails (replaced by directory) -> must keep presets.json updated and return
        // persisted: true, apply_error: Some(...).
        let orig_cfg_bytes = std::fs::read(&cfg_path).unwrap();
        std::fs::remove_file(&cfg_path).unwrap();
        std::fs::create_dir_all(&cfg_path).unwrap();

        let class_a_res = engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Block,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Global,
                    allow_standard_user_switch: false,
                },
                None,
                None,
                None,
            )
            .await
            .expect("Class A save_preset must succeed authority commit despite projection error");
        assert!(class_a_res.persisted);
        assert!(
            class_a_res.apply_error.is_some(),
            "projection write failure must surface apply_error"
        );
        let disk_reg_after_a = load_presets_registry(&presets_path(&cfg_path))
            .unwrap()
            .unwrap();
        let disk_def_after_a = disk_reg_after_a
            .presets
            .iter()
            .find(|p| p.id == DEFAULT_PRESET_ID)
            .unwrap();
        assert_eq!(disk_def_after_a.default_app_policy, DefaultAppPolicy::Block);
        assert_eq!(disk_def_after_a.mihomo_mode, MihomoMode::Global);

        // Restore config.json and verify startup reconciliation repairs projections from presets.json.
        std::fs::remove_dir_all(&cfg_path).unwrap();
        std::fs::write(&cfg_path, orig_cfg_bytes).unwrap();
        let engine_reconciled = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        assert_eq!(
            engine_reconciled.state.config.read().unwrap().default_app_policy,
            DefaultAppPolicy::Block
        );
        assert_eq!(engine_reconciled.mihomo.config().mode, MihomoMode::Global);

        // Class B: import_mihomo_local_yaml while presets.json write fails (replaced by directory)
        // must roll back profiles.json and delete the newly written <id>.yaml file.
        let p_path = presets_path(&cfg_path);
        let orig_presets_bytes = std::fs::read(&p_path).unwrap();
        std::fs::remove_file(&p_path).unwrap();
        std::fs::create_dir_all(&p_path).unwrap();

        let import_err = engine_reconciled
            .import_mihomo_local_yaml("ShouldRollback.yaml".into(), sample_yaml.into())
            .await
            .expect_err("Class B import must fail when presets.json write fails");
        assert!(!import_err.to_string().is_empty());

        let (profiles_after_b, active_after_b) = engine_reconciled.list_mihomo_profiles();
        assert_eq!(profiles_after_b.len(), 1);
        assert_eq!(profiles_after_b[0].id, p1);
        assert_eq!(active_after_b, Some(p1));
        let profile_files: Vec<_> = std::fs::read_dir(dir.join("mihomo").join("profiles"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(profile_files, vec![format!("{p1}.yaml")]);

        std::fs::remove_dir_all(&p_path).unwrap();
        std::fs::write(&p_path, orig_presets_bytes).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn switch_preset_journal_excludes_proxy_passwords_and_preserves_journal_on_post_commit_failure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_switch_post_commit_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        // Configure custom proxy with sensitive password and a DPAPI-prefixed password
        let mut init_cfg = AppConfig::default();
        init_cfg.proxies.push(antlane_common::ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "SecretProxy".into(),
            protocol: antlane_common::ProxyProtocol::Socks5,
            host: "198.51.100.10".into(),
            port: 1080,
            username: Some("alice".into()),
            password: Some("super-secret-proxy-password-999".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        });
        init_cfg.proxies.push(antlane_common::ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "DpapiProxy".into(),
            protocol: antlane_common::ProxyProtocol::Http,
            host: "198.51.100.11".into(),
            port: 8080,
            username: Some("bob".into()),
            password: Some("dpapi:deadbeef-encrypted-secret".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        });
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&init_cfg).unwrap()).unwrap();

        let p1 = Uuid::new_v4();
        let sample_yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - DIRECT\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", sample_yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let saved_work = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "Work".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let work_id = saved_work.preset.id;
        engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();

        // Attach running mock Mihomo whose DELETE /connections returns 500
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("DELETE /connections") {
                        let _ = s
                            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("PUT /configs") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        let body = r#"{"proxies":{"Proxy":{"name":"Proxy","type":"Selector","now":"NodeA","all":["NodeA","DIRECT"]}}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });
        engine
            .mihomo
            .attach_mock_runtime_for_test(&cfg_path, port, p1)
            .await;

        // Concurrent queued switch waiting on rule_mutation_lock (P2 #3) while first switch fails post-commit
        let eng_queued = Arc::new(engine);
        let lock_guard = eng_queued.rule_mutation_lock.lock().await;
        let eng_1 = Arc::clone(&eng_queued);
        let jh1 = tokio::spawn(async move {
            eng_1
                .switch_preset_for_caller(work_id, true, None)
                .await
        });
        let eng_2 = Arc::clone(&eng_queued);
        let jh2 = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            eng_2
                .switch_preset_for_caller(DEFAULT_PRESET_ID, true, None)
                .await
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        drop(lock_guard);

        let res1 = jh1.await.unwrap().expect("post-commit failure must return Ok(committed=true)");
        assert!(res1.committed);
        assert_eq!(res1.active_preset_id, work_id);
        assert!(res1.apply_error.is_some());

        // Journal MUST remain on disk AND contain NO plaintext/DPAPI proxy passwords!
        let journal_path = pending_preset_switch_journal_path(&cfg_path);
        assert!(journal_path.is_file(), "journal must survive post-commit failure");
        let journal_raw = std::fs::read_to_string(&journal_path).unwrap();
        assert!(!journal_raw.contains("super-secret-proxy-password-999"));
        assert!(!journal_raw.contains("dpapi:deadbeef-encrypted-secret"));
        assert!(!journal_raw.contains("prev_app_config"));
        let journal = read_preset_switch_journal(&cfg_path).unwrap().unwrap();
        assert_eq!(journal.stage, PresetSwitchStage::ProjectionsApplied);

        // config_error has PENDING_RECOVERY_REQUIRED and queued/subsequent switch is blocked!
        let cfg_err = eng_queued.config_error.read().unwrap().clone().unwrap();
        assert!(antlane_common::ipc::is_pending_recovery_required(&cfg_err));

        let err2 = jh2.await.unwrap().unwrap_err();
        assert!(
            antlane_common::ipc::is_pending_recovery_required(&err2.to_string()),
            "queued switch waiting on rule_mutation_lock must see PENDING_RECOVERY_REQUIRED: {err2}"
        );

        let err3 = eng_queued
            .switch_preset_for_caller(DEFAULT_PRESET_ID, true, None)
            .await
            .unwrap_err();
        assert!(antlane_common::ipc::is_pending_recovery_required(&err3.to_string()));

        // Startup CommittedRollForward projection failure (save_config blocked by read-only config.json)
        // preserves journal & sets PENDING_RECOVERY_REQUIRED!
        let orig_cfg_bytes = std::fs::read(&cfg_path).unwrap();
        let mut stale_disk_cfg: AppConfig = serde_json::from_slice(&orig_cfg_bytes).unwrap();
        stale_disk_cfg.default_app_policy = DefaultAppPolicy::Block;
        save_config(&cfg_path, &stale_disk_cfg).unwrap();
        let mut ro_perms = std::fs::metadata(&cfg_path).unwrap().permissions();
        ro_perms.set_readonly(true);
        std::fs::set_permissions(&cfg_path, ro_perms).unwrap();

        let eng_restart = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        assert!(journal_path.is_file(), "journal must remain when startup roll-forward fails");
        let restart_err = eng_restart.config_error.read().unwrap().clone().unwrap();
        assert!(
            antlane_common::ipc::is_pending_recovery_required(&restart_err),
            "unexpected restart_err: {restart_err}"
        );
        // Also verify defer_committed_journal_removal=true keeps pending_startup_journal_recovery=None when save_config fails
        {
            let mut tmp_cfg = stale_disk_cfg.clone();
            let mut tmp_err: Option<String> = None;
            let tmp_mihomo = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
            let res_deferred = startup_reconcile_config_and_presets(
                &cfg_path,
                &mut tmp_cfg,
                &mut tmp_err,
                false,
                &tmp_mihomo,
                true,
            );
            assert!(res_deferred.pending_startup_journal_recovery.is_none());
            assert!(
                tmp_err
                    .as_deref()
                    .is_some_and(antlane_common::ipc::is_pending_recovery_required)
            );
        }
        // Verify refresh_mihomo_profile_for_caller also rejects pending switch journal with PENDING_RECOVERY_REQUIRED
        let refresh_err = eng_restart
            .refresh_mihomo_profile_for_caller(p1, true)
            .await
            .unwrap_err();
        assert!(antlane_common::ipc::is_pending_recovery_required(
            &refresh_err.to_string()
        ));

        let mut rw_perms = std::fs::metadata(&cfg_path).unwrap().permissions();
        rw_perms.set_readonly(false);
        std::fs::set_permissions(&cfg_path, rw_perms).unwrap();
        std::fs::write(&cfg_path, orig_cfg_bytes).unwrap();
        eng_queued.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn switch_preset_incomplete_runtime_rollback_keeps_journal_and_blocks_next_switch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_switch_rb_incomplete_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n  - name: NodeB\n    type: ss\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - NodeB\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let work = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "Work".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let work_id = work.preset.id;
        {
            let mut reg = engine.presets.write().unwrap();
            let def = reg.presets.iter_mut().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
            def.group_selections = HashMap::from([("Proxy".to_string(), "NodeA".to_string())]);
            def.group_selections_state = GroupSelectionsState::Snapshot;
            let wp = reg.presets.iter_mut().find(|p| p.id == work_id).unwrap();
            wp.group_selections = HashMap::from([("Proxy".to_string(), "NodeB".to_string())]);
            wp.group_selections_state = GroupSelectionsState::Snapshot;
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }

        // Mock controller: initial GET succeeds; PUT #0 (NodeB) succeeds; GET #1 fails 500; PUT #1 (rollback) fails 500!
        let gets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let puts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reqs = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let gets_s = Arc::clone(&gets);
        let puts_s = Arc::clone(&puts);
        let reqs_s = Arc::clone(&reqs);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let gs = Arc::clone(&gets_s);
                let ps = Arc::clone(&puts_s);
                let rs = Arc::clone(&reqs_s);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("").to_string();
                    rs.lock().unwrap().push(first_line.clone());
                    if first_line.starts_with("PUT /proxies/") {
                        if ps.fetch_add(1, Ordering::SeqCst) >= 1 {
                            let _ = s
                                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            let _ = s
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    } else if first_line.starts_with("PUT /configs") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        if gs.fetch_add(1, Ordering::SeqCst) >= 1 {
                            let _ = s
                                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            let body = r#"{"proxies":{"Proxy":{"name":"Proxy","type":"Selector","now":"NodeA","all":["NodeA","NodeB"]}}}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        engine
            .mihomo
            .attach_mock_runtime_for_test(&cfg_path, port, p1)
            .await;

        let err = engine
            .switch_preset_for_caller(work_id, true, None)
            .await
            .unwrap_err();
        assert!(!err.to_string().is_empty());
        assert!(
            pending_preset_switch_journal_path(&cfg_path).is_file(),
            "incomplete runtime rollback must keep journal on disk (err={err}, gets={}, puts={}, reqs={:?})",
            gets.load(Ordering::SeqCst),
            puts.load(Ordering::SeqCst),
            *reqs.lock().unwrap()
        );
        let cfg_err = engine.config_error.read().unwrap().clone().unwrap();
        assert!(antlane_common::ipc::is_pending_recovery_required(&cfg_err));

        let blocked = engine
            .switch_preset_for_caller(work_id, true, None)
            .await
            .unwrap_err();
        assert!(antlane_common::ipc::is_pending_recovery_required(&blocked.to_string()));

        engine.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn backup_v3_crash_recovery_and_post_mihomo_rollback_on_presets_or_automation_failure() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_v3_backup_crash_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        // Build baseline V0 state with custom proxy + mihomo profile + two presets + automation enabled=true
        save_config(&cfg_path, &AppConfig::default()).unwrap();
        let v0_prof_id = Uuid::new_v4();
        write_test_profile(&dir, v0_prof_id, "BaselineProf", "proxies: []\nrules:\n  - MATCH,DIRECT\n");
        let eng0 = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let work_id = eng0
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "BaselineWork".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(v0_prof_id),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;
        eng0.save_automation_config(AutomationConfig {
            enabled: true,
            fallback: antlane_common::AutomationFallback::KeepCurrent,
            wifi_rules: vec![antlane_common::WifiAutomationRule {
                id: Uuid::new_v4(),
                enabled: true,
                ssid: "BaseWiFi".into(),
                target_preset_id: work_id,
            }],
        })
        .await
        .unwrap();
        let v0_cfg_bytes = std::fs::read(&cfg_path).unwrap();
        let v0_presets_bytes = std::fs::read(presets_path(&cfg_path)).unwrap();
        let v0_auto_bytes = std::fs::read(automation_config_path(&cfg_path)).unwrap();

        // Prepare a V3 backup JSON from a separate directory containing different state
        let src_dir = dir.join("backup-src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let src_cfg_path = src_dir.join("config.json");
        let v2_prof_id = Uuid::new_v4();
        write_test_profile(&src_dir, v2_prof_id, "ImportedProf", "proxies: []\nrules:\n  - MATCH,REJECT\n");
        let src_eng = AntlaneEngine::new_offline_for_test(src_cfg_path.clone());
        src_eng
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Block,
                    active_profile_id: Some(v2_prof_id),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Global,
                    allow_standard_user_switch: false,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        src_eng
            .save_automation_config(AutomationConfig {
                enabled: false,
                ..AutomationConfig::default()
            })
            .await
            .unwrap();
        let v3_backup_json = src_eng
            .export_backup(false, None, None, true)
            .await
            .unwrap();

        // 1) Crash mid-MutatingMihomo AFTER presets.json was overwritten (before automation.json):
        //    Startup recovery must restore config.json, Mihomo, presets.json, AND automation.json to V0!
        let journal_path = pending_backup_import_journal_path(&cfg_path);
        let snap_path = pending_backup_import_mihomo_snapshot_path(&cfg_path);
        let (_, mut active_j, _, _) =
            prepare_backup_import_journal_and_snapshot(&cfg_path, &journal_path, &snap_path, true, true)
                .unwrap();
        assert!(active_j.has_v3_preset_baseline);
        active_j.stage = BackupImportJournalStage::MutatingMihomo;
        write_pending_backup_import_journal(&journal_path, &active_j).unwrap();

        // Mutate config.json, mihomo.json, presets.json, and delete automation.json as if crashed mid-import
        let mut dirty_cfg = AppConfig::default();
        dirty_cfg.default_proxy_id = Some(Uuid::new_v4());
        save_config(&cfg_path, &dirty_cfg).unwrap();
        std::fs::write(presets_path(&cfg_path), b"{\"corrupt\": true}").unwrap();
        let _ = std::fs::remove_file(automation_config_path(&cfg_path));
        std::fs::write(
            crate::mihomo::mihomo_config_path(&cfg_path),
            serde_json::to_vec(&MihomoConfig {
                mode: MihomoMode::Direct,
                ..MihomoConfig::default()
            })
            .unwrap(),
        )
        .unwrap();

        let eng_recovered = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        assert!(eng_recovered.config_error.read().unwrap().is_none());
        assert!(!journal_path.exists());
        assert_eq!(std::fs::read(&cfg_path).unwrap(), v0_cfg_bytes);
        assert_eq!(std::fs::read(presets_path(&cfg_path)).unwrap(), v0_presets_bytes);
        assert_eq!(
            std::fs::read(automation_config_path(&cfg_path)).unwrap(),
            v0_auto_bytes
        );

        // 2) Live import_backup failure at save_automation_config_file (block automation.json with a directory)
        //    must roll back presets.json, config.json, AND Mihomo disk + runtime to exact V0 baseline!
        let auto_path = automation_config_path(&cfg_path);
        std::fs::remove_file(&auto_path).unwrap();
        std::fs::create_dir_all(&auto_path).unwrap();

        let import_err = eng_recovered
            .import_backup(v3_backup_json, None)
            .await
            .expect_err("import_backup must fail when automation.json write fails");
        assert!(import_err.to_string().contains("automation.json"));
        // Even though config_error may note incomplete auto_restore (because dir couldn't be replaced by None/file),
        // presets.json, config.json, AND Mihomo disk + runtime must have rolled back to V0!
        let restored_reg = load_presets_registry(&presets_path(&cfg_path)).unwrap().unwrap();
        assert_eq!(restored_reg.presets.len(), 2);
        assert!(restored_reg.presets.iter().any(|p| p.id == work_id));
        assert_eq!(eng_recovered.mihomo.config().mode, MihomoMode::Rule);
        let (profs_after_rb, _) = eng_recovered.list_mihomo_profiles();
        assert_eq!(profs_after_rb.len(), 1);
        assert_eq!(profs_after_rb[0].id, v0_prof_id);

        std::fs::remove_dir_all(&auto_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn emergency_unlock_offline_marker_lifecycle_preserves_dpapi_and_keeps_marker_on_failure() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_emerg_offline_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let mut cfg = AppConfig::default();
        cfg.proxies.push(antlane_common::ProxyServerConfig {
            id: Uuid::new_v4(),
            name: "DpapiOnly".into(),
            protocol: antlane_common::ProxyProtocol::Socks5,
            host: "198.51.100.5".into(),
            port: 1080,
            username: Some("u".into()),
            password: Some("dpapi:offline-encrypted-blob".into()),
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
        });
        save_config(&cfg_path, &cfg).unwrap();

        let eng = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        eng.save_automation_config(AutomationConfig {
            enabled: true,
            ..AutomationConfig::default()
        })
        .await
        .unwrap();
        {
            let mut reg = eng.presets.write().unwrap();
            reg.presets[0].default_app_policy = DefaultAppPolicy::Block;
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        let j = PresetSwitchJournal {
            schema_version: 1,
            from_id: DEFAULT_PRESET_ID,
            to_id: Uuid::new_v4(),
            from_revision: 1,
            to_revision: 2,
            stage: PresetSwitchStage::Prepared,
            pre_switch_snapshot: PresetSwitchRollbackSnapshot {
                prev_default_app_policy: DefaultAppPolicy::Block,
                prev_rules: Vec::new(),
                prev_mihomo_config: MihomoConfig::default(),
                prev_active_profile_id: None,
                prev_active_template_id: None,
                prev_group_selections: HashMap::new(),
                prev_group_selections_state: GroupSelectionsState::FreshBlank,
            },
        };
        write_preset_switch_journal(&cfg_path, &j).unwrap();

        // 1) Failure in WFP unlock keeps emergency marker on disk
        let wfp_err = AntlaneEngine::emergency_unlock_offline_with_wfp(Some(cfg_path.clone()), || {
            Err(anyhow!("mock offline WFP error"))
        })
        .unwrap_err();
        assert!(wfp_err.to_string().contains("WFP"));
        assert!(has_emergency_unlock_marker(&cfg_path));

        // 2) Succeeding offline emergency unlock clears marker, removes switch journal, unlocks presets/config/automation, AND preserves DPAPI blob!
        let report = AntlaneEngine::emergency_unlock_offline_with_wfp(Some(cfg_path.clone()), || {
            Ok(crate::wfp::WfpCleanupReport::default())
        })
        .unwrap();
        let _ = report;
        assert!(!has_emergency_unlock_marker(&cfg_path));
        assert!(!pending_preset_switch_journal_path(&cfg_path).exists());
        assert!(!load_automation_config_if_exists(&cfg_path).unwrap().unwrap().enabled);
        let raw_cfg: AppConfig =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(raw_cfg.default_app_policy, DefaultAppPolicy::Direct);
        assert_eq!(
            raw_cfg.proxies[0].password.as_deref(),
            Some("dpapi:offline-encrypted-blob")
        );

        // 3) Startup resume when automation.json is blocked keeps emergency marker and sets config_error
        let auto_path = automation_config_path(&cfg_path);
        std::fs::remove_file(&auto_path).unwrap();
        std::fs::create_dir_all(&auto_path).unwrap();
        write_emergency_unlock_marker(&cfg_path).unwrap();
        let resumed = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        assert!(
            has_emergency_unlock_marker(&cfg_path),
            "startup resume failure must preserve emergency unlock marker"
        );
        assert!(resumed.config_error.read().unwrap().is_some());

        std::fs::remove_dir_all(&auto_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn deferred_selection_auth_invalidated_on_all_preset_and_resource_mutations() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_def_auth_inv_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());

        let sample_yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - DIRECT\nrules:\n  - MATCH,Proxy\n";
        let prof = engine
            .import_mihomo_local_yaml("LocalSub.yaml".into(), sample_yaml.into())
            .await
            .unwrap();
        let (tpl, _) = engine
            .save_routing_template_for_caller(
                None,
                "Tpl1".into(),
                String::new(),
                "proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\nrules:\n  - MATCH,Proxy\n".into(),
                true,
                true,
            )
            .await
            .unwrap();

        let seed_pending = |eng: &AntlaneEngine| {
            let mut reg = eng.presets.write().unwrap();
            let aid = reg.active_preset_id;
            let p = reg.presets.iter_mut().find(|p| p.id == aid).unwrap();
            p.pending_selection_caller_elevated = Some(true);
            p.pending_unverified_groups = vec!["Proxy".to_string(), "Other".to_string()];
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        };
        let assert_cleared = |eng: &AntlaneEngine, msg: &str| {
            let reg = eng.presets.read().unwrap();
            let aid = reg.active_preset_id;
            let p = reg.presets.iter().find(|p| p.id == aid).unwrap();
            assert_eq!(p.pending_selection_caller_elevated, None, "{msg}");
            assert!(p.pending_unverified_groups.is_empty(), "{msg}");
        };

        // 1) save_rule_with_result_expected
        seed_pending(&engine);
        let rule_id = Uuid::new_v4();
        let mut r = AppRule {
            id: rule_id,
            name: "r1".into(),
            enabled: false,
            match_mode: MatchMode::ProcessName,
            pattern: "foo.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: true,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        };
        engine
            .save_rule_with_result_expected(r.clone(), None, None)
            .await
            .unwrap();
        assert_cleared(&engine, "save_rule clears deferred auth");

        // 2) delete_rule_with_result_expected
        seed_pending(&engine);
        engine
            .delete_rule_with_result_expected(rule_id, None, None)
            .await
            .unwrap();
        assert_cleared(&engine, "delete_rule clears deferred auth");

        // 3) set_default_app_policy
        seed_pending(&engine);
        engine
            .set_default_app_policy(DefaultAppPolicy::Direct, None, None)
            .await
            .unwrap();
        assert_cleared(&engine, "set_default_app_policy clears deferred auth");

        // 4) commit_active_preset_selection (even single-group manual edit clears ALL pending)
        seed_pending(&engine);
        engine
            .commit_active_preset_selection(None, None, "Proxy", "NodeA", &HashMap::new())
            .unwrap();
        assert_cleared(&engine, "single-group selection edit clears all pending auth");

        // 5) save_preset metadata-only rename preserves deferred auth, while behavioral edit clears it
        seed_pending(&engine);
        engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "DefaultEdited".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(prof.id),
                    active_routing_template_id: Some(tpl.id),
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        {
            let reg = engine.presets.read().unwrap();
            let p = reg.presets.iter().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
            assert_eq!(
                p.pending_selection_caller_elevated,
                Some(true),
                "metadata-only rename must preserve deferred auth"
            );
            assert_eq!(
                p.pending_unverified_groups,
                vec!["Proxy".to_string(), "Other".to_string()]
            );
        }
        engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "DefaultEdited".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(prof.id),
                    active_routing_template_id: Some(tpl.id),
                    mihomo_mode: MihomoMode::Global,
                    allow_standard_user_switch: false,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        {
            let reg = engine.presets.read().unwrap();
            let p = reg.presets.iter().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
            assert_eq!(
                p.pending_unverified_groups,
                vec![crate::presets::PENDING_FULL_SELECTOR_RESTORE_MARKER.to_string()],
                "disabled-core behavioral edit clears stale group list and persists '*' restore marker"
            );
        }
        // Also verify save_preset behavioral edit on a non-active preset clears deferred auth to None
        let secondary_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "Secondary".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(prof.id),
                    active_routing_template_id: Some(tpl.id),
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: false,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;
        {
            let mut reg = engine.presets.write().unwrap();
            let s = reg.presets.iter_mut().find(|p| p.id == secondary_id).unwrap();
            s.pending_selection_caller_elevated = Some(true);
            s.pending_unverified_groups = vec!["Proxy".to_string()];
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(secondary_id),
                    name: "Secondary".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(prof.id),
                    active_routing_template_id: Some(tpl.id),
                    mihomo_mode: MihomoMode::Global,
                    allow_standard_user_switch: false,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        {
            let reg = engine.presets.read().unwrap();
            let s = reg.presets.iter().find(|p| p.id == secondary_id).unwrap();
            assert_eq!(s.pending_selection_caller_elevated, None);
            assert!(s.pending_unverified_groups.is_empty());
        }

        // 6) mutate_mihomo_config_expected (custom_rules changed)
        seed_pending(&engine);
        engine
            .mutate_mihomo_config_expected(
                MihomoConfigMutation::Full {
                    config: MihomoConfig {
                        custom_rules: vec!["DOMAIN,example.com,DIRECT".into()],
                        ..engine.mihomo.config()
                    },
                    apply_bundled_binary_name: false,
                },
                true,
                None,
                None,
            )
            .await
            .unwrap();
        assert_cleared(&engine, "custom_rules change clears deferred auth");

        // 7) save_user_mihomo_config_expected (mode changed)
        seed_pending(&engine);
        engine
            .save_user_mihomo_config_expected(
                antlane_common::UserMihomoConfigPatch {
                    mode: Some(MihomoMode::Direct),
                    ..Default::default()
                },
                None,
                None,
            )
            .await
            .unwrap();
        assert_cleared(&engine, "user mode patch clears deferred auth");

        // 8) save_routing_template_for_caller editing existing template
        seed_pending(&engine);
        engine
            .save_routing_template_for_caller(
                Some(tpl.id),
                "Tpl1".into(),
                String::new(),
                "proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - DIRECT\nrules:\n  - MATCH,Proxy\n".into(),
                false,
                true,
            )
            .await
            .unwrap();
        assert_cleared(&engine, "editing existing template clears deferred auth");

        // 9) refresh_mihomo_profile_for_caller on a remote profile
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let body_yaml = "proxies:\n  - name: NodeB\n    type: ss\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeB\nrules:\n  - MATCH,Proxy\n";
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let body = body_yaml;
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        let remote_prof = engine
            .add_remote_mihomo_profile_for_caller(
                Some("RemoteSub".into()),
                format!("http://127.0.0.1:{port}/sub.yaml"),
                None,
                0,
                false,
                true,
                true,
            )
            .await
            .unwrap();
        seed_pending(&engine);
        engine
            .refresh_mihomo_profile_for_caller(remote_prof.id, true)
            .await
            .unwrap();
        assert_cleared(&engine, "refreshing profile clears deferred auth");

        // Also test reserved rule ID rejection (DEFAULT_POLICY_RULE_ID) in save_rule & save_preset (P2 #4)
        r.id = DEFAULT_POLICY_RULE_ID;
        assert!(
            engine
                .save_rule_with_result_expected(r, None, None)
                .await
                .is_err()
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn status_snapshot_consistency_and_remote_profile_import_concurrency_conflict_rollback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_status_remote_conc_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(cfg_path.clone()));

        let base_prof = engine
            .import_mihomo_local_yaml(
                "Base.yaml".into(),
                "proxies: []\nrules:\n  - MATCH,DIRECT\n".into(),
            )
            .await
            .unwrap();
        let work_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "Work".into(),
                    default_app_policy: DefaultAppPolicy::Block,
                    active_profile_id: Some(base_prof.id),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Global,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;

        // 1) Status snapshot consistency
        let st = engine.get_status().await;
        let ust = engine.get_user_status().await;
        assert_eq!(st.active_preset_id, ust.active_preset_id);
        assert_eq!(st.presets_revision, ust.presets_revision);
        assert_eq!(st.config.rules.len(), ust.rules_count);

        // 2) Concurrent remote profile download paused across switch_preset -> PRESET_CHANGED_CONFLICT + clean disk/profiles rollback!
        let rev_before = engine.list_presets().revision;
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let started_s = Arc::clone(&started);
        let release_s = Arc::clone(&release);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                started_s.notify_one();
                release_s.notified().await;
                let body = "proxies:\n  - name: NodeZ\n    type: ss\n    server: 198.51.100.99\n    port: 443\nrules:\n  - MATCH,DIRECT\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });

        let eng_imp = Arc::clone(&engine);
        let imp_handle = tokio::spawn(async move {
            eng_imp
                .add_remote_mihomo_profile_for_caller_expected(
                    Some("ShouldConflict".into()),
                    format!("http://127.0.0.1:{port}/sub.yaml"),
                    None,
                    0,
                    false,
                    true,
                    true,
                    Some(DEFAULT_PRESET_ID),
                    Some(rev_before),
                )
                .await
        });

        started.notified().await;
        let sw_res = engine
            .switch_preset_for_caller(work_id, true, Some(rev_before))
            .await
            .unwrap();
        assert!(sw_res.committed);
        release.notify_one();

        let imp_err = imp_handle.await.unwrap().unwrap_err();
        assert!(
            antlane_common::ipc::is_preset_changed_conflict(&imp_err.to_string()),
            "concurrent remote import must fail with PRESET_CHANGED_CONFLICT: {imp_err}"
        );
        let (profs, active_p) = engine.list_mihomo_profiles();
        assert_eq!(profs.len(), 1);
        assert_eq!(profs[0].id, base_prof.id);
        assert_eq!(active_p, Some(base_prof.id));
        let profile_files: Vec<_> = std::fs::read_dir(dir.join("mihomo").join("profiles"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(profile_files, vec![format!("{}.yaml", base_prof.id)]);

        // Also check stale optimistic concurrency on local YAML & share-links imports
        let local_conflict = engine
            .import_mihomo_local_yaml_for_caller_expected(
                "StaleLocal.yaml".into(),
                "proxies: []\nrules:\n  - MATCH,DIRECT\n".into(),
                true,
                Some(DEFAULT_PRESET_ID),
                Some(rev_before),
            )
            .await
            .unwrap_err();
        assert!(antlane_common::ipc::is_preset_changed_conflict(
            &local_conflict.to_string()
        ));
        let share_conflict = engine
            .import_mihomo_share_links_for_caller_expected(
                "StaleShare".into(),
                "ss://YWVzLTEyOC1nY206cGFzc0AxOTguNTEuMTAwLjE6NDQz#Node1".into(),
                true,
                true,
                Some(DEFAULT_PRESET_ID),
                Some(rev_before),
            )
            .await
            .unwrap_err();
        assert!(antlane_common::ipc::is_preset_changed_conflict(
            &share_conflict.to_string()
        ));

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn class_a_projection_failure_keeps_presets_and_p2_guards_hold() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_p2_guards_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(cfg_path.clone()));

        let work_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "Work".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: None,
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;

        // P2 #1: Class A edits keep presets.json committed when config.json write fails and return persisted=true + apply_error=Some(...)
        save_config(&cfg_path, &AppConfig::default()).unwrap();
        let orig_cfg_bytes = std::fs::read(&cfg_path).unwrap();
        std::fs::remove_file(&cfg_path).unwrap();
        std::fs::create_dir_all(&cfg_path).unwrap();

        let rule_id = Uuid::new_v4();
        let save_rule_res = engine
            .save_rule_with_result_expected(
                AppRule {
                    id: rule_id,
                    name: "KeepOnProjErr".into(),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "app.exe".into(),
                    include_children: false,
                    kill_switch: false,
                    action: RuleAction::Direct,
                    mihomo_target: None,
                    allow_quic: true,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                },
                None,
                None,
            )
            .await
            .unwrap();
        assert!(save_rule_res.persisted);
        assert!(save_rule_res.apply_error.is_some());
        assert_eq!(
            engine.presets.read().unwrap().presets[0].rules.len(),
            1
        );

        let policy_res = engine
            .set_default_app_policy(DefaultAppPolicy::Block, None, None)
            .await
            .unwrap();
        assert!(policy_res.persisted);
        assert!(policy_res.apply_error.is_some());

        let del_rule_res = engine
            .delete_rule_with_result_expected(rule_id, None, None)
            .await
            .unwrap();
        assert!(del_rule_res.persisted);
        assert!(del_rule_res.apply_error.is_some());
        assert!(engine.presets.read().unwrap().presets[0].rules.is_empty());

        std::fs::remove_dir_all(&cfg_path).unwrap();
        std::fs::write(&cfg_path, orig_cfg_bytes).unwrap();

        // P2 #4: DEFAULT_POLICY_RULE_ID sanitized by sanitize_reserved_rule_ids
        let mut dirty_cfg = AppConfig::default();
        dirty_cfg.rules.push(AppRule {
            id: DEFAULT_POLICY_RULE_ID,
            name: "BadReserved".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "bad.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: true,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        });
        assert_eq!(sanitize_reserved_rule_ids(&mut dirty_cfg), 1);
        assert_ne!(dirty_cfg.rules[0].id, DEFAULT_POLICY_RULE_ID);

        // P2 #5: save_automation_config serialized against delete_preset under rule_mutation_lock
        let guard = engine.rule_mutation_lock.lock().await;
        let eng_a = Arc::clone(&engine);
        let jh_auto = tokio::spawn(async move {
            eng_a
                .save_automation_config(AutomationConfig {
                    enabled: true,
                    fallback: antlane_common::AutomationFallback::KeepCurrent,
                    wifi_rules: vec![antlane_common::WifiAutomationRule {
                        id: Uuid::new_v4(),
                        enabled: true,
                        ssid: "LockNet".into(),
                        target_preset_id: work_id,
                    }],
                })
                .await
        });
        let eng_d = Arc::clone(&engine);
        let jh_del = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            eng_d.delete_preset(work_id).await
        });
        tokio::time::sleep(Duration::from_millis(60)).await;
        drop(guard);

        jh_auto.await.unwrap().unwrap();
        let del_err = jh_del.await.unwrap().unwrap_err();
        assert!(
            del_err.to_string().contains("Wi-Fi 自动化规则"),
            "delete_preset must serialize after save_automation_config and see new rule: {del_err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn uncommitted_rollback_crash_recovery_restores_controller_selections_and_retains_journal_on_failure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_uncommitted_rb_restore_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n  - name: NodeB\n    type: ss\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - NodeB\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);

        let engine0 = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let preset_b_id = engine0
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "PresetB".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;

        // Configure Preset A (Default) with Proxy=NodeB
        {
            let mut reg = engine0.presets.write().unwrap();
            let a = reg.presets.iter_mut().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
            a.active_profile_id = Some(p1);
            a.group_selections = HashMap::from([("Proxy".to_string(), "NodeB".to_string())]);
            a.group_selections_state = GroupSelectionsState::Snapshot;
            let b = reg.presets.iter_mut().find(|p| p.id == preset_b_id).unwrap();
            b.group_selections = HashMap::from([("Proxy".to_string(), "NodeA".to_string())]);
            b.group_selections_state = GroupSelectionsState::Snapshot;
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        let reg_snapshot = load_presets_registry(&presets_path(&cfg_path)).unwrap().unwrap();
        let journal = PresetSwitchJournal {
            schema_version: 1,
            from_id: DEFAULT_PRESET_ID,
            to_id: preset_b_id,
            from_revision: reg_snapshot.revision,
            to_revision: reg_snapshot.revision + 1,
            stage: PresetSwitchStage::RuntimePrepared,
            pre_switch_snapshot: PresetSwitchRollbackSnapshot {
                prev_default_app_policy: DefaultAppPolicy::Direct,
                prev_rules: Vec::new(),
                prev_mihomo_config: engine0.mihomo.config(),
                prev_active_profile_id: Some(p1),
                prev_active_template_id: None,
                prev_group_selections: HashMap::from([("Proxy".to_string(), "NodeB".to_string())]),
                prev_group_selections_state: GroupSelectionsState::Snapshot,
            },
        };
        write_preset_switch_journal(&cfg_path, &journal).unwrap();
        drop(engine0);

        // Startup reconcile with defer_committed_journal_removal=true MUST defer journal removal for UncommittedRollback!
        let mut cfg_reconcile = AppConfig::default();
        let mut err_reconcile = None;
        let tmp_mihomo = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        let rec = startup_reconcile_config_and_presets(
            &cfg_path,
            &mut cfg_reconcile,
            &mut err_reconcile,
            false,
            &tmp_mihomo,
            true,
        );
        assert!(err_reconcile.is_none());
        assert_eq!(
            rec.pending_startup_journal_recovery,
            Some(StartupJournalRecoveryKind::UncommittedRollback)
        );
        assert!(
            pending_preset_switch_journal_path(&cfg_path).is_file(),
            "journal must remain until Controller selector restoration & read-back complete"
        );

        // Mock Controller starting on stale Preset B node ("NodeA")
        let fail_readback = Arc::new(AtomicBool::new(false));
        let live_now = Arc::new(std::sync::Mutex::new("NodeA".to_string()));
        let closed_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fail_srv = Arc::clone(&fail_readback);
        let now_srv = Arc::clone(&live_now);
        let close_srv = Arc::clone(&closed_conns);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let fail = Arc::clone(&fail_srv);
                let now = Arc::clone(&now_srv);
                let close_cnt = Arc::clone(&close_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /proxies/") {
                        if let Some(idx) = req.find("\r\n\r\n") {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&req[idx + 4..]) {
                                if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                                    if !fail.load(Ordering::SeqCst) {
                                        *now.lock().unwrap() = name.to_string();
                                    }
                                }
                            }
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("DELETE /connections") {
                        close_cnt.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("PUT /configs") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        let cur = now.lock().unwrap().clone();
                        let body = format!(
                            r#"{{"proxies":{{"Proxy":{{"name":"Proxy","type":"Selector","now":"{cur}","all":["NodeA","NodeB"]}}}}}}"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        // Case 1: Controller restore/read-back fails -> journal retained & PENDING_RECOVERY_REQUIRED set
        fail_readback.store(true, Ordering::SeqCst);
        let (eng_fail, kind1) =
            AntlaneEngine::new_offline_with_deferred_journal_for_test(cfg_path.clone());
        assert_eq!(kind1, Some(StartupJournalRecoveryKind::UncommittedRollback));
        eng_fail
            .mihomo
            .attach_mock_runtime_for_test(&cfg_path, port, p1)
            .await;
        eng_fail
            .complete_startup_journal_recovery(kind1.unwrap())
            .await;
        assert!(
            pending_preset_switch_journal_path(&cfg_path).is_file(),
            "failed Controller restoration must retain journal"
        );
        assert!(antlane_common::ipc::is_pending_recovery_required(
            eng_fail.config_error.read().unwrap().as_deref().unwrap()
        ));
        eng_fail.mihomo.detach_mock_runtime_for_test().await;

        // Case 2: Controller restore succeeds -> overrides stale NodeA with Preset A's NodeB, closes conns, removes journal
        fail_readback.store(false, Ordering::SeqCst);
        *live_now.lock().unwrap() = "NodeA".to_string();
        closed_conns.store(0, Ordering::SeqCst);
        let (eng_ok, kind2) =
            AntlaneEngine::new_offline_with_deferred_journal_for_test(cfg_path.clone());
        assert_eq!(kind2, Some(StartupJournalRecoveryKind::UncommittedRollback));
        eng_ok
            .mihomo
            .attach_mock_runtime_for_test(&cfg_path, port, p1)
            .await;
        eng_ok
            .complete_startup_journal_recovery(kind2.unwrap())
            .await;
        assert!(eng_ok.config_error.read().unwrap().is_none());
        assert_eq!(*live_now.lock().unwrap(), "NodeB");
        assert!(closed_conns.load(Ordering::SeqCst) >= 1);
        assert!(
            !pending_preset_switch_journal_path(&cfg_path).exists(),
            "journal must be removed only after Controller restoration + read-back + close succeed"
        );
        eng_ok.mihomo.detach_mock_runtime_for_test().await;

        // Case 3: When !mihomo.config().enabled, UncommittedRollback with NO prior pending auth
        // preserves previously committed authority (Some(true)) alongside "*" marker.
        write_preset_switch_journal(&cfg_path, &journal).unwrap();
        let (eng_disabled, kind3) =
            AntlaneEngine::new_offline_with_deferred_journal_for_test(cfg_path.clone());
        assert_eq!(kind3, Some(StartupJournalRecoveryKind::UncommittedRollback));
        {
            let mut mcfg = eng_disabled.mihomo.config();
            mcfg.enabled = false;
            eng_disabled.mihomo.set_test_config(mcfg);
        }
        eng_disabled
            .complete_startup_journal_recovery(kind3.unwrap())
            .await;
        assert!(!pending_preset_switch_journal_path(&cfg_path).exists());
        let reg_after = eng_disabled.presets.read().unwrap();
        let a_after = reg_after
            .presets
            .iter()
            .find(|p| p.id == DEFAULT_PRESET_ID)
            .unwrap();
        assert_eq!(
            a_after.pending_unverified_groups,
            vec![crate::presets::PENDING_FULL_SELECTOR_RESTORE_MARKER.to_string()]
        );
        assert_eq!(a_after.pending_selection_caller_elevated, Some(true));
        drop(reg_after);

        // Case 4: When !mihomo.config().enabled, UncommittedRollback with existing pending_unverified_groups
        // preserves pending_selection_caller_elevated == None (conservatively treated as false).
        {
            let mut reg = eng_disabled.presets.write().unwrap();
            let a = reg.presets.iter_mut().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
            a.pending_unverified_groups = vec!["Proxy".to_string()];
            a.pending_selection_caller_elevated = None;
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        write_preset_switch_journal(&cfg_path, &journal).unwrap();
        eng_disabled
            .complete_startup_journal_recovery(StartupJournalRecoveryKind::UncommittedRollback)
            .await;
        {
            let reg_p4 = eng_disabled.presets.read().unwrap();
            let a_p4 = reg_p4.presets.iter().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
            assert_eq!(
                a_p4.pending_unverified_groups,
                vec![crate::presets::PENDING_FULL_SELECTOR_RESTORE_MARKER.to_string()]
            );
            assert_eq!(a_p4.pending_selection_caller_elevated, None);
        }

        // Case 5: When !mihomo.config().enabled, CommittedRollForward preserves pending_selection_caller_elevated == None
        {
            let mut reg = eng_disabled.presets.write().unwrap();
            let a = reg.presets.iter_mut().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
            a.pending_unverified_groups.clear();
            a.pending_selection_caller_elevated = None;
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        write_preset_switch_journal(&cfg_path, &journal).unwrap();
        eng_disabled
            .complete_startup_journal_recovery(StartupJournalRecoveryKind::CommittedRollForward)
            .await;
        {
            let reg_p5 = eng_disabled.presets.read().unwrap();
            let a_p5 = reg_p5.presets.iter().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
            assert_eq!(
                a_p5.pending_unverified_groups,
                vec![crate::presets::PENDING_FULL_SELECTOR_RESTORE_MARKER.to_string()]
            );
            assert_eq!(a_p5.pending_selection_caller_elevated, None);
        }

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reconcile_pending_preset_selections_no_progress_does_not_rewrite_presets_or_bump_policy_tx() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_reconcile_noprogress_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\nproxy-providers:\n  MyProv:\n    type: inline\n    payload: []\nproxy-groups:\n  - name: DynGroup\n    type: select\n    use:\n      - MyProv\nrules:\n  - MATCH,DynGroup\n";
        write_test_profile(&dir, p1, "SubDyn", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        {
            let mut reg = engine.presets.write().unwrap();
            let a = reg.presets.iter_mut().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
            a.active_profile_id = Some(p1);
            a.group_selections = HashMap::from([("DynGroup".to_string(), "NodeB".to_string())]);
            a.group_selections_state = GroupSelectionsState::Snapshot;
            a.pending_unverified_groups = vec!["DynGroup".to_string()];
            a.pending_selection_caller_elevated = Some(true);
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        assert!(engine.has_pending_preset_selection_work());

        let populated = Arc::new(AtomicBool::new(false));
        let dyn_now = Arc::new(std::sync::Mutex::new("NodeA".to_string()));
        let pop_srv = Arc::clone(&populated);
        let now_srv = Arc::clone(&dyn_now);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let pop = Arc::clone(&pop_srv);
                let now = Arc::clone(&now_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /proxies/") {
                        if let Some(idx) = req.find("\r\n\r\n") {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&req[idx + 4..]) {
                                if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                                    *now.lock().unwrap() = name.to_string();
                                }
                            }
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("PUT /configs") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        let body = if pop.load(Ordering::SeqCst) {
                            let cur = now.lock().unwrap().clone();
                            format!(
                                r#"{{"proxies":{{"DynGroup":{{"name":"DynGroup","type":"Selector","now":"{cur}","all":["NodeA","NodeB"]}}}}}}"#
                            )
                        } else {
                            r#"{"proxies":{"DynGroup":{"name":"DynGroup","type":"Selector","now":"","all":[]}}}"#.to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        engine
            .mihomo
            .attach_mock_runtime_for_test(&cfg_path, port, p1)
            .await;

        let p_path = presets_path(&cfg_path);
        let initial_bytes = std::fs::read(&p_path).unwrap();
        let initial_mtime = std::fs::metadata(&p_path).unwrap().modified().unwrap();
        let mut policy_rx = engine.state.policy_tx.subscribe();
        let initial_policy_seq = *policy_rx.borrow_and_update();

        // Wait briefly so any file rewrite would clearly advance filesystem mtime if it occurred
        tokio::time::sleep(Duration::from_millis(25)).await;
        engine.reconcile_pending_preset_selections_if_needed().await;

        assert_eq!(
            std::fs::read(&p_path).unwrap(),
            initial_bytes,
            "no-progress reconcile must not rewrite presets.json"
        );
        assert_eq!(
            std::fs::metadata(&p_path).unwrap().modified().unwrap(),
            initial_mtime,
            "no-progress reconcile must not touch presets.json mtime"
        );
        assert_eq!(
            *policy_rx.borrow(),
            initial_policy_seq,
            "no-progress reconcile must not bump policy_tx"
        );
        assert!(engine.has_pending_preset_selection_work());

        // Now populate DynGroup on mock provider -> reconcile applies NodeB, clears pending list, and persists presets.json
        populated.store(true, Ordering::SeqCst);
        engine.reconcile_pending_preset_selections_if_needed().await;
        assert_eq!(*dyn_now.lock().unwrap(), "NodeB");
        assert!(!engine.has_pending_preset_selection_work());
        let disk_reg = load_presets_registry(&p_path).unwrap().unwrap();
        let disk_active = disk_reg
            .presets
            .iter()
            .find(|p| p.id == DEFAULT_PRESET_ID)
            .unwrap();
        assert!(disk_active.pending_unverified_groups.is_empty());
        assert_eq!(disk_active.pending_selection_caller_elevated, None);
        assert_eq!(
            disk_active.group_selections.get("DynGroup").map(String::as_str),
            Some("NodeB")
        );

        engine.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn refresh_profile_and_save_template_invalidate_pending_auth_before_mutating_yaml() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_inval_before_yaml_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());

        let old_yaml = "proxies:\n  - name: OldNode\n    type: ss\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - OldNode\nrules:\n  - MATCH,Proxy\n";
        let new_yaml = "proxies:\n  - name: NewNode\n    type: ss\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NewNode\nrules:\n  - MATCH,Proxy\n";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let serve_new = Arc::new(AtomicBool::new(false));
        let serve_flag = Arc::clone(&serve_new);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let flag = Arc::clone(&serve_flag);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let body = if flag.load(Ordering::SeqCst) {
                        new_yaml
                    } else {
                        old_yaml
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let prof = engine
            .add_remote_mihomo_profile(
                Some("RemoteSub".into()),
                format!("http://127.0.0.1:{port}/sub.yaml"),
                None,
                0,
                false,
                true,
            )
            .await
            .unwrap();
        let old_tpl_yaml = "proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - OldNode\nrules:\n  - MATCH,Proxy\n";
        let new_tpl_yaml = "proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - DIRECT\nrules:\n  - MATCH,Proxy\n";
        let (tpl, _) = engine
            .save_routing_template_for_caller(
                None,
                "Tpl".into(),
                String::new(),
                old_tpl_yaml.into(),
                true,
                true,
            )
            .await
            .unwrap();

        let seed_auth = || {
            let mut reg = engine.presets.write().unwrap();
            let p = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            p.pending_selection_caller_elevated = Some(true);
            p.pending_unverified_groups = vec!["Proxy".to_string()];
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        };

        // 1) Make presets.json read-only -> refresh_mihomo_profile_for_caller MUST abort BEFORE mutating <id>.yaml!
        seed_auth();
        serve_new.store(true, Ordering::SeqCst);
        let p_path = presets_path(&cfg_path);
        let mut ro = std::fs::metadata(&p_path).unwrap().permissions();
        ro.set_readonly(true);
        std::fs::set_permissions(&p_path, ro).unwrap();

        engine
            .refresh_mihomo_profile_for_caller(prof.id, true)
            .await
            .expect_err("refresh must abort when presets.json invalidation persistence fails");
        let prof_yaml_path = dir.join("mihomo").join("profiles").join(format!("{}.yaml", prof.id));
        assert_eq!(
            std::fs::read_to_string(&prof_yaml_path).unwrap(),
            old_yaml,
            "profile YAML on disk must NOT be mutated when invalidation persistence fails"
        );

        // Also template save with read-only presets.json MUST abort BEFORE mutating template YAML!
        engine
            .save_routing_template_for_caller(
                Some(tpl.id),
                "Tpl".into(),
                String::new(),
                new_tpl_yaml.into(),
                false,
                true,
            )
            .await
            .expect_err("template save must abort when presets.json invalidation persistence fails");
        let tpl_yaml_path = dir
            .join("mihomo")
            .join("routing_templates")
            .join(format!("{}.yaml", tpl.id));
        assert!(
            std::fs::read_to_string(&tpl_yaml_path)
                .unwrap()
                .contains("OldNode"),
            "template YAML on disk must NOT be mutated when invalidation persistence fails"
        );

        let mut rw = std::fs::metadata(&p_path).unwrap().permissions();
        rw.set_readonly(false);
        std::fs::set_permissions(&p_path, rw).unwrap();

        // 2) Writable presets.json + reload failure during refresh -> auth is already cleared on disk & memory!
        {
            let mut mcfg = engine.mihomo.config();
            mcfg.enabled = true;
            engine.mihomo.set_test_config(mcfg);
        }
        engine.mihomo.inject_next_reload_failure("simulated reload failure");
        let err = engine
            .refresh_mihomo_profile_for_caller(prof.id, true)
            .await
            .expect_err("simulated reload failure must return Err");
        assert!(err.to_string().contains("simulated reload failure"));
        assert_eq!(std::fs::read_to_string(&prof_yaml_path).unwrap(), new_yaml);
        let disk_reg = load_presets_registry(&p_path).unwrap().unwrap();
        let disk_active = disk_reg
            .presets
            .iter()
            .find(|p| p.id == DEFAULT_PRESET_ID)
            .unwrap();
        assert_eq!(disk_active.pending_selection_caller_elevated, None);
        assert!(disk_active.pending_unverified_groups.is_empty());

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn concurrent_get_status_and_switch_preset_never_observe_torn_snapshot() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_atomic_status_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());

        let rule_a = AppRule {
            id: Uuid::new_v4(),
            name: "RuleA".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "a.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: true,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        };
        let rule_b = AppRule {
            id: Uuid::new_v4(),
            name: "RuleB".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "b.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: true,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        };

        engine
            .save_rule_with_result_expected(rule_a.clone(), None, None)
            .await
            .unwrap();
        let preset_b_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "PresetB".into(),
                    default_app_policy: DefaultAppPolicy::Block,
                    active_profile_id: None,
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Direct,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;
        {
            let mut reg = engine.presets.write().unwrap();
            let pb = reg.presets.iter_mut().find(|p| p.id == preset_b_id).unwrap();
            pb.rules = vec![rule_b.clone()];
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_reader = Arc::clone(&stop);
        let eng_reader = Arc::clone(&engine);
        let reader_task = tokio::spawn(async move {
            while !stop_reader.load(Ordering::Relaxed) {
                let full = eng_reader.get_status().await;
                if full.active_preset_id == DEFAULT_PRESET_ID {
                    assert_eq!(full.active_default_policy, DefaultAppPolicy::Direct);
                    assert_eq!(full.config.default_app_policy, DefaultAppPolicy::Direct);
                    assert_eq!(full.config.rules.len(), 1);
                    assert_eq!(full.config.rules[0].id, rule_a.id);
                } else {
                    assert_eq!(full.active_preset_id, preset_b_id);
                    assert_eq!(full.active_default_policy, DefaultAppPolicy::Block);
                    assert_eq!(full.config.default_app_policy, DefaultAppPolicy::Block);
                    assert_eq!(full.config.rules.len(), 1);
                    assert_eq!(full.config.rules[0].id, rule_b.id);
                }

                let user = eng_reader.get_user_status().await;
                if user.active_preset_id == DEFAULT_PRESET_ID {
                    assert_eq!(user.active_default_policy, DefaultAppPolicy::Direct);
                    assert_eq!(user.rules_count, 1);
                } else {
                    assert_eq!(user.active_preset_id, preset_b_id);
                    assert_eq!(user.active_default_policy, DefaultAppPolicy::Block);
                    assert_eq!(user.rules_count, 1);
                }
            }
        });

        for _ in 0..20 {
            engine.switch_preset(preset_b_id).await.unwrap();
            engine.switch_preset(DEFAULT_PRESET_ID).await.unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        reader_task.await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn concurrent_add_remote_mihomo_profile_and_duplicate_preset_serialized_without_lost_updates() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_conc_remote_dup_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());

        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\nrules:\n  - MATCH,Proxy\n";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{yaml}",
                        yaml.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let eng_add = Arc::clone(&engine);
        let jh_add = tokio::spawn(async move {
            eng_add
                .add_remote_mihomo_profile_for_caller_expected(
                    Some("RemoteConc".into()),
                    format!("http://127.0.0.1:{port}/sub.yaml"),
                    None,
                    0,
                    false,
                    true,
                    true,
                    None,
                    None,
                )
                .await
        });

        // Duplicate while remote fetch is in flight -> advances revision!
        tokio::time::sleep(Duration::from_millis(15)).await;
        let dup_res = engine
            .duplicate_preset(DEFAULT_PRESET_ID, "DupPreset".into())
            .await
            .unwrap();

        let add_res = jh_add.await.unwrap();
        // Because duplicate_preset committed while remote fetch was in flight, add_remote's
        // inside-lock optimistic concurrency check detects revision mismatch cleanly (zero lost updates)!
        let err = add_res.expect_err("concurrent preset revision bump during remote fetch must be caught inside lock");
        assert!(
            err.to_string().contains("变更") || err.to_string().contains("刷新"),
            "unexpected concurrency error: {err}"
        );
        let disk_reg = load_presets_registry(&presets_path(&cfg_path)).unwrap().unwrap();
        assert_eq!(disk_reg.presets.len(), 2);
        assert!(disk_reg.presets.iter().any(|p| p.id == dup_res.preset.id));

        // Now run both concurrently without prior revision drift (holding rule_mutation_lock? no, start add then wait for commit)
        let eng_add2 = Arc::clone(&engine);
        let jh_add2 = tokio::spawn(async move {
            eng_add2
                .add_remote_mihomo_profile_for_caller_expected(
                    Some("RemoteConc2".into()),
                    format!("http://127.0.0.1:{port}/sub2.yaml"),
                    None,
                    0,
                    false,
                    true,
                    true,
                    None,
                    None,
                )
                .await
        });
        let prof2 = jh_add2.await.unwrap().unwrap();
        let disk_reg2 = load_presets_registry(&presets_path(&cfg_path)).unwrap().unwrap();
        assert_eq!(disk_reg2.presets.len(), 2);
        assert_eq!(
            disk_reg2
                .presets
                .iter()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap()
                .active_profile_id,
            Some(prof2.id)
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_preset_edit_while_mihomo_disabled_persists_pending_restore_marker_and_rename_preserves_it() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_edit_disabled_marker_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);
        write_test_profile(&dir, p2, "Sub2", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        {
            let mut mcfg = engine.mihomo.config();
            mcfg.enabled = false;
            engine.mihomo.set_test_config(mcfg);
        }

        // P2 #1: Editing active preset profile while Mihomo is disabled persists "*" restore marker!
        let saved = engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p2),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: false,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(saved.apply_error.is_none());
        let reg_after_edit = load_presets_registry(&presets_path(&cfg_path)).unwrap().unwrap();
        let p_after_edit = reg_after_edit
            .presets
            .iter()
            .find(|p| p.id == DEFAULT_PRESET_ID)
            .unwrap();
        assert_eq!(
            p_after_edit.pending_unverified_groups,
            vec![crate::presets::PENDING_FULL_SELECTOR_RESTORE_MARKER.to_string()]
        );
        assert_eq!(p_after_edit.pending_selection_caller_elevated, Some(true));

        // P2 #2: Metadata-only rename + allow_standard_user_switch toggle preserves "*" marker!
        engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "DefaultRenamed".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p2),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let reg_after_rename = load_presets_registry(&presets_path(&cfg_path)).unwrap().unwrap();
        let p_after_rename = reg_after_rename
            .presets
            .iter()
            .find(|p| p.id == DEFAULT_PRESET_ID)
            .unwrap();
        assert_eq!(p_after_rename.name, "DefaultRenamed");
        assert!(p_after_rename.allow_standard_user_switch);
        assert_eq!(
            p_after_rename.pending_unverified_groups,
            vec![crate::presets::PENDING_FULL_SELECTOR_RESTORE_MARKER.to_string()]
        );
        assert_eq!(p_after_rename.pending_selection_caller_elevated, Some(true));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pending_selection_persistent_readback_failure_makes_no_progress_skips_close_and_leaves_presets_untouched() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_pending_readback_fail_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n  - name: NodeB\n    type: ss\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - NodeB\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        {
            let mut reg = engine.presets.write().unwrap();
            let a = reg.presets.iter_mut().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
            a.active_profile_id = Some(p1);
            a.group_selections = HashMap::from([("Proxy".to_string(), "NodeB".to_string())]);
            a.group_selections_state = GroupSelectionsState::Snapshot;
            a.pending_unverified_groups = vec!["Proxy".to_string()];
            a.pending_selection_caller_elevated = Some(true);
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }

        let put_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let close_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let put_srv = Arc::clone(&put_calls);
        let close_srv = Arc::clone(&close_calls);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let puts = Arc::clone(&put_srv);
                let closes = Arc::clone(&close_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /proxies/") {
                        puts.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("DELETE /connections") {
                        closes.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("PUT /configs") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        // Always return stale NodeA on read-back!
                        let body = r#"{"proxies":{"Proxy":{"name":"Proxy","type":"Selector","now":"NodeA","all":["NodeA","NodeB"]}}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        engine.mihomo.attach_mock_runtime_for_test(&cfg_path, port, p1).await;

        let p_path = presets_path(&cfg_path);
        let initial_bytes = std::fs::read(&p_path).unwrap();

        // Direct call asserts made_progress == false and preset fields untouched
        let mut preset_clone = engine
            .presets
            .read()
            .unwrap()
            .presets
            .iter()
            .find(|p| p.id == DEFAULT_PRESET_ID)
            .unwrap()
            .clone();
        {
            let life = engine.mihomo.lock_lifecycle().await;
            let cfg = engine.state.config.read().unwrap().clone();
            let outcome = engine
                .mihomo
                .verify_and_apply_pending_selections_locked(
                    &life,
                    &mut preset_clone,
                    &cfg.wsl_proxy,
                    cfg.default_proxy_id,
                    &cfg.proxies,
                    cfg.block_ipv6_on_proxy,
                )
                .await
                .unwrap();
            assert!(!outcome.made_progress, "persistent read-back mismatch must report made_progress == false");
            assert_eq!(preset_clone.pending_unverified_groups, vec!["Proxy".to_string()]);
            assert_eq!(preset_clone.group_selections.get("Proxy").map(String::as_str), Some("NodeB"));
        }
        assert!(put_calls.load(Ordering::SeqCst) >= 1, "mock must have received 204 PUTs");
        assert_eq!(close_calls.load(Ordering::SeqCst), 0, "must perform 0 DELETE /connections calls");

        // Engine reconcile also leaves presets.json untouched and performs 0 DELETE /connections calls
        let progressed = engine.reconcile_pending_preset_selections_inner().await;
        assert!(!progressed, "reconcile must return false so watchdog backoff advances");
        assert_eq!(close_calls.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read(&p_path).unwrap(), initial_bytes);

        engine.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_get_status_during_full_reload_pre_commit_never_observes_torn_mihomo_fields() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_precommit_status_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p_a = Uuid::new_v4();
        let p_b = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p_a, "ProfA", yaml);
        write_test_profile(&dir, p_b, "ProfB", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());

        let (tpl_a, _) = engine
            .save_routing_template_for_caller(
                None,
                "TplA".into(),
                String::new(),
                "proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\nrules:\n  - MATCH,Proxy\n".into(),
                true,
                true,
            )
            .await
            .unwrap();
        let (tpl_b, _) = engine
            .save_routing_template_for_caller(
                None,
                "TplB".into(),
                String::new(),
                "proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\nrules:\n  - MATCH,Proxy\n".into(),
                true,
                true,
            )
            .await
            .unwrap();

        let rule_a = AppRule {
            id: Uuid::new_v4(),
            name: "RuleA".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "a.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: true,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        };
        let rule_b = AppRule {
            id: Uuid::new_v4(),
            name: "RuleB".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "b.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: true,
            bypass_tailscale: false,
            bypass_lan_direct: false,
        };

        engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p_a),
                    active_routing_template_id: Some(tpl_a.id),
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        engine
            .save_rule_with_result_expected(rule_a.clone(), None, None)
            .await
            .unwrap();

        let preset_b_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "PresetB".into(),
                    default_app_policy: DefaultAppPolicy::Block,
                    active_profile_id: Some(p_b),
                    active_routing_template_id: Some(tpl_b.id),
                    mihomo_mode: MihomoMode::Global,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;
        {
            let mut reg = engine.presets.write().unwrap();
            let pb = reg.presets.iter_mut().find(|p| p.id == preset_b_id).unwrap();
            pb.rules = vec![rule_b.clone()];
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_reader = Arc::clone(&stop);
        let eng_reader = Arc::clone(&engine);
        let reader_task = tokio::spawn(async move {
            let mut last_rev = 0u64;
            while !stop_reader.load(Ordering::Relaxed) {
                let full = eng_reader.get_status().await;
                assert!(full.presets_revision >= last_rev);
                last_rev = full.presets_revision;
                if full.active_preset_id == DEFAULT_PRESET_ID {
                    assert_eq!(full.active_default_policy, DefaultAppPolicy::Direct);
                    assert_eq!(full.config.default_app_policy, DefaultAppPolicy::Direct);
                    assert_eq!(full.config.rules.len(), 1);
                    assert_eq!(full.config.rules[0].id, rule_a.id);
                    assert_eq!(full.mihomo.config.mode, MihomoMode::Rule);
                    assert_eq!(full.mihomo.config.active_profile_id, Some(p_a));
                    assert_eq!(full.mihomo.config.active_routing_template_id, Some(tpl_a.id));
                    assert_eq!(full.mihomo.active_profile_id, Some(p_a));
                    assert_eq!(full.mihomo.active_profile_name.as_deref(), Some("ProfA"));
                    assert_eq!(full.mihomo.active_routing_template_id, Some(tpl_a.id));
                    assert_eq!(full.mihomo.active_routing_template_name.as_deref(), Some("TplA"));
                } else {
                    assert_eq!(full.active_preset_id, preset_b_id);
                    assert_eq!(full.active_default_policy, DefaultAppPolicy::Block);
                    assert_eq!(full.config.default_app_policy, DefaultAppPolicy::Block);
                    assert_eq!(full.config.rules.len(), 1);
                    assert_eq!(full.config.rules[0].id, rule_b.id);
                    assert_eq!(full.mihomo.config.mode, MihomoMode::Global);
                    assert_eq!(full.mihomo.config.active_profile_id, Some(p_b));
                    assert_eq!(full.mihomo.config.active_routing_template_id, Some(tpl_b.id));
                    assert_eq!(full.mihomo.active_profile_id, Some(p_b));
                    assert_eq!(full.mihomo.active_profile_name.as_deref(), Some("ProfB"));
                    assert_eq!(full.mihomo.active_routing_template_id, Some(tpl_b.id));
                    assert_eq!(full.mihomo.active_routing_template_name.as_deref(), Some("TplB"));
                }

                let user = eng_reader.get_user_status().await;
                if user.active_preset_id == DEFAULT_PRESET_ID {
                    assert_eq!(user.active_default_policy, DefaultAppPolicy::Direct);
                    assert_eq!(user.rules_count, 1);
                    assert_eq!(user.mihomo.mode, MihomoMode::Rule);
                    assert_eq!(user.mihomo.active_profile_id, Some(p_a));
                    assert_eq!(user.mihomo.active_routing_template_id, Some(tpl_a.id));
                } else {
                    assert_eq!(user.active_preset_id, preset_b_id);
                    assert_eq!(user.active_default_policy, DefaultAppPolicy::Block);
                    assert_eq!(user.rules_count, 1);
                    assert_eq!(user.mihomo.mode, MihomoMode::Global);
                    assert_eq!(user.mihomo.active_profile_id, Some(p_b));
                    assert_eq!(user.mihomo.active_routing_template_id, Some(tpl_b.id));
                }
                tokio::task::yield_now().await;
            }
        });

        // Simulate full-reload pre-commit mutation window (mihomo.config mutated BEFORE presets commits)
        for iter in 0..30 {
            let target_id = if iter % 2 == 0 {
                preset_b_id
            } else {
                DEFAULT_PRESET_ID
            };
            let target_preset = engine
                .presets
                .read()
                .unwrap()
                .presets
                .iter()
                .find(|p| p.id == target_id)
                .unwrap()
                .clone();
            let life = engine.mihomo.lock_lifecycle().await;
            engine
                .mihomo
                .apply_preset_projection_to_mihomo_locked(
                    &life,
                    target_preset.active_profile_id,
                    engine
                        .mihomo
                        .profile_name_by_id(target_preset.active_profile_id.unwrap()),
                    target_preset.active_routing_template_id,
                    engine
                        .mihomo
                        .template_name_by_id(target_preset.active_routing_template_id.unwrap()),
                    target_preset.mihomo_mode,
                    Vec::new(),
                    Vec::new(),
                    false,
                )
                .unwrap();
            // Deliberately pause in the pre-commit torn window so readers run while mihomo.config is ahead of presets
            tokio::time::sleep(Duration::from_millis(1)).await;
            {
                let mut reg = engine.presets.write().unwrap();
                let mut cfg = engine.state.config.write().unwrap();
                reg.active_preset_id = target_id;
                reg.revision = reg.revision.saturating_add(1);
                materialize_app_config_from_preset(&mut cfg, &target_preset);
            }
            drop(life);
        }

        stop.store(true, Ordering::Relaxed);
        reader_task.await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_preset_active_edit_skips_close_when_mihomo_disabled_and_reports_close_and_wfp_errors() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_edit_apply_errs_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();

        let close_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fail_close = Arc::new(AtomicBool::new(true));
        let close_srv = Arc::clone(&close_calls);
        let fail_srv = Arc::clone(&fail_close);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let closes = Arc::clone(&close_srv);
                let fail = Arc::clone(&fail_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("DELETE /connections") {
                        closes.fetch_add(1, Ordering::SeqCst);
                        if fail.load(Ordering::SeqCst) {
                            let _ = s
                                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            let _ = s
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    } else if first_line.starts_with("PUT /configs") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        let body = r#"{"proxies":{"Proxy":{"name":"Proxy","type":"Selector","now":"NodeA","all":["NodeA"]}}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        // (a) Mihomo disabled -> editing active preset skips Controller close and returns apply_error: None
        {
            let mut mcfg = engine.mihomo.config();
            mcfg.enabled = false;
            engine.mihomo.set_test_config(mcfg);
        }
        let res_disabled = engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Global,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(res_disabled.persisted);
        assert_eq!(res_disabled.apply_error, None);
        assert_eq!(close_calls.load(Ordering::SeqCst), 0);

        // (b) Mihomo enabled + DELETE /connections fails -> persisted: true, apply_error: Some(...)
        let mock_bin = dir.join("mock_mihomo.exe");
        std::fs::write(&mock_bin, b"dummy").unwrap();
        engine.mihomo.attach_mock_runtime_for_test(&mock_bin, port, p1).await;
        engine
            .mihomo
            .set_test_custom_binary_path(Some(mock_bin.to_string_lossy().to_string()));
        engine.mihomo.set_skip_binary_validation_for_test(true);
        engine.mihomo.mark_current_profile_applied_for_test();
        let res_close_err = engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(res_close_err.persisted);
        let err_msg = res_close_err
            .apply_error
            .expect("DELETE /connections failure must be reported in apply_error");
        assert!(err_msg.contains("关闭存量 Mihomo 连接失败"), "err_msg: {err_msg}");
        assert!(close_calls.load(Ordering::SeqCst) >= 1);
        let disk_reg = load_presets_registry(&presets_path(&cfg_path)).unwrap().unwrap();
        assert_eq!(
            disk_reg
                .presets
                .iter()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap()
                .mihomo_mode,
            MihomoMode::Rule
        );

        // (c) WFP sync failure is also captured in apply_error while preserving persisted: true
        fail_close.store(false, Ordering::SeqCst);
        engine.set_mock_wfp_sync_error_for_test(Some("simulated WFP error".to_string()));
        let res_wfp_err = engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Global,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(res_wfp_err.persisted);
        let wfp_msg = res_wfp_err
            .apply_error
            .expect("WFP sync failure must be reported in apply_error");
        assert!(wfp_msg.contains("WFP 同步失败"), "wfp_msg: {wfp_msg}");

        engine.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rollback_with_persistently_empty_selector_group_retains_switch_journal_and_sets_pending_recovery() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_rb_empty_sel_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeB\n    type: ss\n    server: 198.51.100.1\n    port: 443\n  - name: NodeD\n    type: ss\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeB\n      - NodeD\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let preset_b_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "PresetD".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;

        {
            let mut reg = engine.presets.write().unwrap();
            let def = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            def.active_profile_id = Some(p1);
            def.group_selections = HashMap::from([("Proxy".to_string(), "NodeB".to_string())]);
            def.group_selections_state = GroupSelectionsState::Snapshot;
            let pb = reg.presets.iter_mut().find(|p| p.id == preset_b_id).unwrap();
            pb.group_selections = HashMap::from([("Proxy".to_string(), "NodeD".to_string())]);
            pb.group_selections_state = GroupSelectionsState::Snapshot;
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        {
            let mut mcfg = engine.mihomo.config();
            mcfg.enabled = true;
            mcfg.active_profile_id = Some(p1);
            engine.mihomo.set_test_config(mcfg);
        }

        let proxy_now = Arc::new(std::sync::Mutex::new("NodeB".to_string()));
        let return_empty_all = Arc::new(AtomicBool::new(false));
        let p_srv = Arc::clone(&proxy_now);
        let empty_srv = Arc::clone(&return_empty_all);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let p = Arc::clone(&p_srv);
                let empty = Arc::clone(&empty_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /proxies/") {
                        if let Some(idx) = req.find("\r\n\r\n") {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&req[idx + 4..]) {
                                if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                                    *p.lock().unwrap() = name.to_string();
                                }
                            }
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        let cur_p = p.lock().unwrap().clone();
                        let all_json = if empty.load(Ordering::SeqCst) {
                            "[]"
                        } else {
                            r#"["NodeB","NodeD"]"#
                        };
                        let body = format!(
                            r#"{{"proxies":{{"Proxy":{{"name":"Proxy","type":"Selector","now":"{cur_p}","all":{all_json}}}}}}}"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("GET /providers/proxies") {
                        let body = r#"{"providers":{}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        engine.mihomo.attach_mock_runtime_for_test(&cfg_path, port, p1).await;
        engine
            .mihomo
            .set_test_custom_binary_path(Some(cfg_path.to_string_lossy().to_string()));
        engine.mihomo.set_skip_binary_validation_for_test(true);
        engine.mihomo.mark_current_profile_applied_for_test();

        // Replace presets.json with a directory so save_presets_registry fails during switch_preset,
        // and simulate Proxy.all becoming persistently empty once hot-switch moves to NodeD.
        let p_path = presets_path(&cfg_path);
        std::fs::remove_file(&p_path).unwrap();
        std::fs::create_dir_all(&p_path).unwrap();

        // Spawn a watcher that flips return_empty_all as soon as hot-switch updates Proxy to NodeD
        let p_watch = Arc::clone(&proxy_now);
        let empty_watch = Arc::clone(&return_empty_all);
        let watch_task = tokio::spawn(async move {
            for _ in 0..200 {
                if *p_watch.lock().unwrap() == "NodeD" {
                    empty_watch.store(true, Ordering::SeqCst);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let switch_err = engine
            .switch_preset(preset_b_id)
            .await
            .expect_err("switch_preset must fail when presets.json write fails");
        let _ = watch_task.await;
        assert!(
            !switch_err.to_string().is_empty(),
            "unexpected switch_err: {switch_err}"
        );
        assert!(
            pending_preset_switch_journal_path(&cfg_path).exists(),
            "incomplete rollback due to empty Proxy.all must preserve pending_preset_switch.journal.json"
        );
        let cfg_err = engine.config_error.read().unwrap().clone();
        assert!(
            cfg_err
                .as_deref()
                .is_some_and(antlane_common::ipc::is_pending_recovery_required),
            "incomplete rollback must set PENDING_RECOVERY_REQUIRED, got: {cfg_err:?}"
        );

        let _ = std::fs::remove_dir_all(&p_path);
        engine.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reconcile_pending_selections_unwritable_presets_json_avoids_repeat_connection_closes_and_preserves_backoff() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_reconcile_ro_presets_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n  - name: NodeB\n    type: ss\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - NodeB\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        {
            let mut reg = engine.presets.write().unwrap();
            let a = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            a.active_profile_id = Some(p1);
            a.group_selections = HashMap::from([("Proxy".to_string(), "NodeB".to_string())]);
            a.group_selections_state = GroupSelectionsState::Snapshot;
            a.pending_unverified_groups = vec!["Proxy".to_string()];
            a.pending_selection_caller_elevated = Some(true);
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }

        let proxy_now = Arc::new(std::sync::Mutex::new("NodeA".to_string()));
        let put_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let close_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let p_srv = Arc::clone(&proxy_now);
        let put_srv = Arc::clone(&put_calls);
        let close_srv = Arc::clone(&close_calls);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let p = Arc::clone(&p_srv);
                let puts = Arc::clone(&put_srv);
                let closes = Arc::clone(&close_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /proxies/") {
                        puts.fetch_add(1, Ordering::SeqCst);
                        if let Some(idx) = req.find("\r\n\r\n") {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&req[idx + 4..]) {
                                if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                                    *p.lock().unwrap() = name.to_string();
                                }
                            }
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("DELETE /connections") {
                        closes.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("PUT /configs") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        let cur_p = p.lock().unwrap().clone();
                        let body = format!(
                            r#"{{"proxies":{{"Proxy":{{"name":"Proxy","type":"Selector","now":"{cur_p}","all":["NodeA","NodeB"]}}}}}}"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        engine.mihomo.attach_mock_runtime_for_test(&cfg_path, port, p1).await;

        // Make presets.json unwritable across both rounds (replaced with directory)
        let p_path = presets_path(&cfg_path);
        std::fs::remove_file(&p_path).unwrap();
        std::fs::create_dir_all(&p_path).unwrap();

        // Round 1: applies PUT to NodeB, closes connections once, fails presets.json persistence, returns false
        let progressed_1 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(
            !progressed_1,
            "Round 1 must return false when presets.json write fails so watchdog preserves backoff"
        );
        assert_eq!(put_calls.load(Ordering::SeqCst), 1);
        assert_eq!(close_calls.load(Ordering::SeqCst), 1);
        assert_eq!(*proxy_now.lock().unwrap(), "NodeB");

        // Round 2: controller already has NodeB -> 0 PUTs, 0 additional DELETE /connections, returns false
        let progressed_2 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(
            !progressed_2,
            "Round 2 must return false when presets.json write fails"
        );
        assert_eq!(
            put_calls.load(Ordering::SeqCst),
            1,
            "Round 2 must perform 0 additional PUTs"
        );
        assert_eq!(
            close_calls.load(Ordering::SeqCst),
            1,
            "Round 2 must perform 0 additional DELETE /connections"
        );

        let _ = std::fs::remove_dir_all(&p_path);
        engine.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reconcile_pending_selections_transient_readback_failure_defers_disconnect_until_verified_and_handles_unwritable_presets_json() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_reconcile_readback_500_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n  - name: NodeB\n    type: ss\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - NodeB\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        {
            let mut reg = engine.presets.write().unwrap();
            let a = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            a.active_profile_id = Some(p1);
            a.group_selections = HashMap::from([("Proxy".to_string(), "NodeB".to_string())]);
            a.group_selections_state = GroupSelectionsState::Snapshot;
            a.pending_unverified_groups = vec!["Proxy".to_string()];
            a.pending_selection_caller_elevated = Some(true);
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }

        let proxy_now = Arc::new(std::sync::Mutex::new("NodeA".to_string()));
        let put_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let close_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let get_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fail_second_get = Arc::new(std::sync::atomic::AtomicBool::new(true));

        let p_srv = Arc::clone(&proxy_now);
        let put_srv = Arc::clone(&put_calls);
        let close_srv = Arc::clone(&close_calls);
        let get_srv = Arc::clone(&get_calls);
        let fail_srv = Arc::clone(&fail_second_get);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let p = Arc::clone(&p_srv);
                let puts = Arc::clone(&put_srv);
                let closes = Arc::clone(&close_srv);
                let gets = Arc::clone(&get_srv);
                let fail_get = Arc::clone(&fail_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /proxies/") {
                        puts.fetch_add(1, Ordering::SeqCst);
                        if let Some(idx) = req.find("\r\n\r\n") {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&req[idx + 4..]) {
                                if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                                    *p.lock().unwrap() = name.to_string();
                                }
                            }
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("DELETE /connections") {
                        closes.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        let g_idx = gets.fetch_add(1, Ordering::SeqCst);
                        if fail_get.load(Ordering::SeqCst) && g_idx == 1 {
                            let _ = s
                                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            let cur_p = p.lock().unwrap().clone();
                            let body = format!(
                                r#"{{"proxies":{{"Proxy":{{"name":"Proxy","type":"Selector","now":"{cur_p}","all":["NodeA","NodeB"]}}}}}}"#
                            );
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        engine.mihomo.attach_mock_runtime_for_test(&cfg_path, port, p1).await;

        // Round 1: PUT A -> B succeeds (204), read-back GET returns 500 -> 0 DELETE /connections
        let progressed_1 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(!progressed_1);
        assert_eq!(put_calls.load(Ordering::SeqCst), 1);
        assert_eq!(close_calls.load(Ordering::SeqCst), 0);
        assert_eq!(*proxy_now.lock().unwrap(), "NodeB");

        // Make presets.json unwritable for Round 2 & Round 3
        let p_path = presets_path(&cfg_path);
        std::fs::remove_file(&p_path).unwrap();
        std::fs::create_dir_all(&p_path).unwrap();

        // Round 2: GET sees B (0 PUTs), read-back succeeds -> DELETE /connections == 1, presets.json write fails -> returns false
        fail_second_get.store(false, Ordering::SeqCst);
        let progressed_2 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(!progressed_2, "presets.json save failure must keep returning false for watchdog backoff");
        assert_eq!(put_calls.load(Ordering::SeqCst), 1, "Round 2 must perform 0 additional PUTs");
        assert_eq!(close_calls.load(Ordering::SeqCst), 1, "Round 2 must close connections once");

        // Round 3: presets.json still unwritable -> 0 PUTs and 0 additional DELETE /connections
        let progressed_3 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(!progressed_3);
        assert_eq!(put_calls.load(Ordering::SeqCst), 1, "Round 3 must perform 0 additional PUTs");
        assert_eq!(close_calls.load(Ordering::SeqCst), 1, "Round 3 must perform 0 additional DELETE /connections");

        let _ = std::fs::remove_dir_all(&p_path);
        engine.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reconcile_pending_selections_post_apply_failures_retry_with_backoff_and_avoid_repeat_closes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_reconcile_post_apply_fail_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n  - name: NodeB\n    type: ss\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - NodeB\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        {
            let mut reg = engine.presets.write().unwrap();
            let a = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            a.active_profile_id = Some(p1);
            a.group_selections = HashMap::from([("Proxy".to_string(), "NodeB".to_string())]);
            a.group_selections_state = GroupSelectionsState::Snapshot;
            a.pending_unverified_groups = vec!["Proxy".to_string()];
            a.pending_selection_caller_elevated = Some(true);
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }

        let proxy_now = Arc::new(std::sync::Mutex::new("NodeA".to_string()));
        let put_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let close_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reload_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fail_close = Arc::new(AtomicBool::new(true));

        let p_srv = Arc::clone(&proxy_now);
        let put_srv = Arc::clone(&put_calls);
        let close_srv = Arc::clone(&close_calls);
        let reload_srv = Arc::clone(&reload_calls);
        let fail_close_srv = Arc::clone(&fail_close);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let p = Arc::clone(&p_srv);
                let puts = Arc::clone(&put_srv);
                let closes = Arc::clone(&close_srv);
                let reloads = Arc::clone(&reload_srv);
                let fail_c = Arc::clone(&fail_close_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /proxies/") {
                        puts.fetch_add(1, Ordering::SeqCst);
                        if let Some(idx) = req.find("\r\n\r\n") {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&req[idx + 4..]) {
                                if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                                    *p.lock().unwrap() = name.to_string();
                                }
                            }
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("DELETE /connections") {
                        closes.fetch_add(1, Ordering::SeqCst);
                        if fail_c.load(Ordering::SeqCst) {
                            let _ = s
                                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            let _ = s
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    } else if first_line.starts_with("PUT /configs") {
                        reloads.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        let cur_p = p.lock().unwrap().clone();
                        let body = format!(
                            r#"{{"proxies":{{"Proxy":{{"name":"Proxy","type":"Selector","now":"{cur_p}","all":["NodeA","NodeB"]}}}}}}"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("GET /providers/proxies") {
                        let body = r#"{"providers":{}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        let mock_bin = dir.join("mock_mihomo.exe");
        std::fs::write(&mock_bin, b"dummy").unwrap();
        engine.mihomo.attach_mock_runtime_for_test(&mock_bin, port, p1).await;
        engine
            .mihomo
            .set_test_custom_binary_path(Some(mock_bin.to_string_lossy().to_string()));
        engine.mihomo.set_skip_binary_validation_for_test(true);

        // Part A: PUT + read-back succeed, then DELETE /connections returns HTTP 500.
        let progressed_1 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(
            !progressed_1,
            "DELETE /connections 500 must return false so watchdog preserves backoff"
        );
        assert_eq!(put_calls.load(Ordering::SeqCst), 1);
        assert_eq!(close_calls.load(Ordering::SeqCst), 1);
        assert_eq!(*proxy_now.lock().unwrap(), "NodeB");
        assert!(engine.mihomo.has_pending_deferred_post_apply(DEFAULT_PRESET_ID));
        assert!(engine.has_pending_preset_selection_work());

        // Verify direct outcome emits non-empty warning and keeps needs_close_connections: true.
        {
            let life = engine.mihomo.lock_lifecycle().await;
            let mut active_clone = engine
                .presets
                .read()
                .unwrap()
                .presets
                .iter()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap()
                .clone();
            assert!(active_clone.pending_unverified_groups.is_empty());
            let cfg_snap = engine.state.config.read().unwrap().clone();
            let out_warn = engine
                .mihomo
                .verify_and_apply_pending_selections_locked(
                    &life,
                    &mut active_clone,
                    &cfg_snap.wsl_proxy,
                    cfg_snap.default_proxy_id,
                    &cfg_snap.proxies,
                    cfg_snap.block_ipv6_on_proxy,
                )
                .await
                .unwrap();
            assert!(!out_warn.warnings.is_empty(), "must emit warning when DELETE /connections fails");
            assert!(out_warn.post_apply_failed);
            assert!(engine.mihomo.has_pending_deferred_post_apply(DEFAULT_PRESET_ID));
        }

        // Next round: DELETE /connections returns 204 -> 0 extra PUTs, clears pending_deferred_post_apply, returns true.
        fail_close.store(false, Ordering::SeqCst);
        let closes_before_ok = close_calls.load(Ordering::SeqCst);
        let progressed_2 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(progressed_2, "successful post-apply retry must return true");
        assert_eq!(put_calls.load(Ordering::SeqCst), 1, "retry must send 0 extra PUTs");
        assert_eq!(close_calls.load(Ordering::SeqCst), closes_before_ok + 1);
        assert!(!engine.mihomo.has_pending_deferred_post_apply(DEFAULT_PRESET_ID));
        assert!(!engine.has_pending_preset_selection_work());

        // Part B: DELETE /connections succeeds, policy alignment reload fails -> next retry must NOT repeat DELETE /connections.
        *proxy_now.lock().unwrap() = "NodeA".to_string();
        {
            let mut mcfg = engine.mihomo.config();
            mcfg.dns.scope = DnsProxyScope::SystemTransparent;
            engine.mihomo.set_test_config(mcfg);
        }
        engine.mihomo.set_dns_alignment_pending_for_test(true);
        engine
            .mihomo
            .inject_next_reload_failure("injected policy reload failure");
        {
            let mut reg = engine.presets.write().unwrap();
            let a = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            a.pending_unverified_groups = vec!["Proxy".to_string()];
            a.pending_selection_caller_elevated = Some(true);
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }

        let closes_before_part_b = close_calls.load(Ordering::SeqCst);
        let progressed_b1 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(!progressed_b1, "policy alignment reload failure must preserve backoff");
        assert_eq!(put_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            close_calls.load(Ordering::SeqCst),
            closes_before_part_b + 1,
            "DELETE /connections must succeed once in Part B Round 1"
        );
        assert_eq!(reload_calls.load(Ordering::SeqCst), 0);
        assert!(engine.mihomo.has_pending_deferred_post_apply(DEFAULT_PRESET_ID));
        assert!(engine.has_pending_preset_selection_work());

        // Retry Part B: policy reload succeeds and DELETE /connections is NOT repeated.
        let progressed_b2 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(progressed_b2, "successful policy alignment retry must return true");
        assert_eq!(put_calls.load(Ordering::SeqCst), 2, "Part B retry must send 0 extra PUTs");
        assert_eq!(
            close_calls.load(Ordering::SeqCst),
            closes_before_part_b + 1,
            "Part B retry must NOT repeat DELETE /connections"
        );
        assert_eq!(reload_calls.load(Ordering::SeqCst), 1);
        assert!(!engine.mihomo.has_pending_deferred_post_apply(DEFAULT_PRESET_ID));
        assert!(!engine.has_pending_preset_selection_work());

        engine.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn failed_switch_rollback_preserves_original_pending_deferred_post_apply_for_recovery() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_switch_rb_deferred_post_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n  - name: NodeB\n    type: ss\n    server: 198.51.100.2\n    port: 443\n  - name: NodeD\n    type: ss\n    server: 198.51.100.4\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - NodeB\n      - NodeD\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let preset_b_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "PresetB".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(p1),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: true,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;

        {
            let mut reg = engine.presets.write().unwrap();
            let a = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            a.active_profile_id = Some(p1);
            a.group_selections = HashMap::from([("Proxy".to_string(), "NodeB".to_string())]);
            a.group_selections_state = GroupSelectionsState::Snapshot;
            a.pending_unverified_groups = vec!["Proxy".to_string()];
            a.pending_selection_caller_elevated = Some(true);

            let b = reg.presets.iter_mut().find(|p| p.id == preset_b_id).unwrap();
            b.group_selections = HashMap::from([("Proxy".to_string(), "NodeD".to_string())]);
            b.group_selections_state = GroupSelectionsState::Snapshot;
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }

        let proxy_now = Arc::new(std::sync::Mutex::new("NodeA".to_string()));
        let put_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let close_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let get_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fail_second_get = Arc::new(AtomicBool::new(true));

        let p_srv = Arc::clone(&proxy_now);
        let put_srv = Arc::clone(&put_calls);
        let close_srv = Arc::clone(&close_calls);
        let get_srv = Arc::clone(&get_calls);
        let fail_srv = Arc::clone(&fail_second_get);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let p = Arc::clone(&p_srv);
                let puts = Arc::clone(&put_srv);
                let closes = Arc::clone(&close_srv);
                let gets = Arc::clone(&get_srv);
                let fail_get = Arc::clone(&fail_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /proxies/") {
                        puts.fetch_add(1, Ordering::SeqCst);
                        if let Some(idx) = req.find("\r\n\r\n") {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&req[idx + 4..]) {
                                if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                                    *p.lock().unwrap() = name.to_string();
                                }
                            }
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("DELETE /connections") {
                        closes.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        let g_idx = gets.fetch_add(1, Ordering::SeqCst);
                        if fail_get.load(Ordering::SeqCst) && g_idx == 1 {
                            let _ = s
                                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            let cur_p = p.lock().unwrap().clone();
                            let body = format!(
                                r#"{{"proxies":{{"Proxy":{{"name":"Proxy","type":"Selector","now":"{cur_p}","all":["NodeA","NodeB","NodeD"]}}}}}}"#
                            );
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                    } else if first_line.starts_with("GET /providers/proxies") {
                        let body = r#"{"providers":{}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        let mock_bin = dir.join("mock_mihomo.exe");
        std::fs::write(&mock_bin, b"dummy").unwrap();
        engine.mihomo.attach_mock_runtime_for_test(&mock_bin, port, p1).await;
        engine
            .mihomo
            .set_test_custom_binary_path(Some(mock_bin.to_string_lossy().to_string()));
        engine.mihomo.set_skip_binary_validation_for_test(true);
        engine.mihomo.mark_current_profile_applied_for_test();

        // Step 1: Preset A deferred PUT A -> B succeeds, read-back fails -> pending_deferred_post_apply == Some(A).
        let progressed_1 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(!progressed_1);
        assert_eq!(put_calls.load(Ordering::SeqCst), 1);
        assert_eq!(close_calls.load(Ordering::SeqCst), 0);
        assert_eq!(*proxy_now.lock().unwrap(), "NodeB");
        assert!(!engine.mihomo.has_pending_deferred_post_apply(DEFAULT_PRESET_ID));
        assert_eq!(
            engine
                .mihomo
                .pending_deferred_post_apply_for_test()
                .map(|s| (s.preset_id, s.unconfirmed_puts)),
            Some((
                DEFAULT_PRESET_ID,
                HashMap::from([("Proxy".to_string(), "NodeB".to_string())])
            ))
        );

        // Step 2: Switch to Preset B prepares runtime (NodeD), then presets.json save fails and rolls back.
        fail_second_get.store(false, Ordering::SeqCst);
        let p_path = presets_path(&cfg_path);
        std::fs::remove_file(&p_path).unwrap();
        std::fs::create_dir_all(&p_path).unwrap();

        let switch_err = engine
            .switch_preset(preset_b_id)
            .await
            .expect_err("switch_preset must fail when presets.json write fails");
        assert!(!switch_err.to_string().is_empty());
        assert_eq!(*proxy_now.lock().unwrap(), "NodeB");
        assert_eq!(close_calls.load(Ordering::SeqCst), 0);
        assert!(!engine.mihomo.has_pending_deferred_post_apply(DEFAULT_PRESET_ID));
        assert_eq!(
            engine
                .mihomo
                .pending_deferred_post_apply_for_test()
                .map(|s| (s.preset_id, s.unconfirmed_puts)),
            Some((
                DEFAULT_PRESET_ID,
                HashMap::from([("Proxy".to_string(), "NodeB".to_string())])
            )),
            "rollback must preserve Preset A's pending_deferred_post_apply unconfirmed_puts"
        );
        assert!(engine.has_pending_preset_selection_work());

        // Step 3: Restore presets.json and verify Preset A's deferred recovery completes read-back + DELETE /connections.
        std::fs::remove_dir_all(&p_path).unwrap();
        {
            let reg = engine.presets.read().unwrap().clone();
            save_presets_registry(&p_path, &reg).unwrap();
        }
        let puts_before_recovery = put_calls.load(Ordering::SeqCst);
        let progressed_2 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(progressed_2);
        assert_eq!(
            put_calls.load(Ordering::SeqCst),
            puts_before_recovery,
            "Preset A deferred recovery must send 0 extra PUTs"
        );
        assert_eq!(
            close_calls.load(Ordering::SeqCst),
            1,
            "Preset A deferred recovery must execute DELETE /connections once"
        );
        assert!(!engine.mihomo.has_pending_deferred_post_apply(DEFAULT_PRESET_ID));
        assert!(!engine.has_pending_preset_selection_work());

        engine.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reconcile_pending_selections_confirmed_group_close_not_blocked_by_other_group_put_500() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_reconcile_p1_1_multi_group_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n  - name: NodeB\n    type: ss\n    server: 198.51.100.2\n    port: 443\n  - name: NodeC\n    type: ss\n    server: 198.51.100.3\n    port: 443\n  - name: NodeD\n    type: ss\n    server: 198.51.100.4\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - NodeB\n  - name: Media\n    type: select\n    proxies:\n      - NodeC\n      - NodeD\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        {
            let mut reg = engine.presets.write().unwrap();
            let a = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            a.active_profile_id = Some(p1);
            a.group_selections = HashMap::from([
                ("Proxy".to_string(), "NodeB".to_string()),
                ("Media".to_string(), "NodeD".to_string()),
            ]);
            a.group_selections_state = GroupSelectionsState::Snapshot;
            a.pending_unverified_groups = vec!["Proxy".to_string(), "Media".to_string()];
            a.pending_selection_caller_elevated = Some(true);
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }

        let proxy_now = Arc::new(std::sync::Mutex::new("NodeA".to_string()));
        let media_now = Arc::new(std::sync::Mutex::new("NodeC".to_string()));
        let close_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fail_close = Arc::new(AtomicBool::new(true));

        let p_srv = Arc::clone(&proxy_now);
        let m_srv = Arc::clone(&media_now);
        let close_srv = Arc::clone(&close_calls);
        let fail_close_srv = Arc::clone(&fail_close);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let p = Arc::clone(&p_srv);
                let m = Arc::clone(&m_srv);
                let closes = Arc::clone(&close_srv);
                let fail_c = Arc::clone(&fail_close_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /proxies/Media") {
                        let _ = s
                            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("PUT /proxies/Proxy") {
                        if let Some(idx) = req.find("\r\n\r\n") {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&req[idx + 4..]) {
                                if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                                    *p.lock().unwrap() = name.to_string();
                                }
                            }
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("DELETE /connections") {
                        closes.fetch_add(1, Ordering::SeqCst);
                        if fail_c.load(Ordering::SeqCst) {
                            let _ = s
                                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            let _ = s
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    } else if first_line.starts_with("GET /proxies") {
                        let cur_p = p.lock().unwrap().clone();
                        let cur_m = m.lock().unwrap().clone();
                        let body = format!(
                            r#"{{"proxies":{{"Proxy":{{"name":"Proxy","type":"Selector","now":"{cur_p}","all":["NodeA","NodeB"]}},"Media":{{"name":"Media","type":"Selector","now":"{cur_m}","all":["NodeC","NodeD"]}}}}}}"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("GET /providers/proxies") {
                        let body = r#"{"providers":{}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        engine.mihomo.attach_mock_runtime_for_test(&cfg_path, port, p1).await;

        // Round 1: Proxy PUT NodeA -> NodeB succeeds, Media PUT returns 500, DELETE /connections returns 500 (closes == 1).
        let progressed_1 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(!progressed_1, "DELETE /connections 500 must preserve watchdog backoff");
        assert_eq!(close_calls.load(Ordering::SeqCst), 1);
        assert_eq!(*proxy_now.lock().unwrap(), "NodeB");
        assert_eq!(*media_now.lock().unwrap(), "NodeC");
        assert!(engine.mihomo.has_pending_deferred_post_apply(DEFAULT_PRESET_ID));
        assert!(
            engine
                .mihomo
                .pending_deferred_post_apply_for_test()
                .is_some_and(|s| s.needs_close_connections)
        );
        {
            let reg = engine.presets.read().unwrap();
            let a = reg.presets.iter().find(|p| p.id == DEFAULT_PRESET_ID).unwrap();
            assert_eq!(a.pending_unverified_groups, vec!["Media".to_string()]);
        }

        // Round 2: Media PUT still returns 500 while DELETE /connections returns 204 -> must STILL close connections (closes == 2).
        fail_close.store(false, Ordering::SeqCst);
        let progressed_2 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(progressed_2, "Round 2 post-apply close must make progress even while Media PUT returns 500");
        assert_eq!(
            close_calls.load(Ordering::SeqCst),
            2,
            "Round 2 must execute DELETE /connections even when Media PUT returns 500"
        );
        assert!(
            !engine.mihomo.has_pending_deferred_post_apply(DEFAULT_PRESET_ID),
            "Round 2 must clear needs_close_connections"
        );
        assert!(
            engine
                .mihomo
                .pending_deferred_post_apply_for_test()
                .is_none_or(|s| !s.needs_close_connections && !s.needs_policy_alignment)
        );

        // Round 3: Media still 500 -> 0 additional DELETE /connections (closes == 2).
        let progressed_3 = engine.reconcile_pending_preset_selections_inner().await;
        assert!(!progressed_3);
        assert_eq!(
            close_calls.load(Ordering::SeqCst),
            2,
            "Round 3 must perform 0 additional DELETE /connections"
        );

        engine.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reconcile_pending_selections_post_reload_readback_verifies_drift_and_recovers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_reconcile_p1_2_post_reload_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n  - name: NodeB\n    type: ss\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - NodeB\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        {
            let mut reg = engine.presets.write().unwrap();
            let a = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            a.active_profile_id = Some(p1);
            a.group_selections = HashMap::from([("Proxy".to_string(), "NodeB".to_string())]);
            a.group_selections_state = GroupSelectionsState::Snapshot;
            a.pending_unverified_groups = vec!["Proxy".to_string()];
            a.pending_selection_caller_elevated = Some(true);
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }

        let proxy_now = Arc::new(std::sync::Mutex::new("NodeA".to_string()));
        let put_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let close_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reload_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fail_put_after_reload = Arc::new(AtomicBool::new(true));
        let reloaded_once = Arc::new(AtomicBool::new(false));

        let p_srv = Arc::clone(&proxy_now);
        let put_srv = Arc::clone(&put_calls);
        let close_srv = Arc::clone(&close_calls);
        let reload_srv = Arc::clone(&reload_calls);
        let fail_after_srv = Arc::clone(&fail_put_after_reload);
        let rel_flag_srv = Arc::clone(&reloaded_once);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let p = Arc::clone(&p_srv);
                let puts = Arc::clone(&put_srv);
                let closes = Arc::clone(&close_srv);
                let reloads = Arc::clone(&reload_srv);
                let fail_after = Arc::clone(&fail_after_srv);
                let rel_flag = Arc::clone(&rel_flag_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /proxies/") {
                        puts.fetch_add(1, Ordering::SeqCst);
                        if rel_flag.load(Ordering::SeqCst) && fail_after.load(Ordering::SeqCst) {
                            let _ = s
                                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        } else {
                            if let Some(idx) = req.find("\r\n\r\n") {
                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&req[idx + 4..]) {
                                    if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                                        *p.lock().unwrap() = name.to_string();
                                    }
                                }
                            }
                            let _ = s
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    } else if first_line.starts_with("DELETE /connections") {
                        closes.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("PUT /configs") {
                        reloads.fetch_add(1, Ordering::SeqCst);
                        // Simulate Mihomo resetting Proxy back to NodeA during/after reload.
                        *p.lock().unwrap() = "NodeA".to_string();
                        rel_flag.store(true, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        let cur_p = p.lock().unwrap().clone();
                        let body = format!(
                            r#"{{"proxies":{{"Proxy":{{"name":"Proxy","type":"Selector","now":"{cur_p}","all":["NodeA","NodeB"]}}}}}}"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("GET /providers/proxies") {
                        let body = r#"{"providers":{}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        let mock_bin = dir.join("mock_mihomo.exe");
        std::fs::write(&mock_bin, b"dummy").unwrap();
        engine.mihomo.attach_mock_runtime_for_test(&mock_bin, port, p1).await;
        engine
            .mihomo
            .set_test_custom_binary_path(Some(mock_bin.to_string_lossy().to_string()));
        engine.mihomo.set_skip_binary_validation_for_test(true);
        {
            let mut mcfg = engine.mihomo.config();
            mcfg.dns.scope = DnsProxyScope::SystemTransparent;
            engine.mihomo.set_test_config(mcfg);
        }
        engine.mihomo.set_dns_alignment_pending_for_test(true);

        // (a) Retry-failing drift after DNS/strict reload:
        // Restores Proxy -> NodeB, triggers PUT /configs reload (which reverts Proxy -> NodeA),
        // post-reload retry PUT fails 500 -> verify post_apply_failed == true,
        // state.needs_policy_alignment remains true, pending_unverified_groups non-empty,
        // and has_pending_preset_selection_work() == true.
        {
            let life = engine.mihomo.lock_lifecycle().await;
            let mut active_clone = engine
                .presets
                .read()
                .unwrap()
                .presets
                .iter()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap()
                .clone();
            let cfg_snap = engine.state.config.read().unwrap().clone();
            let out = engine
                .mihomo
                .verify_and_apply_pending_selections_locked(
                    &life,
                    &mut active_clone,
                    &cfg_snap.wsl_proxy,
                    cfg_snap.default_proxy_id,
                    &cfg_snap.proxies,
                    cfg_snap.block_ipv6_on_proxy,
                )
                .await
                .unwrap();
            assert!(out.post_apply_failed, "post-reload drift must set post_apply_failed == true");
            assert!(
                out.warnings
                    .iter()
                    .any(|w| w.contains("延迟选点策略重载后回读校验失败")),
                "expected post-reload verification warning, got: {:?}",
                out.warnings
            );
            assert!(
                engine
                    .mihomo
                    .pending_deferred_post_apply_for_test()
                    .is_some_and(|s| s.needs_policy_alignment),
                "state.needs_policy_alignment must remain true when post-reload read-back fails"
            );
            assert_eq!(active_clone.pending_unverified_groups, vec!["Proxy".to_string()]);
            assert_eq!(active_clone.pending_selection_caller_elevated, Some(true));
            let mut reg = engine.presets.write().unwrap();
            let a = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            *a = active_clone;
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        assert!(engine.has_pending_preset_selection_work());
        assert_eq!(reload_calls.load(Ordering::SeqCst), 1);

        // Also test (a2) non-elevated post-reload drift on a post-apply-only retry round:
        // Proxy is not in writable_groups (pending_selection_caller_elevated == None -> false) ->
        // reload reverts Proxy -> NodeA -> post-reload verify must fail without unauthorized PUT!
        {
            *proxy_now.lock().unwrap() = "NodeB".to_string();
            reloaded_once.store(false, Ordering::SeqCst);
            fail_put_after_reload.store(false, Ordering::SeqCst);
            engine.mihomo.clear_last_dns_strategy_for_test();
            engine.mihomo.set_dns_alignment_pending_for_test(true);
            let life = engine.mihomo.lock_lifecycle().await;
            let mut non_elevated_preset = engine
                .presets
                .read()
                .unwrap()
                .presets
                .iter()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap()
                .clone();
            non_elevated_preset.pending_unverified_groups.clear();
            non_elevated_preset.pending_selection_caller_elevated = None;
            let puts_before = put_calls.load(Ordering::SeqCst);
            let cfg_snap = engine.state.config.read().unwrap().clone();
            let out_non_elev = engine
                .mihomo
                .verify_and_apply_pending_selections_locked(
                    &life,
                    &mut non_elevated_preset,
                    &cfg_snap.wsl_proxy,
                    cfg_snap.default_proxy_id,
                    &cfg_snap.proxies,
                    cfg_snap.block_ipv6_on_proxy,
                )
                .await
                .unwrap();
            assert!(out_non_elev.post_apply_failed);
            assert_eq!(
                put_calls.load(Ordering::SeqCst),
                puts_before,
                "non-elevated post-reload drift must NOT send unauthorized PUT"
            );
            assert!(
                engine
                    .mihomo
                    .pending_deferred_post_apply_for_test()
                    .is_some_and(|s| s.needs_policy_alignment)
            );
            assert_eq!(
                non_elevated_preset.pending_unverified_groups,
                vec!["Proxy".to_string()]
            );
            assert_eq!(non_elevated_preset.pending_selection_caller_elevated, Some(false));
        }

        // (b) Elevated recovery where reload reverts Proxy -> NodeA and post-reload retry PUT
        // restores NodeB, confirms NodeB, re-closes connections, and clears all pending flags.
        {
            let mut reg = engine.presets.write().unwrap();
            let a = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            a.pending_unverified_groups = vec!["Proxy".to_string()];
            a.pending_selection_caller_elevated = Some(true);
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }
        *proxy_now.lock().unwrap() = "NodeA".to_string();
        reloaded_once.store(false, Ordering::SeqCst);
        fail_put_after_reload.store(false, Ordering::SeqCst);
        engine.mihomo.clear_last_dns_strategy_for_test();
        engine.mihomo.set_dns_alignment_pending_for_test(true);
        let closes_before_elev = close_calls.load(Ordering::SeqCst);
        let puts_before_elev = put_calls.load(Ordering::SeqCst);

        let progressed = engine.reconcile_pending_preset_selections_inner().await;
        assert!(progressed, "elevated post-reload retry recovery must succeed and return true");
        assert_eq!(*proxy_now.lock().unwrap(), "NodeB");
        assert!(
            put_calls.load(Ordering::SeqCst) >= puts_before_elev + 2,
            "elevated recovery must PUT NodeB before reload and retry PUT NodeB after reload drift"
        );
        assert_eq!(
            close_calls.load(Ordering::SeqCst),
            closes_before_elev + 2,
            "elevated recovery must close connections before reload and re-close after post-reload retry PUT"
        );
        assert!(!engine.mihomo.has_pending_deferred_post_apply(DEFAULT_PRESET_ID));
        assert!(!engine.has_pending_preset_selection_work());

        engine.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reconcile_pending_selections_failed_other_group_put_does_not_trigger_spurious_closes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!(
            "antlane_reconcile_p2_3_no_spurious_close_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n  - name: NodeB\n    type: ss\n    server: 198.51.100.2\n    port: 443\n  - name: NodeC\n    type: ss\n    server: 198.51.100.3\n    port: 443\n  - name: NodeD\n    type: ss\n    server: 198.51.100.4\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - NodeB\n  - name: Media\n    type: select\n    proxies:\n      - NodeC\n      - NodeD\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&dir, p1, "Sub1", yaml);

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        {
            let mut reg = engine.presets.write().unwrap();
            let a = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            a.active_profile_id = Some(p1);
            a.group_selections = HashMap::from([
                ("Proxy".to_string(), "NodeB".to_string()),
                ("Media".to_string(), "NodeD".to_string()),
            ]);
            a.group_selections_state = GroupSelectionsState::Snapshot;
            a.pending_unverified_groups = vec!["Proxy".to_string(), "Media".to_string()];
            a.pending_selection_caller_elevated = Some(true);
            save_presets_registry(&presets_path(&cfg_path), &reg).unwrap();
        }

        // Proxy is already at target NodeB (0 PUTs); Media stays on NodeC while PUT /proxies/Media returns 500.
        let proxy_put_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let media_put_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let close_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let p_put_srv = Arc::clone(&proxy_put_calls);
        let m_put_srv = Arc::clone(&media_put_calls);
        let close_srv = Arc::clone(&close_calls);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let p_puts = Arc::clone(&p_put_srv);
                let m_puts = Arc::clone(&m_put_srv);
                let closes = Arc::clone(&close_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /proxies/Proxy") {
                        p_puts.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("PUT /proxies/Media") {
                        m_puts.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("DELETE /connections") {
                        closes.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        let body = r#"{"proxies":{"Proxy":{"name":"Proxy","type":"Selector","now":"NodeB","all":["NodeA","NodeB"]},"Media":{"name":"Media","type":"Selector","now":"NodeC","all":["NodeC","NodeD"]}}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("GET /providers/proxies") {
                        let body = r#"{"providers":{}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        engine.mihomo.attach_mock_runtime_for_test(&cfg_path, port, p1).await;

        // Make presets.json unwritable/read-only across all 3 rounds.
        let p_path = presets_path(&cfg_path);
        std::fs::remove_file(&p_path).unwrap();
        std::fs::create_dir_all(&p_path).unwrap();

        for round in 1..=3 {
            let progressed = engine.reconcile_pending_preset_selections_inner().await;
            assert!(
                !progressed,
                "Round {round} must return false so watchdog backoff is preserved"
            );
            assert_eq!(
                close_calls.load(Ordering::SeqCst),
                0,
                "Round {round} must perform 0 DELETE /connections when Proxy had 0 PUTs and Media PUT returned 500"
            );
            assert_eq!(
                proxy_put_calls.load(Ordering::SeqCst),
                0,
                "Round {round} must perform 0 PUTs for already-converged Proxy"
            );
            assert_eq!(media_put_calls.load(Ordering::SeqCst), round);
            assert!(!engine.mihomo.has_pending_deferred_post_apply(DEFAULT_PRESET_ID));
        }

        let _ = std::fs::remove_dir_all(&p_path);
        engine.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn startup_policy_initialization_includes_default_app_policy_target_and_allow_quic_after_restart() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-startup-default-policy-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        // 1) Targeted DefaultAppPolicy::Proxy preserves DEFAULT_POLICY_RULE_ID binding across restart.
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine.set_mock_wfp_sync_error_for_test(None);
        engine
            .set_default_app_policy(
                DefaultAppPolicy::Proxy {
                    mihomo_target: Some("US-Node".into()),
                    allow_quic: false,
                },
                None,
                None,
            )
            .await
            .unwrap();
        drop(engine);

        let restarted = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        let bindings = restarted.mihomo.rule_bindings_for_test();
        assert!(
            bindings.iter().any(|b| {
                b.rule_id == antlane_common::DEFAULT_POLICY_RULE_ID && b.target == "US-Node"
            }),
            "restarted engine must initialize DEFAULT_POLICY_RULE_ID binding; got {bindings:?}"
        );
        assert!(!restarted.mihomo.non_ks_allow_quic_auto_for_test());

        // Direct call to the shared startup helper matches the restarted engine state.
        let direct_mgr = MihomoManager::new(&cfg_path, Arc::new(AtomicU32::new(0)));
        let cfg_snapshot = restarted.state.config.read().unwrap().clone();
        initialize_mihomo_startup_policies(&direct_mgr, &cfg_snapshot);
        assert_eq!(direct_mgr.rule_bindings_for_test(), bindings);
        assert_eq!(
            direct_mgr.non_ks_allow_quic_auto_for_test(),
            restarted.mihomo.non_ks_allow_quic_auto_for_test()
        );

        // 2) Auto DefaultAppPolicy::Proxy with allow_quic=true initializes non_ks_allow_quic_auto.
        restarted
            .set_default_app_policy(
                DefaultAppPolicy::Proxy {
                    mihomo_target: None,
                    allow_quic: true,
                },
                None,
                None,
            )
            .await
            .unwrap();
        drop(restarted);

        let restarted_quic = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        assert!(restarted_quic.mihomo.rule_bindings_for_test().is_empty());
        assert!(restarted_quic.mihomo.non_ks_allow_quic_auto_for_test());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sanitized_backup_import_keeps_active_profile_consistent_across_presets_mihomo_status_and_restart() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-sanitized-profile-consistency-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine.set_mock_wfp_sync_error_for_test(None);

        let yaml_a = "proxies:\n  - { name: NodeA, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: a }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [NodeA] }\nrules:\n  - MATCH,Proxy\n";
        let yaml_b = "proxies:\n  - { name: NodeB, type: ss, server: 2.2.2.2, port: 443, cipher: aes-128-gcm, password: b }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [NodeB] }\nrules:\n  - MATCH,Proxy\n";

        let prof_a = engine
            .import_mihomo_local_yaml("Sub-A".into(), yaml_a.into())
            .await
            .unwrap();
        let prof_b = engine
            .import_mihomo_local_yaml("Sub-B".into(), yaml_b.into())
            .await
            .unwrap();

        // Local state currently uses Sub-A on Default preset.
        engine.activate_mihomo_profile(prof_a.id).await.unwrap();
        assert_eq!(engine.list_mihomo_profiles().1, Some(prof_a.id));

        // Build a sanitized v3 backup whose active preset points to Sub-B.
        let mut backup_app = engine.state.config.read().unwrap().clone();
        backup_app.rules.clear();
        let mut backup_mihomo = engine.mihomo.config();
        backup_mihomo.enabled = false;
        backup_mihomo.active_profile_id = Some(prof_b.id);
        backup_mihomo.active_profile_name = Some("Sub-B".into());
        let mut backup_presets = engine.presets.read().unwrap().clone();
        backup_presets.presets[0].active_profile_id = Some(prof_b.id);
        let sanitized_json = crate::backup::build_backup_json_v3(
            &backup_app,
            &backup_mihomo,
            None,
            None,
            Some(&backup_presets),
            None,
            None,
            false,
            None,
        )
        .unwrap();

        engine.import_backup(sanitized_json.clone(), None).await.unwrap();

        assert_eq!(
            engine.list_presets().presets[0].active_profile_id,
            Some(prof_b.id)
        );
        assert_eq!(engine.list_mihomo_profiles().1, Some(prof_b.id));
        assert_eq!(engine.mihomo.config().active_profile_id, Some(prof_b.id));
        let (eff_yaml, has_prof) = engine.mihomo.read_effective_profile_yaml().unwrap();
        assert!(has_prof);
        assert!(eff_yaml.unwrap().contains("NodeB"));
        assert_eq!(
            engine.get_status().await.mihomo.active_profile_id,
            Some(prof_b.id)
        );
        let disk_reg = crate::mihomo_profiles::load_or_migrate_registry(
            &crate::mihomo::mihomo_home_dir(&cfg_path),
            None,
            false,
        )
        .unwrap();
        assert_eq!(disk_reg.active_profile_id, Some(prof_b.id));

        // Simulated restart preserves Sub-B across all views.
        drop(engine);
        let restarted = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        assert_eq!(restarted.list_mihomo_profiles().1, Some(prof_b.id));
        assert_eq!(restarted.mihomo.config().active_profile_id, Some(prof_b.id));
        assert_eq!(
            restarted.list_presets().presets[0].active_profile_id,
            Some(prof_b.id)
        );

        // If post-Mihomo write fails (automation.json readable for pre-import snapshot, but locked against replacement),
        // profiles.json, Mihomo config/runtime, and presets.json must genuinely roll back to Sub-A.
        restarted.activate_mihomo_profile(prof_a.id).await.unwrap();
        assert_eq!(restarted.list_mihomo_profiles().1, Some(prof_a.id));
        let auto_path = automation_config_path(&cfg_path);
        assert!(auto_path.is_file());
        let lock_auto = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&auto_path)
                .unwrap()
        };
        let err = restarted
            .import_backup(sanitized_json, None)
            .await
            .expect_err("import_backup must fail when automation.json cannot be replaced");
        drop(lock_auto);
        assert!(
            err.to_string()
                .contains("写入导入 Wi-Fi 自动化配置 (automation.json) 失败"),
            "import must reach post-Mihomo automation.json write stage to exercise real rollback, got: {err}"
        );
        let disk_reg_after_rb = crate::mihomo_profiles::load_or_migrate_registry(
            &crate::mihomo::mihomo_home_dir(&cfg_path),
            None,
            false,
        )
        .unwrap();
        assert_eq!(disk_reg_after_rb.active_profile_id, Some(prof_a.id));
        assert_eq!(restarted.list_mihomo_profiles().1, Some(prof_a.id));
        assert_eq!(restarted.mihomo.config().active_profile_id, Some(prof_a.id));
        let (eff_yaml_after_rb, has_prof_after_rb) =
            restarted.mihomo.read_effective_profile_yaml().unwrap();
        assert!(has_prof_after_rb);
        let eff_str = eff_yaml_after_rb.unwrap();
        assert!(eff_str.contains("NodeA"), "expected NodeA after rollback, got: {eff_str}");
        assert!(!eff_str.contains("NodeB"));
        let disk_presets_after_rb =
            load_presets_registry(&presets_path(&cfg_path)).unwrap().unwrap();
        assert_eq!(
            disk_presets_after_rb.presets[0].active_profile_id,
            Some(prof_a.id)
        );
        assert_eq!(
            restarted.list_presets().presets[0].active_profile_id,
            Some(prof_a.id)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn backup_import_advances_revision_monotonically_above_local_revision() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-backup-monotonic-rev-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine.set_mock_wfp_sync_error_for_test(None);

        // Export an older backup at low revision (revision = 1).
        let old_backup_json = engine
            .export_backup(false, None, None, true)
            .await
            .unwrap();

        // Advance local preset revision several times.
        for i in 0..4 {
            engine
                .set_default_app_policy(
                    if i % 2 == 0 {
                        DefaultAppPolicy::Block
                    } else {
                        DefaultAppPolicy::Direct
                    },
                    None,
                    None,
                )
                .await
                .unwrap();
        }
        let rev_before_import = engine.list_presets().revision;
        assert!(rev_before_import >= 5);

        engine.import_backup(old_backup_json, None).await.unwrap();
        let rev_after_import = engine.list_presets().revision;
        assert_eq!(rev_after_import, rev_before_import + 1);

        // Stale window still carrying revision=1 or rev_before_import must be rejected.
        let stale_err = engine
            .set_default_app_policy(
                DefaultAppPolicy::Block,
                Some(DEFAULT_PRESET_ID),
                Some(rev_before_import),
            )
            .await
            .expect_err("stale expected_revision after backup import must be rejected");
        assert!(stale_err.to_string().contains("PRESET_CHANGED_CONFLICT"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sanitized_backup_missing_profile_on_inactive_preset_blocks_switch_until_rebound() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-sanitized-missing-ref-block-switch-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine.set_mock_wfp_sync_error_for_test(None);

        let local_yaml = "proxies:\n  - { name: LocalNode, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [LocalNode] }\nrules:\n  - MATCH,Proxy\n";
        let local_prof = engine
            .import_mihomo_local_yaml("LocalSub".into(), local_yaml.into())
            .await
            .unwrap();

        let missing_profile_id = Uuid::new_v4();
        let missing_tpl_id = Uuid::new_v4();
        let work_id = Uuid::new_v4();
        let app_cfg = AppConfig::default();
        let mut mihomo_cfg = MihomoConfig::default();
        mihomo_cfg.enabled = false;
        let presets = PresetRegistry {
            active_preset_id: DEFAULT_PRESET_ID,
            revision: 3,
            presets: vec![
                ConfigPreset {
                    id: DEFAULT_PRESET_ID,
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    rules: Vec::new(),
                    active_profile_id: Some(local_prof.id),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: false,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: 10,
                    updated_at_ms: 10,
                },
                ConfigPreset {
                    id: work_id,
                    name: "Work".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    rules: Vec::new(),
                    active_profile_id: Some(missing_profile_id),
                    active_routing_template_id: Some(missing_tpl_id),
                    mihomo_mode: MihomoMode::Rule,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: false,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: 10,
                    updated_at_ms: 10,
                },
            ],
        };
        let sanitized_json = crate::backup::build_backup_json_v3(
            &app_cfg,
            &mihomo_cfg,
            None,
            None,
            Some(&presets),
            None,
            None,
            false,
            None,
        )
        .unwrap();

        let import_res = engine.import_backup(sanitized_json, None).await.unwrap();
        assert!(import_res
            .warnings
            .iter()
            .any(|w| w.code == "presets_missing_local_profiles"));
        assert!(import_res
            .warnings
            .iter()
            .any(|w| w.code == "presets_missing_local_templates"));

        let snap = engine.list_presets();
        let work_summary = snap.presets.iter().find(|p| p.id == work_id).unwrap();
        assert!(!work_summary.profile_valid);
        assert!(!work_summary.template_valid);
        assert_eq!(work_summary.active_profile_id, Some(missing_profile_id));
        assert_eq!(
            work_summary.active_routing_template_id,
            Some(missing_tpl_id)
        );

        let switch_err = engine
            .switch_preset(work_id)
            .await
            .expect_err("switching to preset with missing profile/template must fail");
        assert!(
            switch_err.to_string().contains(&missing_profile_id.to_string()),
            "unexpected switch error: {switch_err}"
        );

        // Full encrypted backup export must fail BEFORE rebinding instead of producing an un-importable backup.
        let export_err = engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .expect_err("encrypted backup export must fail when an inactive preset retains missing refs");
        assert!(export_err.to_string().contains("Work"), "err={export_err}");

        // Rebind Work preset to the valid local profile & None template -> switching and encrypted export now succeed.
        let saved = engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(work_id),
                    name: "Work".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    active_profile_id: Some(local_prof.id),
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: false,
                },
                None,
                Some(DEFAULT_PRESET_ID),
                Some(snap.revision),
            )
            .await
            .unwrap();
        assert!(saved.preset.profile_valid);
        assert!(saved.preset.template_valid);
        let switched = engine.switch_preset(work_id).await.unwrap();
        assert!(switched.committed);
        assert_eq!(switched.active_preset_id, work_id);

        let encrypted_json = engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .unwrap();
        engine
            .preview_backup(encrypted_json.clone(), Some("BackupPass123!".into()))
            .await
            .unwrap();
        crate::backup::prepare_backup_import(
            &encrypted_json,
            Some("BackupPass123!"),
            19081,
            &[],
            None,
        )
        .unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_preset_active_edit_still_clears_caches_and_syncs_runtime_when_config_projection_fails() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-save-preset-cfg-fail-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine.set_mock_wfp_sync_error_for_test(Some("wfp-sync-invoked".into()));

        // Block config.json writes by replacing it with a directory while presets.json remains writable.
        if cfg_path.exists() {
            std::fs::remove_file(&cfg_path).unwrap();
        }
        std::fs::create_dir_all(&cfg_path).unwrap();

        let snap = engine.list_presets();
        let bypass_key = (
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            50000,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
            443,
        );
        engine
            .state
            .tcp_bypass
            .insert(bypass_key, std::time::Instant::now());

        let res = engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Proxy {
                        mihomo_target: Some("HK-01".into()),
                        allow_quic: false,
                    },
                    active_profile_id: None,
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: false,
                },
                None,
                Some(DEFAULT_PRESET_ID),
                Some(snap.revision),
            )
            .await
            .unwrap();

        assert!(res.persisted);
        let err_msg = res
            .apply_error
            .as_deref()
            .expect("apply_error must report config.json & WFP sync failures");
        assert!(err_msg.contains("config.json"), "err={err_msg}");
        assert!(err_msg.contains("wfp-sync-invoked"), "err={err_msg}");
        assert!(
            engine.state.tcp_bypass.is_empty(),
            "tcp_bypass cache must be cleared even when config.json write fails"
        );
        assert_eq!(
            engine.state.config.read().unwrap().default_app_policy,
            DefaultAppPolicy::Proxy {
                mihomo_target: Some("HK-01".into()),
                allow_quic: false,
            }
        );
        assert!(engine.mihomo.rule_bindings_for_test().iter().any(|b| {
            b.rule_id == antlane_common::DEFAULT_POLICY_RULE_ID && b.target == "HK-01"
        }));

        // Also test transitioning to DefaultAppPolicy::Block with populated tcp_bypass.
        engine
            .state
            .tcp_bypass
            .insert(bypass_key, std::time::Instant::now());
        let res_block = engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(DEFAULT_PRESET_ID),
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Block,
                    active_profile_id: None,
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    allow_standard_user_switch: false,
                },
                None,
                Some(DEFAULT_PRESET_ID),
                Some(res.revision),
            )
            .await
            .unwrap();
        assert!(res_block.persisted);
        assert!(res_block.apply_error.is_some());
        assert!(engine.state.tcp_bypass.is_empty());
        assert_eq!(
            engine.state.config.read().unwrap().default_app_policy,
            DefaultAppPolicy::Block
        );
        assert!(engine.mihomo.rule_bindings_for_test().is_empty());

        let _ = std::fs::remove_dir_all(&cfg_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn export_backup_acquires_rule_mutation_lock_for_consistent_snapshot() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-export-atomic-lock-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine.set_mock_wfp_sync_error_for_test(None);

        let sub_yaml = "proxies:\n  - { name: P1, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [P1] }\nrules:\n  - MATCH,Proxy\n";
        let prof = engine
            .import_mihomo_local_yaml("Sub-1".into(), sub_yaml.into())
            .await
            .unwrap();
        assert_eq!(engine.list_presets().presets[0].active_profile_id, Some(prof.id));

        // Holding rule_mutation_lock blocks export_backup until mutation completes.
        let guard = engine.rule_mutation_lock.lock().await;
        let engine_clone = Arc::clone(&engine);
        let mut export_task = tokio::spawn(async move {
            engine_clone
                .export_backup(true, Some("BackupPass123!".into()), None, true)
                .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(60), &mut export_task)
                .await
                .is_err(),
            "export_backup must wait for rule_mutation_lock before snapshotting"
        );
        drop(guard);

        let backup_json = export_task.await.unwrap().unwrap();
        let prepared =
            crate::backup::prepare_backup_import(&backup_json, Some("BackupPass123!"), 19081, &[], None)
                .unwrap();
        assert_eq!(
            prepared.presets.presets[0].active_profile_id,
            Some(prof.id)
        );
        assert!(prepared
            .profiles
            .unwrap()
            .items
            .iter()
            .any(|p| p.id == prof.id));

        // Concurrent delete_mihomo_profile + export_backup must never yield a torn snapshot.
        let (exp_res, del_res) = tokio::join!(
            engine.export_backup(true, Some("BackupPass123!".into()), None, true),
            engine.delete_mihomo_profile(prof.id)
        );
        del_res.unwrap();
        let concurrent_json = exp_res.unwrap();
        crate::backup::prepare_backup_import(
            &concurrent_json,
            Some("BackupPass123!"),
            19081,
            &[],
            None,
        )
        .expect("concurrent export_backup must always produce self-consistent presets and profiles");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn delete_preset_fails_closed_when_automation_config_is_corrupted_and_allows_when_missing() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-delete-preset-auto-err-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine.set_mock_wfp_sync_error_for_test(None);

        let extra_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "Extra".into(),
                    ..Default::default()
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;

        let auto_path = automation_config_path(&cfg_path);
        std::fs::write(&auto_path, "{corrupted-json").unwrap();

        let err = engine
            .delete_preset(extra_id)
            .await
            .expect_err("delete_preset must fail closed when automation.json cannot be parsed");
        assert!(
            err.to_string().contains("Wi-Fi 自动化配置"),
            "unexpected error: {err}"
        );
        assert!(engine.list_presets().presets.iter().any(|p| p.id == extra_id));

        std::fs::remove_file(&auto_path).unwrap();
        engine.delete_preset(extra_id).await.unwrap();
        assert!(!engine.list_presets().presets.iter().any(|p| p.id == extra_id));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn encrypted_export_fails_closed_when_automation_config_unreadable_or_corrupted_and_succeeds_when_missing() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = std::env::temp_dir().join(format!(
            "antlane-export-auto-fail-closed-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine.set_mock_wfp_sync_error_for_test(None);

        engine
            .save_automation_config(AutomationConfig {
                enabled: true,
                fallback: antlane_common::AutomationFallback::KeepCurrent,
                wifi_rules: vec![antlane_common::WifiAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    ssid: "Corp-5G".into(),
                    target_preset_id: DEFAULT_PRESET_ID,
                }],
            })
            .await
            .unwrap();

        let auto_path = automation_config_path(&cfg_path);

        // 1) Exclusively locked automation.json must abort encrypted export rather than silently dropping rules.
        let exclusive_lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&auto_path)
            .unwrap();
        let lock_err = engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .expect_err("encrypted export must fail when automation.json is unreadable");
        assert!(lock_err.to_string().contains("automation.json"), "err={lock_err}");
        drop(exclusive_lock);

        // 2) Corrupted JSON in automation.json must abort encrypted export.
        std::fs::write(&auto_path, "{corrupted-json").unwrap();
        let parse_err = engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .expect_err("encrypted export must fail when automation.json is corrupted");
        assert!(parse_err.to_string().contains("automation.json"), "err={parse_err}");

        // 3) Missing automation.json (NotFound) succeeds cleanly.
        std::fs::remove_file(&auto_path).unwrap();
        let ok_json = engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .unwrap();
        let prepared = crate::backup::prepare_backup_import(
            &ok_json,
            Some("BackupPass123!"),
            19081,
            &[],
            None,
        )
        .unwrap();
        assert!(!prepared.automation.enabled);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn export_backup_refuses_when_config_error_or_switch_journal_present() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-export-corrupt-preset-guard-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        engine.set_mock_wfp_sync_error_for_test(None);
        engine
            .set_default_app_policy(DefaultAppPolicy::Block, None, None)
            .await
            .unwrap();
        let valid_backup = engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .unwrap();
        drop(engine);

        // Corrupt presets.json -> restart enters fallback state with config_error set.
        std::fs::write(presets_path(&cfg_path), "{corrupted-presets-json").unwrap();
        let corrupt_engine = AntlaneEngine::new_offline_for_test(cfg_path.clone());
        corrupt_engine.set_mock_wfp_sync_error_for_test(None);
        assert!(corrupt_engine.get_status().await.config_error.is_some());
        assert_eq!(
            corrupt_engine.get_status().await.active_default_policy,
            DefaultAppPolicy::Direct
        );

        let encrypted_err = corrupt_engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .expect_err("encrypted export must refuse when config_error is active");
        assert!(
            encrypted_err.to_string().contains("异常")
                || encrypted_err.to_string().contains("回退"),
            "err={encrypted_err}"
        );
        let sanitized_err = corrupt_engine
            .export_backup(false, None, None, true)
            .await
            .expect_err("sanitized export must refuse when config_error is active");
        assert!(
            sanitized_err.to_string().contains("异常")
                || sanitized_err.to_string().contains("回退"),
            "err={sanitized_err}"
        );

        // Importing the previously exported valid backup recovers presets and clears config_error.
        corrupt_engine
            .import_backup(valid_backup, Some("BackupPass123!".into()))
            .await
            .unwrap();
        let recovered_status = corrupt_engine.get_status().await;
        assert!(recovered_status.config_error.is_none());
        assert_eq!(recovered_status.active_default_policy, DefaultAppPolicy::Block);

        // Pending preset switch journal also blocks export until resolved.
        let j_path = pending_preset_switch_journal_path(&cfg_path);
        std::fs::write(&j_path, "{}").unwrap();
        let journal_err = corrupt_engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .expect_err("export must refuse while pending_preset_switch.journal.json exists");
        assert!(
            journal_err.to_string().contains("恢复日志"),
            "err={journal_err}"
        );
        std::fs::remove_file(&j_path).unwrap();
        corrupt_engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn import_backup_schedules_selector_restore_and_persists_across_restart() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let src_dir = std::env::temp_dir().join(format!(
            "antlane-import-selector-src-{}",
            Uuid::new_v4()
        ));
        let dst_dir = std::env::temp_dir().join(format!(
            "antlane-import-selector-dst-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();

        let p1 = Uuid::new_v4();
        let yaml = "proxies:\n  - name: NodeA\n    type: ss\n    server: 198.51.100.1\n    port: 443\n  - name: NodeB\n    type: ss\n    server: 198.51.100.2\n    port: 443\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - NodeA\n      - NodeB\nrules:\n  - MATCH,Proxy\n";
        write_test_profile(&src_dir, p1, "SubSelector", yaml);

        let src_cfg_path = src_dir.join("config.json");
        let src_engine = AntlaneEngine::new_offline_for_test(src_cfg_path.clone());
        src_engine.set_mock_wfp_sync_error_for_test(None);
        {
            let mut reg = src_engine.presets.write().unwrap();
            let active = reg
                .presets
                .iter_mut()
                .find(|p| p.id == DEFAULT_PRESET_ID)
                .unwrap();
            active.active_profile_id = Some(p1);
            active.group_selections = HashMap::from([("Proxy".to_string(), "NodeB".to_string())]);
            active.group_selections_state = GroupSelectionsState::Snapshot;
            save_presets_registry(&presets_path(&src_cfg_path), &reg).unwrap();
        }
        let backup_json = src_engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .unwrap();
        drop(src_engine);

        let dst_cfg_path = dst_dir.join("config.json");
        let dst_engine = AntlaneEngine::new_offline_for_test(dst_cfg_path.clone());
        dst_engine.set_mock_wfp_sync_error_for_test(None);
        dst_engine
            .import_backup(backup_json, Some("BackupPass123!".into()))
            .await
            .unwrap();

        // When Mihomo is stopped during import, full selector restore work remains pending cleanly.
        assert!(
            dst_engine.has_pending_preset_selection_work(),
            "import_backup must schedule pending selector restore on active preset"
        );
        {
            let reg = dst_engine.presets.read().unwrap();
            let active = reg
                .presets
                .iter()
                .find(|p| p.id == reg.active_preset_id)
                .unwrap();
            assert_eq!(
                active.pending_unverified_groups,
                vec![crate::presets::PENDING_FULL_SELECTOR_RESTORE_MARKER.to_string()]
            );
            assert_eq!(active.pending_selection_caller_elevated, Some(true));
        }
        drop(dst_engine);

        // Pending restore work must survive engine restart before Mihomo runtime is attached.
        let restarted = AntlaneEngine::new_offline_for_test(dst_cfg_path.clone());
        restarted.set_mock_wfp_sync_error_for_test(None);
        assert!(
            restarted.has_pending_preset_selection_work(),
            "pending selector restore must persist across restart"
        );

        let proxy_now = Arc::new(std::sync::Mutex::new("NodeA".to_string()));
        let srv_now = Arc::clone(&proxy_now);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let now = Arc::clone(&srv_now);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("PUT /proxies/") {
                        if let Some(idx) = req.find("\r\n\r\n") {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&req[idx + 4..]) {
                                if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                                    *now.lock().unwrap() = name.to_string();
                                }
                            }
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.starts_with("PUT /configs") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                            .await;
                    } else if first_line.starts_with("GET /proxies") {
                        let cur = now.lock().unwrap().clone();
                        let body = format!(
                            r#"{{"proxies":{{"Proxy":{{"name":"Proxy","type":"Selector","now":"{cur}","all":["NodeA","NodeB"]}}}}}}"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        let imported_pid = {
            let reg = restarted.presets.read().unwrap();
            reg.presets
                .iter()
                .find(|p| p.id == reg.active_preset_id)
                .unwrap()
                .active_profile_id
                .unwrap()
        };
        restarted
            .mihomo
            .attach_mock_runtime_for_test(&dst_cfg_path, port, imported_pid)
            .await;
        restarted.reconcile_pending_preset_selections_if_needed().await;

        assert_eq!(*proxy_now.lock().unwrap(), "NodeB");
        assert!(!restarted.has_pending_preset_selection_work());

        restarted.mihomo.detach_mock_runtime_for_test().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);
    }

    #[tokio::test]
    async fn get_minimal_status_projects_consistent_mode_under_concurrent_preset_switches() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-minimal-status-mode-sync-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(dir.join("config.json")));
        engine.set_mock_wfp_sync_error_for_test(None);

        let direct_b = engine
            .save_preset(
                ConfigPresetInput {
                    name: "DirectB".into(),
                    mihomo_mode: MihomoMode::Direct,
                    ..Default::default()
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id;

        let done = Arc::new(AtomicBool::new(false));
        let done_poller = Arc::clone(&done);
        let engine_poller = Arc::clone(&engine);
        let poller = tokio::spawn(async move {
            let mut observed = 0usize;
            while !done_poller.load(Ordering::Relaxed) || observed < 20 {
                let minimal = engine_poller.get_minimal_status().await;
                if minimal.active_preset_id == direct_b {
                    assert_eq!(minimal.mihomo_mode, MihomoMode::Direct);
                } else {
                    assert_eq!(minimal.active_preset_id, DEFAULT_PRESET_ID);
                    assert_eq!(minimal.mihomo_mode, MihomoMode::Rule);
                }
                observed += 1;
                tokio::task::yield_now().await;
            }
            observed
        });

        for i in 0..12 {
            let target = if i % 2 == 0 {
                direct_b
            } else {
                DEFAULT_PRESET_ID
            };
            assert!(engine.switch_preset(target).await.unwrap().committed);
            tokio::task::yield_now().await;
        }
        done.store(true, Ordering::Relaxed);
        let count = poller.await.unwrap();
        assert!(count >= 20);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
