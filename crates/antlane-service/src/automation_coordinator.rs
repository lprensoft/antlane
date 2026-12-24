use antlane_common::{
    AutomationConfig, AutomationStatusSnapshot, LanGuardConfig, LanGuardMode, LanGuardReason,
    NetworkCategoryProbeState, NetworkContextSnapshot, WlanProbeState, DEFAULT_PRESET_ID,
};
use antlane_core::automation::{
    evaluate_lan_guard, normalize_and_validate_automation_config, AutomationDecision,
    AutomationStateMachine, LanGuardDecision,
};
use antlane_core::network_watcher::probe_network_context;
use antlane_core::AntlaneEngine;
use anyhow::Result;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tracing::{info, warn};
use uuid::Uuid;

pub type NetworkProbeFn = Arc<dyn Fn() -> NetworkContextSnapshot + Send + Sync>;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

struct CoordinatorState {
    config: AutomationConfig,
    config_load_error: Option<String>,
    sm: AutomationStateMachine,
    last_probe: Option<NetworkContextSnapshot>,
    last_probe_seq: u64,
    min_probe_seq: u64,
    last_config_write_seq: u64,
}

/// Coordinates the service-side `AutomationStateMachine`, live network context probing,
/// LAN Guard enforcement, and `AntlaneEngine` preset switching.
pub struct AutomationCoordinator {
    engine: Arc<AntlaneEngine>,
    probe_fn: NetworkProbeFn,
    next_event_seq: AtomicU64,
    state: Mutex<CoordinatorState>,
    #[cfg(test)]
    next_lan_guard_apply_error: Mutex<Option<String>>,
}

impl AutomationCoordinator {
    pub fn new(engine: Arc<AntlaneEngine>) -> Self {
        Self::new_with_probe(engine, Arc::new(probe_network_context))
    }

    pub fn new_with_probe(engine: Arc<AntlaneEngine>, probe_fn: NetworkProbeFn) -> Self {
        let (config, config_load_error) = match engine.load_automation_config() {
            Ok(mut cfg) => {
                let _ = cfg.migrate_legacy_wifi_rules();
                (cfg, None)
            }
            Err(err) => {
                let msg = format!("读取自动化配置失败，已启用安全保护（LAN 防护已收紧）：{err}");
                warn!("{}", msg);
                (
                    AutomationConfig {
                        enabled: false,
                        lan_guard: LanGuardConfig {
                            enabled: true,
                            mode: LanGuardMode::PublicNetworkOnly,
                        },
                        ..Default::default()
                    },
                    Some(msg),
                )
            }
        };
        let mut sm = AutomationStateMachine::new();
        if config.lan_guard.enabled || config_load_error.is_some() {
            let (active, reason, apply_error) = engine.get_lan_guard_runtime_state();
            if active || apply_error.is_some() {
                sm.apply_lan_guard_runtime_state(&config, active, reason, apply_error);
            } else {
                sm.apply_lan_guard_runtime_state(
                    &config,
                    true,
                    Some(LanGuardReason::Initializing),
                    None,
                );
            }
        }
        sm.set_config_load_error(config_load_error.clone());
        engine.update_automation_runtime_summary(sm.runtime_summary(&config));
        Self {
            engine,
            probe_fn,
            next_event_seq: AtomicU64::new(0),
            state: Mutex::new(CoordinatorState {
                config,
                config_load_error,
                sm,
                last_probe: None,
                last_probe_seq: 0,
                min_probe_seq: 0,
                last_config_write_seq: 0,
            }),
            #[cfg(test)]
            next_lan_guard_apply_error: Mutex::new(None),
        }
    }

    fn next_seq(&self) -> u64 {
        self.next_event_seq.fetch_add(1, Ordering::SeqCst) + 1
    }

    async fn probe_now_sequenced(&self) -> (u64, NetworkContextSnapshot) {
        let seq = self.next_seq();
        let snapshot = self.probe_now().await;
        (seq, snapshot)
    }

    async fn probe_now(&self) -> NetworkContextSnapshot {
        let probe_fn = Arc::clone(&self.probe_fn);
        tokio::task::spawn_blocking(move || probe_fn())
            .await
            .unwrap_or_else(|e| NetworkContextSnapshot {
                wlan_supported: true,
                wlan_state: WlanProbeState::Unavailable {
                    reason: format!("network_probe_join_error: {e}"),
                },
                gateways_v4: Vec::new(),
                gateways_error: Some(format!("network_probe_join_error: {e}")),
                adapters: Vec::new(),
                adapters_error: Some(format!("network_probe_join_error: {e}")),
                category_state: NetworkCategoryProbeState::Unavailable {
                    reason: format!("network_probe_join_error: {e}"),
                },
            })
    }

    async fn apply_lan_guard_decision(
        &self,
        state: &mut CoordinatorState,
        lan_decision: &LanGuardDecision,
    ) {
        #[cfg(test)]
        let injected_err = self.next_lan_guard_apply_error.lock().await.take();
        #[cfg(not(test))]
        let injected_err: Option<String> = None;

        let apply_res = if let Some(err) = injected_err {
            Err(anyhow::anyhow!(err))
        } else {
            self.engine
                .set_lan_inbound_suppressed(lan_decision.suppressed, lan_decision.reason)
                .await
        };
        let (active, reason, engine_apply_error) = self.engine.get_lan_guard_runtime_state();
        let err_msg = match (apply_res, engine_apply_error) {
            (Err(e), Some(engine_err)) => {
                warn!(
                    "LAN Guard apply failed (suppressed={}, reason={:?}): {}",
                    lan_decision.suppressed, lan_decision.reason, e
                );
                Some(engine_err)
            }
            (Err(e), None) => {
                warn!(
                    "LAN Guard apply failed (suppressed={}, reason={:?}): {}",
                    lan_decision.suppressed, lan_decision.reason, e
                );
                Some(e.to_string())
            }
            (Ok(()), Some(engine_err)) => Some(engine_err),
            (Ok(()), None) => None,
        };
        state.sm.set_config_load_error(state.config_load_error.clone());
        state.sm.apply_lan_guard_runtime_state(
            &state.config,
            active,
            reason,
            err_msg,
        );
    }

    async fn apply_lan_guard(
        &self,
        state: &mut CoordinatorState,
        snapshot: &NetworkContextSnapshot,
    ) {
        let lan_decision = if state.config_load_error.is_some() {
            LanGuardDecision {
                suppressed: true,
                reason: Some(LanGuardReason::CategoryUnavailable),
            }
        } else {
            evaluate_lan_guard(&state.config, snapshot)
        };
        self.apply_lan_guard_decision(state, &lan_decision).await;
    }

    async fn apply_decision(
        &self,
        state: &mut CoordinatorState,
        decision: &AutomationDecision,
        expected_revision: Option<u64>,
    ) {
        match decision {
            AutomationDecision::Noop => {}
            AutomationDecision::SwitchPreset {
                preset_id,
                matched_rule_id,
            } => match self
                .engine
                .switch_preset_from_automation_expected(*preset_id, expected_revision)
                .await
            {
                Ok(res) => {
                    for w in &res.warnings {
                        warn!("Automation preset switch warning: {}", w);
                    }
                    state
                        .sm
                        .record_switch_success(decision, &state.config, now_unix_ms());
                    if let Some(err) = res.apply_error {
                        warn!(
                            "Automation preset switch ({}) committed with apply error: {}",
                            preset_id, err
                        );
                        state.sm.record_switch_failure(decision, err);
                    } else if res.committed {
                        info!(
                            "Automation switched active preset to {} (rule={:?})",
                            preset_id, matched_rule_id
                        );
                    }
                }
                Err(e) => {
                    warn!("Automation preset switch to {} failed: {}", preset_id, e);
                    state.sm.record_switch_failure(decision, e.to_string());
                }
            },
            AutomationDecision::FallbackToDefault { preset_id } => {
                match self
                    .engine
                    .switch_preset_from_automation_expected(*preset_id, expected_revision)
                    .await
                {
                    Ok(res) => {
                        for w in &res.warnings {
                            warn!("Automation fallback switch warning: {}", w);
                        }
                        state
                            .sm
                            .record_switch_success(decision, &state.config, now_unix_ms());
                        if let Some(err) = res.apply_error {
                            warn!(
                                "Automation fallback switch ({}) committed with apply error: {}",
                                preset_id, err
                            );
                            state.sm.record_switch_failure(decision, err);
                        } else if res.committed {
                            info!("Automation fell back to Default preset ({})", preset_id);
                        }
                    }
                    Err(e) => {
                        warn!(
                            "Automation fallback switch to Default ({}) failed: {}",
                            preset_id, e
                        );
                        state.sm.record_switch_failure(decision, e.to_string());
                    }
                }
            }
            AutomationDecision::RestorePreviousPreset { preset_id } => {
                let exists = self
                    .engine
                    .list_presets()
                    .presets
                    .iter()
                    .any(|p| p.id == *preset_id);
                let (target_preset_id, effective_decision) = if exists {
                    (*preset_id, decision.clone())
                } else {
                    warn!(
                        "Automation restore target preset {} no longer exists; falling back to Default ({})",
                        preset_id, DEFAULT_PRESET_ID
                    );
                    (
                        DEFAULT_PRESET_ID,
                        AutomationDecision::FallbackToDefault {
                            preset_id: DEFAULT_PRESET_ID,
                        },
                    )
                };
                match self
                    .engine
                    .switch_preset_from_automation_expected(target_preset_id, expected_revision)
                    .await
                {
                    Ok(res) => {
                        for w in &res.warnings {
                            warn!("Automation restore switch warning: {}", w);
                        }
                        state.sm.record_switch_success(
                            &effective_decision,
                            &state.config,
                            now_unix_ms(),
                        );
                        if let Some(err) = res.apply_error {
                            warn!(
                                "Automation restore switch ({}) committed with apply error: {}",
                                target_preset_id, err
                            );
                            state.sm.record_switch_failure(&effective_decision, err);
                        } else if res.committed {
                            if exists {
                                info!(
                                    "Automation restored previous preset ({})",
                                    target_preset_id
                                );
                            } else {
                                info!(
                                    "Automation fell back to Default preset ({}) after previous preset {} was removed",
                                    target_preset_id, preset_id
                                );
                            }
                        }
                    }
                    Err(e) => {
                        warn!(
                            "Automation restore switch to {} failed: {}",
                            target_preset_id, e
                        );
                        state
                            .sm
                            .record_switch_failure(&effective_decision, e.to_string());
                    }
                }
            }
        }
    }

    fn sync_summary(&self, state: &CoordinatorState) {
        self.engine
            .update_automation_runtime_summary(state.sm.runtime_summary(&state.config));
    }

    /// Probes the current network context and runs edge-triggered automation & LAN Guard evaluation.
    /// Used after startup recovery completes, after system power resume, and after each debounced
    /// network change notification batch.
    pub async fn evaluate_current_network(&self) -> AutomationStatusSnapshot {
        let (probe_seq, snapshot) = self.probe_now_sequenced().await;
        let mut state = self.state.lock().await;
        if probe_seq < state.min_probe_seq {
            return state.sm.status_snapshot(&state.config);
        }
        let network_changed = state.last_probe.as_ref() != Some(&snapshot);
        state.min_probe_seq = probe_seq;
        state.last_probe_seq = probe_seq;
        state.last_probe = Some(snapshot.clone());
        let preset_snap = self.engine.list_presets();
        let decision = {
            let s = &mut *state;
            s.sm.evaluate_context(&s.config, preset_snap.active_preset_id, &snapshot)
        };
        self.apply_lan_guard(&mut state, &snapshot).await;
        self.apply_decision(&mut state, &decision, Some(preset_snap.revision))
            .await;
        self.sync_summary(&state);
        if network_changed {
            self.engine.notify_exit_guard_recheck();
        }
        state.sm.status_snapshot(&state.config)
    }

    /// Immediately probes the current network context and forces re-evaluation of both rules
    /// (preserving manual override) and LAN Guard.
    pub async fn refresh_network_status(&self) -> AutomationStatusSnapshot {
        let (probe_seq, snapshot) = self.probe_now_sequenced().await;
        let mut state = self.state.lock().await;
        if probe_seq < state.min_probe_seq {
            return state.sm.status_snapshot(&state.config);
        }
        state.min_probe_seq = probe_seq;
        state.last_probe_seq = probe_seq;
        state.last_probe = Some(snapshot.clone());
        let preset_snap = self.engine.list_presets();
        let decision = {
            let s = &mut *state;
            s.sm.refresh_evaluate_context(
                &s.config,
                preset_snap.active_preset_id,
                &snapshot,
            )
        };
        self.apply_lan_guard(&mut state, &snapshot).await;
        self.apply_decision(&mut state, &decision, Some(preset_snap.revision))
            .await;
        self.sync_summary(&state);
        state.sm.status_snapshot(&state.config)
    }

    /// Persists updated automation configuration, rejects stale saves superseded by newer
    /// config writes, backup imports, or emergency unlocks, and re-evaluates immediately.
    pub async fn save_config(&self, config: AutomationConfig) -> Result<AutomationStatusSnapshot> {
        let normalized = normalize_and_validate_automation_config(config)?;
        let write_seq = self.next_seq();
        let mut state = self.state.lock().await;
        if write_seq < state.last_config_write_seq {
            anyhow::bail!("自动化配置已被更新的操作覆盖，请刷新后重试");
        }
        let saved = self.engine.save_automation_config(normalized).await?;
        state.last_config_write_seq = write_seq;
        state.config_load_error = None;
        let old_config = std::mem::replace(&mut state.config, saved);
        let (probe_seq, snapshot) = self.probe_now_sequenced().await;
        state.min_probe_seq = state.min_probe_seq.max(probe_seq);
        state.last_probe_seq = probe_seq;
        state.last_probe = Some(snapshot.clone());
        let preset_snap = self.engine.list_presets();
        let decision = {
            let s = &mut *state;
            s.sm.on_config_updated_with_context(
                &old_config,
                &s.config,
                preset_snap.active_preset_id,
                &snapshot,
            )
        };
        self.apply_lan_guard(&mut state, &snapshot).await;
        self.apply_decision(&mut state, &decision, Some(preset_snap.revision))
            .await;
        self.sync_summary(&state);
        Ok(state.sm.status_snapshot(&state.config))
    }

    pub async fn get_status(&self) -> AutomationStatusSnapshot {
        let state = self.state.lock().await;
        state.sm.status_snapshot(&state.config)
    }

    /// Executes a manual IPC preset switch serialized under the coordinator lock so concurrent
    /// automation evaluations cannot interleave and overwrite the user's manual selection.
    pub async fn manual_switch_preset_for_caller(
        &self,
        preset_id: Uuid,
        caller_elevated: bool,
    ) -> anyhow::Result<antlane_common::PresetSwitchResult> {
        let mut state = self.state.lock().await;
        let result = self
            .engine
            .switch_preset_for_caller(preset_id, caller_elevated, None)
            .await?;
        if result.committed {
            let (probe_seq, snapshot) = self.probe_now_sequenced().await;
            state.min_probe_seq = state.min_probe_seq.max(probe_seq);
            state.last_probe_seq = state.last_probe_seq.max(probe_seq);
            state.last_probe = Some(snapshot.clone());
            let s = &mut *state;
            s.sm.notify_manual_preset_switch_with_config_and_context(
                &s.config,
                result.active_preset_id,
                &snapshot,
            );
            self.apply_lan_guard(&mut state, &snapshot).await;
            self.sync_summary(&state);
        }
        Ok(result)
    }

    /// Serializes backup import with automation evaluation and state reset so in-flight
    /// automation decisions from the old config cannot race and overwrite restored presets.
    pub async fn import_backup(
        &self,
        json_content: String,
        passphrase: Option<String>,
    ) -> Result<antlane_common::BackupImportResult> {
        let mut state = self.state.lock().await;
        let (result, committed_automation) = self
            .engine
            .import_backup_with_automation(json_content, passphrase)
            .await?;
        self.sync_after_backup_import_locked(&mut state, Some(committed_automation))
            .await;
        Ok(result)
    }

    /// Serializes emergency unlock with automation state synchronization.
    /// Disables `automation.enabled` while keeping `lan_guard.enabled` intact and
    /// immediately re-evaluates LAN Guard state.
    pub async fn emergency_unlock(&self) -> Result<()> {
        let mut state = self.state.lock().await;
        let unlock_res = self.engine.emergency_unlock().await;
        self.sync_after_emergency_unlock_locked(&mut state).await;
        unlock_res
    }

    async fn sync_after_emergency_unlock_locked(&self, state: &mut CoordinatorState) {
        let (probe_seq, snapshot) = self.probe_now_sequenced().await;
        let finish_seq = self.next_seq();
        state.min_probe_seq = state.min_probe_seq.max(probe_seq);
        state.last_config_write_seq = state.last_config_write_seq.max(finish_seq);
        state.last_probe_seq = probe_seq;
        match self.engine.load_automation_config() {
            Ok(mut cfg) => {
                let _ = cfg.migrate_legacy_wifi_rules();
                state.config = cfg;
                state.config_load_error = None;
            }
            Err(err) => {
                let msg = format!("紧急解锁后读取自动化配置失败，已启用安全保护（LAN 防护已收紧）：{err}");
                warn!("{}", msg);
                // Preserve existing lan_guard mode while forcing enabled=true and fail-closed.
                state.config.enabled = false;
                state.config.lan_guard.enabled = true;
                state.config_load_error = Some(msg);
            }
        }
        state.last_probe = Some(snapshot.clone());
        let preset_snap = self.engine.list_presets();
        let _ = state.sm.evaluate_context(
            &state.config,
            preset_snap.active_preset_id,
            &snapshot,
        );
        self.apply_lan_guard(state, &snapshot).await;
        self.sync_summary(state);
    }

    async fn sync_after_backup_import_locked(
        &self,
        state: &mut CoordinatorState,
        committed_config: Option<AutomationConfig>,
    ) {
        let (probe_seq, snapshot) = self.probe_now_sequenced().await;
        let finish_seq = self.next_seq();
        // Fence config writes through finish_seq while fencing network probes only up to probe_seq
        // so newer network events completed while the recovery probe was in flight are preserved.
        state.min_probe_seq = state.min_probe_seq.max(probe_seq);
        state.last_config_write_seq = state.last_config_write_seq.max(finish_seq);
        // Always reset the state machine so pre-backup match history, manual overrides,
        // pre-automation preset tracking, and deferred config re-evals cannot leak.
        state.sm = AutomationStateMachine::new();
        state.last_probe = Some(snapshot.clone());
        state.last_probe_seq = probe_seq;

        let next_cfg = match committed_config {
            Some(cfg) => Ok(cfg),
            None => self.engine.load_automation_config(),
        };
        match next_cfg {
            Ok(mut cfg) => {
                let _ = cfg.migrate_legacy_wifi_rules();
                state.config = cfg;
                state.config_load_error = None;
                let preset_snap = self.engine.list_presets();
                let decision = state.sm.evaluate_context(
                    &state.config,
                    preset_snap.active_preset_id,
                    &snapshot,
                );
                self.apply_lan_guard(state, &snapshot).await;
                self.apply_decision(state, &decision, Some(preset_snap.revision))
                    .await;
                self.sync_summary(state);
            }
            Err(err) => {
                let msg = format!("备份恢复后读取自动化配置失败，已启用安全保护（LAN 防护已收紧）：{err}");
                warn!("{}", msg);
                state.config_load_error = Some(msg);
                state.config = AutomationConfig {
                    enabled: false,
                    lan_guard: LanGuardConfig {
                        enabled: true,
                        mode: LanGuardMode::PublicNetworkOnly,
                    },
                    ..Default::default()
                };
                let preset_snap = self.engine.list_presets();
                let _ = state.sm.evaluate_context(
                    &state.config,
                    preset_snap.active_preset_id,
                    &snapshot,
                );
                self.apply_lan_guard(state, &snapshot).await;
                self.sync_summary(state);
            }
        }
    }

    /// Synchronizes coordinator state after a backup import replaced `automation.json`.
    #[cfg(test)]
    pub async fn sync_after_backup_import(&self) {
        let mut state = self.state.lock().await;
        self.sync_after_backup_import_locked(&mut state, None).await;
    }

    #[cfg(test)]
    pub async fn is_manual_override_active(&self) -> bool {
        self.state.lock().await.sm.is_manual_override_active()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antlane_common::{
        ActiveNetworkAdapter, AdapterMatchMode, AutomationFallback, ConfigPresetInput,
        ConnectedNetworkProfile, DefaultAppPolicy, NetworkAutomationRule, NetworkProfileCategory,
        NetworkTriggerCondition, DEFAULT_PRESET_ID,
    };

    fn ctx_disconnected() -> NetworkContextSnapshot {
        NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Disconnected,
            gateways_v4: Vec::new(),
            gateways_error: None,
            adapters: Vec::new(),
            adapters_error: None,
            category_state: NetworkCategoryProbeState::NoConnectedNetwork,
        }
    }

    fn ctx_wifi(ssids: &[&str]) -> NetworkContextSnapshot {
        NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Connected {
                ssids: ssids.iter().map(|s| (*s).to_string()).collect(),
            },
            gateways_v4: Vec::new(),
            gateways_error: None,
            adapters: Vec::new(),
            adapters_error: None,
            category_state: NetworkCategoryProbeState::NoConnectedNetwork,
        }
    }

    fn ctx_with_category(category: NetworkProfileCategory) -> NetworkContextSnapshot {
        NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Disconnected,
            gateways_v4: vec!["192.168.1.1".into()],
            gateways_error: None,
            adapters: vec![ActiveNetworkAdapter {
                friendly_name: "Ethernet".into(),
                description: "Intel Ethernet".into(),
                if_type: 6,
                is_vpn_like: false,
                ipv4_cidrs: vec!["192.168.1.10/24".into()],
                ipv6_cidrs: Vec::new(),
                dns_suffix: Some("home.local".into()),
            }],
            adapters_error: None,
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![category],
                profiles: vec![ConnectedNetworkProfile {
                    name: "Net".into(),
                    category,
                }],
            },
        }
    }

    fn wifi_rule(ssid: &str, target_preset_id: Uuid) -> NetworkAutomationRule {
        NetworkAutomationRule {
            id: Uuid::new_v4(),
            enabled: true,
            name: None,
            condition: NetworkTriggerCondition::WifiSsid {
                ssid: ssid.into(),
            },
            target_preset_id,
            trusted_for_lan: false,
        }
    }

    async fn create_preset(engine: &AntlaneEngine, name: &str) -> Uuid {
        engine
            .save_preset(
                ConfigPresetInput {
                    name: name.into(),
                    ..Default::default()
                },
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .preset
            .id
    }

    #[tokio::test]
    async fn coordinator_records_switch_failure_without_infinite_retry_until_refresh_or_edge() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-fail-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(dir.join("config.json"));
        engine.set_mock_wfp_sync_error_for_test(None);

        let target_id = create_preset(&engine, "BrokenLater").await;
        engine
            .import_mihomo_local_yaml(
                "temp-sub".into(),
                "proxies:\n  - name: N1\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: pass\n".into(),
            )
            .await
            .unwrap();
        let prof_id = engine.list_mihomo_profiles().0[0].id;
        engine
            .save_preset(
                ConfigPresetInput {
                    id: Some(target_id),
                    name: "BrokenLater".into(),
                    active_profile_id: Some(prof_id),
                    ..Default::default()
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();

        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(|| ctx_wifi(&["Corp-5G"])),
        );

        let rule_id = Uuid::new_v4();
        let rule = NetworkAutomationRule {
            id: rule_id,
            enabled: true,
            name: None,
            condition: NetworkTriggerCondition::WifiSsid {
                ssid: "Corp-5G".into(),
            },
            target_preset_id: target_id,
            trusted_for_lan: false,
        };
        coord
            .save_config(AutomationConfig {
                enabled: false,
                fallback: AutomationFallback::KeepCurrent,
                rules: vec![rule.clone()],
                ..Default::default()
            })
            .await
            .unwrap();

        // Corrupt/remove the profile YAML so switching to target_id fails in switch_preset_from_automation.
        let home_dir = antlane_core::mihomo::mihomo_home_dir(&dir.join("config.json"));
        let yaml_path = antlane_core::mihomo_profiles::profile_file_path(&home_dir, prof_id);
        std::fs::remove_file(&yaml_path).unwrap();

        let snap1 = coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                rules: vec![rule],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(snap1.runtime.last_error.is_some());
        assert_eq!(engine.get_status().await.active_preset_id, DEFAULT_PRESET_ID);
        assert!(engine.get_automation_runtime_summary().last_error.is_some());

        // Restore the YAML file, then verify evaluate_current_network does NOT retry in a loop on same SSID.
        std::fs::write(
            &yaml_path,
            "proxies:\n  - name: N1\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: pass\n",
        )
        .unwrap();
        let snap2 = coord.evaluate_current_network().await;
        assert!(snap2.runtime.last_error.is_some());
        assert_eq!(engine.get_status().await.active_preset_id, DEFAULT_PRESET_ID);

        // Explicit RefreshWifiStatus retries and succeeds cleanly.
        let snap3 = coord.refresh_network_status().await;
        assert_eq!(snap3.runtime.last_error, None);
        assert_eq!(snap3.runtime.last_switched_preset_id, Some(target_id));
        assert_eq!(engine.get_status().await.active_preset_id, target_id);
        assert_eq!(engine.get_automation_runtime_summary().last_error, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn concurrent_manual_switch_and_automation_refresh_preserve_manual_preset() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-manual-race-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(dir.join("config.json")));
        engine.set_mock_wfp_sync_error_for_test(None);

        let preset_b = create_preset(&engine, "PresetB").await;
        let preset_c = create_preset(&engine, "PresetC").await;

        let use_office = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let use_office_probe = Arc::clone(&use_office);
        let coord = Arc::new(AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(move || {
                if use_office_probe.load(std::sync::atomic::Ordering::SeqCst) {
                    ctx_wifi(&["Office-5G"])
                } else {
                    ctx_disconnected()
                }
            }),
        ));
        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                rules: vec![wifi_rule("Office-5G", preset_b)],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(engine.get_status().await.active_preset_id, preset_b);

        for _ in 0..5 {
            use_office.store(false, std::sync::atomic::Ordering::SeqCst);
            let _ = coord.evaluate_current_network().await;
            use_office.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = coord.evaluate_current_network().await;
            assert_eq!(engine.get_status().await.active_preset_id, preset_b);
            assert!(!coord.state.lock().await.sm.is_manual_override_active());

            let (manual_res, _refresh_res) = tokio::join!(
                coord.manual_switch_preset_for_caller(preset_c, true),
                coord.refresh_network_status()
            );
            assert!(manual_res.unwrap().committed);
            assert_eq!(engine.get_status().await.active_preset_id, preset_c);
            assert!(coord.state.lock().await.sm.is_manual_override_active());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sync_after_backup_import_resets_stale_automation_match_history() {
        let src_dir = std::env::temp_dir().join(format!(
            "antlane-coord-backup-reset-src-{}",
            Uuid::new_v4()
        ));
        let dst_dir = std::env::temp_dir().join(format!(
            "antlane-coord-backup-reset-dst-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();

        let src_engine = Arc::new(AntlaneEngine::new_offline_for_test(src_dir.join("config.json")));
        src_engine.set_mock_wfp_sync_error_for_test(None);
        let protected_id = src_engine
            .save_preset(
                ConfigPresetInput {
                    name: "Protected".into(),
                    default_app_policy: DefaultAppPolicy::Block,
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
        assert!(
            src_engine
                .switch_preset_for_caller(protected_id, true, None)
                .await
                .unwrap()
                .committed
        );
        src_engine
            .save_automation_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::SwitchToDefault,
                rules: vec![wifi_rule("Home", protected_id)],
                ..Default::default()
            })
            .await
            .unwrap();
        let backup_json = src_engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .unwrap();
        drop(src_engine);

        let dst_engine = Arc::new(AntlaneEngine::new_offline_for_test(dst_dir.join("config.json")));
        dst_engine.set_mock_wfp_sync_error_for_test(None);
        let old_work_id = create_preset(&dst_engine, "OldWork").await;
        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&dst_engine),
            Arc::new(|| ctx_wifi(&["Office"])),
        );
        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                rules: vec![wifi_rule("Office", old_work_id)],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(dst_engine.get_status().await.active_preset_id, old_work_id);

        dst_engine
            .import_backup(backup_json, Some("BackupPass123!".into()))
            .await
            .unwrap();
        assert_eq!(
            dst_engine.get_status().await.active_default_policy,
            DefaultAppPolicy::Block
        );

        coord.sync_after_backup_import().await;
        let final_status = dst_engine.get_status().await;
        assert_ne!(final_status.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(final_status.active_preset_name, "Protected");
        assert_eq!(final_status.active_default_policy, DefaultAppPolicy::Block);

        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);
    }

    #[tokio::test]
    async fn stale_out_of_order_network_probe_is_discarded_and_cannot_overwrite_manual_switch() {
        use std::sync::atomic::AtomicUsize;

        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-ooo-probe-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(dir.join("config.json")));
        engine.set_mock_wfp_sync_error_for_test(None);

        let preset_office = create_preset(&engine, "Office").await;
        let preset_home = create_preset(&engine, "Home").await;
        let preset_manual = create_preset(&engine, "ManualC").await;

        let call_idx = Arc::new(AtomicUsize::new(0));
        let (probe1_started_tx, probe1_started_rx) = tokio::sync::oneshot::channel::<()>();
        let (probe1_release_tx, probe1_release_rx) = std::sync::mpsc::channel::<()>();
        let p1_started = std::sync::Mutex::new(Some(probe1_started_tx));
        let p1_release = std::sync::Mutex::new(Some(probe1_release_rx));
        let call_idx_probe = Arc::clone(&call_idx);

        let coord = Arc::new(AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(move || {
                let idx = call_idx_probe.fetch_add(1, Ordering::SeqCst);
                match idx {
                    0 => ctx_disconnected(),
                    1 => {
                        if let Some(tx) = p1_started.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = p1_release.lock().unwrap().take() {
                            let _ = rx.recv();
                        }
                        ctx_wifi(&["Office"])
                    }
                    2 | 3 => ctx_wifi(&["Home"]),
                    _ => ctx_wifi(&["Office"]),
                }
            }),
        ));

        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                rules: vec![
                    wifi_rule("Office", preset_office),
                    wifi_rule("Home", preset_home),
                ],
                ..Default::default()
            })
            .await
            .unwrap();

        let coord_slow = Arc::clone(&coord);
        let slow_task = tokio::spawn(async move { coord_slow.evaluate_current_network().await });
        probe1_started_rx.await.unwrap();

        coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, preset_home);
        assert!(
            coord
                .manual_switch_preset_for_caller(preset_manual, true)
                .await
                .unwrap()
                .committed
        );
        assert_eq!(engine.get_status().await.active_preset_id, preset_manual);
        assert!(coord.is_manual_override_active().await);

        probe1_release_tx.send(()).unwrap();
        let _ = slow_task.await.unwrap();
        assert_eq!(engine.get_status().await.active_preset_id, preset_manual);
        assert!(coord.is_manual_override_active().await);

        coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, preset_office);
        assert!(!coord.is_manual_override_active().await);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn backup_import_serialized_with_automation_prevents_stale_switch() {
        let src_dir = std::env::temp_dir().join(format!(
            "antlane-coord-concurrent-import-src-{}",
            Uuid::new_v4()
        ));
        let dst_dir = std::env::temp_dir().join(format!(
            "antlane-coord-concurrent-import-dst-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();

        let src_engine = Arc::new(AntlaneEngine::new_offline_for_test(src_dir.join("config.json")));
        src_engine.set_mock_wfp_sync_error_for_test(None);
        let protected_id = src_engine
            .save_preset(
                ConfigPresetInput {
                    name: "Protected".into(),
                    default_app_policy: DefaultAppPolicy::Block,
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
        assert!(
            src_engine
                .switch_preset_for_caller(protected_id, true, None)
                .await
                .unwrap()
                .committed
        );
        let backup_json = src_engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .unwrap();
        drop(src_engine);

        let dst_engine = Arc::new(AntlaneEngine::new_offline_for_test(dst_dir.join("config.json")));
        dst_engine.set_mock_wfp_sync_error_for_test(None);
        let coord = Arc::new(AutomationCoordinator::new_with_probe(
            Arc::clone(&dst_engine),
            Arc::new(|| ctx_wifi(&["Office"])),
        ));
        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                rules: vec![wifi_rule("Office", DEFAULT_PRESET_ID)],
                ..Default::default()
            })
            .await
            .unwrap();

        let pre_import_rev = dst_engine.list_presets().revision;
        let (import_res, _eval_snap) = tokio::join!(
            coord.import_backup(backup_json, Some("BackupPass123!".into())),
            coord.evaluate_current_network()
        );
        import_res.unwrap();

        let final_status = dst_engine.get_status().await;
        assert_eq!(final_status.active_preset_name, "Protected");
        assert_eq!(final_status.active_default_policy, DefaultAppPolicy::Block);
        assert!(!final_status.automation.enabled);

        let stale_err = dst_engine
            .switch_preset_from_automation_expected(DEFAULT_PRESET_ID, Some(pre_import_rev))
            .await
            .expect_err("stale revision must reject pre-import automation switch");
        assert!(!stale_err.to_string().is_empty());

        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);
    }

    #[tokio::test]
    async fn stale_save_config_cannot_overwrite_backup_import() {
        let src_dir = std::env::temp_dir().join(format!(
            "antlane-coord-stale-save-src-{}",
            Uuid::new_v4()
        ));
        let dst_dir = std::env::temp_dir().join(format!(
            "antlane-coord-stale-save-dst-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();

        let src_engine = Arc::new(AntlaneEngine::new_offline_for_test(src_dir.join("config.json")));
        src_engine.set_mock_wfp_sync_error_for_test(None);
        let protected_id = src_engine
            .save_preset(
                ConfigPresetInput {
                    name: "Protected".into(),
                    default_app_policy: DefaultAppPolicy::Block,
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
        src_engine
            .switch_preset_for_caller(protected_id, true, None)
            .await
            .unwrap();
        let backup_json = src_engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .unwrap();
        drop(src_engine);

        let (import_probe_entered_tx, import_probe_entered_rx) =
            tokio::sync::oneshot::channel::<()>();
        let (import_probe_release_tx, import_probe_release_rx) =
            std::sync::mpsc::channel::<()>();
        let entered = std::sync::Mutex::new(Some(import_probe_entered_tx));
        let release = std::sync::Mutex::new(Some(import_probe_release_rx));

        let dst_engine = Arc::new(AntlaneEngine::new_offline_for_test(dst_dir.join("config.json")));
        dst_engine.set_mock_wfp_sync_error_for_test(None);
        let coord = Arc::new(AutomationCoordinator::new_with_probe(
            Arc::clone(&dst_engine),
            Arc::new(move || {
                if let Some(tx) = entered.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = release.lock().unwrap().take() {
                    let _ = rx.recv();
                }
                ctx_disconnected()
            }),
        ));

        let coord_import = Arc::clone(&coord);
        let import_task = tokio::spawn(async move {
            coord_import
                .import_backup(backup_json, Some("BackupPass123!".into()))
                .await
        });
        import_probe_entered_rx.await.unwrap();

        let coord_save = Arc::clone(&coord);
        let save_task = tokio::spawn(async move {
            coord_save
                .save_config(AutomationConfig {
                    enabled: true,
                    fallback: AutomationFallback::KeepCurrent,
                    ..Default::default()
                })
                .await
        });
        tokio::task::yield_now().await;

        import_probe_release_tx.send(()).unwrap();
        import_task.await.unwrap().unwrap();
        let save_err = save_task
            .await
            .unwrap()
            .expect_err("stale concurrent save_config must be rejected after backup import");
        assert!(save_err.to_string().contains("覆盖"), "err={save_err}");

        assert!(!dst_engine.load_automation_config().unwrap().enabled);
        let status = dst_engine.get_status().await;
        assert_eq!(status.active_preset_name, "Protected");
        assert_eq!(status.active_default_policy, DefaultAppPolicy::Block);

        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);
    }

    #[tokio::test]
    async fn manual_switch_during_pending_network_change_establishes_ssid_baseline() {
        use std::sync::atomic::AtomicUsize;

        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-manual-pending-edge-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(dir.join("config.json")));
        engine.set_mock_wfp_sync_error_for_test(None);

        let preset_office = create_preset(&engine, "Office").await;
        let preset_home = create_preset(&engine, "Home").await;
        let preset_manual = create_preset(&engine, "ManualC").await;

        let call_idx = Arc::new(AtomicUsize::new(0));
        let (home_probe_entered_tx, home_probe_entered_rx) =
            tokio::sync::oneshot::channel::<()>();
        let (home_probe_release_tx, home_probe_release_rx) =
            std::sync::mpsc::channel::<()>();
        let entered = std::sync::Mutex::new(Some(home_probe_entered_tx));
        let release = std::sync::Mutex::new(Some(home_probe_release_rx));
        let call_idx_probe = Arc::clone(&call_idx);

        let coord = Arc::new(AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(move || {
                let idx = call_idx_probe.fetch_add(1, Ordering::SeqCst);
                match idx {
                    0 => ctx_wifi(&["Office"]),
                    1 => {
                        if let Some(tx) = entered.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release.lock().unwrap().take() {
                            let _ = rx.recv();
                        }
                        ctx_wifi(&["Home"])
                    }
                    _ => ctx_wifi(&["Home"]),
                }
            }),
        ));

        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                rules: vec![
                    wifi_rule("Office", preset_office),
                    wifi_rule("Home", preset_home),
                ],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(engine.get_status().await.active_preset_id, preset_office);

        let coord_slow = Arc::clone(&coord);
        let slow_home_task =
            tokio::spawn(async move { coord_slow.evaluate_current_network().await });
        home_probe_entered_rx.await.unwrap();

        assert!(
            coord
                .manual_switch_preset_for_caller(preset_manual, true)
                .await
                .unwrap()
                .committed
        );
        assert_eq!(coord.get_status().await.runtime.current_ssids, vec!["Home"]);
        assert!(coord.is_manual_override_active().await);

        home_probe_release_tx.send(()).unwrap();
        let _ = slow_home_task.await.unwrap();
        let refreshed = coord.refresh_network_status().await;
        assert_eq!(refreshed.runtime.current_ssids, vec!["Home"]);
        assert_eq!(engine.get_status().await.active_preset_id, preset_manual);
        assert!(coord.is_manual_override_active().await);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sync_after_backup_import_fails_closed_when_automation_file_unreadable() {
        use std::os::windows::fs::OpenOptionsExt;

        let src_dir = std::env::temp_dir().join(format!(
            "antlane-coord-unreadable-auto-src-{}",
            Uuid::new_v4()
        ));
        let dst_dir = std::env::temp_dir().join(format!(
            "antlane-coord-unreadable-auto-dst-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();

        let src_engine = Arc::new(AntlaneEngine::new_offline_for_test(src_dir.join("config.json")));
        src_engine.set_mock_wfp_sync_error_for_test(None);
        let protected_id = src_engine
            .save_preset(
                ConfigPresetInput {
                    name: "Protected".into(),
                    default_app_policy: DefaultAppPolicy::Block,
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
        assert!(
            src_engine
                .switch_preset_for_caller(protected_id, true, None)
                .await
                .unwrap()
                .committed
        );
        let backup_json = src_engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .unwrap();
        drop(src_engine);

        let dst_cfg_path = dst_dir.join("config.json");
        let dst_engine = Arc::new(AntlaneEngine::new_offline_for_test(dst_cfg_path.clone()));
        dst_engine.set_mock_wfp_sync_error_for_test(None);
        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&dst_engine),
            Arc::new(|| ctx_wifi(&["Office"])),
        );
        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                rules: vec![wifi_rule("Office", DEFAULT_PRESET_ID)],
                lan_guard: LanGuardConfig {
                    enabled: true,
                    mode: LanGuardMode::PublicNetworkOnly,
                },
                ..Default::default()
            })
            .await
            .unwrap();

        dst_engine
            .import_backup(backup_json, Some("BackupPass123!".into()))
            .await
            .unwrap();

        let auto_path = antlane_core::presets::automation_config_path(&dst_cfg_path);
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&auto_path)
            .unwrap();
        coord.sync_after_backup_import().await;
        drop(lock_file);

        let snap = coord.get_status().await;
        assert!(!snap.config.enabled);
        assert!(snap.config.rules.is_empty());
        assert!(snap.config.wifi_rules.is_empty());
        assert!(snap.runtime.last_error.is_some());
        assert!(snap.runtime.lan_guard_active);
        assert_eq!(
            snap.runtime.lan_guard_reason,
            Some(LanGuardReason::CategoryUnavailable)
        );
        assert!(!dst_engine.get_automation_runtime_summary().enabled);

        coord.evaluate_current_network().await;
        let status = dst_engine.get_status().await;
        assert_eq!(status.active_preset_name, "Protected");
        assert_eq!(status.active_default_policy, DefaultAppPolicy::Block);

        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);
    }

    #[tokio::test]
    async fn network_event_newer_than_backup_recovery_probe_is_not_discarded() {
        use std::sync::atomic::AtomicUsize;

        let src_dir = std::env::temp_dir().join(format!(
            "antlane-coord-newer-probe-src-{}",
            Uuid::new_v4()
        ));
        let dst_dir = std::env::temp_dir().join(format!(
            "antlane-coord-newer-probe-dst-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();

        let src_engine = Arc::new(AntlaneEngine::new_offline_for_test(src_dir.join("config.json")));
        src_engine.set_mock_wfp_sync_error_for_test(None);
        let protected_id = src_engine
            .save_preset(
                ConfigPresetInput {
                    name: "Protected".into(),
                    default_app_policy: DefaultAppPolicy::Block,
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
        src_engine
            .save_automation_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                rules: vec![wifi_rule("Office", protected_id)],
                ..Default::default()
            })
            .await
            .unwrap();
        let backup_json = src_engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .unwrap();
        drop(src_engine);

        let call_idx = Arc::new(AtomicUsize::new(0));
        let (recovery_entered_tx, recovery_entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (recovery_release_tx, recovery_release_rx) = std::sync::mpsc::channel::<()>();
        let (newer_probed_tx, newer_probed_rx) = tokio::sync::oneshot::channel::<()>();

        let rec_entered = std::sync::Mutex::new(Some(recovery_entered_tx));
        let rec_release = std::sync::Mutex::new(Some(recovery_release_rx));
        let new_probed = std::sync::Mutex::new(Some(newer_probed_tx));
        let call_idx_probe = Arc::clone(&call_idx);

        let dst_engine = Arc::new(AntlaneEngine::new_offline_for_test(dst_dir.join("config.json")));
        dst_engine.set_mock_wfp_sync_error_for_test(None);
        let coord = Arc::new(AutomationCoordinator::new_with_probe(
            Arc::clone(&dst_engine),
            Arc::new(move || {
                let idx = call_idx_probe.fetch_add(1, Ordering::SeqCst);
                match idx {
                    0 => {
                        if let Some(tx) = rec_entered.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = rec_release.lock().unwrap().take() {
                            let _ = rx.recv();
                        }
                        ctx_wifi(&["Home"])
                    }
                    _ => {
                        if let Some(tx) = new_probed.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        ctx_wifi(&["Office"])
                    }
                }
            }),
        ));

        let coord_import = Arc::clone(&coord);
        let import_task = tokio::spawn(async move {
            coord_import
                .import_backup(backup_json, Some("BackupPass123!".into()))
                .await
        });
        recovery_entered_rx.await.unwrap();

        let coord_eval = Arc::clone(&coord);
        let eval_task = tokio::spawn(async move { coord_eval.evaluate_current_network().await });
        newer_probed_rx.await.unwrap();

        recovery_release_tx.send(()).unwrap();
        import_task.await.unwrap().unwrap();
        let _ = eval_task.await.unwrap();

        let status = dst_engine.get_status().await;
        assert_eq!(status.active_preset_name, "Protected");
        assert_eq!(status.active_default_policy, DefaultAppPolicy::Block);
        assert_eq!(status.automation.current_ssids, vec!["Office"]);

        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);
    }

    #[tokio::test]
    async fn non_wifi_conditions_gateway_adapter_subnet_dns_category_trigger_switches() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-non-wifi-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(dir.join("config.json")));
        engine.set_mock_wfp_sync_error_for_test(None);

        let p_gw = create_preset(&engine, "GatewayPreset").await;
        let p_adapter = create_preset(&engine, "AdapterPreset").await;
        let p_subnet = create_preset(&engine, "SubnetPreset").await;
        let p_dns = create_preset(&engine, "DnsPreset").await;
        let p_cat = create_preset(&engine, "CategoryPreset").await;

        let shared_ctx = Arc::new(std::sync::Mutex::new(ctx_disconnected()));
        let reader = Arc::clone(&shared_ctx);
        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(move || reader.lock().unwrap().clone()),
        );

        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::SwitchToDefault,
                rules: vec![
                    NetworkAutomationRule {
                        id: Uuid::new_v4(),
                        enabled: true,
                        name: Some("GW".into()),
                        condition: NetworkTriggerCondition::DefaultGateway {
                            gateway: "10.0.0.1".into(),
                        },
                        target_preset_id: p_gw,
                        trusted_for_lan: false,
                    },
                    NetworkAutomationRule {
                        id: Uuid::new_v4(),
                        enabled: true,
                        name: Some("Adapter".into()),
                        condition: NetworkTriggerCondition::Adapter {
                            name: "WireGuard".into(),
                            match_mode: AdapterMatchMode::Contains,
                        },
                        target_preset_id: p_adapter,
                        trusted_for_lan: false,
                    },
                    NetworkAutomationRule {
                        id: Uuid::new_v4(),
                        enabled: true,
                        name: Some("Subnet".into()),
                        condition: NetworkTriggerCondition::LocalSubnet {
                            cidr: "172.20.10.0/24".into(),
                        },
                        target_preset_id: p_subnet,
                        trusted_for_lan: false,
                    },
                    NetworkAutomationRule {
                        id: Uuid::new_v4(),
                        enabled: true,
                        name: Some("DNS".into()),
                        condition: NetworkTriggerCondition::DnsSuffix {
                            suffix: "corp.example".into(),
                        },
                        target_preset_id: p_dns,
                        trusted_for_lan: false,
                    },
                    NetworkAutomationRule {
                        id: Uuid::new_v4(),
                        enabled: true,
                        name: Some("Cat".into()),
                        condition: NetworkTriggerCondition::NetworkCategory {
                            category: NetworkProfileCategory::Public,
                        },
                        target_preset_id: p_cat,
                        trusted_for_lan: false,
                    },
                ],
                ..Default::default()
            })
            .await
            .unwrap();

        // 1. DefaultGateway
        *shared_ctx.lock().unwrap() = NetworkContextSnapshot {
            gateways_v4: vec!["10.0.0.1".into()],
            ..ctx_disconnected()
        };
        coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, p_gw);

        // 2. Adapter
        *shared_ctx.lock().unwrap() = NetworkContextSnapshot {
            adapters: vec![ActiveNetworkAdapter {
                friendly_name: "wg0".into(),
                description: "WireGuard Tunnel".into(),
                if_type: 53,
                is_vpn_like: true,
                ipv4_cidrs: vec!["10.99.0.2/32".into()],
                ipv6_cidrs: Vec::new(),
                dns_suffix: None,
            }],
            ..ctx_disconnected()
        };
        coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, p_adapter);

        // 3. LocalSubnet
        *shared_ctx.lock().unwrap() = NetworkContextSnapshot {
            adapters: vec![ActiveNetworkAdapter {
                friendly_name: "Ethernet".into(),
                description: "NIC".into(),
                if_type: 6,
                is_vpn_like: false,
                ipv4_cidrs: vec!["172.20.10.42/24".into()],
                ipv6_cidrs: Vec::new(),
                dns_suffix: None,
            }],
            ..ctx_disconnected()
        };
        coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, p_subnet);

        // 4. DnsSuffix
        *shared_ctx.lock().unwrap() = NetworkContextSnapshot {
            adapters: vec![ActiveNetworkAdapter {
                friendly_name: "Ethernet".into(),
                description: "NIC".into(),
                if_type: 6,
                is_vpn_like: false,
                ipv4_cidrs: vec!["192.168.50.5/24".into()],
                ipv6_cidrs: Vec::new(),
                dns_suffix: Some("ad.corp.example".into()),
            }],
            ..ctx_disconnected()
        };
        coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, p_dns);

        // 5. NetworkCategory
        *shared_ctx.lock().unwrap() = ctx_with_category(NetworkProfileCategory::Public);
        coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, p_cat);

        // 6. Unmatch falls back to Default
        *shared_ctx.lock().unwrap() = ctx_disconnected();
        coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, DEFAULT_PRESET_ID);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn restore_previous_tracks_original_preset_across_rule_transitions_and_restores() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-restore-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(dir.join("config.json")));
        engine.set_mock_wfp_sync_error_for_test(None);

        let preset_orig = create_preset(&engine, "Original").await;
        let preset_a = create_preset(&engine, "RuleA").await;
        let preset_b = create_preset(&engine, "RuleB").await;

        let shared_ctx = Arc::new(std::sync::Mutex::new(ctx_disconnected()));
        let reader = Arc::clone(&shared_ctx);
        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(move || reader.lock().unwrap().clone()),
        );

        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::RestorePrevious,
                rules: vec![
                    wifi_rule("NetA", preset_a),
                    wifi_rule("NetB", preset_b),
                ],
                ..Default::default()
            })
            .await
            .unwrap();

        // User starts on Original before any automation rule matches.
        assert!(
            coord
                .manual_switch_preset_for_caller(preset_orig, true)
                .await
                .unwrap()
                .committed
        );
        assert_eq!(engine.get_status().await.active_preset_id, preset_orig);

        // Enter NetA -> switches to RuleA and saves Original as pre_automation_preset_id.
        *shared_ctx.lock().unwrap() = ctx_wifi(&["NetA"]);
        let s1 = coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, preset_a);
        assert_eq!(s1.runtime.pre_automation_preset_id, Some(preset_orig));

        // Transition NetA -> NetB -> switches to RuleB while keeping Original saved!
        *shared_ctx.lock().unwrap() = ctx_wifi(&["NetB"]);
        let s2 = coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, preset_b);
        assert_eq!(s2.runtime.pre_automation_preset_id, Some(preset_orig));

        // Leave all matching networks -> restores Original and clears pre_automation_preset_id.
        *shared_ctx.lock().unwrap() = ctx_disconnected();
        let s3 = coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, preset_orig);
        assert_eq!(s3.runtime.last_switched_preset_id, Some(preset_orig));
        assert_eq!(s3.runtime.pre_automation_preset_id, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn restore_previous_falls_back_to_default_when_previous_preset_deleted() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-restore-missing-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(dir.join("config.json")));
        engine.set_mock_wfp_sync_error_for_test(None);

        let preset_orig = create_preset(&engine, "TempOriginal").await;
        let preset_a = create_preset(&engine, "RuleA").await;

        let shared_ctx = Arc::new(std::sync::Mutex::new(ctx_disconnected()));
        let reader = Arc::clone(&shared_ctx);
        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(move || reader.lock().unwrap().clone()),
        );

        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::RestorePrevious,
                rules: vec![wifi_rule("NetA", preset_a)],
                ..Default::default()
            })
            .await
            .unwrap();

        coord
            .manual_switch_preset_for_caller(preset_orig, true)
            .await
            .unwrap();

        *shared_ctx.lock().unwrap() = ctx_wifi(&["NetA"]);
        let s1 = coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, preset_a);
        assert_eq!(s1.runtime.pre_automation_preset_id, Some(preset_orig));

        // Delete TempOriginal while RuleA is active.
        engine.delete_preset(preset_orig).await.unwrap();

        // Unmatch -> must fall back cleanly to DEFAULT_PRESET_ID without error.
        *shared_ctx.lock().unwrap() = ctx_disconnected();
        let s2 = coord.evaluate_current_network().await;
        assert_eq!(engine.get_status().await.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(s2.runtime.last_switched_preset_id, Some(DEFAULT_PRESET_ID));
        assert_eq!(s2.runtime.pre_automation_preset_id, None);
        assert_eq!(s2.runtime.last_error, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lan_guard_clamps_restores_and_fails_closed_on_startup() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-lan-guard-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let auto_path = antlane_core::presets::automation_config_path(&cfg_path);
        let seed_cfg = AutomationConfig {
            enabled: false,
            fallback: AutomationFallback::KeepCurrent,
            lan_guard: LanGuardConfig {
                enabled: true,
                mode: LanGuardMode::PublicNetworkOnly,
            },
            ..Default::default()
        };
        std::fs::write(&auto_path, serde_json::to_string_pretty(&seed_cfg).unwrap()).unwrap();

        // Fail-Closed boot before any network probe runs.
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(cfg_path));
        engine.set_mock_wfp_sync_error_for_test(None);
        let boot_status = engine.get_status().await;
        assert!(boot_status.mihomo.lan_guard_active);
        assert_eq!(
            boot_status.mihomo.lan_guard_reason,
            Some(LanGuardReason::Initializing)
        );

        let shared_ctx = Arc::new(std::sync::Mutex::new(ctx_with_category(
            NetworkProfileCategory::Private,
        )));
        let reader = Arc::clone(&shared_ctx);
        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(move || reader.lock().unwrap().clone()),
        );

        // Private network in PublicNetworkOnly mode -> restores (unsuppresses).
        let s_priv = coord.evaluate_current_network().await;
        assert!(!s_priv.runtime.lan_guard_active);
        assert_eq!(s_priv.runtime.lan_guard_reason, None);
        assert!(!engine.get_status().await.mihomo.lan_guard_active);

        // Public network -> clamps.
        *shared_ctx.lock().unwrap() = ctx_with_category(NetworkProfileCategory::Public);
        let s_pub = coord.evaluate_current_network().await;
        assert!(s_pub.runtime.lan_guard_active);
        assert_eq!(
            s_pub.runtime.lan_guard_reason,
            Some(LanGuardReason::PublicNetwork)
        );
        assert!(engine.get_status().await.mihomo.lan_guard_active);

        // Category unavailable -> fail-closed clamps.
        *shared_ctx.lock().unwrap() = NetworkContextSnapshot {
            category_state: NetworkCategoryProbeState::Unavailable {
                reason: "nlm_down".into(),
            },
            ..ctx_disconnected()
        };
        let s_unavail = coord.evaluate_current_network().await;
        assert!(s_unavail.runtime.lan_guard_active);
        assert_eq!(
            s_unavail.runtime.lan_guard_reason,
            Some(LanGuardReason::CategoryUnavailable)
        );

        // StrictTrustedOnly on Private with no trusted rule -> clamps with UntrustedNetwork.
        *shared_ctx.lock().unwrap() = ctx_with_category(NetworkProfileCategory::Private);
        let s_strict_untrusted = coord
            .save_config(AutomationConfig {
                enabled: false,
                fallback: AutomationFallback::KeepCurrent,
                lan_guard: LanGuardConfig {
                    enabled: true,
                    mode: LanGuardMode::StrictTrustedOnly,
                },
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(s_strict_untrusted.runtime.lan_guard_active);
        assert_eq!(
            s_strict_untrusted.runtime.lan_guard_reason,
            Some(LanGuardReason::UntrustedNetwork)
        );

        // Adding a matching trusted_for_lan rule on Private -> restores!
        let s_strict_trusted = coord
            .save_config(AutomationConfig {
                enabled: false,
                fallback: AutomationFallback::KeepCurrent,
                rules: vec![NetworkAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    name: Some("Home LAN".into()),
                    condition: NetworkTriggerCondition::DefaultGateway {
                        gateway: "192.168.1.1".into(),
                    },
                    target_preset_id: DEFAULT_PRESET_ID,
                    trusted_for_lan: true,
                }],
                lan_guard: LanGuardConfig {
                    enabled: true,
                    mode: LanGuardMode::StrictTrustedOnly,
                },
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(!s_strict_trusted.runtime.lan_guard_active);
        assert_eq!(s_strict_trusted.runtime.lan_guard_reason, None);
        assert!(!engine.get_status().await.mihomo.lan_guard_active);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn emergency_unlock_preserves_lan_guard_and_stays_clamped_on_public_network() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-unlock-lan-guard-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(dir.join("config.json")));
        engine.set_mock_wfp_sync_error_for_test(None);

        let protected_id = engine
            .save_preset(
                ConfigPresetInput {
                    name: "Protected".into(),
                    default_app_policy: DefaultAppPolicy::Block,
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

        let shared_ctx = Arc::new(std::sync::Mutex::new(ctx_with_category(
            NetworkProfileCategory::Public,
        )));
        let reader = Arc::clone(&shared_ctx);
        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(move || reader.lock().unwrap().clone()),
        );

        let before = coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                rules: vec![NetworkAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    name: Some("PublicRule".into()),
                    condition: NetworkTriggerCondition::NetworkCategory {
                        category: NetworkProfileCategory::Public,
                    },
                    target_preset_id: protected_id,
                    trusted_for_lan: false,
                }],
                lan_guard: LanGuardConfig {
                    enabled: true,
                    mode: LanGuardMode::PublicNetworkOnly,
                },
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(before.config.enabled);
        assert!(before.config.lan_guard.enabled);
        assert!(before.runtime.lan_guard_active);
        assert_eq!(
            before.runtime.lan_guard_reason,
            Some(LanGuardReason::PublicNetwork)
        );
        assert_eq!(engine.get_status().await.active_preset_id, protected_id);

        coord.emergency_unlock().await.unwrap();

        let after = coord.get_status().await;
        assert!(!after.config.enabled, "emergency unlock must disable automation");
        assert!(
            after.config.lan_guard.enabled,
            "emergency unlock must preserve lan_guard.enabled"
        );
        assert!(
            after.runtime.lan_guard_active,
            "LAN Guard must remain clamped on a public network after emergency unlock"
        );
        assert_eq!(
            after.runtime.lan_guard_reason,
            Some(LanGuardReason::PublicNetwork)
        );
        assert!(engine.get_status().await.mihomo.lan_guard_active);
        assert_eq!(
            engine.get_status().await.mihomo.lan_guard_reason,
            Some(LanGuardReason::PublicNetwork)
        );

        // Moving to a Private network afterwards releases LAN Guard normally.
        *shared_ctx.lock().unwrap() = ctx_with_category(NetworkProfileCategory::Private);
        let recovered = coord.evaluate_current_network().await;
        assert!(!recovered.runtime.lan_guard_active);
        assert_eq!(recovered.runtime.lan_guard_reason, None);
        assert!(!engine.get_status().await.mihomo.lan_guard_active);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn corrupted_automation_json_fails_closed_even_on_private_network_until_saved() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-corrupt-auto-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let auto_path = antlane_core::presets::automation_config_path(&cfg_path);
        std::fs::write(&auto_path, "{corrupted-json!!!").unwrap();

        let engine = Arc::new(AntlaneEngine::new_offline_for_test(cfg_path));
        engine.set_mock_wfp_sync_error_for_test(None);
        let boot = engine.get_status().await;
        assert!(boot.mihomo.lan_guard_active);
        assert!(boot.automation.last_error.is_some());

        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(|| ctx_with_category(NetworkProfileCategory::Private)),
        );
        let init_snap = coord.get_status().await;
        assert!(init_snap.config.lan_guard.enabled);
        assert!(init_snap.runtime.lan_guard_active);
        assert!(init_snap.runtime.last_error.is_some());

        // Even on a Private network, corrupted config keeps LAN Guard clamped Fail-Closed.
        let priv_snap = coord.evaluate_current_network().await;
        assert!(priv_snap.runtime.lan_guard_active);
        assert_eq!(
            priv_snap.runtime.lan_guard_reason,
            Some(LanGuardReason::CategoryUnavailable)
        );
        assert!(priv_snap.runtime.last_error.is_some());
        assert!(engine.get_status().await.mihomo.lan_guard_active);

        // Saving a valid config clears config_load_error and restores normal evaluation.
        let cleared = coord
            .save_config(AutomationConfig {
                enabled: false,
                fallback: AutomationFallback::KeepCurrent,
                lan_guard: LanGuardConfig {
                    enabled: false,
                    mode: LanGuardMode::PublicNetworkOnly,
                },
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(!cleared.runtime.lan_guard_active);
        assert_eq!(cleared.runtime.lan_guard_reason, None);
        assert_eq!(cleared.runtime.last_error, None);
        assert!(!engine.get_status().await.mihomo.lan_guard_active);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn backup_import_with_lan_guard_enabled_pre_clamps_and_stays_clamped_on_public_network() {
        let src_dir = std::env::temp_dir().join(format!(
            "antlane-coord-import-lg-src-{}",
            Uuid::new_v4()
        ));
        let dst_dir = std::env::temp_dir().join(format!(
            "antlane-coord-import-lg-dst-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();

        let src_engine = Arc::new(AntlaneEngine::new_offline_for_test(src_dir.join("config.json")));
        src_engine.set_mock_wfp_sync_error_for_test(None);
        src_engine
            .save_automation_config(AutomationConfig {
                enabled: false,
                fallback: AutomationFallback::KeepCurrent,
                lan_guard: LanGuardConfig {
                    enabled: true,
                    mode: LanGuardMode::PublicNetworkOnly,
                },
                ..Default::default()
            })
            .await
            .unwrap();
        let backup_json = src_engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .unwrap();
        drop(src_engine);

        let dst_engine = Arc::new(AntlaneEngine::new_offline_for_test(dst_dir.join("config.json")));
        dst_engine.set_mock_wfp_sync_error_for_test(None);
        let shared_ctx = Arc::new(std::sync::Mutex::new(ctx_with_category(
            NetworkProfileCategory::Public,
        )));
        let reader = Arc::clone(&shared_ctx);
        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&dst_engine),
            Arc::new(move || reader.lock().unwrap().clone()),
        );
        assert!(!dst_engine.get_status().await.mihomo.lan_guard_active);

        coord
            .import_backup(backup_json, Some("BackupPass123!".into()))
            .await
            .unwrap();

        let after_import = coord.get_status().await;
        assert!(after_import.config.lan_guard.enabled);
        assert!(after_import.runtime.lan_guard_active);
        assert_eq!(
            after_import.runtime.lan_guard_reason,
            Some(LanGuardReason::PublicNetwork)
        );
        assert!(dst_engine.get_status().await.mihomo.lan_guard_active);

        // Changing to Private releases LAN Guard cleanly.
        *shared_ctx.lock().unwrap() = ctx_with_category(NetworkProfileCategory::Private);
        let after_priv = coord.evaluate_current_network().await;
        assert!(!after_priv.runtime.lan_guard_active);
        assert_eq!(after_priv.runtime.lan_guard_reason, None);

        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);
    }

    #[tokio::test]
    async fn lan_guard_retry_success_on_same_network_clears_last_error() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-lg-retry-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(dir.join("config.json")));
        engine.set_mock_wfp_sync_error_for_test(None);

        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(|| ctx_with_category(NetworkProfileCategory::Public)),
        );

        // Save config with LAN Guard enabled, injecting a transient apply failure.
        *coord.next_lan_guard_apply_error.lock().await =
            Some("simulated mihomo reload timeout".into());
        let failed = coord
            .save_config(AutomationConfig {
                enabled: false,
                fallback: AutomationFallback::KeepCurrent,
                lan_guard: LanGuardConfig {
                    enabled: true,
                    mode: LanGuardMode::PublicNetworkOnly,
                },
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(!failed.runtime.lan_guard_active);
        assert_eq!(
            failed.runtime.lan_guard_apply_error.as_deref(),
            Some("simulated mihomo reload timeout")
        );
        assert_eq!(
            failed.runtime.last_error.as_deref(),
            Some("simulated mihomo reload timeout")
        );
        assert_eq!(
            engine.get_automation_runtime_summary().last_error.as_deref(),
            Some("simulated mihomo reload timeout")
        );

        // Re-evaluate on the exact same Public network; retry succeeds and must clear BOTH
        // lan_guard_apply_error AND last_error (not stuck as LastErrorSource::Switch).
        let recovered = coord.evaluate_current_network().await;
        assert!(recovered.runtime.lan_guard_active);
        assert_eq!(
            recovered.runtime.lan_guard_reason,
            Some(LanGuardReason::PublicNetwork)
        );
        assert_eq!(recovered.runtime.lan_guard_apply_error, None);
        assert_eq!(recovered.runtime.last_error, None);
        assert!(engine.get_status().await.mihomo.lan_guard_active);
        assert_eq!(engine.get_automation_runtime_summary().last_error, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn manual_switch_uses_config_aware_probe_error_for_gateway_rule_and_no_wifi_desktop() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-manual-probe-err-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(dir.join("config.json")));
        engine.set_mock_wfp_sync_error_for_test(None);

        let preset_a = create_preset(&engine, "PresetA").await;
        let preset_b = create_preset(&engine, "PresetB").await;

        let shared_ctx = Arc::new(std::sync::Mutex::new(NetworkContextSnapshot {
            wlan_supported: false,
            wlan_state: WlanProbeState::Unavailable {
                reason: "no_wireless_interface".into(),
            },
            gateways_v4: Vec::new(),
            gateways_error: Some("gateway_probe_failed".into()),
            adapters: Vec::new(),
            adapters_error: None,
            category_state: NetworkCategoryProbeState::NoConnectedNetwork,
        }));
        let reader = Arc::clone(&shared_ctx);
        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(move || reader.lock().unwrap().clone()),
        );

        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                rules: vec![NetworkAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    name: Some("GW".into()),
                    condition: NetworkTriggerCondition::DefaultGateway {
                        gateway: "10.0.0.1".into(),
                    },
                    target_preset_id: preset_a,
                    trusted_for_lan: false,
                }],
                ..Default::default()
            })
            .await
            .unwrap();

        // 1. Gateway rule + failing gateway probe -> manual switch preserves gateway error.
        coord
            .manual_switch_preset_for_caller(preset_a, true)
            .await
            .unwrap();
        assert_eq!(
            coord.get_status().await.runtime.last_error.as_deref(),
            Some("gateway_probe_failed")
        );

        // 2. Desktop without Wi-Fi (no Wi-Fi rules) and healthy gateway -> manual switch has no error.
        *shared_ctx.lock().unwrap() = NetworkContextSnapshot {
            wlan_supported: false,
            wlan_state: WlanProbeState::Unavailable {
                reason: "no_wireless_interface".into(),
            },
            gateways_v4: vec!["192.168.1.1".into()],
            gateways_error: None,
            adapters: Vec::new(),
            adapters_error: None,
            category_state: NetworkCategoryProbeState::NoConnectedNetwork,
        };
        coord
            .manual_switch_preset_for_caller(preset_b, true)
            .await
            .unwrap();
        assert_eq!(coord.get_status().await.runtime.last_error, None);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
