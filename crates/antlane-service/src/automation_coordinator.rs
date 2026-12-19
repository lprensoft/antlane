use antlane_common::{
    AutomationConfig, AutomationStatusSnapshot, WlanProbeState,
};
use antlane_core::automation::{
    normalize_and_validate_automation_config, AutomationDecision, AutomationStateMachine,
};
use antlane_core::wifi_watcher::{probe_wlan_state, WlanProbeOutcome};
use antlane_core::AntlaneEngine;
use anyhow::Result;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tracing::{info, warn};
use uuid::Uuid;

pub type WlanProbeFn = Arc<dyn Fn() -> WlanProbeOutcome + Send + Sync>;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

struct CoordinatorState {
    config: AutomationConfig,
    sm: AutomationStateMachine,
    last_probe: Option<WlanProbeOutcome>,
    last_probe_seq: u64,
    min_probe_seq: u64,
    last_config_write_seq: u64,
}

/// Coordinates the service-side `AutomationStateMachine`, live WLAN probing,
/// and `AntlaneEngine` preset switching.
pub struct AutomationCoordinator {
    engine: Arc<AntlaneEngine>,
    probe_fn: WlanProbeFn,
    next_event_seq: AtomicU64,
    state: Mutex<CoordinatorState>,
}

impl AutomationCoordinator {
    pub fn new(engine: Arc<AntlaneEngine>) -> Self {
        Self::new_with_probe(engine, Arc::new(probe_wlan_state))
    }

    pub fn new_with_probe(engine: Arc<AntlaneEngine>, probe_fn: WlanProbeFn) -> Self {
        let config = engine.load_automation_config().unwrap_or_default();
        let sm = AutomationStateMachine::new();
        engine.update_automation_runtime_summary(sm.runtime_summary(&config));
        Self {
            engine,
            probe_fn,
            next_event_seq: AtomicU64::new(0),
            state: Mutex::new(CoordinatorState {
                config,
                sm,
                last_probe: None,
                last_probe_seq: 0,
                min_probe_seq: 0,
                last_config_write_seq: 0,
            }),
        }
    }

    fn next_seq(&self) -> u64 {
        self.next_event_seq.fetch_add(1, Ordering::SeqCst) + 1
    }

    async fn probe_now_sequenced(&self) -> (u64, WlanProbeOutcome) {
        let seq = self.next_seq();
        let outcome = self.probe_now().await;
        (seq, outcome)
    }

    async fn probe_now(&self) -> WlanProbeOutcome {
        let probe_fn = Arc::clone(&self.probe_fn);
        tokio::task::spawn_blocking(move || probe_fn())
            .await
            .unwrap_or_else(|e| WlanProbeOutcome {
                wlan_supported: true,
                state: WlanProbeState::Unavailable {
                    reason: format!("wlan_probe_join_error: {e}"),
                },
            })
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
        }
    }

    fn sync_summary(&self, state: &CoordinatorState) {
        self.engine
            .update_automation_runtime_summary(state.sm.runtime_summary(&state.config));
    }

    /// Probes the current WLAN state and runs edge-triggered automation evaluation.
    /// Used after startup recovery completes and after each debounced WLAN notification batch.
    pub async fn evaluate_current_wlan(&self) -> AutomationStatusSnapshot {
        let (probe_seq, outcome) = self.probe_now_sequenced().await;
        let mut state = self.state.lock().await;
        if probe_seq < state.min_probe_seq {
            return state.sm.status_snapshot(&state.config);
        }
        state.min_probe_seq = probe_seq;
        state.last_probe_seq = probe_seq;
        state.last_probe = Some(outcome.clone());
        let preset_snap = self.engine.list_presets();
        let decision = {
            let s = &mut *state;
            s.sm.evaluate_outcome(&s.config, preset_snap.active_preset_id, &outcome)
        };
        self.apply_decision(&mut state, &decision, Some(preset_snap.revision))
            .await;
        self.sync_summary(&state);
        state.sm.status_snapshot(&state.config)
    }

    /// Immediately probes the current WLAN state and forces re-evaluation (preserving manual override).
    pub async fn refresh_wifi_status(&self) -> AutomationStatusSnapshot {
        let (probe_seq, outcome) = self.probe_now_sequenced().await;
        let mut state = self.state.lock().await;
        if probe_seq < state.min_probe_seq {
            return state.sm.status_snapshot(&state.config);
        }
        state.min_probe_seq = probe_seq;
        state.last_probe_seq = probe_seq;
        state.last_probe = Some(outcome.clone());
        let preset_snap = self.engine.list_presets();
        let decision = {
            let s = &mut *state;
            s.sm.refresh_evaluate_outcome(
                &s.config,
                preset_snap.active_preset_id,
                &outcome,
            )
        };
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
        let old_config = std::mem::replace(&mut state.config, saved);
        let (probe_seq, outcome) = self.probe_now_sequenced().await;
        state.min_probe_seq = state.min_probe_seq.max(probe_seq);
        state.last_probe_seq = probe_seq;
        state.last_probe = Some(outcome.clone());
        let preset_snap = self.engine.list_presets();
        let decision = {
            let s = &mut *state;
            s.sm.on_config_updated_with_outcome(
                &old_config,
                &s.config,
                preset_snap.active_preset_id,
                &outcome,
            )
        };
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
            let (probe_seq, outcome) = self.probe_now_sequenced().await;
            state.min_probe_seq = state.min_probe_seq.max(probe_seq);
            state.last_probe_seq = state.last_probe_seq.max(probe_seq);
            state.last_probe = Some(outcome.clone());
            state
                .sm
                .notify_manual_preset_switch_with_outcome(result.active_preset_id, &outcome);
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
    pub async fn emergency_unlock(&self) -> Result<()> {
        let mut state = self.state.lock().await;
        let unlock_res = self.engine.emergency_unlock().await;
        self.sync_after_emergency_unlock_locked(&mut state).await;
        unlock_res
    }

    async fn sync_after_emergency_unlock_locked(&self, state: &mut CoordinatorState) {
        let (probe_seq, outcome) = self.probe_now_sequenced().await;
        let finish_seq = self.next_seq();
        state.min_probe_seq = state.min_probe_seq.max(probe_seq);
        state.last_config_write_seq = state.last_config_write_seq.max(finish_seq);
        state.last_probe_seq = probe_seq;
        if let Ok(cfg) = self.engine.load_automation_config() {
            state.config = cfg;
        } else {
            state.config.enabled = false;
        }
        state.last_probe = Some(outcome.clone());
        let preset_snap = self.engine.list_presets();
        let _ = state.sm.evaluate_outcome(
            &state.config,
            preset_snap.active_preset_id,
            &outcome,
        );
        self.sync_summary(state);
    }

    async fn sync_after_backup_import_locked(
        &self,
        state: &mut CoordinatorState,
        committed_config: Option<AutomationConfig>,
    ) {
        let (probe_seq, outcome) = self.probe_now_sequenced().await;
        let finish_seq = self.next_seq();
        // Fence config writes through finish_seq while fencing WLAN probes only up to probe_seq
        // so newer WLAN events completed while the recovery probe was in flight are preserved.
        state.min_probe_seq = state.min_probe_seq.max(probe_seq);
        state.last_config_write_seq = state.last_config_write_seq.max(finish_seq);
        // Always reset the state machine so pre-backup match history, manual overrides, and
        // deferred config re-evals cannot leak into the restored state even if disk reload fails.
        state.sm = AutomationStateMachine::new();
        state.last_probe = Some(outcome.clone());
        state.last_probe_seq = probe_seq;

        let next_cfg = match committed_config {
            Some(cfg) => Ok(cfg),
            None => self.engine.load_automation_config(),
        };
        match next_cfg {
            Ok(cfg) => {
                state.config = cfg;
                let preset_snap = self.engine.list_presets();
                let decision = state.sm.evaluate_outcome(
                    &state.config,
                    preset_snap.active_preset_id,
                    &outcome,
                );
                self.apply_decision(state, &decision, Some(preset_snap.revision))
                    .await;
                self.sync_summary(state);
            }
            Err(err) => {
                let msg = format!("备份恢复后读取自动化配置失败，已暂停自动化：{err}");
                warn!("{}", msg);
                state.config = AutomationConfig::default();
                let preset_snap = self.engine.list_presets();
                let _ = state.sm.evaluate_outcome(
                    &state.config,
                    preset_snap.active_preset_id,
                    &outcome,
                );
                state
                    .sm
                    .record_switch_failure(&AutomationDecision::Noop, msg);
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
    use antlane_common::{AutomationFallback, ConfigPresetInput, WifiAutomationRule, DEFAULT_PRESET_ID};

    #[tokio::test]
    async fn coordinator_records_switch_failure_without_infinite_retry_until_refresh_or_edge() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-fail-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = AntlaneEngine::new_offline_for_test(dir.join("config.json"));
        engine.set_mock_wfp_sync_error_for_test(None);

        let missing_profile_id = Uuid::new_v4();
        let target_id = engine
            .save_preset(
                ConfigPresetInput {
                    id: None,
                    name: "BrokenLater".into(),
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

        // Point rule to a nonexistent preset? save_automation_config checks preset exists;
        // instead import a valid yaml, bind preset to it, then delete the yaml file so switch fails!
        engine
            .import_mihomo_local_yaml(
                "temp-sub".into(),
                "proxies:\n  - name: N1\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: pass\n".into(),
            )
            .await
            .unwrap();
        let prof_id = engine.list_mihomo_profiles().0[0].id;
        let _ = missing_profile_id;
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
            Arc::new(|| WlanProbeOutcome {
                wlan_supported: true,
                state: WlanProbeState::Connected {
                    ssids: vec!["Corp-5G".into()],
                },
            }),
        );

        let rule_id = Uuid::new_v4();
        // First save with automation disabled, remove subscription YAML, then enable automation via save_config
        // (or save enabled config while profile is present, wait: save_config immediately switches!).
        // Save disabled config first:
        coord
            .save_config(AutomationConfig {
                enabled: false,
                fallback: AutomationFallback::KeepCurrent,
                wifi_rules: vec![WifiAutomationRule {
                    id: rule_id,
                    enabled: true,
                    ssid: "Corp-5G".into(),
                    target_preset_id: target_id,
                }],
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
                wifi_rules: vec![WifiAutomationRule {
                    id: rule_id,
                    enabled: true,
                    ssid: "Corp-5G".into(),
                    target_preset_id: target_id,
                }],
            })
            .await
            .unwrap();
        assert!(snap1.runtime.last_error.is_some());
        assert_eq!(engine.get_status().await.active_preset_id, DEFAULT_PRESET_ID);
        assert!(engine.get_automation_runtime_summary().last_error.is_some());

        // Restore the YAML file, then verify evaluate_current_wlan does NOT retry in a loop on same SSID.
        std::fs::write(
            &yaml_path,
            "proxies:\n  - name: N1\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: pass\n",
        )
        .unwrap();
        let snap2 = coord.evaluate_current_wlan().await;
        assert!(snap2.runtime.last_error.is_some());
        assert_eq!(engine.get_status().await.active_preset_id, DEFAULT_PRESET_ID);

        // Explicit RefreshWifiStatus retries and succeeds cleanly.
        let snap3 = coord.refresh_wifi_status().await;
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

        let preset_b = engine
            .save_preset(
                ConfigPresetInput {
                    name: "PresetB".into(),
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
        let preset_c = engine
            .save_preset(
                ConfigPresetInput {
                    name: "PresetC".into(),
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

        let use_office = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let use_office_probe = Arc::clone(&use_office);
        let coord = Arc::new(AutomationCoordinator::new_with_probe(
            Arc::clone(&engine),
            Arc::new(move || WlanProbeOutcome {
                wlan_supported: true,
                state: if use_office_probe.load(std::sync::atomic::Ordering::SeqCst) {
                    WlanProbeState::Connected {
                        ssids: vec!["Office-5G".into()],
                    }
                } else {
                    WlanProbeState::Disconnected
                },
            }),
        ));
        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                wifi_rules: vec![WifiAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    ssid: "Office-5G".into(),
                    target_preset_id: preset_b,
                }],
            })
            .await
            .unwrap();
        assert_eq!(engine.get_status().await.active_preset_id, preset_b);

        for _ in 0..5 {
            // Reset manual_override_active = false and return active preset to preset_b.
            use_office.store(false, std::sync::atomic::Ordering::SeqCst);
            let _ = coord.evaluate_current_wlan().await;
            use_office.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = coord.evaluate_current_wlan().await;
            assert_eq!(engine.get_status().await.active_preset_id, preset_b);
            assert!(!coord.state.lock().await.sm.is_manual_override_active());

            let (manual_res, _refresh_res) = tokio::join!(
                coord.manual_switch_preset_for_caller(preset_c, true),
                coord.refresh_wifi_status()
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

        // Source backup: active preset Protected (Block), automation matches only Home with SwitchToDefault.
        let src_engine = Arc::new(AntlaneEngine::new_offline_for_test(src_dir.join("config.json")));
        src_engine.set_mock_wfp_sync_error_for_test(None);
        let protected_id = src_engine
            .save_preset(
                ConfigPresetInput {
                    name: "Protected".into(),
                    default_app_policy: antlane_common::DefaultAppPolicy::Block,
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
                wifi_rules: vec![WifiAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    ssid: "Home".into(),
                    target_preset_id: protected_id,
                }],
            })
            .await
            .unwrap();
        let backup_json = src_engine
            .export_backup(true, Some("BackupPass123!".into()), None, true)
            .await
            .unwrap();
        drop(src_engine);

        // Destination engine currently connected to Office matching an old rule.
        let dst_engine = Arc::new(AntlaneEngine::new_offline_for_test(dst_dir.join("config.json")));
        dst_engine.set_mock_wfp_sync_error_for_test(None);
        let old_work_id = dst_engine
            .save_preset(
                ConfigPresetInput {
                    name: "OldWork".into(),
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
        let coord = AutomationCoordinator::new_with_probe(
            Arc::clone(&dst_engine),
            Arc::new(|| WlanProbeOutcome {
                wlan_supported: true,
                state: WlanProbeState::Connected {
                    ssids: vec!["Office".into()],
                },
            }),
        );
        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                wifi_rules: vec![WifiAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    ssid: "Office".into(),
                    target_preset_id: old_work_id,
                }],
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
            antlane_common::DefaultAppPolicy::Block
        );

        coord.sync_after_backup_import().await;
        let final_status = dst_engine.get_status().await;
        assert_ne!(final_status.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(final_status.active_preset_name, "Protected");
        assert_eq!(
            final_status.active_default_policy,
            antlane_common::DefaultAppPolicy::Block
        );

        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);
    }

    #[tokio::test]
    async fn stale_out_of_order_wlan_probe_is_discarded_and_cannot_overwrite_manual_switch() {
        use std::sync::atomic::AtomicUsize;

        let dir = std::env::temp_dir().join(format!(
            "antlane-coord-ooo-probe-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(AntlaneEngine::new_offline_for_test(dir.join("config.json")));
        engine.set_mock_wfp_sync_error_for_test(None);

        let preset_office = engine
            .save_preset(
                ConfigPresetInput {
                    name: "Office".into(),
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
        let preset_home = engine
            .save_preset(
                ConfigPresetInput {
                    name: "Home".into(),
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
        let preset_manual = engine
            .save_preset(
                ConfigPresetInput {
                    name: "ManualC".into(),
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
                    0 => WlanProbeOutcome {
                        wlan_supported: true,
                        state: WlanProbeState::Disconnected,
                    },
                    1 => {
                        if let Some(tx) = p1_started.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = p1_release.lock().unwrap().take() {
                            let _ = rx.recv();
                        }
                        WlanProbeOutcome {
                            wlan_supported: true,
                            state: WlanProbeState::Connected {
                                ssids: vec!["Office".into()],
                            },
                        }
                    }
                    2 | 3 => WlanProbeOutcome {
                        wlan_supported: true,
                        state: WlanProbeState::Connected {
                            ssids: vec!["Home".into()],
                        },
                    },
                    _ => WlanProbeOutcome {
                        wlan_supported: true,
                        state: WlanProbeState::Connected {
                            ssids: vec!["Office".into()],
                        },
                    },
                }
            }),
        ));

        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                wifi_rules: vec![
                    WifiAutomationRule {
                        id: Uuid::new_v4(),
                        enabled: true,
                        ssid: "Office".into(),
                        target_preset_id: preset_office,
                    },
                    WifiAutomationRule {
                        id: Uuid::new_v4(),
                        enabled: true,
                        ssid: "Home".into(),
                        target_preset_id: preset_home,
                    },
                ],
            })
            .await
            .unwrap();

        // Start Probe 1 (Office) and wait until it is blocked inside probe_fn after taking seq.
        let coord_slow = Arc::clone(&coord);
        let slow_task = tokio::spawn(async move { coord_slow.evaluate_current_wlan().await });
        probe1_started_rx.await.unwrap();

        // Newer Probe 2 (Home) completes and switches to Home, followed by manual switch to ManualC.
        coord.evaluate_current_wlan().await;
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

        // Release stale Probe 1 (Office): must be discarded without clearing manual override or switching.
        probe1_release_tx.send(()).unwrap();
        let _ = slow_task.await.unwrap();
        assert_eq!(engine.get_status().await.active_preset_id, preset_manual);
        assert!(coord.is_manual_override_active().await);

        // A genuinely newer Probe 3 (Office) after manual switch is still honored on SSID edge.
        coord.evaluate_current_wlan().await;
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

        // Source backup: active preset Protected (Block), automation disabled.
        let src_engine = Arc::new(AntlaneEngine::new_offline_for_test(src_dir.join("config.json")));
        src_engine.set_mock_wfp_sync_error_for_test(None);
        let protected_id = src_engine
            .save_preset(
                ConfigPresetInput {
                    name: "Protected".into(),
                    default_app_policy: antlane_common::DefaultAppPolicy::Block,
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

        // Destination: automation enabled matching Office -> Default (Direct).
        let dst_engine = Arc::new(AntlaneEngine::new_offline_for_test(dst_dir.join("config.json")));
        dst_engine.set_mock_wfp_sync_error_for_test(None);
        let coord = Arc::new(AutomationCoordinator::new_with_probe(
            Arc::clone(&dst_engine),
            Arc::new(|| WlanProbeOutcome {
                wlan_supported: true,
                state: WlanProbeState::Connected {
                    ssids: vec!["Office".into()],
                },
            }),
        ));
        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                wifi_rules: vec![WifiAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    ssid: "Office".into(),
                    target_preset_id: DEFAULT_PRESET_ID,
                }],
            })
            .await
            .unwrap();

        let pre_import_rev = dst_engine.list_presets().revision;
        let (import_res, _eval_snap) = tokio::join!(
            coord.import_backup(backup_json, Some("BackupPass123!".into())),
            coord.evaluate_current_wlan()
        );
        import_res.unwrap();

        let final_status = dst_engine.get_status().await;
        assert_eq!(final_status.active_preset_name, "Protected");
        assert_eq!(
            final_status.active_default_policy,
            antlane_common::DefaultAppPolicy::Block
        );
        assert!(!final_status.automation.enabled);

        // Even directly invoking engine automation switch with the pre-import revision must be rejected.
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
                    default_app_policy: antlane_common::DefaultAppPolicy::Block,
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
                WlanProbeOutcome {
                    wlan_supported: true,
                    state: WlanProbeState::Disconnected,
                }
            }),
        ));

        let coord_import = Arc::clone(&coord);
        let import_task =
            tokio::spawn(async move { coord_import.import_backup(backup_json, Some("BackupPass123!".into())).await });
        // Wait until import_backup holds CoordinatorState lock and entered post-import sync probe.
        import_probe_entered_rx.await.unwrap();

        // Concurrently invoke save_config while import_backup holds the coordinator lock:
        // save_config allocates an earlier write_seq than import_backup's finish_seq.
        let coord_save = Arc::clone(&coord);
        let save_task = tokio::spawn(async move {
            coord_save
                .save_config(AutomationConfig {
                    enabled: true,
                    fallback: AutomationFallback::KeepCurrent,
                    wifi_rules: vec![],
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
        assert_eq!(
            status.active_default_policy,
            antlane_common::DefaultAppPolicy::Block
        );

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

        let preset_office = engine
            .save_preset(
                ConfigPresetInput {
                    name: "Office".into(),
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
        let preset_home = engine
            .save_preset(
                ConfigPresetInput {
                    name: "Home".into(),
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
        let preset_manual = engine
            .save_preset(
                ConfigPresetInput {
                    name: "ManualC".into(),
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
                    0 => WlanProbeOutcome {
                        wlan_supported: true,
                        state: WlanProbeState::Connected {
                            ssids: vec!["Office".into()],
                        },
                    },
                    1 => {
                        if let Some(tx) = entered.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release.lock().unwrap().take() {
                            let _ = rx.recv();
                        }
                        WlanProbeOutcome {
                            wlan_supported: true,
                            state: WlanProbeState::Connected {
                                ssids: vec!["Home".into()],
                            },
                        }
                    }
                    _ => WlanProbeOutcome {
                        wlan_supported: true,
                        state: WlanProbeState::Connected {
                            ssids: vec!["Home".into()],
                        },
                    },
                }
            }),
        ));

        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                wifi_rules: vec![
                    WifiAutomationRule {
                        id: Uuid::new_v4(),
                        enabled: true,
                        ssid: "Office".into(),
                        target_preset_id: preset_office,
                    },
                    WifiAutomationRule {
                        id: Uuid::new_v4(),
                        enabled: true,
                        ssid: "Home".into(),
                        target_preset_id: preset_home,
                    },
                ],
            })
            .await
            .unwrap();
        assert_eq!(engine.get_status().await.active_preset_id, preset_office);

        // Network changes to Home, but its probe stalls before returning.
        let coord_slow = Arc::clone(&coord);
        let slow_home_task = tokio::spawn(async move { coord_slow.evaluate_current_wlan().await });
        home_probe_entered_rx.await.unwrap();

        // User manually switches to ManualC while already physically connected to Home.
        assert!(
            coord
                .manual_switch_preset_for_caller(preset_manual, true)
                .await
                .unwrap()
                .committed
        );
        assert_eq!(coord.get_status().await.runtime.current_ssids, vec!["Home"]);
        assert!(coord.is_manual_override_active().await);

        // Stalled Home probe completes and is discarded; refreshing on Home must preserve ManualC.
        home_probe_release_tx.send(()).unwrap();
        let _ = slow_home_task.await.unwrap();
        let refreshed = coord.refresh_wifi_status().await;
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
                    default_app_policy: antlane_common::DefaultAppPolicy::Block,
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
            Arc::new(|| WlanProbeOutcome {
                wlan_supported: true,
                state: WlanProbeState::Connected {
                    ssids: vec!["Office".into()],
                },
            }),
        );
        coord
            .save_config(AutomationConfig {
                enabled: true,
                fallback: AutomationFallback::KeepCurrent,
                wifi_rules: vec![WifiAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    ssid: "Office".into(),
                    target_preset_id: DEFAULT_PRESET_ID,
                }],
            })
            .await
            .unwrap();

        dst_engine
            .import_backup(backup_json, Some("BackupPass123!".into()))
            .await
            .unwrap();

        // Lock automation.json before coordinator sync runs to simulate transient read failure.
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
        assert!(snap.config.wifi_rules.is_empty());
        assert!(snap.runtime.last_error.is_some());
        assert!(!dst_engine.get_automation_runtime_summary().enabled);

        // Subsequent WLAN evaluations must NOT run stale pre-backup Office -> Default/Direct rules.
        coord.evaluate_current_wlan().await;
        let status = dst_engine.get_status().await;
        assert_eq!(status.active_preset_name, "Protected");
        assert_eq!(
            status.active_default_policy,
            antlane_common::DefaultAppPolicy::Block
        );

        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);
    }

    #[tokio::test]
    async fn wlan_event_newer_than_backup_recovery_probe_is_not_discarded() {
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

        // Backup: Default (Direct) active, automation Office -> Protected (Block).
        let src_engine = Arc::new(AntlaneEngine::new_offline_for_test(src_dir.join("config.json")));
        src_engine.set_mock_wfp_sync_error_for_test(None);
        let protected_id = src_engine
            .save_preset(
                ConfigPresetInput {
                    name: "Protected".into(),
                    default_app_policy: antlane_common::DefaultAppPolicy::Block,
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
                wifi_rules: vec![WifiAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    ssid: "Office".into(),
                    target_preset_id: protected_id,
                }],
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
                        WlanProbeOutcome {
                            wlan_supported: true,
                            state: WlanProbeState::Connected {
                                ssids: vec!["Home".into()],
                            },
                        }
                    }
                    _ => {
                        if let Some(tx) = new_probed.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        WlanProbeOutcome {
                            wlan_supported: true,
                            state: WlanProbeState::Connected {
                                ssids: vec!["Office".into()],
                            },
                        }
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

        // While recovery probe (Home) is in flight, a newer WLAN transition (Office) completes its probe.
        let coord_eval = Arc::clone(&coord);
        let eval_task = tokio::spawn(async move { coord_eval.evaluate_current_wlan().await });
        newer_probed_rx.await.unwrap();

        // Release recovery probe after the newer probe completed -> newer probe must still run next!
        recovery_release_tx.send(()).unwrap();
        import_task.await.unwrap().unwrap();
        let _ = eval_task.await.unwrap();

        let status = dst_engine.get_status().await;
        assert_eq!(status.active_preset_name, "Protected");
        assert_eq!(
            status.active_default_policy,
            antlane_common::DefaultAppPolicy::Block
        );
        assert_eq!(status.automation.current_ssids, vec!["Office"]);

        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&dst_dir);
    }
}
