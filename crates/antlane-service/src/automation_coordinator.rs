use antlane_common::{
    AutomationConfig, AutomationStatusSnapshot, WlanProbeState,
};
use antlane_core::automation::{
    normalize_and_validate_automation_config, AutomationDecision, AutomationStateMachine,
};
use antlane_core::wifi_watcher::{probe_wlan_state, WlanProbeOutcome};
use antlane_core::AntlaneEngine;
use anyhow::Result;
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
}

/// Coordinates the service-side `AutomationStateMachine`, live WLAN probing,
/// and `AntlaneEngine` preset switching.
pub struct AutomationCoordinator {
    engine: Arc<AntlaneEngine>,
    probe_fn: WlanProbeFn,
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
            state: Mutex::new(CoordinatorState {
                config,
                sm,
                last_probe: None,
            }),
        }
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

    async fn apply_decision(&self, state: &mut CoordinatorState, decision: &AutomationDecision) {
        match decision {
            AutomationDecision::Noop => {}
            AutomationDecision::SwitchPreset {
                preset_id,
                matched_rule_id,
            } => match self.engine.switch_preset_from_automation(*preset_id).await {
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
                match self.engine.switch_preset_from_automation(*preset_id).await {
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
        let outcome = self.probe_now().await;
        let mut state = self.state.lock().await;
        state.last_probe = Some(outcome.clone());
        let active_preset_id = self.engine.list_presets().active_preset_id;
        let decision = {
            let s = &mut *state;
            s.sm.evaluate_outcome(&s.config, active_preset_id, &outcome)
        };
        self.apply_decision(&mut state, &decision).await;
        self.sync_summary(&state);
        state.sm.status_snapshot(&state.config)
    }

    /// Immediately probes the current WLAN state and forces re-evaluation (preserving manual override).
    pub async fn refresh_wifi_status(&self) -> AutomationStatusSnapshot {
        let outcome = self.probe_now().await;
        let mut state = self.state.lock().await;
        state.last_probe = Some(outcome.clone());
        let active_preset_id = self.engine.list_presets().active_preset_id;
        let decision = {
            let s = &mut *state;
            s.sm.refresh_evaluate_outcome(&s.config, active_preset_id, &outcome)
        };
        self.apply_decision(&mut state, &decision).await;
        self.sync_summary(&state);
        state.sm.status_snapshot(&state.config)
    }

    /// Persists updated automation configuration, clears affected manual overrides,
    /// and immediately re-evaluates against the current WLAN state.
    pub async fn save_config(&self, config: AutomationConfig) -> Result<AutomationStatusSnapshot> {
        let normalized = normalize_and_validate_automation_config(config)?;
        let outcome = self.probe_now().await;
        let mut state = self.state.lock().await;
        let saved = self.engine.save_automation_config(normalized).await?;
        let old_config = std::mem::replace(&mut state.config, saved);
        state.last_probe = Some(outcome.clone());
        let active_preset_id = self.engine.list_presets().active_preset_id;
        let decision = {
            let s = &mut *state;
            s.sm.on_config_updated_with_outcome(
                &old_config,
                &s.config,
                active_preset_id,
                &outcome,
            )
        };
        self.apply_decision(&mut state, &decision).await;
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
            state.sm.notify_manual_preset_switch(result.active_preset_id);
            self.sync_summary(&state);
        }
        Ok(result)
    }

    /// Synchronizes coordinator state after an emergency unlock disabled `automation.json`.
    pub async fn sync_after_emergency_unlock(&self) {
        let outcome = self.probe_now().await;
        let mut state = self.state.lock().await;
        if let Ok(cfg) = self.engine.load_automation_config() {
            state.config = cfg;
        } else {
            state.config.enabled = false;
        }
        state.last_probe = Some(outcome.clone());
        let active_preset_id = self.engine.list_presets().active_preset_id;
        {
            let s = &mut *state;
            let _ = s.sm.evaluate_outcome(&s.config, active_preset_id, &outcome);
        }
        self.sync_summary(&state);
    }

    /// Synchronizes coordinator state after a backup import replaced `automation.json`.
    pub async fn sync_after_backup_import(&self) {
        let outcome = self.probe_now().await;
        let mut state = self.state.lock().await;
        if let Ok(cfg) = self.engine.load_automation_config() {
            let old_config = std::mem::replace(&mut state.config, cfg);
            state.last_probe = Some(outcome.clone());
            let active_preset_id = self.engine.list_presets().active_preset_id;
            let decision = {
                let s = &mut *state;
                s.sm.on_config_updated_with_outcome(
                    &old_config,
                    &s.config,
                    active_preset_id,
                    &outcome,
                )
            };
            self.apply_decision(&mut state, &decision).await;
            self.sync_summary(&state);
        }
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
}
