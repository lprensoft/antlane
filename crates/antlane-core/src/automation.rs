use crate::engine::{harden_program_data_dir, harden_program_data_path};
use crate::wifi_watcher::WlanProbeOutcome;
use antlane_common::{
    AutomationConfig, AutomationFallback, AutomationRuntimeStatus, AutomationRuntimeSummary,
    AutomationStatusSnapshot, WifiAutomationRule, WlanProbeState, DEFAULT_PRESET_ID,
};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::mpsc;
use uuid::Uuid;

pub const WLAN_EVENT_DEBOUNCE_MS: u64 = 1500;
pub const WLAN_EVENT_DEBOUNCE: Duration = Duration::from_millis(WLAN_EVENT_DEBOUNCE_MS);
pub const MAX_WIFI_AUTOMATION_RULES: usize = 128;
pub const MAX_SSID_CHARS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutomationDecision {
    Noop,
    SwitchPreset {
        preset_id: Uuid,
        matched_rule_id: Option<Uuid>,
    },
    FallbackToDefault {
        preset_id: Uuid,
    },
}

pub fn automation_config_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(|p| p.join("automation.json"))
        .unwrap_or_else(|| PathBuf::from("automation.json"))
}

pub fn default_automation_config_path() -> PathBuf {
    if let Ok(program_data) = std::env::var("ProgramData") {
        return PathBuf::from(program_data)
            .join("Antlane")
            .join("automation.json");
    }
    PathBuf::from("config").join("automation.json")
}

pub fn normalize_ssid(ssid: &str) -> Option<String> {
    let cleaned = ssid.trim().trim_end_matches('\0').trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

pub fn normalize_ssids(ssids: &[String]) -> BTreeSet<String> {
    ssids
        .iter()
        .filter_map(|s| normalize_ssid(s))
        .collect::<BTreeSet<String>>()
}

pub fn normalize_and_validate_automation_config(
    mut config: AutomationConfig,
) -> Result<AutomationConfig> {
    if config.wifi_rules.len() > MAX_WIFI_AUTOMATION_RULES {
        bail!(
            "Wi-Fi 自动化规则数量超过上限 ({MAX_WIFI_AUTOMATION_RULES})"
        );
    }
    for rule in &mut config.wifi_rules {
        if rule.id.is_nil() {
            rule.id = Uuid::new_v4();
        }
        let Some(ssid) = normalize_ssid(&rule.ssid) else {
            bail!("Wi-Fi 规则名称（SSID）不能为空");
        };
        if ssid.chars().count() > MAX_SSID_CHARS {
            bail!("Wi-Fi SSID 长度不能超过 {MAX_SSID_CHARS} 个字符");
        }
        if ssid.chars().any(|c| c.is_control()) {
            bail!("Wi-Fi SSID 不能包含控制字符");
        }
        rule.ssid = ssid;
    }
    Ok(config)
}

pub fn load_automation_config(path: &Path) -> Result<AutomationConfig> {
    if !path.exists() {
        return Ok(AutomationConfig::default());
    }
    let text = fs::read_to_string(path)
        .with_context(|| format!("读取自动化配置 {} 失败", path.display()))?;
    let cfg: AutomationConfig = serde_json::from_str(&text)
        .with_context(|| format!("解析自动化配置 {} 失败", path.display()))?;
    Ok(cfg)
}

pub fn save_automation_config(path: &Path, config: &AutomationConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
            harden_program_data_dir(parent);
        }
    }
    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = parent_dir.join(format!(
        "automation.{}.{}.json.tmp",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let json = serde_json::to_string_pretty(config)?;
    fs::write(&tmp, json.as_bytes()).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        anyhow!("写入临时自动化配置 {} 失败: {}", tmp.display(), e)
    })?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(anyhow!(
            "原子替换自动化配置 {} 失败: {}",
            path.display(),
            e
        ));
    }
    harden_program_data_path(path);
    Ok(())
}

/// Pure helper that disables automation safely during emergency unlock without dropping saved rules.
pub fn disable_automation_config(config: &mut AutomationConfig) -> bool {
    if config.enabled {
        config.enabled = false;
        true
    } else {
        false
    }
}

/// Persists `automation.enabled = false` to `path` if the file exists and is currently enabled.
pub fn disable_automation_for_emergency_unlock(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let mut cfg = load_automation_config(path)?;
    if !disable_automation_config(&mut cfg) {
        return Ok(false);
    }
    save_automation_config(path, &cfg)?;
    Ok(true)
}

pub fn find_matching_rule<'a>(
    config: &'a AutomationConfig,
    ssids: &BTreeSet<String>,
) -> Option<&'a WifiAutomationRule> {
    if ssids.is_empty() {
        return None;
    }
    config.wifi_rules.iter().find(|rule| {
        rule.enabled
            && normalize_ssid(&rule.ssid)
                .as_deref()
                .is_some_and(|ssid| ssids.contains(ssid))
    })
}

fn infer_wlan_supported(state: &WlanProbeState) -> bool {
    match state {
        WlanProbeState::Connected { .. } | WlanProbeState::Disconnected => true,
        WlanProbeState::Unavailable { reason } => {
            !reason.starts_with("no_wireless_interface")
                && !reason.starts_with("wlansvc_unavailable")
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AutomationStateMachine {
    last_evaluated_ssids: Option<BTreeSet<String>>,
    last_matched_rule_id: Option<Uuid>,
    manual_override_active: bool,
    pending_config_reeval_baseline: Option<AutomationConfig>,
    pending_manual_override_clear: bool,
    runtime_status: AutomationRuntimeStatus,
    last_triggered_rule_label: Option<String>,
    last_error_from_switch: bool,
}

impl AutomationStateMachine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_evaluated_ssids(&self) -> Option<&BTreeSet<String>> {
        self.last_evaluated_ssids.as_ref()
    }

    pub fn last_matched_rule_id(&self) -> Option<Uuid> {
        self.last_matched_rule_id
    }

    pub fn is_manual_override_active(&self) -> bool {
        self.manual_override_active
    }

    pub fn runtime_status(&self) -> &AutomationRuntimeStatus {
        &self.runtime_status
    }

    pub fn runtime_summary(&self, config: &AutomationConfig) -> AutomationRuntimeSummary {
        let last_triggered_rule = self.last_matched_rule_id.and_then(|rule_id| {
            config
                .wifi_rules
                .iter()
                .find(|r| r.id == rule_id)
                .map(|r| r.ssid.clone())
                .or_else(|| self.last_triggered_rule_label.clone())
        });
        AutomationRuntimeSummary {
            enabled: config.enabled,
            wlan_state: self.runtime_status.wlan_state.clone(),
            current_ssids: self.runtime_status.current_ssids.clone(),
            last_triggered_rule,
            last_error: self.runtime_status.last_error.clone(),
        }
    }

    pub fn status_snapshot(&self, config: &AutomationConfig) -> AutomationStatusSnapshot {
        AutomationStatusSnapshot {
            config: config.clone(),
            runtime: self.runtime_status.clone(),
        }
    }

    /// Marks that the user manually switched the active preset while the current SSID set
    /// remains unchanged, suppressing automatic pull-back until a network edge or config update.
    pub fn notify_manual_preset_switch(&mut self, _active_preset_id: Uuid) {
        self.manual_override_active = true;
        self.pending_config_reeval_baseline = None;
        self.pending_manual_override_clear = false;
    }

    /// Marks that the user manually switched the active preset and binds the override to the
    /// live WLAN probe snapshot so an in-flight network transition is recorded as the baseline.
    pub fn notify_manual_preset_switch_with_outcome(
        &mut self,
        active_preset_id: Uuid,
        probe: &WlanProbeOutcome,
    ) {
        self.notify_manual_preset_switch(active_preset_id);
        self.runtime_status.wlan_supported = probe.wlan_supported;
        match &probe.state {
            WlanProbeState::Connected { ssids } => {
                let set = normalize_ssids(ssids);
                let sorted: Vec<String> = set.iter().cloned().collect();
                self.runtime_status.wlan_state = Some(WlanProbeState::Connected {
                    ssids: sorted.clone(),
                });
                self.runtime_status.current_ssid = sorted.first().cloned();
                self.runtime_status.current_ssids = sorted;
                self.last_evaluated_ssids = Some(set);
                if !self.last_error_from_switch {
                    self.runtime_status.last_error = None;
                }
            }
            WlanProbeState::Disconnected => {
                self.runtime_status.wlan_state = Some(WlanProbeState::Disconnected);
                self.runtime_status.current_ssids.clear();
                self.runtime_status.current_ssid = None;
                self.last_evaluated_ssids = Some(BTreeSet::new());
                if !self.last_error_from_switch {
                    self.runtime_status.last_error = None;
                }
            }
            WlanProbeState::Unavailable { reason } => {
                self.runtime_status.wlan_state = Some(WlanProbeState::Unavailable {
                    reason: reason.clone(),
                });
                self.runtime_status.current_ssids.clear();
                self.runtime_status.current_ssid = None;
                self.runtime_status.last_error = Some(reason.clone());
                self.last_error_from_switch = false;
            }
        }
    }

    pub fn evaluate(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        probe: &WlanProbeState,
    ) -> AutomationDecision {
        let outcome = WlanProbeOutcome {
            wlan_supported: infer_wlan_supported(probe),
            state: probe.clone(),
        };
        self.evaluate_outcome_inner(config, active_preset_id, &outcome, false)
    }

    pub fn evaluate_outcome(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        probe: &WlanProbeOutcome,
    ) -> AutomationDecision {
        self.evaluate_outcome_inner(config, active_preset_id, probe, false)
    }

    /// Re-evaluates against `probe` even if the SSID set has not changed (e.g. manual Refresh
    /// button or after fixing a missing subscription), while still respecting `manual_override_active`.
    pub fn refresh_evaluate(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        probe: &WlanProbeState,
    ) -> AutomationDecision {
        let outcome = WlanProbeOutcome {
            wlan_supported: infer_wlan_supported(probe),
            state: probe.clone(),
        };
        self.evaluate_outcome_inner(config, active_preset_id, &outcome, true)
    }

    pub fn refresh_evaluate_outcome(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        probe: &WlanProbeOutcome,
    ) -> AutomationDecision {
        self.evaluate_outcome_inner(config, active_preset_id, probe, true)
    }

    /// Clears `manual_override_active` and forces immediate evaluation against `probe`.
    pub fn force_re_evaluate(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        probe: &WlanProbeState,
    ) -> AutomationDecision {
        self.manual_override_active = false;
        self.pending_config_reeval_baseline = None;
        self.pending_manual_override_clear = false;
        self.last_evaluated_ssids = None;
        let outcome = WlanProbeOutcome {
            wlan_supported: infer_wlan_supported(probe),
            state: probe.clone(),
        };
        self.evaluate_outcome_inner(config, active_preset_id, &outcome, true)
    }

    /// Clears `manual_override_active` for rules affected by a configuration update and
    /// immediately re-evaluates against the current `WlanProbeState`.
    pub fn on_config_updated(
        &mut self,
        old_config: &AutomationConfig,
        new_config: &AutomationConfig,
        active_preset_id: Uuid,
        probe: &WlanProbeState,
    ) -> AutomationDecision {
        let outcome = WlanProbeOutcome {
            wlan_supported: infer_wlan_supported(probe),
            state: probe.clone(),
        };
        self.on_config_updated_with_outcome(old_config, new_config, active_preset_id, &outcome)
    }

    pub fn on_config_updated_with_outcome(
        &mut self,
        old_config: &AutomationConfig,
        new_config: &AutomationConfig,
        active_preset_id: Uuid,
        probe: &WlanProbeOutcome,
    ) -> AutomationDecision {
        if matches!(probe.state, WlanProbeState::Unavailable { .. }) {
            if !new_config.enabled {
                self.manual_override_active = false;
                self.last_evaluated_ssids = None;
                self.last_matched_rule_id = None;
                self.runtime_status.last_matched_rule_id = None;
                self.last_triggered_rule_label = None;
                self.pending_config_reeval_baseline = None;
                self.pending_manual_override_clear = false;
                return self.evaluate_outcome_inner(new_config, active_preset_id, probe, true);
            }
            if !old_config.enabled {
                self.pending_manual_override_clear = true;
            }
            self.pending_config_reeval_baseline
                .get_or_insert_with(|| old_config.clone());
            return self.evaluate_outcome_inner(new_config, active_preset_id, probe, true);
        }
        let force_clear_override = std::mem::take(&mut self.pending_manual_override_clear);
        let effective_baseline = self
            .pending_config_reeval_baseline
            .take()
            .unwrap_or_else(|| old_config.clone());
        if force_clear_override
            || should_clear_manual_override_on_config_update(
                &effective_baseline,
                new_config,
                &probe.state,
            )
        {
            self.manual_override_active = false;
        }
        self.evaluate_outcome_inner(new_config, active_preset_id, probe, true)
    }

    pub fn record_switch_success(
        &mut self,
        decision: &AutomationDecision,
        config: &AutomationConfig,
        now_ms: u64,
    ) {
        match decision {
            AutomationDecision::Noop => {}
            AutomationDecision::SwitchPreset {
                preset_id,
                matched_rule_id,
            } => {
                self.last_matched_rule_id = *matched_rule_id;
                self.runtime_status.last_matched_rule_id = *matched_rule_id;
                self.runtime_status.last_switched_preset_id = Some(*preset_id);
                self.runtime_status.last_switch_at_ms = Some(now_ms);
                self.runtime_status.last_error = None;
                self.last_error_from_switch = false;
                self.last_triggered_rule_label = matched_rule_id.and_then(|id| {
                    config
                        .wifi_rules
                        .iter()
                        .find(|r| r.id == id)
                        .and_then(|r| normalize_ssid(&r.ssid))
                });
            }
            AutomationDecision::FallbackToDefault { preset_id } => {
                self.last_matched_rule_id = None;
                self.runtime_status.last_matched_rule_id = None;
                self.runtime_status.last_switched_preset_id = Some(*preset_id);
                self.runtime_status.last_switch_at_ms = Some(now_ms);
                self.runtime_status.last_error = None;
                self.last_error_from_switch = false;
                self.last_triggered_rule_label = None;
            }
        }
    }

    pub fn record_switch_failure(
        &mut self,
        _decision: &AutomationDecision,
        error: impl Into<String>,
    ) {
        self.runtime_status.last_error = Some(error.into());
        self.last_error_from_switch = true;
    }

    fn evaluate_outcome_inner(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        probe: &WlanProbeOutcome,
        force_re_eval: bool,
    ) -> AutomationDecision {
        self.runtime_status.wlan_supported = probe.wlan_supported;

        let ssids_set = match &probe.state {
            WlanProbeState::Unavailable { reason } => {
                self.runtime_status.wlan_state = Some(WlanProbeState::Unavailable {
                    reason: reason.clone(),
                });
                self.runtime_status.current_ssids.clear();
                self.runtime_status.current_ssid = None;
                self.runtime_status.last_error = Some(reason.clone());
                self.last_error_from_switch = false;
                if !config.enabled {
                    self.last_evaluated_ssids = None;
                    self.last_matched_rule_id = None;
                    self.manual_override_active = false;
                    self.pending_config_reeval_baseline = None;
                    self.pending_manual_override_clear = false;
                    self.runtime_status.last_matched_rule_id = None;
                    self.last_triggered_rule_label = None;
                }
                // Preserve last_evaluated_ssids, last_matched_rule_id, and manual_override_active while enabled.
                return AutomationDecision::Noop;
            }
            WlanProbeState::Connected { ssids } => {
                let set = normalize_ssids(ssids);
                let sorted: Vec<String> = set.iter().cloned().collect();
                self.runtime_status.wlan_state = Some(WlanProbeState::Connected {
                    ssids: sorted.clone(),
                });
                self.runtime_status.current_ssid = sorted.first().cloned();
                self.runtime_status.current_ssids = sorted;
                set
            }
            WlanProbeState::Disconnected => {
                self.runtime_status.wlan_state = Some(WlanProbeState::Disconnected);
                self.runtime_status.current_ssids.clear();
                self.runtime_status.current_ssid = None;
                BTreeSet::new()
            }
        };

        if !config.enabled {
            self.runtime_status.last_error = None;
            self.last_error_from_switch = false;
            self.last_evaluated_ssids = None;
            self.last_matched_rule_id = None;
            self.manual_override_active = false;
            self.pending_config_reeval_baseline = None;
            self.pending_manual_override_clear = false;
            self.runtime_status.last_matched_rule_id = None;
            self.last_triggered_rule_label = None;
            return AutomationDecision::Noop;
        }

        let ssids_changed = self.last_evaluated_ssids.as_ref() != Some(&ssids_set);
        if ssids_changed {
            self.manual_override_active = false;
        }
        let mut effective_force_re_eval = force_re_eval;
        if std::mem::take(&mut self.pending_manual_override_clear) {
            effective_force_re_eval = true;
            self.manual_override_active = false;
        }
        if let Some(baseline_config) = self.pending_config_reeval_baseline.take() {
            effective_force_re_eval = true;
            if should_clear_manual_override_on_config_update(&baseline_config, config, &probe.state) {
                self.manual_override_active = false;
            }
        }

        if !ssids_changed && !effective_force_re_eval {
            if !self.last_error_from_switch {
                self.runtime_status.last_error = None;
            }
            return AutomationDecision::Noop;
        }

        if self.manual_override_active {
            if !self.last_error_from_switch {
                self.runtime_status.last_error = None;
            }
            self.last_evaluated_ssids = Some(ssids_set);
            return AutomationDecision::Noop;
        }

        self.runtime_status.last_error = None;
        self.last_error_from_switch = false;
        let matched_rule = find_matching_rule(config, &ssids_set);
        self.last_evaluated_ssids = Some(ssids_set);

        if let Some(rule) = matched_rule {
            if rule.target_preset_id != active_preset_id {
                return AutomationDecision::SwitchPreset {
                    preset_id: rule.target_preset_id,
                    matched_rule_id: Some(rule.id),
                };
            }
            self.last_matched_rule_id = Some(rule.id);
            self.runtime_status.last_matched_rule_id = Some(rule.id);
            self.last_triggered_rule_label = normalize_ssid(&rule.ssid);
            return AutomationDecision::Noop;
        }

        if self.last_matched_rule_id.is_some()
            && config.fallback == AutomationFallback::SwitchToDefault
        {
            if active_preset_id != DEFAULT_PRESET_ID {
                return AutomationDecision::FallbackToDefault {
                    preset_id: DEFAULT_PRESET_ID,
                };
            }
        }

        self.last_matched_rule_id = None;
        self.runtime_status.last_matched_rule_id = None;
        self.last_triggered_rule_label = None;
        AutomationDecision::Noop
    }
}

fn should_clear_manual_override_on_config_update(
    old_config: &AutomationConfig,
    new_config: &AutomationConfig,
    probe: &WlanProbeState,
) -> bool {
    if !old_config.enabled && new_config.enabled {
        return true;
    }
    let ssids_set = match probe {
        WlanProbeState::Connected { ssids } => normalize_ssids(ssids),
        WlanProbeState::Disconnected => BTreeSet::new(),
        WlanProbeState::Unavailable { .. } => return false,
    };

    let old_match = find_matching_rule(old_config, &ssids_set);
    let new_match = find_matching_rule(new_config, &ssids_set);

    match (old_match, new_match) {
        (None, None) => old_config.fallback != new_config.fallback,
        (Some(_), None) | (None, Some(_)) => true,
        (Some(old_rule), Some(new_rule)) => {
            old_rule.id != new_rule.id
                || normalize_ssid(&old_rule.ssid) != normalize_ssid(&new_rule.ssid)
                || old_rule.target_preset_id != new_rule.target_preset_id
        }
    }
}

/// Waits for an initial raw WLAN event on `rx` and then coalesces any burst of follow-up
/// events within a trailing `debounce` quiet window (`WLAN_EVENT_DEBOUNCE` = 1500ms).
/// Returns `None` if `rx` is closed while idle; returns `Some(count)` once the quiet
/// window elapses (or immediately if `rx` closes while a pending batch is coalescing).
pub async fn wait_debounced_wlan_batch<T>(
    rx: &mut mpsc::Receiver<T>,
    debounce: Duration,
) -> Option<usize> {
    rx.recv().await?;
    let mut count = 1usize;
    let sleep = tokio::time::sleep_until(tokio::time::Instant::now() + debounce);
    tokio::pin!(sleep);

    loop {
        tokio::select! {
            _ = &mut sleep => {
                return Some(count);
            }
            maybe_ev = rx.recv() => {
                match maybe_ev {
                    Some(_) => {
                        count += 1;
                        sleep.as_mut().reset(tokio::time::Instant::now() + debounce);
                    }
                    None => {
                        return Some(count);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antlane_common::{is_wifi_permission_required, WIFI_PERMISSION_REQUIRED};

    fn make_rule(ssid: &str, target_preset_id: Uuid) -> WifiAutomationRule {
        WifiAutomationRule {
            id: Uuid::new_v4(),
            enabled: true,
            ssid: ssid.to_string(),
            target_preset_id,
        }
    }

    #[test]
    fn load_save_and_emergency_unlock_automation_config_round_trip() {
        let dir = std::env::temp_dir().join(format!("antlane-auto-test-{}", Uuid::new_v4()));
        let cfg_path = dir.join("config.json");
        let auto_path = automation_config_path(&cfg_path);

        // Missing file returns default disabled config
        let initial = load_automation_config(&auto_path).unwrap();
        assert_eq!(initial, AutomationConfig::default());

        let work_preset = Uuid::new_v4();
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::SwitchToDefault,
            wifi_rules: vec![make_rule("Office-5G", work_preset)],
        };
        save_automation_config(&auto_path, &cfg).unwrap();
        let loaded = load_automation_config(&auto_path).unwrap();
        assert_eq!(loaded, cfg);

        // Emergency unlock disables automation while preserving rules and fallback
        assert!(disable_automation_for_emergency_unlock(&auto_path).unwrap());
        let unlocked = load_automation_config(&auto_path).unwrap();
        assert!(!unlocked.enabled);
        assert_eq!(unlocked.fallback, AutomationFallback::SwitchToDefault);
        assert_eq!(unlocked.wifi_rules.len(), 1);
        assert_eq!(unlocked.wifi_rules[0].ssid, "Office-5G");

        // Second emergency unlock call is idempotent
        assert!(!disable_automation_for_emergency_unlock(&auto_path).unwrap());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unavailable_state_never_switches_or_fallbacks_and_preserves_permission_hint() {
        let work_preset = Uuid::new_v4();
        let rule = make_rule("Office-5G", work_preset);
        let rule_id = rule.id;
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::SwitchToDefault,
            wifi_rules: vec![rule],
        };

        let mut sm = AutomationStateMachine::new();
        let connected = WlanProbeState::Connected {
            ssids: vec!["Office-5G".into()],
        };
        let d1 = sm.evaluate(&cfg, DEFAULT_PRESET_ID, &connected);
        assert_eq!(
            d1,
            AutomationDecision::SwitchPreset {
                preset_id: work_preset,
                matched_rule_id: Some(rule_id),
            }
        );
        sm.record_switch_success(&d1, &cfg, 1000);

        // User manually overrides on Office-5G
        let other_preset = Uuid::new_v4();
        sm.notify_manual_preset_switch(other_preset);
        assert!(sm.is_manual_override_active());

        // ERROR_ACCESS_DENIED -> Unavailable: MUST NOT trigger fallback to Default,
        // and MUST preserve last_matched_rule_id and manual_override_active.
        let denied = WlanProbeState::Unavailable {
            reason: format!("{WIFI_PERMISSION_REQUIRED}: access denied (win32 error 5)"),
        };
        let d2 = sm.evaluate(&cfg, other_preset, &denied);
        assert_eq!(d2, AutomationDecision::Noop);
        assert_eq!(sm.last_matched_rule_id(), Some(rule_id));
        assert!(sm.is_manual_override_active());
        assert!(sm.runtime_status().wlan_supported);
        assert!(sm
            .runtime_status()
            .last_error
            .as_deref()
            .is_some_and(is_wifi_permission_required));

        // No NIC -> Unavailable with wlan_supported = false, still no fallback
        let no_nic = WlanProbeState::Unavailable {
            reason: "no_wireless_interface: none".into(),
        };
        let d3 = sm.evaluate(&cfg, other_preset, &no_nic);
        assert_eq!(d3, AutomationDecision::Noop);
        assert!(!sm.runtime_status().wlan_supported);
        assert_eq!(sm.last_matched_rule_id(), Some(rule_id));
        assert!(sm.is_manual_override_active());

        // Transient recovery back to same Office-5G preserves manual override and clears transient probe error
        let d4 = sm.evaluate(&cfg, other_preset, &connected);
        assert_eq!(d4, AutomationDecision::Noop);
        assert!(sm.is_manual_override_active());
        assert_eq!(sm.runtime_status().last_error, None);
    }

    #[test]
    fn multi_nic_connected_matches_first_enabled_rule_in_list_order() {
        let preset_a = Uuid::new_v4();
        let preset_b = Uuid::new_v4();
        let disabled_rule = WifiAutomationRule {
            id: Uuid::new_v4(),
            enabled: false,
            ssid: "Home-5G".into(),
            target_preset_id: Uuid::new_v4(),
        };
        let rule_office = make_rule("Office-5G", preset_a);
        let rule_corp = make_rule("Corp-Guest", preset_b);
        let office_id = rule_office.id;

        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![disabled_rule, rule_office, rule_corp],
        };

        let mut sm = AutomationStateMachine::new();
        // Multi-NIC connected to all three SSIDs; disabled rule is skipped, rule_office wins over rule_corp
        let probe = WlanProbeState::Connected {
            ssids: vec![
                "Corp-Guest".into(),
                "Home-5G".into(),
                "Office-5G\0".into(),
                "Office-5G".into(),
            ],
        };
        let decision = sm.evaluate(&cfg, DEFAULT_PRESET_ID, &probe);
        assert_eq!(
            decision,
            AutomationDecision::SwitchPreset {
                preset_id: preset_a,
                matched_rule_id: Some(office_id),
            }
        );
        assert_eq!(
            sm.runtime_status().current_ssids,
            vec!["Corp-Guest", "Home-5G", "Office-5G"]
        );
    }

    #[test]
    fn immediate_re_evaluation_on_config_save_and_selective_override_clear() {
        let preset_work = Uuid::new_v4();
        let preset_lab = Uuid::new_v4();
        let preset_manual = Uuid::new_v4();
        let mut rule_work = make_rule("Office-5G", preset_work);
        let rule_home = make_rule("Home-5G", Uuid::new_v4());

        let old_cfg = AutomationConfig {
            enabled: false,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![rule_work.clone(), rule_home.clone()],
        };
        let probe = WlanProbeState::Connected {
            ssids: vec!["Office-5G".into()],
        };

        // Case 1: Already connected to Office-5G while disabled -> enable automation and save -> immediate switch
        let mut sm = AutomationStateMachine::new();
        assert_eq!(
            sm.evaluate(&old_cfg, DEFAULT_PRESET_ID, &probe),
            AutomationDecision::Noop
        );
        let mut enabled_cfg = old_cfg.clone();
        enabled_cfg.enabled = true;
        let d_enable = sm.on_config_updated(&old_cfg, &enabled_cfg, DEFAULT_PRESET_ID, &probe);
        assert_eq!(
            d_enable,
            AutomationDecision::SwitchPreset {
                preset_id: preset_work,
                matched_rule_id: Some(rule_work.id),
            }
        );
        sm.record_switch_success(&d_enable, &enabled_cfg, 100);

        // Case 2: Manual override while connected to Office-5G
        sm.notify_manual_preset_switch(preset_manual);
        assert!(sm.is_manual_override_active());

        // Editing an unrelated rule (Home-5G) keeps manual override for Office-5G intact
        let mut edited_unrelated = enabled_cfg.clone();
        edited_unrelated.wifi_rules[1].target_preset_id = Uuid::new_v4();
        let d_unrelated =
            sm.on_config_updated(&enabled_cfg, &edited_unrelated, preset_manual, &probe);
        assert_eq!(d_unrelated, AutomationDecision::Noop);
        assert!(sm.is_manual_override_active());

        // Editing the matching rule (Office-5G target_preset_id -> preset_lab) clears override and switches immediately
        let mut edited_matching = edited_unrelated.clone();
        rule_work.target_preset_id = preset_lab;
        edited_matching.wifi_rules[0] = rule_work.clone();
        let d_matching =
            sm.on_config_updated(&edited_unrelated, &edited_matching, preset_manual, &probe);
        assert_eq!(
            d_matching,
            AutomationDecision::SwitchPreset {
                preset_id: preset_lab,
                matched_rule_id: Some(rule_work.id),
            }
        );
        assert!(!sm.is_manual_override_active());
    }

    #[test]
    fn manual_override_suppresses_pullback_until_ssid_edge_resets() {
        let preset_work = Uuid::new_v4();
        let preset_manual = Uuid::new_v4();
        let rule = make_rule("Office-5G", preset_work);
        let rule_id = rule.id;
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::SwitchToDefault,
            wifi_rules: vec![rule],
        };

        let mut sm = AutomationStateMachine::new();
        let office = WlanProbeState::Connected {
            ssids: vec!["Office-5G".into()],
        };
        let d1 = sm.evaluate(&cfg, DEFAULT_PRESET_ID, &office);
        sm.record_switch_success(&d1, &cfg, 100);

        // Manual switch suppresses re-pull on duplicate event or refresh while SSID unchanged
        sm.notify_manual_preset_switch(preset_manual);
        assert_eq!(sm.evaluate(&cfg, preset_manual, &office), AutomationDecision::Noop);
        assert_eq!(
            sm.refresh_evaluate(&cfg, preset_manual, &office),
            AutomationDecision::Noop
        );
        assert!(sm.is_manual_override_active());

        // Edge: Connected -> Disconnected clears manual override and triggers SwitchToDefault
        let d_disc = sm.evaluate(&cfg, preset_manual, &WlanProbeState::Disconnected);
        assert!(!sm.is_manual_override_active());
        assert_eq!(
            d_disc,
            AutomationDecision::FallbackToDefault {
                preset_id: DEFAULT_PRESET_ID,
            }
        );
        sm.record_switch_success(&d_disc, &cfg, 200);

        // Edge: Disconnected -> Connected(Office-5G) triggers Office rule again
        let d_reconn = sm.evaluate(&cfg, DEFAULT_PRESET_ID, &office);
        assert_eq!(
            d_reconn,
            AutomationDecision::SwitchPreset {
                preset_id: preset_work,
                matched_rule_id: Some(rule_id),
            }
        );
    }

    #[test]
    fn failed_switch_records_error_and_does_not_infinite_retry_until_edge_or_refresh() {
        let broken_preset = Uuid::new_v4();
        let rule = make_rule("Office-5G", broken_preset);
        let rule_id = rule.id;
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::SwitchToDefault,
            wifi_rules: vec![rule],
        };

        let mut sm = AutomationStateMachine::new();
        let office = WlanProbeState::Connected {
            ssids: vec!["Office-5G".into()],
        };

        let d1 = sm.evaluate(&cfg, DEFAULT_PRESET_ID, &office);
        assert_eq!(
            d1,
            AutomationDecision::SwitchPreset {
                preset_id: broken_preset,
                matched_rule_id: Some(rule_id),
            }
        );
        sm.record_switch_failure(&d1, "missing subscription");
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("missing subscription")
        );
        // Failed switch must not claim rule switched
        assert_eq!(sm.last_matched_rule_id(), None);

        // Subsequent events on the same SSID must NOT retry in a loop and must keep last_error
        assert_eq!(
            sm.evaluate(&cfg, DEFAULT_PRESET_ID, &office),
            AutomationDecision::Noop
        );
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("missing subscription")
        );

        // Manual Refresh re-evaluates and retries after user fixed the subscription
        let d_refresh = sm.refresh_evaluate(&cfg, DEFAULT_PRESET_ID, &office);
        assert_eq!(
            d_refresh,
            AutomationDecision::SwitchPreset {
                preset_id: broken_preset,
                matched_rule_id: Some(rule_id),
            }
        );
        sm.record_switch_success(&d_refresh, &cfg, 300);
        assert_eq!(sm.runtime_status().last_error, None);
        assert_eq!(sm.last_matched_rule_id(), Some(rule_id));
    }

    #[test]
    fn fallback_keep_current_vs_switch_to_default_and_unmatched_connected() {
        let preset_work = Uuid::new_v4();
        let rule = make_rule("Office-5G", preset_work);
        let office = WlanProbeState::Connected {
            ssids: vec!["Office-5G".into()],
        };
        let cafe = WlanProbeState::Connected {
            ssids: vec!["Cafe-Free".into()],
        };

        // KeepCurrent does nothing when disconnecting or moving to unmatched SSID
        let keep_cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![rule.clone()],
        };
        let mut sm_keep = AutomationStateMachine::new();
        let d1 = sm_keep.evaluate(&keep_cfg, DEFAULT_PRESET_ID, &office);
        sm_keep.record_switch_success(&d1, &keep_cfg, 100);
        assert_eq!(
            sm_keep.evaluate(&keep_cfg, preset_work, &cafe),
            AutomationDecision::Noop
        );
        assert_eq!(sm_keep.last_matched_rule_id(), None);

        // SwitchToDefault switches back to DEFAULT_PRESET_ID ONLY if a rule had previously matched
        let def_cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::SwitchToDefault,
            wifi_rules: vec![rule],
        };
        let mut sm_def = AutomationStateMachine::new();
        let user_preset = Uuid::new_v4();
        // Starting directly on unmatched Cafe must NOT trigger FallbackToDefault
        assert_eq!(
            sm_def.evaluate(&def_cfg, user_preset, &cafe),
            AutomationDecision::Noop
        );

        // Matching Office then moving to unmatched Cafe triggers FallbackToDefault
        let d_office = sm_def.evaluate(&def_cfg, user_preset, &office);
        sm_def.record_switch_success(&d_office, &def_cfg, 200);
        assert_eq!(
            sm_def.evaluate(&def_cfg, preset_work, &cafe),
            AutomationDecision::FallbackToDefault {
                preset_id: DEFAULT_PRESET_ID,
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn debouncer_coalesces_burst_wlan_events_and_respects_quiet_window() {
        assert_eq!(WLAN_EVENT_DEBOUNCE, Duration::from_millis(1500));

        let (tx, mut rx) = mpsc::channel::<u8>(16);
        let debounce = Duration::from_millis(80);

        let sender = tokio::spawn(async move {
            tx.send(1).await.unwrap();
            tokio::time::sleep(Duration::from_millis(25)).await;
            tx.send(2).await.unwrap();
            tokio::time::sleep(Duration::from_millis(25)).await;
            tx.send(3).await.unwrap();
            tokio::time::sleep(Duration::from_millis(180)).await;
            drop(tx);
        });

        let started = tokio::time::Instant::now();
        let batch = wait_debounced_wlan_batch(&mut rx, debounce).await;
        let elapsed = started.elapsed();

        assert_eq!(batch, Some(3));
        // Must wait at least ~50ms (burst span) + ~80ms (debounce) = ~130ms
        assert!(elapsed >= Duration::from_millis(110));

        // Channel closed while idle returns None
        assert_eq!(wait_debounced_wlan_batch(&mut rx, debounce).await, None);
        sender.await.unwrap();
    }

    #[test]
    fn validate_config_corrupted_json_summary_and_force_re_evaluate() {
        let mut raw = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![WifiAutomationRule {
                id: Uuid::nil(),
                enabled: true,
                ssid: "  Office-5G\0  ".into(),
                target_preset_id: Uuid::new_v4(),
            }],
        };
        let normalized = normalize_and_validate_automation_config(raw.clone()).unwrap();
        assert!(!normalized.wifi_rules[0].id.is_nil());
        assert_eq!(normalized.wifi_rules[0].ssid, "Office-5G");

        raw.wifi_rules[0].ssid = "   ".into();
        assert!(normalize_and_validate_automation_config(raw.clone()).is_err());

        raw.wifi_rules[0].ssid = "Bad\nSSID".into();
        assert!(normalize_and_validate_automation_config(raw).is_err());

        // Corrupted automation.json must surface parse error rather than silently returning defaults
        let dir = std::env::temp_dir().join(format!("antlane-auto-corrupt-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let bad_path = dir.join("automation.json");
        fs::write(&bad_path, "{ not valid json").unwrap();
        assert!(load_automation_config(&bad_path).is_err());
        let _ = fs::remove_dir_all(&dir);

        // force_re_evaluate clears manual override and populates runtime_summary / status_snapshot
        let work_preset = Uuid::new_v4();
        let rule = make_rule("Office-5G", work_preset);
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![rule.clone()],
        };
        let mut sm = AutomationStateMachine::new();
        let office = WlanProbeState::Connected {
            ssids: vec!["Office-5G".into()],
        };
        let d1 = sm.evaluate(&cfg, DEFAULT_PRESET_ID, &office);
        sm.record_switch_success(&d1, &cfg, 500);
        sm.notify_manual_preset_switch(DEFAULT_PRESET_ID);
        assert!(sm.is_manual_override_active());

        let d_forced = sm.force_re_evaluate(&cfg, DEFAULT_PRESET_ID, &office);
        assert!(!sm.is_manual_override_active());
        assert_eq!(
            d_forced,
            AutomationDecision::SwitchPreset {
                preset_id: work_preset,
                matched_rule_id: Some(rule.id),
            }
        );
        sm.record_switch_success(&d_forced, &cfg, 600);

        let summary = sm.runtime_summary(&cfg);
        assert!(summary.enabled);
        assert_eq!(summary.current_ssids, vec!["Office-5G"]);
        assert_eq!(summary.last_triggered_rule.as_deref(), Some("Office-5G"));
        assert_eq!(summary.last_error, None);

        let snap = sm.status_snapshot(&cfg);
        assert_eq!(snap.config, cfg);
        assert_eq!(snap.runtime.last_switched_preset_id, Some(work_preset));
        assert_eq!(snap.runtime.last_switch_at_ms, Some(600));
    }

    #[test]
    fn unavailable_probe_defers_config_reeval_and_preserves_unrelated_manual_override() {
        let preset_a = Uuid::new_v4();
        let preset_b = Uuid::new_v4();
        let preset_c = Uuid::new_v4();
        let office = WlanProbeState::Connected {
            ssids: vec!["Office".into()],
        };
        let unavailable = WlanProbeState::Unavailable {
            reason: "WLAN service temporarily busy".into(),
        };

        // 1) Editing matching rule while WLAN probe is unavailable applies upon recovery.
        let mut office_rule = make_rule("Office", preset_a);
        let cfg_a = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![office_rule.clone()],
        };
        office_rule.target_preset_id = preset_b;
        let cfg_b = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![office_rule.clone()],
        };

        let mut sm = AutomationStateMachine::new();
        let d1 = sm.evaluate(&cfg_a, DEFAULT_PRESET_ID, &office);
        assert_eq!(
            d1,
            AutomationDecision::SwitchPreset {
                preset_id: preset_a,
                matched_rule_id: Some(office_rule.id),
            }
        );
        sm.record_switch_success(&d1, &cfg_a, 100);

        assert_eq!(
            sm.evaluate(&cfg_a, preset_a, &unavailable),
            AutomationDecision::Noop
        );
        assert_eq!(
            sm.on_config_updated(&cfg_a, &cfg_b, preset_a, &unavailable),
            AutomationDecision::Noop
        );
        assert_eq!(
            sm.evaluate(&cfg_b, preset_a, &office),
            AutomationDecision::SwitchPreset {
                preset_id: preset_b,
                matched_rule_id: Some(office_rule.id),
            }
        );

        // 2) Editing an unrelated rule while unavailable preserves manual override upon recovery.
        let mut sm2 = AutomationStateMachine::new();
        let d2 = sm2.evaluate(&cfg_a, DEFAULT_PRESET_ID, &office);
        sm2.record_switch_success(&d2, &cfg_a, 100);
        sm2.notify_manual_preset_switch(preset_c);
        assert!(sm2.is_manual_override_active());

        assert_eq!(
            sm2.evaluate(&cfg_a, preset_c, &unavailable),
            AutomationDecision::Noop
        );
        let home_rule = make_rule("Home", preset_b);
        let cfg_unrelated = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![
                WifiAutomationRule {
                    target_preset_id: preset_a,
                    ..office_rule.clone()
                },
                home_rule,
            ],
        };
        assert_eq!(
            sm2.on_config_updated(&cfg_a, &cfg_unrelated, preset_c, &unavailable),
            AutomationDecision::Noop
        );
        assert_eq!(
            sm2.evaluate(&cfg_unrelated, preset_c, &office),
            AutomationDecision::Noop
        );
        assert!(sm2.is_manual_override_active());
    }

    #[test]
    fn changing_unmatched_fallback_preserves_manual_override_when_rule_still_matches() {
        let work_preset = Uuid::new_v4();
        let other_preset = Uuid::new_v4();
        let office_rule = make_rule("Office", work_preset);
        let cfg_keep = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![office_rule.clone()],
        };
        let cfg_fallback_default = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::SwitchToDefault,
            wifi_rules: vec![office_rule],
        };
        let office = WlanProbeState::Connected {
            ssids: vec!["Office".into()],
        };
        let cafe = WlanProbeState::Connected {
            ssids: vec!["Cafe".into()],
        };

        // Case 1: SSID matches Office -> changing fallback must keep manual override intact.
        let mut sm = AutomationStateMachine::new();
        let d1 = sm.evaluate(&cfg_keep, DEFAULT_PRESET_ID, &office);
        sm.record_switch_success(&d1, &cfg_keep, 100);
        sm.notify_manual_preset_switch(other_preset);
        assert!(sm.is_manual_override_active());

        assert_eq!(
            sm.on_config_updated(&cfg_keep, &cfg_fallback_default, other_preset, &office),
            AutomationDecision::Noop
        );
        assert!(sm.is_manual_override_active());

        // Leaving Office for Cafe under SwitchToDefault then falls back to Default as expected.
        assert_eq!(
            sm.evaluate(&cfg_fallback_default, other_preset, &cafe),
            AutomationDecision::FallbackToDefault {
                preset_id: DEFAULT_PRESET_ID,
            }
        );
        assert!(!sm.is_manual_override_active());

        // Case 2: SSID does not match any rule -> changing fallback clears manual override.
        let mut sm2 = AutomationStateMachine::new();
        assert_eq!(
            sm2.evaluate(&cfg_keep, other_preset, &cafe),
            AutomationDecision::Noop
        );
        sm2.notify_manual_preset_switch(other_preset);
        assert!(sm2.is_manual_override_active());

        let _ = sm2.on_config_updated(&cfg_keep, &cfg_fallback_default, other_preset, &cafe);
        assert!(!sm2.is_manual_override_active());
    }

    #[test]
    fn unavailable_multiple_edits_and_disable_enable_preserve_reeval_baseline_on_recovery() {
        let preset_a = Uuid::new_v4();
        let preset_b = Uuid::new_v4();
        let preset_c = Uuid::new_v4();
        let office = WlanProbeState::Connected {
            ssids: vec!["Office".into()],
        };
        let unavailable = WlanProbeState::Unavailable {
            reason: "WLAN unavailable".into(),
        };

        let mut office_rule = make_rule("Office", preset_a);
        let cfg_a = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![office_rule.clone()],
        };
        office_rule.target_preset_id = preset_b;
        let cfg_b = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![office_rule.clone()],
        };
        let cfg_b_fallback = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::SwitchToDefault,
            wifi_rules: vec![office_rule],
        };

        // 1) Manual override -> Unavailable -> target A->B -> recover via on_config_updated editing only fallback.
        let mut sm1 = AutomationStateMachine::new();
        let d1 = sm1.evaluate(&cfg_a, DEFAULT_PRESET_ID, &office);
        sm1.record_switch_success(&d1, &cfg_a, 100);
        sm1.notify_manual_preset_switch(preset_c);
        assert!(sm1.is_manual_override_active());
        assert_eq!(sm1.evaluate(&cfg_a, preset_c, &unavailable), AutomationDecision::Noop);
        assert_eq!(
            sm1.on_config_updated(&cfg_a, &cfg_b, preset_c, &unavailable),
            AutomationDecision::Noop
        );
        assert_eq!(
            sm1.on_config_updated(&cfg_b, &cfg_b_fallback, preset_c, &office),
            AutomationDecision::SwitchPreset {
                preset_id: preset_b,
                matched_rule_id: Some(cfg_b_fallback.wifi_rules[0].id),
            }
        );
        assert!(!sm1.is_manual_override_active());

        // 2) Manual override -> Unavailable -> unrelated rule edit -> recover via on_config_updated editing only fallback preserves override.
        let mut sm2 = AutomationStateMachine::new();
        let d2 = sm2.evaluate(&cfg_a, DEFAULT_PRESET_ID, &office);
        sm2.record_switch_success(&d2, &cfg_a, 100);
        sm2.notify_manual_preset_switch(preset_c);
        assert_eq!(sm2.evaluate(&cfg_a, preset_c, &unavailable), AutomationDecision::Noop);
        let cfg_unrelated = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![cfg_a.wifi_rules[0].clone(), make_rule("Home", preset_b)],
        };
        let cfg_unrelated_fallback = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::SwitchToDefault,
            wifi_rules: cfg_unrelated.wifi_rules.clone(),
        };
        assert_eq!(
            sm2.on_config_updated(&cfg_a, &cfg_unrelated, preset_c, &unavailable),
            AutomationDecision::Noop
        );
        assert_eq!(
            sm2.on_config_updated(&cfg_unrelated, &cfg_unrelated_fallback, preset_c, &office),
            AutomationDecision::Noop
        );
        assert!(sm2.is_manual_override_active());

        // 3) Manual override -> Unavailable -> disable then re-enable while Unavailable -> recovery clears override and switches.
        let mut sm3 = AutomationStateMachine::new();
        let d3 = sm3.evaluate(&cfg_a, DEFAULT_PRESET_ID, &office);
        sm3.record_switch_success(&d3, &cfg_a, 100);
        sm3.notify_manual_preset_switch(preset_c);
        assert_eq!(sm3.evaluate(&cfg_a, preset_c, &unavailable), AutomationDecision::Noop);
        let cfg_disabled = AutomationConfig {
            enabled: false,
            ..cfg_a.clone()
        };
        assert_eq!(
            sm3.on_config_updated(&cfg_a, &cfg_disabled, preset_c, &unavailable),
            AutomationDecision::Noop
        );
        assert_eq!(
            sm3.on_config_updated(&cfg_disabled, &cfg_a, preset_c, &unavailable),
            AutomationDecision::Noop
        );
        assert_eq!(
            sm3.evaluate(&cfg_a, preset_c, &office),
            AutomationDecision::SwitchPreset {
                preset_id: preset_a,
                matched_rule_id: Some(cfg_a.wifi_rules[0].id),
            }
        );
        assert!(!sm3.is_manual_override_active());
    }

    #[test]
    fn manual_switch_with_outcome_updates_ssid_baseline_and_survives_same_ssid_refresh() {
        let preset_office = Uuid::new_v4();
        let preset_home = Uuid::new_v4();
        let preset_c = Uuid::new_v4();
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            wifi_rules: vec![
                make_rule("Office", preset_office),
                make_rule("Home", preset_home),
            ],
        };
        let office = WlanProbeState::Connected {
            ssids: vec!["Office".into()],
        };
        let home_outcome = WlanProbeOutcome {
            wlan_supported: true,
            state: WlanProbeState::Connected {
                ssids: vec!["Home".into()],
            },
        };

        let mut sm = AutomationStateMachine::new();
        let d1 = sm.evaluate(&cfg, DEFAULT_PRESET_ID, &office);
        sm.record_switch_success(&d1, &cfg, 100);
        assert_eq!(sm.runtime_summary(&cfg).current_ssids, vec!["Office"]);

        sm.notify_manual_preset_switch_with_outcome(preset_c, &home_outcome);
        assert!(sm.is_manual_override_active());
        assert_eq!(sm.runtime_summary(&cfg).current_ssids, vec!["Home"]);
        assert_eq!(
            sm.refresh_evaluate_outcome(&cfg, preset_c, &home_outcome),
            AutomationDecision::Noop
        );
        assert!(sm.is_manual_override_active());
    }
}
