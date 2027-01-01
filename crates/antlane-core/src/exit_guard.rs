use antlane_common::{
    AiServiceProbeStatus, AppRule, ExitDriftMode, ExitGuardAction, ExitGuardAlertEvent,
    ExitGuardAlertKind, ExitIpInfo, ExitIpNetworkType, RuleAction, RuleExitGuardConfig,
    RuleExitGuardPhase, RuleExitGuardStatus, BUILTIN_MIHOMO_PROXY_ID,
};
use std::collections::{HashMap, VecDeque};
use uuid::Uuid;

pub const MAX_EXIT_GUARD_ALERTS: usize = 64;
pub const EXIT_GUARD_MANUAL_PROBE_COOLDOWN_MS: u64 = 5_000;
pub const EXIT_GUARD_ALERT_COOLDOWN_MS: u64 = 60_000;
pub const EXIT_GUARD_FAILBACK_CONSECUTIVE_HEALTHY: u8 = 2;

/// Runtime enforcement effect applied by the packet interceptor for a rule.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RuleExitGuardRuntimeEffect {
    #[default]
    Allow,
    Failover {
        target: String,
    },
    Block {
        reason: String,
    },
}

impl RuleExitGuardRuntimeEffect {
    /// Returns `true` when two runtime effects enforce the exact same dataplane policy,
    /// ignoring `Block.reason` display text so repeated failure reason updates do not trigger
    /// redundant `policy_tx` bumps, cache invalidations, or flow teardown.
    pub fn same_enforcement(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Allow, Self::Allow) => true,
            (Self::Failover { target: a }, Self::Failover { target: b }) => a == b,
            (Self::Block { .. }, Self::Block { .. }) => true,
            _ => false,
        }
    }
}

/// Deduplication key shared across rules that traverse the exact same upstream exit path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExitTargetKey {
    pub proxy_id: Uuid,
    pub effective_mihomo_target: Option<String>,
    pub resolved_leaf_node: Option<String>,
}

/// Result of a single external exit probe execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    Success(ExitIpInfo),
    TransientError(String),
}

/// Pure policy evaluation outcome for one probe against a `RuleExitGuardConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyEvalResult {
    Healthy,
    ConfirmedViolation(String),
    TransientError(String),
}

/// Result of applying a primary-target probe to a rule in `ExitGuardStateMachine`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrimaryProbeApplyOutcome {
    pub effect_changed: bool,
    pub needs_fallback_probe: Option<FallbackProbeRequest>,
    pub auto_pin_baseline: Option<BaselineCapture>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackProbeRequest {
    pub rule_id: Uuid,
    pub fallback_target: String,
    pub block_if_fallback_fails: bool,
    pub primary_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineCapture {
    pub rule_id: Uuid,
    pub ip: String,
    pub country_code: Option<String>,
    pub expected_fingerprint: u64,
}

#[derive(Debug, Clone)]
pub struct DeduplicatedProbeGroup {
    pub key: ExitTargetKey,
    pub rule_ids: Vec<Uuid>,
    pub needs_ai_probe: bool,
}

fn display_ai_service(svc: &str) -> &'static str {
    if svc.eq_ignore_ascii_case("chatgpt") {
        "ChatGPT"
    } else if svc.eq_ignore_ascii_case("claude") {
        "Claude"
    } else if svc.eq_ignore_ascii_case("gemini") {
        "Gemini"
    } else {
        "AI"
    }
}

fn evaluate_probe_inner(
    cfg: &RuleExitGuardConfig,
    outcome: &ProbeOutcome,
    check_drift: bool,
) -> PolicyEvalResult {
    let info = match outcome {
        ProbeOutcome::TransientError(err) => {
            return PolicyEvalResult::TransientError(err.clone());
        }
        ProbeOutcome::Success(info) => info,
    };

    let mut first_transient: Option<String> = None;
    let mut record_transient = |msg: String| {
        if first_transient.is_none() {
            first_transient = Some(msg);
        }
    };

    // 1. Country allowlist
    if !cfg.allowed_countries.is_empty() {
        match info
            .country_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(cc) => {
                if !cfg
                    .allowed_countries
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(cc))
                {
                    return PolicyEvalResult::ConfirmedViolation(format!(
                        "出口国家/地区 {} 不在允许列表 [{}] 中",
                        cc.to_ascii_uppercase(),
                        cfg.allowed_countries.join(", ")
                    ));
                }
            }
            None => record_transient("未能识别出口国家/地区".to_string()),
        }
    }

    // 2. Required AI services
    for svc in &cfg.required_ai_services {
        match info
            .ai_probes
            .iter()
            .find(|p| p.service.eq_ignore_ascii_case(svc))
        {
            Some(p) if p.status == AiServiceProbeStatus::Available => {}
            Some(p) if p.status == AiServiceProbeStatus::Restricted => {
                let detail = p
                    .detail
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("地区或风控受限");
                return PolicyEvalResult::ConfirmedViolation(format!(
                    "{} 出口受限（{}）",
                    display_ai_service(svc),
                    detail
                ));
            }
            Some(p) => {
                let detail = p
                    .detail
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("探测状态未知或出错");
                record_transient(format!("{} 探测异常（{}）", display_ai_service(svc), detail));
            }
            None => {
                record_transient(format!("{} 未返回探测结果", display_ai_service(svc)));
            }
        }
    }

    // 3. Risk score ceiling
    if let Some(max_risk) = cfg.max_risk_score {
        match info.risk_score {
            Some(score) if score > max_risk => {
                return PolicyEvalResult::ConfirmedViolation(format!(
                    "出口 IP 风险分 {} 超过上限 {}",
                    score, max_risk
                ));
            }
            Some(_) => {}
            None => record_transient("未能获取出口 IP 风险分".to_string()),
        }
    }

    // 4. Reject datacenter IP (trips ONLY on confirmed Datacenter; Unknown/None does NOT false-trip)
    if cfg.reject_datacenter && info.network_type == Some(ExitIpNetworkType::Datacenter) {
        return PolicyEvalResult::ConfirmedViolation("检测到机房/数据中心出口 IP".to_string());
    }

    // 5. Drift detection (only against primary target; skipped when validating failover target)
    if check_drift {
        match cfg.drift_mode {
            ExitDriftMode::Off => {}
            ExitDriftMode::Country => {
                let cur_cc = info
                    .country_code
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                match cur_cc {
                    None => record_transient("漂移检测未能识别出口国家/地区".to_string()),
                    Some(cur_cc) => {
                        if let Some(pinned_cc) = cfg
                            .pinned_country_code
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            if !cur_cc.eq_ignore_ascii_case(pinned_cc) {
                                return PolicyEvalResult::ConfirmedViolation(format!(
                                    "出口国家/地区发生漂移：{} -> {}",
                                    pinned_cc.to_ascii_uppercase(),
                                    cur_cc.to_ascii_uppercase()
                                ));
                            }
                        }
                    }
                }
            }
            ExitDriftMode::ExactIp => {
                let cur_ip = info.ip.trim();
                if cur_ip.is_empty() {
                    record_transient("漂移检测未能获取出口 IP".to_string());
                } else if let Some(pinned_ip) = cfg
                    .pinned_ip
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if cur_ip != pinned_ip {
                        return PolicyEvalResult::ConfirmedViolation(format!(
                            "出口 IP 发生漂移：{} -> {}",
                            pinned_ip, cur_ip
                        ));
                    }
                }
            }
        }
    }

    if let Some(err) = first_transient {
        return PolicyEvalResult::TransientError(err);
    }
    PolicyEvalResult::Healthy
}

/// Evaluates a primary-target exit probe against a rule's Exit Guard policy.
pub fn evaluate_probe_against_policy(
    cfg: &RuleExitGuardConfig,
    outcome: &ProbeOutcome,
) -> PolicyEvalResult {
    evaluate_probe_inner(cfg, outcome, true)
}

/// Evaluates a failover-target exit probe against a rule's Exit Guard policy.
/// Skips primary-baseline drift check so failover to a healthy backup node is not blocked
/// by the primary node's pinned IP/country baseline.
pub fn evaluate_fallback_probe_against_policy(
    cfg: &RuleExitGuardConfig,
    outcome: &ProbeOutcome,
) -> PolicyEvalResult {
    evaluate_probe_inner(cfg, outcome, false)
}

pub(crate) fn rule_guard_fingerprint(rule: &AppRule) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    fn feed(h: &mut u64, bytes: &[u8]) {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(PRIME);
        }
    }
    fn feed_str(h: &mut u64, s: &str) {
        feed(h, &(s.len() as u64).to_le_bytes());
        feed(h, s.as_bytes());
    }
    let mut h = OFFSET;
    feed(
        &mut h,
        &[
            u8::from(rule.enabled),
            u8::from(rule.kill_switch),
            u8::from(rule.allow_quic),
        ],
    );
    match rule.action {
        RuleAction::Proxy { proxy_id } => {
            feed(&mut h, &[1]);
            feed(&mut h, proxy_id.as_bytes());
        }
        RuleAction::Direct => feed(&mut h, &[2]),
        RuleAction::Block => feed(&mut h, &[3]),
    }
    if let Some(t) = rule.mihomo_target.as_deref() {
        feed(&mut h, &[1]);
        feed_str(&mut h, t.trim());
    } else {
        feed(&mut h, &[0]);
    }
    feed(&mut h, &[0xff]);
    if let Some(ref eg) = rule.exit_guard {
        feed(
            &mut h,
            &[
                1,
                u8::from(eg.enabled),
                u8::from(eg.block_until_verified),
                u8::from(eg.reject_datacenter),
                eg.probe_error_threshold,
            ],
        );
        feed(&mut h, &(eg.allowed_countries.len() as u64).to_le_bytes());
        for cc in &eg.allowed_countries {
            feed_str(&mut h, &cc.trim().to_ascii_uppercase());
        }
        feed(&mut h, &(eg.required_ai_services.len() as u64).to_le_bytes());
        for svc in &eg.required_ai_services {
            feed_str(&mut h, &svc.trim().to_ascii_lowercase());
        }
        match eg.max_risk_score {
            Some(score) => feed(&mut h, &[1, score]),
            None => feed(&mut h, &[0]),
        }
        match eg.drift_mode {
            ExitDriftMode::Off => feed(&mut h, &[0]),
            ExitDriftMode::Country => feed(&mut h, &[1]),
            ExitDriftMode::ExactIp => feed(&mut h, &[2]),
        }
        match eg.pinned_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(ip) => {
                feed(&mut h, &[1]);
                feed_str(&mut h, ip);
            }
            None => feed(&mut h, &[0]),
        }
        match eg
            .pinned_country_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(cc) => {
                feed(&mut h, &[1]);
                feed_str(&mut h, &cc.to_ascii_uppercase());
            }
            None => feed(&mut h, &[0]),
        }
        match &eg.action {
            ExitGuardAction::AlertOnly => feed(&mut h, &[0]),
            ExitGuardAction::Block => feed(&mut h, &[1]),
            ExitGuardAction::Failover {
                fallback_target,
                block_if_fallback_fails,
            } => {
                feed(&mut h, &[2, u8::from(*block_if_fallback_fails)]);
                feed_str(&mut h, fallback_target.trim());
            }
        }
    } else {
        feed(&mut h, &[0]);
    }
    h
}

#[derive(Debug, Clone)]
struct RuleGuardRuntime {
    phase: RuleExitGuardPhase,
    effect: RuleExitGuardRuntimeEffect,
    active_target: Option<String>,
    reason: Option<String>,
    consecutive_errors: u8,
    consecutive_primary_healthy_for_failback: u8,
    verified_once: bool,
    paused_until_ms: Option<u64>,
    recheck_due_after_pause: bool,
    last_probe: Option<ExitIpInfo>,
    checked_at_ms: Option<u64>,
    config_fingerprint: u64,
}

impl Default for RuleGuardRuntime {
    fn default() -> Self {
        Self {
            phase: RuleExitGuardPhase::Idle,
            effect: RuleExitGuardRuntimeEffect::Allow,
            active_target: None,
            reason: None,
            consecutive_errors: 0,
            consecutive_primary_healthy_for_failback: 0,
            verified_once: false,
            paused_until_ms: None,
            recheck_due_after_pause: false,
            last_probe: None,
            checked_at_ms: None,
            config_fingerprint: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum AlertDedupeKind {
    TrippedBlock,
    FailoverActive,
    Alert,
    Recovered,
}

impl From<ExitGuardAlertKind> for AlertDedupeKind {
    fn from(k: ExitGuardAlertKind) -> Self {
        match k {
            ExitGuardAlertKind::TrippedBlock => Self::TrippedBlock,
            ExitGuardAlertKind::FailoverActive => Self::FailoverActive,
            ExitGuardAlertKind::Alert => Self::Alert,
            ExitGuardAlertKind::Recovered => Self::Recovered,
        }
    }
}

#[derive(Debug, Default)]
pub struct ExitGuardStateMachine {
    entries: HashMap<Uuid, RuleGuardRuntime>,
    next_alert_id: u64,
    alerts: VecDeque<ExitGuardAlertEvent>,
    last_alert_emitted: HashMap<(Uuid, AlertDedupeKind), u64>,
    manual_probe_cooldowns: HashMap<ExitTargetKey, u64>,
}

impl ExitGuardStateMachine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Synchronizes tracked runtime state with the current rule set.
    /// Returns the list of `rule_id`s whose runtime enforcement effect changed.
    pub fn sync_rules(&mut self, rules: &[AppRule], now_ms: u64) -> Vec<Uuid> {
        let mut changed_ids = Vec::new();
        let active_proxy_ids: HashMap<Uuid, &AppRule> = rules
            .iter()
            .filter(|r| {
                r.enabled && matches!(r.action, RuleAction::Proxy { .. })
            })
            .map(|r| (r.id, r))
            .collect();

        // Remove rules that no longer exist or are no longer enabled Proxy rules
        let to_remove: Vec<Uuid> = self
            .entries
            .keys()
            .copied()
            .filter(|id| !active_proxy_ids.contains_key(id))
            .collect();
        for id in to_remove {
            if let Some(old) = self.entries.remove(&id) {
                if old.effect != RuleExitGuardRuntimeEffect::Allow {
                    changed_ids.push(id);
                }
            }
        }

        for (&rule_id, rule) in &active_proxy_ids {
            let fp = rule_guard_fingerprint(rule);
            let eg_enabled = rule.exit_guard.as_ref().is_some_and(|eg| eg.enabled);
            if !eg_enabled {
                if let Some(entry) = self.entries.get_mut(&rule_id) {
                    let prev_effect = entry.effect.clone();
                    if entry.config_fingerprint != fp {
                        entry.last_probe = None;
                        entry.checked_at_ms = None;
                    }
                    entry.phase = RuleExitGuardPhase::Idle;
                    entry.effect = RuleExitGuardRuntimeEffect::Allow;
                    entry.active_target = rule.mihomo_target.clone();
                    entry.reason = None;
                    entry.consecutive_errors = 0;
                    entry.consecutive_primary_healthy_for_failback = 0;
                    entry.verified_once = false;
                    entry.paused_until_ms = None;
                    entry.recheck_due_after_pause = false;
                    entry.config_fingerprint = fp;
                    if !prev_effect.same_enforcement(&entry.effect) {
                        changed_ids.push(rule_id);
                    }
                }
                continue;
            }

            let eg = rule.exit_guard.as_ref().unwrap();
            let entry = self.entries.entry(rule_id).or_default();
            let prev_effect = entry.effect.clone();

            if entry.config_fingerprint != fp {
                entry.config_fingerprint = fp;
                entry.verified_once = false;
                entry.consecutive_errors = 0;
                entry.consecutive_primary_healthy_for_failback = 0;
                entry.paused_until_ms = None;
                entry.recheck_due_after_pause = false;
                entry.last_probe = None;
                entry.checked_at_ms = None;
                entry.phase = RuleExitGuardPhase::Idle;
                entry.effect = RuleExitGuardRuntimeEffect::Allow;
                entry.active_target = rule.mihomo_target.clone();
                entry.reason = None;
            }

            // Expire pause if duration elapsed
            if let Some(until) = entry.paused_until_ms {
                if now_ms >= until {
                    entry.paused_until_ms = None;
                    entry.recheck_due_after_pause = true;
                    if entry.phase == RuleExitGuardPhase::Paused {
                        entry.phase = RuleExitGuardPhase::Idle;
                    }
                }
            }

            if entry.paused_until_ms.is_some() {
                entry.phase = RuleExitGuardPhase::Paused;
                entry.effect = RuleExitGuardRuntimeEffect::Allow;
            } else if !entry.verified_once
                && eg.block_until_verified
                && !matches!(eg.action, ExitGuardAction::AlertOnly)
                && !matches!(
                    entry.phase,
                    RuleExitGuardPhase::TrippedBlock | RuleExitGuardPhase::FailoverActive
                )
            {
                entry.phase = RuleExitGuardPhase::Checking;
                entry.effect = RuleExitGuardRuntimeEffect::Block {
                    reason: "等待首次出口合规校验完成（启动前阻断已开启）".to_string(),
                };
                entry.reason = Some("等待首次出口合规校验完成".to_string());
            }

            if !prev_effect.same_enforcement(&entry.effect) {
                changed_ids.push(rule_id);
            }
        }

        changed_ids
    }

    /// Marks a rule as currently checking (without altering its enforcement effect).
    pub fn mark_checking(&mut self, rule_id: Uuid) {
        if let Some(entry) = self.entries.get_mut(&rule_id) {
            if matches!(entry.phase, RuleExitGuardPhase::Idle) {
                entry.phase = RuleExitGuardPhase::Checking;
            }
        }
    }

    /// Checks and records the 5-second per-target manual probe cooldown.
    /// Returns `Ok(())` if allowed, or `Err(remaining_ms)` if still cooling down.
    pub fn check_and_record_manual_probe_cooldown(
        &mut self,
        key: &ExitTargetKey,
        now_ms: u64,
    ) -> Result<(), u64> {
        if let Some(&last_ms) = self.manual_probe_cooldowns.get(key) {
            let elapsed = now_ms.saturating_sub(last_ms);
            if elapsed < EXIT_GUARD_MANUAL_PROBE_COOLDOWN_MS {
                return Err(EXIT_GUARD_MANUAL_PROBE_COOLDOWN_MS - elapsed);
            }
        }
        // Bound cooldown map size
        if self.manual_probe_cooldowns.len() >= 256 {
            self.manual_probe_cooldowns.retain(|_, ts| {
                now_ms.saturating_sub(*ts) < EXIT_GUARD_MANUAL_PROBE_COOLDOWN_MS * 2
            });
        }
        self.manual_probe_cooldowns.insert(key.clone(), now_ms);
        Ok(())
    }

    /// Returns enabled Proxy rules with active Exit Guard that are due for a scheduled probe.
    pub fn due_rule_ids(&self, rules: &[AppRule], now_ms: u64) -> Vec<Uuid> {
        let mut due = Vec::new();
        for rule in rules {
            if !rule.enabled || !matches!(rule.action, RuleAction::Proxy { .. }) {
                continue;
            }
            let Some(ref eg) = rule.exit_guard else {
                continue;
            };
            if !eg.enabled {
                continue;
            }
            let interval_ms = u64::from(eg.check_interval_minutes.max(1)) * 60_000;
            match self.entries.get(&rule.id) {
                None => due.push(rule.id),
                Some(entry) => {
                    if let Some(until) = entry.paused_until_ms {
                        if now_ms < until {
                            continue;
                        }
                        // Pause expired -> immediately due!
                        due.push(rule.id);
                        continue;
                    }
                    if entry.recheck_due_after_pause {
                        due.push(rule.id);
                        continue;
                    }
                    match entry.checked_at_ms {
                        None => due.push(rule.id),
                        Some(last) if now_ms.saturating_sub(last) >= interval_ms => {
                            due.push(rule.id);
                        }
                        _ => {}
                    }
                }
            }
        }
        due
    }

    /// Groups target rules by identical `ExitTargetKey` so N rules on the same exit node trigger
    /// only 1 external probe.
    pub fn group_rules_by_target_key<F>(
        rules: &[&AppRule],
        is_manual_probe: bool,
        mut resolve_key: F,
    ) -> Vec<DeduplicatedProbeGroup>
    where
        F: FnMut(&AppRule) -> Option<ExitTargetKey>,
    {
        let mut index_map: HashMap<ExitTargetKey, usize> = HashMap::new();
        let mut groups: Vec<DeduplicatedProbeGroup> = Vec::new();

        for rule in rules {
            let Some(key) = resolve_key(rule) else {
                continue;
            };
            let rule_needs_ai = is_manual_probe
                || rule
                    .exit_guard
                    .as_ref()
                    .is_some_and(|eg| eg.enabled && !eg.required_ai_services.is_empty());

            if let Some(&idx) = index_map.get(&key) {
                let grp = &mut groups[idx];
                if !grp.rule_ids.contains(&rule.id) {
                    grp.rule_ids.push(rule.id);
                }
                grp.needs_ai_probe |= rule_needs_ai;
            } else {
                index_map.insert(key.clone(), groups.len());
                groups.push(DeduplicatedProbeGroup {
                    key,
                    rule_ids: vec![rule.id],
                    needs_ai_probe: rule_needs_ai,
                });
            }
        }
        groups
    }

    fn push_alert(
        &mut self,
        rule_id: Uuid,
        rule_name: &str,
        kind: ExitGuardAlertKind,
        reason: String,
        fallback_target: Option<String>,
        now_ms: u64,
    ) {
        let dedupe_key = (rule_id, AlertDedupeKind::from(kind));
        if let Some(&last_ms) = self.last_alert_emitted.get(&dedupe_key) {
            if now_ms.saturating_sub(last_ms) < EXIT_GUARD_ALERT_COOLDOWN_MS {
                return;
            }
        }
        self.last_alert_emitted.insert(dedupe_key, now_ms);
        self.next_alert_id = self.next_alert_id.saturating_add(1);
        let event = ExitGuardAlertEvent {
            id: self.next_alert_id,
            rule_id,
            rule_name: rule_name.to_string(),
            kind,
            reason,
            fallback_target,
            timestamp_ms: now_ms,
        };
        if self.alerts.len() >= MAX_EXIT_GUARD_ALERTS {
            self.alerts.pop_front();
        }
        self.alerts.push_back(event);
    }

    /// Applies a primary-target probe outcome to a single rule.
    pub fn apply_primary_probe_result(
        &mut self,
        rule: &AppRule,
        outcome: &ProbeOutcome,
        now_ms: u64,
    ) -> PrimaryProbeApplyOutcome {
        let fp = rule_guard_fingerprint(rule);
        let entry = self.entries.entry(rule.id).or_default();
        entry.config_fingerprint = fp;
        entry.checked_at_ms = Some(now_ms);
        if let ProbeOutcome::Success(ref info) = outcome {
            entry.last_probe = Some(info.clone());
        }

        let Some(ref eg) = rule.exit_guard else {
            let prev = entry.effect.clone();
            entry.phase = RuleExitGuardPhase::Idle;
            entry.effect = RuleExitGuardRuntimeEffect::Allow;
            entry.active_target = rule.mihomo_target.clone();
            entry.reason = None;
            entry.recheck_due_after_pause = false;
            return PrimaryProbeApplyOutcome {
                effect_changed: !prev.same_enforcement(&entry.effect),
                ..Default::default()
            };
        };

        if !eg.enabled {
            let prev = entry.effect.clone();
            entry.phase = RuleExitGuardPhase::Idle;
            entry.effect = RuleExitGuardRuntimeEffect::Allow;
            entry.active_target = rule.mihomo_target.clone();
            entry.reason = None;
            entry.recheck_due_after_pause = false;
            return PrimaryProbeApplyOutcome {
                effect_changed: !prev.same_enforcement(&entry.effect),
                ..Default::default()
            };
        }

        // Respect active pause window (manual probes during pause do NOT consume post-pause recheck)
        if let Some(until) = entry.paused_until_ms {
            if now_ms < until {
                let prev = entry.effect.clone();
                entry.phase = RuleExitGuardPhase::Paused;
                entry.effect = RuleExitGuardRuntimeEffect::Allow;
                return PrimaryProbeApplyOutcome {
                    effect_changed: !prev.same_enforcement(&entry.effect),
                    ..Default::default()
                };
            } else {
                entry.paused_until_ms = None;
            }
        }
        entry.recheck_due_after_pause = false;

        let prev_phase = entry.phase;
        let prev_effect = entry.effect.clone();

        match evaluate_probe_against_policy(eg, outcome) {
            PolicyEvalResult::Healthy => {
                entry.consecutive_errors = 0;
                entry.verified_once = true;

                // Auto-capture baseline on first healthy probe when drift lock is enabled and baseline is empty
                let auto_pin_baseline = if let ProbeOutcome::Success(ref info) = outcome {
                    let missing_baseline = match eg.drift_mode {
                        ExitDriftMode::Off => false,
                        ExitDriftMode::Country => eg.pinned_country_code.is_none(),
                        ExitDriftMode::ExactIp => eg.pinned_ip.is_none(),
                    };
                    if missing_baseline && !info.ip.trim().is_empty() {
                        Some(BaselineCapture {
                            rule_id: rule.id,
                            ip: info.ip.trim().to_string(),
                            country_code: info
                                .country_code
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
                                .map(|s| s.to_ascii_uppercase()),
                            expected_fingerprint: fp,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };

                if prev_phase == RuleExitGuardPhase::FailoverActive {
                    entry.consecutive_primary_healthy_for_failback = entry
                        .consecutive_primary_healthy_for_failback
                        .saturating_add(1);
                    if entry.consecutive_primary_healthy_for_failback
                        < EXIT_GUARD_FAILBACK_CONSECUTIVE_HEALTHY
                    {
                        entry.reason = Some(format!(
                            "主出口已通过恢复校验 ({}/{})，继续保持备用通道防止抖动",
                            entry.consecutive_primary_healthy_for_failback,
                            EXIT_GUARD_FAILBACK_CONSECUTIVE_HEALTHY
                        ));
                        return PrimaryProbeApplyOutcome {
                            effect_changed: false,
                            needs_fallback_probe: None,
                            auto_pin_baseline,
                        };
                    }
                    // 2 consecutive healthy primary probes -> fail back to primary!
                    entry.consecutive_primary_healthy_for_failback = 0;
                    entry.phase = RuleExitGuardPhase::Healthy;
                    entry.effect = RuleExitGuardRuntimeEffect::Allow;
                    entry.active_target = rule.mihomo_target.clone();
                    entry.reason = None;
                    let effect_changed = !prev_effect.same_enforcement(&entry.effect);
                    self.push_alert(
                        rule.id,
                        &rule.name,
                        ExitGuardAlertKind::Recovered,
                        "主出口连续两次校验通过，已切回主通道".to_string(),
                        None,
                        now_ms,
                    );
                    return PrimaryProbeApplyOutcome {
                        effect_changed,
                        needs_fallback_probe: None,
                        auto_pin_baseline,
                    };
                }

                entry.consecutive_primary_healthy_for_failback = 0;
                entry.phase = RuleExitGuardPhase::Healthy;
                entry.effect = RuleExitGuardRuntimeEffect::Allow;
                entry.active_target = rule.mihomo_target.clone();
                entry.reason = None;
                let effect_changed = !prev_effect.same_enforcement(&entry.effect);

                if matches!(prev_phase, RuleExitGuardPhase::TrippedBlock) {
                    self.push_alert(
                        rule.id,
                        &rule.name,
                        ExitGuardAlertKind::Recovered,
                        "出口校验恢复正常，已解除阻断".to_string(),
                        None,
                        now_ms,
                    );
                }

                PrimaryProbeApplyOutcome {
                    effect_changed,
                    needs_fallback_probe: None,
                    auto_pin_baseline,
                }
            }
            PolicyEvalResult::ConfirmedViolation(reason) => {
                entry.consecutive_primary_healthy_for_failback = 0;
                self.handle_trip_action(rule, eg, reason, prev_phase, prev_effect, now_ms)
            }
            PolicyEvalResult::TransientError(err) => {
                entry.consecutive_primary_healthy_for_failback = 0;
                entry.consecutive_errors = entry.consecutive_errors.saturating_add(1);
                let threshold = eg.probe_error_threshold.max(1);
                if entry.consecutive_errors < threshold {
                    entry.reason = Some(format!(
                        "探测异常（{}/{}）：{}",
                        entry.consecutive_errors, threshold, err
                    ));
                    return PrimaryProbeApplyOutcome {
                        effect_changed: false,
                        needs_fallback_probe: None,
                        auto_pin_baseline: None,
                    };
                }
                let reason = format!(
                    "连续 {} 次探测异常：{}",
                    entry.consecutive_errors, err
                );
                self.handle_trip_action(rule, eg, reason, prev_phase, prev_effect, now_ms)
            }
        }
    }

    fn handle_trip_action(
        &mut self,
        rule: &AppRule,
        eg: &RuleExitGuardConfig,
        reason: String,
        prev_phase: RuleExitGuardPhase,
        prev_effect: RuleExitGuardRuntimeEffect,
        now_ms: u64,
    ) -> PrimaryProbeApplyOutcome {
        match &eg.action {
            ExitGuardAction::AlertOnly => {
                let entry = self.entries.get_mut(&rule.id).unwrap();
                entry.phase = RuleExitGuardPhase::Alert;
                entry.effect = RuleExitGuardRuntimeEffect::Allow;
                entry.active_target = rule.mihomo_target.clone();
                entry.reason = Some(reason.clone());
                let effect_changed = !prev_effect.same_enforcement(&entry.effect);
                if prev_phase != RuleExitGuardPhase::Alert {
                    self.push_alert(
                        rule.id,
                        &rule.name,
                        ExitGuardAlertKind::Alert,
                        reason,
                        None,
                        now_ms,
                    );
                }
                PrimaryProbeApplyOutcome {
                    effect_changed,
                    needs_fallback_probe: None,
                    auto_pin_baseline: None,
                }
            }
            ExitGuardAction::Block => {
                let entry = self.entries.get_mut(&rule.id).unwrap();
                entry.phase = RuleExitGuardPhase::TrippedBlock;
                entry.effect = RuleExitGuardRuntimeEffect::Block {
                    reason: reason.clone(),
                };
                entry.active_target = None;
                entry.reason = Some(reason.clone());
                let effect_changed = !prev_effect.same_enforcement(&entry.effect);
                if prev_phase != RuleExitGuardPhase::TrippedBlock {
                    self.push_alert(
                        rule.id,
                        &rule.name,
                        ExitGuardAlertKind::TrippedBlock,
                        reason,
                        None,
                        now_ms,
                    );
                }
                PrimaryProbeApplyOutcome {
                    effect_changed,
                    needs_fallback_probe: None,
                    auto_pin_baseline: None,
                }
            }
            ExitGuardAction::Failover {
                fallback_target,
                block_if_fallback_fails,
            } => {
                let trimmed = fallback_target.trim().to_string();
                if trimmed.is_empty() {
                    let combined = format!("{reason}；未配置有效的备用出口");
                    let entry = self.entries.get_mut(&rule.id).unwrap();
                    if *block_if_fallback_fails {
                        entry.phase = RuleExitGuardPhase::TrippedBlock;
                        entry.effect = RuleExitGuardRuntimeEffect::Block {
                            reason: combined.clone(),
                        };
                        entry.active_target = None;
                        entry.reason = Some(combined.clone());
                        let effect_changed = !prev_effect.same_enforcement(&entry.effect);
                        if prev_phase != RuleExitGuardPhase::TrippedBlock {
                            self.push_alert(
                                rule.id,
                                &rule.name,
                                ExitGuardAlertKind::TrippedBlock,
                                combined,
                                None,
                                now_ms,
                            );
                        }
                        return PrimaryProbeApplyOutcome {
                            effect_changed,
                            needs_fallback_probe: None,
                            auto_pin_baseline: None,
                        };
                    } else {
                        entry.phase = RuleExitGuardPhase::Alert;
                        entry.effect = RuleExitGuardRuntimeEffect::Allow;
                        entry.active_target = rule.mihomo_target.clone();
                        entry.reason = Some(combined.clone());
                        let effect_changed = !prev_effect.same_enforcement(&entry.effect);
                        if prev_phase != RuleExitGuardPhase::Alert {
                            self.push_alert(
                                rule.id,
                                &rule.name,
                                ExitGuardAlertKind::Alert,
                                combined,
                                None,
                                now_ms,
                            );
                        }
                        return PrimaryProbeApplyOutcome {
                            effect_changed,
                            needs_fallback_probe: None,
                            auto_pin_baseline: None,
                        };
                    }
                }
                PrimaryProbeApplyOutcome {
                    effect_changed: false,
                    needs_fallback_probe: Some(FallbackProbeRequest {
                        rule_id: rule.id,
                        fallback_target: trimmed,
                        block_if_fallback_fails: *block_if_fallback_fails,
                        primary_reason: reason,
                    }),
                    auto_pin_baseline: None,
                }
            }
        }
    }

    /// Applies the failover-target probe outcome for a rule that failed its primary check.
    /// Returns `true` if the rule's runtime enforcement effect changed.
    pub fn apply_fallback_probe_result(
        &mut self,
        rule: &AppRule,
        req: &FallbackProbeRequest,
        fallback_outcome: &ProbeOutcome,
        now_ms: u64,
    ) -> bool {
        let Some(ref eg) = rule.exit_guard else {
            return false;
        };
        if !eg.enabled {
            return false;
        }
        let entry = self.entries.entry(rule.id).or_default();
        if entry.paused_until_ms.is_some_and(|until| now_ms < until) {
            return false;
        }
        let prev_phase = entry.phase;
        let prev_effect = entry.effect.clone();

        match evaluate_fallback_probe_against_policy(eg, fallback_outcome) {
            PolicyEvalResult::Healthy => {
                entry.verified_once = true;
                entry.phase = RuleExitGuardPhase::FailoverActive;
                entry.effect = RuleExitGuardRuntimeEffect::Failover {
                    target: req.fallback_target.clone(),
                };
                entry.active_target = Some(req.fallback_target.clone());
                entry.reason = Some(req.primary_reason.clone());
                entry.consecutive_primary_healthy_for_failback = 0;
                let changed = !prev_effect.same_enforcement(&entry.effect);
                if prev_phase != RuleExitGuardPhase::FailoverActive {
                    self.push_alert(
                        rule.id,
                        &rule.name,
                        ExitGuardAlertKind::FailoverActive,
                        req.primary_reason.clone(),
                        Some(req.fallback_target.clone()),
                        now_ms,
                    );
                }
                changed
            }
            PolicyEvalResult::ConfirmedViolation(fb_err)
            | PolicyEvalResult::TransientError(fb_err) => {
                let combined = format!(
                    "{}；备用出口「{}」校验失败：{}",
                    req.primary_reason, req.fallback_target, fb_err
                );
                if req.block_if_fallback_fails {
                    entry.phase = RuleExitGuardPhase::TrippedBlock;
                    entry.effect = RuleExitGuardRuntimeEffect::Block {
                        reason: combined.clone(),
                    };
                    entry.active_target = None;
                    entry.reason = Some(combined.clone());
                    let changed = !prev_effect.same_enforcement(&entry.effect);
                    if prev_phase != RuleExitGuardPhase::TrippedBlock {
                        self.push_alert(
                            rule.id,
                            &rule.name,
                            ExitGuardAlertKind::TrippedBlock,
                            combined,
                            Some(req.fallback_target.clone()),
                            now_ms,
                        );
                    }
                    changed
                } else {
                    entry.phase = RuleExitGuardPhase::Alert;
                    entry.effect = RuleExitGuardRuntimeEffect::Allow;
                    entry.active_target = rule.mihomo_target.clone();
                    entry.reason = Some(combined.clone());
                    let changed = !prev_effect.same_enforcement(&entry.effect);
                    if prev_phase != RuleExitGuardPhase::Alert {
                        self.push_alert(
                            rule.id,
                            &rule.name,
                            ExitGuardAlertKind::Alert,
                            combined,
                            Some(req.fallback_target.clone()),
                            now_ms,
                        );
                    }
                    changed
                }
            }
        }
    }

    /// Pauses (`duration_minutes > 0`) or immediately resumes (`duration_minutes == 0`) a rule's guard.
    /// Returns `true` if the runtime enforcement effect changed.
    pub fn pause_rule(&mut self, rule: &AppRule, duration_minutes: u16, now_ms: u64) -> bool {
        let entry = self.entries.entry(rule.id).or_default();
        let prev_effect = entry.effect.clone();
        if duration_minutes > 0 {
            let until = now_ms.saturating_add(u64::from(duration_minutes) * 60_000);
            entry.paused_until_ms = Some(until);
            entry.recheck_due_after_pause = false;
            entry.phase = RuleExitGuardPhase::Paused;
            entry.effect = RuleExitGuardRuntimeEffect::Allow;
            entry.active_target = rule.mihomo_target.clone();
            entry.reason = None;
            entry.consecutive_errors = 0;
            entry.consecutive_primary_healthy_for_failback = 0;
        } else {
            entry.paused_until_ms = None;
            entry.recheck_due_after_pause = true;
            entry.phase = RuleExitGuardPhase::Checking;
            entry.reason = None;
            entry.consecutive_errors = 0;
            entry.consecutive_primary_healthy_for_failback = 0;
            if let Some(ref eg) = rule.exit_guard {
                if eg.enabled
                    && eg.block_until_verified
                    && !entry.verified_once
                    && !matches!(eg.action, ExitGuardAction::AlertOnly)
                {
                    entry.effect = RuleExitGuardRuntimeEffect::Block {
                        reason: "等待出口合规校验完成（启动前阻断已开启）".to_string(),
                    };
                }
            }
        }
        !prev_effect.same_enforcement(&entry.effect)
    }

    /// Reads the latest successful probe for `rule_id` to update pinned baseline.
    pub fn latest_probe_baseline(&self, rule_id: Uuid) -> Option<(String, Option<String>)> {
        let info = self.entries.get(&rule_id)?.last_probe.as_ref()?;
        let ip = info.ip.trim();
        if ip.is_empty() {
            return None;
        }
        let cc = info
            .country_code
            .as_deref()
            .map(str::trim)
            .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
            .map(|s| s.to_ascii_uppercase());
        Some((ip.to_string(), cc))
    }

    /// Updates the stored fingerprint after auto-pinning a newly captured baseline so
    /// the subsequent `sync_rules` call does not treat auto-pinning as a user policy edit
    /// or spuriously re-trigger `block_until_verified`.
    pub fn sync_pinned_baseline_fingerprint(&mut self, updated_rule: &AppRule) {
        if let Some(entry) = self.entries.get_mut(&updated_rule.id) {
            entry.config_fingerprint = rule_guard_fingerprint(updated_rule);
        }
    }

    /// Clears a drift trip after baseline acceptance and re-evaluates the cached probe against
    /// the updated rule config. Returns `true` if runtime effect changed.
    pub fn accept_baseline_applied(&mut self, updated_rule: &AppRule, now_ms: u64) -> bool {
        let cached = self
            .entries
            .get(&updated_rule.id)
            .and_then(|e| e.last_probe.clone());
        if let Some(entry) = self.entries.get_mut(&updated_rule.id) {
            entry.config_fingerprint = rule_guard_fingerprint(updated_rule);
        }
        if let Some(info) = cached {
            let outcome = self.apply_primary_probe_result(
                updated_rule,
                &ProbeOutcome::Success(info),
                now_ms,
            );
            return outcome.effect_changed;
        }
        false
    }

    pub fn runtime_effects_map(&self) -> HashMap<Uuid, RuleExitGuardRuntimeEffect> {
        self.entries
            .iter()
            .filter(|(_, e)| e.effect != RuleExitGuardRuntimeEffect::Allow)
            .map(|(&id, e)| (id, e.effect.clone()))
            .collect()
    }

    pub fn status_for_rule(&self, rule_id: Uuid) -> RuleExitGuardStatus {
        match self.entries.get(&rule_id) {
            Some(e) => RuleExitGuardStatus {
                rule_id,
                phase: e.phase,
                active_target: e.active_target.clone(),
                reason: e.reason.clone(),
                consecutive_errors: e.consecutive_errors,
                paused_until_ms: e.paused_until_ms,
                last_probe: e.last_probe.clone(),
                checked_at_ms: e.checked_at_ms,
            },
            None => RuleExitGuardStatus {
                rule_id,
                phase: RuleExitGuardPhase::Idle,
                active_target: None,
                reason: None,
                consecutive_errors: 0,
                paused_until_ms: None,
                last_probe: None,
                checked_at_ms: None,
            },
        }
    }

    pub fn all_statuses(&self) -> Vec<RuleExitGuardStatus> {
        let mut items: Vec<RuleExitGuardStatus> = self
            .entries
            .keys()
            .copied()
            .map(|id| self.status_for_rule(id))
            .collect();
        items.sort_by_key(|s| s.rule_id);
        items
    }

    pub fn recent_alerts(&self) -> Vec<ExitGuardAlertEvent> {
        self.alerts.iter().cloned().collect()
    }
}

/// Resolves the leaf node name behind a mihomo group chain (e.g., `AI -> US-Select -> US-01`).
pub fn resolve_mihomo_leaf_node(
    target: Option<&str>,
    proxies_snap: Option<&antlane_common::MihomoProxiesSnapshot>,
) -> Option<String> {
    let snap = proxies_snap?;
    let start = target
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if snap.mode == antlane_common::MihomoMode::Global {
                Some("GLOBAL")
            } else {
                snap.groups.first().map(|g| g.name.as_str())
            }
        })?;

    let mut current = start.to_string();
    let mut visited = std::collections::HashSet::new();
    for _ in 0..16 {
        if !visited.insert(current.clone()) {
            break;
        }
        if let Some(group) = snap.groups.iter().find(|g| g.name == current) {
            let next = group.now.trim();
            if next.is_empty() || next == current {
                break;
            }
            current = next.to_string();
        } else if let Some(node) = snap.nodes.get(&current) {
            if let Some(next) = node.now.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if next == current {
                    break;
                }
                current = next.to_string();
            } else {
                break;
            }
        } else {
            break;
        }
    }
    Some(current)
}

/// Computes the deduplication key for a Proxy rule.
pub fn compute_rule_exit_target_key(
    rule: &AppRule,
    proxies_snap: Option<&antlane_common::MihomoProxiesSnapshot>,
) -> Option<ExitTargetKey> {
    let RuleAction::Proxy { proxy_id } = rule.action else {
        return None;
    };
    let effective_mihomo_target = if proxy_id == BUILTIN_MIHOMO_PROXY_ID {
        rule.mihomo_target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    } else {
        None
    };
    let resolved_leaf_node = if proxy_id == BUILTIN_MIHOMO_PROXY_ID {
        resolve_mihomo_leaf_node(effective_mihomo_target.as_deref(), proxies_snap)
    } else {
        None
    };
    Some(ExitTargetKey {
        proxy_id,
        effective_mihomo_target,
        resolved_leaf_node,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use antlane_common::{AiServiceProbeResult, MatchMode, MihomoMode};

    fn sample_probe(
        ip: &str,
        cc: Option<&str>,
        risk: Option<u8>,
        net_type: Option<ExitIpNetworkType>,
        ai_probes: Vec<AiServiceProbeResult>,
    ) -> ExitIpInfo {
        ExitIpInfo {
            ip: ip.to_string(),
            country: cc.map(|c| c.to_string()),
            country_code: cc.map(|c| c.to_string()),
            region: None,
            city: None,
            isp: None,
            asn: None,
            organization: None,
            via_kind: "mihomo".to_string(),
            via_label: "US-Node".to_string(),
            mihomo_mode: Some(MihomoMode::Rule),
            provider: "test".to_string(),
            latency_ms: 42,
            checked_at_ms: 1000,
            risk_score: risk,
            risk_provider: Some("test".to_string()),
            network_type: net_type,
            is_native: Some(true),
            ai_probes,
        }
    }

    fn ai_res(service: &str, status: AiServiceProbeStatus) -> AiServiceProbeResult {
        AiServiceProbeResult {
            service: service.to_string(),
            status,
            country_code: Some("US".to_string()),
            exit_ip: Some("203.0.113.10".to_string()),
            latency_ms: 50,
            detail: None,
            region_inferred: false,
        }
    }

    fn sample_rule(id: Uuid, target: Option<&str>, eg: Option<RuleExitGuardConfig>) -> AppRule {
        AppRule {
            id,
            name: "Cursor".to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "cursor.exe".to_string(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: target.map(ToString::to_string),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: eg,
            process_filter: None,
            target_scope: None,
        }
    }

    #[test]
    fn confirmed_violations_trip_immediately_while_unknown_network_type_does_not_false_trip() {
        let cfg = RuleExitGuardConfig {
            enabled: true,
            allowed_countries: vec!["US".into(), "JP".into()],
            required_ai_services: vec!["chatgpt".into(), "claude".into()],
            max_risk_score: Some(50),
            reject_datacenter: true,
            drift_mode: ExitDriftMode::Off,
            ..Default::default()
        };

        // Unknown network_type must NOT false-trip reject_datacenter
        let ok_unknown = sample_probe(
            "203.0.113.1",
            Some("US"),
            Some(20),
            Some(ExitIpNetworkType::Unknown),
            vec![
                ai_res("chatgpt", AiServiceProbeStatus::Available),
                ai_res("claude", AiServiceProbeStatus::Available),
            ],
        );
        assert_eq!(
            evaluate_probe_against_policy(&cfg, &ProbeOutcome::Success(ok_unknown)),
            PolicyEvalResult::Healthy
        );

        // Datacenter network_type trips immediately
        let dc = sample_probe(
            "203.0.113.2",
            Some("US"),
            Some(20),
            Some(ExitIpNetworkType::Datacenter),
            vec![
                ai_res("chatgpt", AiServiceProbeStatus::Available),
                ai_res("claude", AiServiceProbeStatus::Available),
            ],
        );
        assert!(matches!(
            evaluate_probe_against_policy(&cfg, &ProbeOutcome::Success(dc)),
            PolicyEvalResult::ConfirmedViolation(_)
        ));

        // Country violation trips immediately
        let bad_cc = sample_probe(
            "203.0.113.3",
            Some("CN"),
            Some(10),
            Some(ExitIpNetworkType::Residential),
            vec![
                ai_res("chatgpt", AiServiceProbeStatus::Available),
                ai_res("claude", AiServiceProbeStatus::Available),
            ],
        );
        assert!(matches!(
            evaluate_probe_against_policy(&cfg, &ProbeOutcome::Success(bad_cc)),
            PolicyEvalResult::ConfirmedViolation(_)
        ));

        // AI Restricted trips immediately
        let ai_restricted = sample_probe(
            "203.0.113.4",
            Some("US"),
            Some(10),
            Some(ExitIpNetworkType::Residential),
            vec![
                ai_res("chatgpt", AiServiceProbeStatus::Available),
                ai_res("claude", AiServiceProbeStatus::Restricted),
            ],
        );
        assert!(matches!(
            evaluate_probe_against_policy(&cfg, &ProbeOutcome::Success(ai_restricted)),
            PolicyEvalResult::ConfirmedViolation(_)
        ));

        // Risk score > max trips immediately
        let high_risk = sample_probe(
            "203.0.113.5",
            Some("US"),
            Some(75),
            Some(ExitIpNetworkType::Residential),
            vec![
                ai_res("chatgpt", AiServiceProbeStatus::Available),
                ai_res("claude", AiServiceProbeStatus::Available),
            ],
        );
        assert!(matches!(
            evaluate_probe_against_policy(&cfg, &ProbeOutcome::Success(high_risk)),
            PolicyEvalResult::ConfirmedViolation(_)
        ));

        // Missing risk score or AI Unknown -> TransientError (not ConfirmedViolation)
        let missing_risk = sample_probe(
            "203.0.113.6",
            Some("US"),
            None,
            Some(ExitIpNetworkType::Residential),
            vec![
                ai_res("chatgpt", AiServiceProbeStatus::Available),
                ai_res("claude", AiServiceProbeStatus::Available),
            ],
        );
        assert!(matches!(
            evaluate_probe_against_policy(&cfg, &ProbeOutcome::Success(missing_risk)),
            PolicyEvalResult::TransientError(_)
        ));
    }

    #[test]
    fn transient_errors_respect_threshold_and_reset_on_success() {
        let mut sm = ExitGuardStateMachine::new();
        let rid = Uuid::new_v4();
        let rule = sample_rule(
            rid,
            Some("US-Group"),
            Some(RuleExitGuardConfig {
                enabled: true,
                probe_error_threshold: 2,
                action: ExitGuardAction::Block,
                ..Default::default()
            }),
        );
        sm.sync_rules(&[rule.clone()], 1_000);

        // 1st transient error does NOT trip
        let out1 = sm.apply_primary_probe_result(
            &rule,
            &ProbeOutcome::TransientError("timeout".into()),
            2_000,
        );
        assert!(!out1.effect_changed);
        assert_eq!(sm.status_for_rule(rid).consecutive_errors, 1);
        assert_eq!(sm.runtime_effects_map().get(&rid), None);

        // 2nd consecutive transient error trips Block
        let out2 = sm.apply_primary_probe_result(
            &rule,
            &ProbeOutcome::TransientError("timeout".into()),
            3_000,
        );
        assert!(out2.effect_changed);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::TrippedBlock);
        assert!(matches!(
            sm.runtime_effects_map().get(&rid),
            Some(RuleExitGuardRuntimeEffect::Block { .. })
        ));
        assert_eq!(sm.recent_alerts().len(), 1);
        assert_eq!(sm.recent_alerts()[0].kind, ExitGuardAlertKind::TrippedBlock);

        // Healthy probe recovers immediately & resets consecutive_errors
        let ok = sample_probe("198.51.100.1", Some("US"), Some(10), None, vec![]);
        let out3 = sm.apply_primary_probe_result(&rule, &ProbeOutcome::Success(ok), 4_000);
        assert!(out3.effect_changed);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Healthy);
        assert_eq!(sm.status_for_rule(rid).consecutive_errors, 0);
        assert_eq!(sm.recent_alerts().len(), 2);
        assert_eq!(sm.recent_alerts()[1].kind, ExitGuardAlertKind::Recovered);
    }

    #[test]
    fn drift_mode_country_vs_exact_ip_and_auto_baseline_capture() {
        let mut sm = ExitGuardStateMachine::new();
        let rid = Uuid::new_v4();

        // Country drift mode: auto-captures baseline when empty
        let mut rule = sample_rule(
            rid,
            Some("US-Group"),
            Some(RuleExitGuardConfig {
                enabled: true,
                drift_mode: ExitDriftMode::Country,
                action: ExitGuardAction::Block,
                ..Default::default()
            }),
        );
        sm.sync_rules(&[rule.clone()], 1_000);
        let p1 = sample_probe("1.1.1.1", Some("US"), None, None, vec![]);
        let res1 = sm.apply_primary_probe_result(&rule, &ProbeOutcome::Success(p1), 2_000);
        assert_eq!(
            res1.auto_pin_baseline,
            Some(BaselineCapture {
                rule_id: rid,
                ip: "1.1.1.1".into(),
                country_code: Some("US".into()),
                expected_fingerprint: rule_guard_fingerprint(&rule),
            })
        );

        // Persist captured country baseline; IP change within same country US stays Healthy
        rule.exit_guard.as_mut().unwrap().pinned_country_code = Some("US".into());
        rule.exit_guard.as_mut().unwrap().pinned_ip = Some("1.1.1.1".into());
        let p2 = sample_probe("2.2.2.2", Some("US"), None, None, vec![]);
        let res2 = sm.apply_primary_probe_result(&rule, &ProbeOutcome::Success(p2), 3_000);
        assert!(!res2.effect_changed);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Healthy);

        // Country change US -> DE trips immediately under Country mode
        let p3 = sample_probe("3.3.3.3", Some("DE"), None, None, vec![]);
        let res3 = sm.apply_primary_probe_result(&rule, &ProbeOutcome::Success(p3), 4_000);
        assert!(res3.effect_changed);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::TrippedBlock);

        // ExactIp mode trips even when country stays US but IP changes
        rule.exit_guard.as_mut().unwrap().drift_mode = ExitDriftMode::ExactIp;
        let p4 = sample_probe("2.2.2.2", Some("US"), None, None, vec![]);
        assert!(matches!(
            evaluate_probe_against_policy(
                rule.exit_guard.as_ref().unwrap(),
                &ProbeOutcome::Success(p4)
            ),
            PolicyEvalResult::ConfirmedViolation(_)
        ));
    }

    #[test]
    fn failover_probing_hysteresis_and_block_if_fallback_fails() {
        let mut sm = ExitGuardStateMachine::new();
        let rid = Uuid::new_v4();
        let rule = sample_rule(
            rid,
            Some("US-Primary"),
            Some(RuleExitGuardConfig {
                enabled: true,
                allowed_countries: vec!["US".into(), "JP".into()],
                action: ExitGuardAction::Failover {
                    fallback_target: "JP-Backup".into(),
                    block_if_fallback_fails: true,
                },
                ..Default::default()
            }),
        );
        sm.sync_rules(&[rule.clone()], 1_000);

        // Primary fails (CN) -> requests fallback probe
        let bad_primary = sample_probe("10.0.0.1", Some("CN"), None, None, vec![]);
        let out1 = sm.apply_primary_probe_result(&rule, &ProbeOutcome::Success(bad_primary), 2_000);
        let fb_req = out1.needs_fallback_probe.expect("must request fallback probe");
        assert_eq!(fb_req.fallback_target, "JP-Backup");

        // Fallback succeeds (JP) -> enters FailoverActive
        let good_fb = sample_probe("198.51.100.9", Some("JP"), None, None, vec![]);
        assert!(sm.apply_fallback_probe_result(&rule, &fb_req, &ProbeOutcome::Success(good_fb), 2_500));
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::FailoverActive);
        assert_eq!(
            sm.runtime_effects_map().get(&rid),
            Some(&RuleExitGuardRuntimeEffect::Failover {
                target: "JP-Backup".into()
            })
        );

        // 1st healthy primary probe -> stays in FailoverActive (hysteresis 1/2)
        let good_primary = sample_probe("203.0.113.5", Some("US"), None, None, vec![]);
        let out_h1 = sm.apply_primary_probe_result(
            &rule,
            &ProbeOutcome::Success(good_primary.clone()),
            10_000,
        );
        assert!(!out_h1.effect_changed);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::FailoverActive);

        // 2nd consecutive healthy primary probe -> fails back to Healthy!
        let out_h2 =
            sm.apply_primary_probe_result(&rule, &ProbeOutcome::Success(good_primary), 20_000);
        assert!(out_h2.effect_changed);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Healthy);
        assert_eq!(sm.runtime_effects_map().get(&rid), None);

        // Primary fails again, AND fallback also fails -> enters TrippedBlock (block_if_fallback_fails=true)
        let bad_p2 = sample_probe("10.0.0.2", Some("RU"), None, None, vec![]);
        let out_f2 = sm.apply_primary_probe_result(&rule, &ProbeOutcome::Success(bad_p2), 30_000);
        let fb_req2 = out_f2.needs_fallback_probe.unwrap();
        let bad_fb = sample_probe("10.0.0.3", Some("RU"), None, None, vec![]);
        assert!(sm.apply_fallback_probe_result(&rule, &fb_req2, &ProbeOutcome::Success(bad_fb), 31_000));
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::TrippedBlock);
        assert!(matches!(
            sm.runtime_effects_map().get(&rid),
            Some(RuleExitGuardRuntimeEffect::Block { .. })
        ));
    }

    #[test]
    fn block_until_verified_holds_checking_block_until_first_healthy_probe() {
        let mut sm = ExitGuardStateMachine::new();
        let rid = Uuid::new_v4();
        let rule = sample_rule(
            rid,
            Some("US-Primary"),
            Some(RuleExitGuardConfig {
                enabled: true,
                block_until_verified: true,
                action: ExitGuardAction::Block,
                ..Default::default()
            }),
        );
        let changed = sm.sync_rules(&[rule.clone()], 1_000);
        assert_eq!(changed, vec![rid]);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Checking);
        assert!(matches!(
            sm.runtime_effects_map().get(&rid),
            Some(RuleExitGuardRuntimeEffect::Block { .. })
        ));

        // AlertOnly ignores block_until_verified
        let rid_alert = Uuid::new_v4();
        let alert_rule = sample_rule(
            rid_alert,
            Some("US-Primary"),
            Some(RuleExitGuardConfig {
                enabled: true,
                block_until_verified: true,
                action: ExitGuardAction::AlertOnly,
                ..Default::default()
            }),
        );
        sm.sync_rules(&[rule.clone(), alert_rule], 1_500);
        assert_eq!(sm.runtime_effects_map().get(&rid_alert), None);

        // First healthy probe unblocks
        let ok = sample_probe("203.0.113.10", Some("US"), None, None, vec![]);
        let res = sm.apply_primary_probe_result(&rule, &ProbeOutcome::Success(ok), 2_000);
        assert!(res.effect_changed);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Healthy);
        assert_eq!(sm.runtime_effects_map().get(&rid), None);

        // Tightening policy criteria (e.g. allowed_countries / max_risk_score / reject_datacenter)
        // MUST change config_fingerprint, reset verified_once & checked_at_ms, and re-arm Checking + Block!
        let mut tightened = rule.clone();
        tightened.exit_guard.as_mut().unwrap().allowed_countries = vec!["JP".into()];
        let changed_after_tighten = sm.sync_rules(&[tightened.clone()], 3_000);
        assert_eq!(changed_after_tighten, vec![rid]);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Checking);
        assert_eq!(sm.status_for_rule(rid).checked_at_ms, None);
        assert!(matches!(
            sm.runtime_effects_map().get(&rid),
            Some(RuleExitGuardRuntimeEffect::Block { .. })
        ));

        // Auto-pinning baseline via sync_pinned_baseline_fingerprint must NOT spuriously re-trigger Block
        let jp_ok = sample_probe("198.51.100.20", Some("JP"), None, None, vec![]);
        let _ = sm.apply_primary_probe_result(&tightened, &ProbeOutcome::Success(jp_ok), 4_000);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Healthy);
        tightened.exit_guard.as_mut().unwrap().pinned_ip = Some("198.51.100.20".into());
        sm.sync_pinned_baseline_fingerprint(&tightened);
        let changed_after_pin = sm.sync_rules(&[tightened], 5_000);
        assert!(changed_after_pin.is_empty());
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Healthy);
    }

    #[test]
    fn target_deduplication_groups_identical_exit_keys() {
        let r1 = sample_rule(
            Uuid::new_v4(),
            Some("US-Group"),
            Some(RuleExitGuardConfig {
                enabled: true,
                required_ai_services: vec![],
                ..Default::default()
            }),
        );
        let r2 = sample_rule(
            Uuid::new_v4(),
            Some("US-Group"),
            Some(RuleExitGuardConfig {
                enabled: true,
                required_ai_services: vec!["claude".into()],
                ..Default::default()
            }),
        );
        let r3 = sample_rule(
            Uuid::new_v4(),
            Some("JP-Group"),
            Some(RuleExitGuardConfig {
                enabled: true,
                required_ai_services: vec![],
                ..Default::default()
            }),
        );
        let refs = vec![&r1, &r2, &r3];
        let groups = ExitGuardStateMachine::group_rules_by_target_key(&refs, false, |r| {
            Some(ExitTargetKey {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                effective_mihomo_target: r.mihomo_target.clone(),
                resolved_leaf_node: r.mihomo_target.clone(),
            })
        });
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].rule_ids, vec![r1.id, r2.id]);
        assert!(groups[0].needs_ai_probe);
        assert_eq!(groups[1].rule_ids, vec![r3.id]);
        assert!(!groups[1].needs_ai_probe);
    }

    #[test]
    fn block_reason_churn_does_not_mark_enforcement_changed() {
        let mut sm = ExitGuardStateMachine::new();
        let rid = Uuid::new_v4();
        let rule = sample_rule(
            rid,
            Some("US-Primary"),
            Some(RuleExitGuardConfig {
                enabled: true,
                probe_error_threshold: 2,
                action: ExitGuardAction::Block,
                ..Default::default()
            }),
        );
        sm.sync_rules(&[rule.clone()], 1_000);

        // 1st transient error -> below threshold, still Allow
        let r1 = sm.apply_primary_probe_result(
            &rule,
            &ProbeOutcome::TransientError("timeout".into()),
            2_000,
        );
        assert!(!r1.effect_changed);

        // 2nd transient error -> trips into Block (enforcement changed!)
        let r2 = sm.apply_primary_probe_result(
            &rule,
            &ProbeOutcome::TransientError("timeout".into()),
            3_000,
        );
        assert!(r2.effect_changed);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::TrippedBlock);
        let first_reason = sm.status_for_rule(rid).reason.unwrap();
        assert!(first_reason.contains("连续 2 次"));

        // 3rd transient error -> reason changes ("连续 3 次"), but enforcement stays Block -> effect_changed MUST be false!
        let r3 = sm.apply_primary_probe_result(
            &rule,
            &ProbeOutcome::TransientError("timeout again".into()),
            4_000,
        );
        assert!(!r3.effect_changed);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::TrippedBlock);
        let second_reason = sm.status_for_rule(rid).reason.unwrap();
        assert!(second_reason.contains("连续 3 次"));
        assert_ne!(first_reason, second_reason);
    }

    #[test]
    fn kill_switch_allow_quic_and_target_changes_rearm_verification_and_clear_last_probe() {
        let mut sm = ExitGuardStateMachine::new();
        let rid = Uuid::new_v4();
        let mut rule = sample_rule(
            rid,
            Some("US-Primary"),
            Some(RuleExitGuardConfig {
                enabled: true,
                block_until_verified: true,
                drift_mode: ExitDriftMode::ExactIp,
                action: ExitGuardAction::Block,
                ..Default::default()
            }),
        );
        rule.kill_switch = false;
        rule.allow_quic = false;

        let initial_changed = sm.sync_rules(&[rule.clone()], 1_000);
        assert_eq!(initial_changed, vec![rid]);
        let ok = sample_probe("203.0.113.10", Some("US"), None, None, vec![]);
        assert!(sm
            .apply_primary_probe_result(&rule, &ProbeOutcome::Success(ok), 2_000)
            .effect_changed);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Healthy);
        assert_eq!(
            sm.latest_probe_baseline(rid),
            Some(("203.0.113.10".into(), Some("US".into())))
        );

        // Toggle kill_switch: false -> true MUST change fingerprint, clear last_probe & checked_at_ms, and re-arm Checking+Block
        let fp_before = rule_guard_fingerprint(&rule);
        rule.kill_switch = true;
        assert_ne!(rule_guard_fingerprint(&rule), fp_before);
        let ks_changed = sm.sync_rules(&[rule.clone()], 3_000);
        assert_eq!(ks_changed, vec![rid]);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Checking);
        assert_eq!(sm.status_for_rule(rid).checked_at_ms, None);
        assert_eq!(sm.status_for_rule(rid).last_probe, None);
        assert_eq!(sm.latest_probe_baseline(rid), None);

        // Verify healthy again, then toggle allow_quic: false -> true
        let ok2 = sample_probe("203.0.113.11", Some("US"), None, None, vec![]);
        let _ = sm.apply_primary_probe_result(&rule, &ProbeOutcome::Success(ok2), 4_000);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Healthy);
        let fp_before_quic = rule_guard_fingerprint(&rule);
        rule.allow_quic = true;
        assert_ne!(rule_guard_fingerprint(&rule), fp_before_quic);
        let quic_changed = sm.sync_rules(&[rule.clone()], 5_000);
        assert_eq!(quic_changed, vec![rid]);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Checking);
        assert_eq!(sm.status_for_rule(rid).last_probe, None);

        // Failed probe on a newly switched target must NOT leave old target's baseline acceptable
        let ok3 = sample_probe("198.51.100.5", Some("JP"), None, None, vec![]);
        let _ = sm.apply_primary_probe_result(&rule, &ProbeOutcome::Success(ok3), 6_000);
        assert_eq!(
            sm.latest_probe_baseline(rid),
            Some(("198.51.100.5".into(), Some("JP".into())))
        );
        rule.mihomo_target = Some("SG-New".into());
        let _ = sm.sync_rules(&[rule.clone()], 7_000);
        assert_eq!(sm.latest_probe_baseline(rid), None);
        let _ = sm.apply_primary_probe_result(
            &rule,
            &ProbeOutcome::TransientError("dial failed".into()),
            8_000,
        );
        assert_eq!(sm.latest_probe_baseline(rid), None);
    }

    #[test]
    fn pause_expiry_triggers_immediate_recheck_even_after_mid_pause_manual_probe() {
        let mut sm = ExitGuardStateMachine::new();
        let rid = Uuid::new_v4();
        let rule = sample_rule(
            rid,
            Some("US-Primary"),
            Some(RuleExitGuardConfig {
                enabled: true,
                check_interval_minutes: 30,
                action: ExitGuardAction::Block,
                ..Default::default()
            }),
        );
        let minute = 60_000u64;
        sm.sync_rules(&[rule.clone()], 0);

        // Pause for 30 minutes at t=0
        sm.pause_rule(&rule, 30, 0);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Paused);
        assert!(sm.due_rule_ids(&[rule.clone()], 15 * minute).is_empty());

        // Manual probe at minute 29 updates checked_at_ms while still paused
        let ok = sample_probe("203.0.113.10", Some("US"), None, None, vec![]);
        let _ = sm.apply_primary_probe_result(&rule, &ProbeOutcome::Success(ok.clone()), 29 * minute);
        assert_eq!(sm.status_for_rule(rid).phase, RuleExitGuardPhase::Paused);
        assert_eq!(sm.status_for_rule(rid).checked_at_ms, Some(29 * minute));
        assert!(sm.due_rule_ids(&[rule.clone()], 29 * minute + 30_000).is_empty());

        // At minute 30 pause expires: sync_rules clears paused_until_ms, and due_rule_ids MUST return rid immediately!
        sm.sync_rules(&[rule.clone()], 30 * minute);
        assert_eq!(sm.status_for_rule(rid).paused_until_ms, None);
        assert_eq!(sm.due_rule_ids(&[rule.clone()], 30 * minute), vec![rid]);

        // Once post-pause evaluation runs at minute 30, normal 30-min schedule resumes
        let _ = sm.apply_primary_probe_result(&rule, &ProbeOutcome::Success(ok), 30 * minute);
        assert!(sm.due_rule_ids(&[rule.clone()], 31 * minute).is_empty());
        assert_eq!(sm.due_rule_ids(&[rule.clone()], 60 * minute), vec![rid]);
    }

    #[test]
    fn drift_country_and_exact_ip_missing_fields_without_baseline_return_transient_error() {
        let country_cfg = RuleExitGuardConfig {
            enabled: true,
            drift_mode: ExitDriftMode::Country,
            pinned_country_code: None,
            ..Default::default()
        };
        let missing_cc = sample_probe("1.2.3.4", None, None, None, vec![]);
        assert!(matches!(
            evaluate_probe_against_policy(&country_cfg, &ProbeOutcome::Success(missing_cc)),
            PolicyEvalResult::TransientError(_)
        ));
        let blank_cc = sample_probe("1.2.3.4", Some("   "), None, None, vec![]);
        assert!(matches!(
            evaluate_probe_against_policy(&country_cfg, &ProbeOutcome::Success(blank_cc)),
            PolicyEvalResult::TransientError(_)
        ));

        let ip_cfg = RuleExitGuardConfig {
            enabled: true,
            drift_mode: ExitDriftMode::ExactIp,
            pinned_ip: None,
            ..Default::default()
        };
        let blank_ip = sample_probe("   ", Some("US"), None, None, vec![]);
        assert!(matches!(
            evaluate_probe_against_policy(&ip_cfg, &ProbeOutcome::Success(blank_ip)),
            PolicyEvalResult::TransientError(_)
        ));
    }
}
