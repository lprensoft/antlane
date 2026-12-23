use crate::engine::{harden_program_data_dir, harden_program_data_path};
use crate::wifi_watcher::WlanProbeOutcome;
use antlane_common::{
    ActiveNetworkAdapter, AdapterMatchMode, AutomationConfig, AutomationFallback,
    AutomationRuntimeStatus, AutomationRuntimeSummary, AutomationStatusSnapshot, LanGuardMode,
    LanGuardReason, NetworkAutomationRule, NetworkCategoryProbeState, NetworkContextSnapshot,
    NetworkProfileCategory, NetworkTriggerCondition, WlanProbeState, DEFAULT_PRESET_ID,
};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::mpsc;
use uuid::Uuid;

pub const WLAN_EVENT_DEBOUNCE_MS: u64 = 1500;
pub const WLAN_EVENT_DEBOUNCE: Duration = Duration::from_millis(WLAN_EVENT_DEBOUNCE_MS);
pub const MAX_AUTOMATION_RULES: usize = 128;
pub const MAX_WIFI_AUTOMATION_RULES: usize = MAX_AUTOMATION_RULES;
pub const MAX_SSID_CHARS: usize = 128;
pub const MAX_RULE_NAME_CHARS: usize = 80;
pub const MAX_ADAPTER_NAME_CHARS: usize = 128;
pub const MAX_DNS_SUFFIX_CHARS: usize = 253;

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
    RestorePreviousPreset {
        preset_id: Uuid,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanGuardDecision {
    pub suppressed: bool,
    pub reason: Option<LanGuardReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConditionKind {
    WifiSsid,
    DefaultGateway,
    LocalSubnet,
    Adapter,
    DnsSuffix,
    NetworkCategory,
}

fn condition_kind(cond: &NetworkTriggerCondition) -> ConditionKind {
    match cond {
        NetworkTriggerCondition::WifiSsid { .. } => ConditionKind::WifiSsid,
        NetworkTriggerCondition::DefaultGateway { .. } => ConditionKind::DefaultGateway,
        NetworkTriggerCondition::LocalSubnet { .. } => ConditionKind::LocalSubnet,
        NetworkTriggerCondition::Adapter { .. } => ConditionKind::Adapter,
        NetworkTriggerCondition::DnsSuffix { .. } => ConditionKind::DnsSuffix,
        NetworkTriggerCondition::NetworkCategory { .. } => ConditionKind::NetworkCategory,
    }
}

fn required_source_unavailable(kind: ConditionKind, ctx: &NetworkContextSnapshot) -> bool {
    match kind {
        ConditionKind::WifiSsid => matches!(ctx.wlan_state, WlanProbeState::Unavailable { .. }),
        ConditionKind::DefaultGateway => ctx.gateways_error.is_some(),
        ConditionKind::LocalSubnet | ConditionKind::Adapter | ConditionKind::DnsSuffix => {
            ctx.adapters_error.is_some()
        }
        ConditionKind::NetworkCategory => {
            matches!(ctx.category_state, NetworkCategoryProbeState::Unavailable { .. })
        }
    }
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

fn parse_normalized_cidr(raw: &str) -> Result<(IpAddr, u8)> {
    let trimmed = raw.trim();
    let Some((ip_part, prefix_part)) = trimmed.split_once('/') else {
        bail!("子网 CIDR 格式无效（应为 IP/前缀长度）：{trimmed}");
    };
    let ip: IpAddr = ip_part
        .trim()
        .parse()
        .with_context(|| format!("子网 CIDR IP 地址无效：{trimmed}"))?;
    let prefix: u8 = prefix_part
        .trim()
        .parse()
        .with_context(|| format!("子网 CIDR 前缀长度无效：{trimmed}"))?;
    match ip {
        IpAddr::V4(v4) => {
            if !(1..=32).contains(&prefix) {
                bail!("IPv4 子网前缀长度必须在 1..=32 之间：{trimmed}");
            }
            let mask = (!0u32).checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            let network = Ipv4Addr::from(u32::from(v4) & mask);
            Ok((IpAddr::V4(network), prefix))
        }
        IpAddr::V6(v6) => {
            if !(1..=128).contains(&prefix) {
                bail!("IPv6 子网前缀长度必须在 1..=128 之间：{trimmed}");
            }
            let mask = (!0u128).checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            let network = Ipv6Addr::from(u128::from(v6) & mask);
            Ok((IpAddr::V6(network), prefix))
        }
    }
}

fn cidrs_overlap(a: (IpAddr, u8), b: (IpAddr, u8)) -> bool {
    match (a, b) {
        ((IpAddr::V4(ip_a), pref_a), (IpAddr::V4(ip_b), pref_b)) => {
            let min_pref = pref_a.min(pref_b);
            let mask = (!0u32).checked_shl(32 - u32::from(min_pref)).unwrap_or(0);
            (u32::from(ip_a) & mask) == (u32::from(ip_b) & mask)
        }
        ((IpAddr::V6(ip_a), pref_a), (IpAddr::V6(ip_b), pref_b)) => {
            let min_pref = pref_a.min(pref_b);
            let mask = (!0u128).checked_shl(128 - u32::from(min_pref)).unwrap_or(0);
            (u128::from(ip_a) & mask) == (u128::from(ip_b) & mask)
        }
        _ => false,
    }
}

fn normalize_dns_suffix_value(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("DNS 后缀不能包含控制字符或空白字符");
    }
    let normalized = trimmed.trim_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        bail!("DNS 后缀不能为空");
    }
    if normalized.chars().count() > MAX_DNS_SUFFIX_CHARS {
        bail!("DNS 后缀长度不能超过 {MAX_DNS_SUFFIX_CHARS} 个字符");
    }
    Ok(normalized)
}

/// Validates and normalizes a single [`NetworkTriggerCondition`].
pub fn normalize_trigger_condition(
    cond: &NetworkTriggerCondition,
) -> Result<NetworkTriggerCondition> {
    match cond {
        NetworkTriggerCondition::WifiSsid { ssid } => {
            let Some(cleaned) = normalize_ssid(ssid) else {
                bail!("Wi-Fi 规则名称（SSID）不能为空");
            };
            if cleaned.chars().count() > MAX_SSID_CHARS {
                bail!("Wi-Fi SSID 长度不能超过 {MAX_SSID_CHARS} 个字符");
            }
            if cleaned.chars().any(|c| c.is_control()) {
                bail!("Wi-Fi SSID 不能包含控制字符");
            }
            Ok(NetworkTriggerCondition::WifiSsid { ssid: cleaned })
        }
        NetworkTriggerCondition::DefaultGateway { gateway } => {
            let trimmed = gateway.trim();
            if trimmed.is_empty() {
                bail!("默认网关地址不能为空");
            }
            if trimmed.chars().any(|c| c.is_control()) {
                bail!("默认网关地址不能包含控制字符");
            }
            let ip: Ipv4Addr = trimmed
                .parse()
                .with_context(|| format!("默认网关不是有效的 IPv4 地址：{trimmed}"))?;
            if ip.is_unspecified() || ip.is_loopback() {
                bail!("默认网关不能为未指定地址 (0.0.0.0) 或回环地址 (127.0.0.0/8)：{ip}");
            }
            Ok(NetworkTriggerCondition::DefaultGateway {
                gateway: ip.to_string(),
            })
        }
        NetworkTriggerCondition::LocalSubnet { cidr } => {
            let (network, prefix) = parse_normalized_cidr(cidr)?;
            Ok(NetworkTriggerCondition::LocalSubnet {
                cidr: format!("{network}/{prefix}"),
            })
        }
        NetworkTriggerCondition::Adapter { name, match_mode } => {
            let cleaned = name.trim();
            if cleaned.is_empty() {
                bail!("网卡名称匹配条件不能为空");
            }
            if cleaned.chars().count() > MAX_ADAPTER_NAME_CHARS {
                bail!("网卡名称匹配条件长度不能超过 {MAX_ADAPTER_NAME_CHARS} 个字符");
            }
            if cleaned.chars().any(|c| c.is_control()) {
                bail!("网卡名称匹配条件不能包含控制字符");
            }
            Ok(NetworkTriggerCondition::Adapter {
                name: cleaned.to_string(),
                match_mode: *match_mode,
            })
        }
        NetworkTriggerCondition::DnsSuffix { suffix } => {
            let normalized = normalize_dns_suffix_value(suffix)?;
            Ok(NetworkTriggerCondition::DnsSuffix { suffix: normalized })
        }
        NetworkTriggerCondition::NetworkCategory { category } => {
            Ok(NetworkTriggerCondition::NetworkCategory {
                category: *category,
            })
        }
    }
}

pub fn normalize_and_validate_automation_config(
    mut config: AutomationConfig,
) -> Result<AutomationConfig> {
    config.migrate_legacy_wifi_rules();
    if config.rules.len() > MAX_AUTOMATION_RULES {
        bail!("自动化规则数量超过上限 ({MAX_AUTOMATION_RULES})");
    }
    let mut seen_ids = HashSet::with_capacity(config.rules.len());
    for rule in &mut config.rules {
        if rule.id.is_nil() {
            rule.id = Uuid::new_v4();
        }
        if !seen_ids.insert(rule.id) {
            bail!("自动化规则存在重复 ID：{}", rule.id);
        }
        if let Some(ref raw_name) = rule.name {
            if raw_name.chars().any(|c| c.is_control()) {
                bail!("自动化规则名称不能包含控制字符");
            }
            let trimmed = raw_name.trim();
            if trimmed.is_empty() {
                rule.name = None;
            } else if trimmed.chars().count() > MAX_RULE_NAME_CHARS {
                bail!("自动化规则名称长度不能超过 {MAX_RULE_NAME_CHARS} 个字符");
            } else {
                rule.name = Some(trimmed.to_string());
            }
        }
        rule.condition = normalize_trigger_condition(&rule.condition)?;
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

/// Pure helper that disables automation safely during emergency unlock without dropping saved rules
/// or altering `lan_guard`.
pub fn disable_automation_config(config: &mut AutomationConfig) -> bool {
    if config.enabled {
        config.enabled = false;
        true
    } else {
        false
    }
}

/// Persists `automation.enabled = false` to `path` if the file exists and is currently enabled,
/// preserving `lan_guard`, `fallback`, and saved rules.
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

fn is_wsl_adapter(adapter: &ActiveNetworkAdapter) -> bool {
    crate::wsl::is_wsl_adapter_name(&adapter.friendly_name)
        || crate::wsl::is_wsl_adapter_name(&adapter.description)
}

/// Returns `true` when `rule` matches the probed [`NetworkContextSnapshot`].
/// Note: callers are responsible for checking `rule.enabled` separately when filtering rule lists.
pub fn rule_matches_context(rule: &NetworkAutomationRule, ctx: &NetworkContextSnapshot) -> bool {
    match &rule.condition {
        NetworkTriggerCondition::WifiSsid { ssid } => {
            let Some(target) = normalize_ssid(ssid) else {
                return false;
            };
            match &ctx.wlan_state {
                WlanProbeState::Connected { ssids } => {
                    ssids.iter().any(|s| normalize_ssid(s).as_deref() == Some(target.as_str()))
                }
                WlanProbeState::Disconnected | WlanProbeState::Unavailable { .. } => false,
            }
        }
        NetworkTriggerCondition::DefaultGateway { gateway } => {
            let Ok(target_ip) = gateway.trim().parse::<Ipv4Addr>() else {
                return false;
            };
            if target_ip.is_unspecified() || target_ip.is_loopback() {
                return false;
            }
            ctx.gateways_v4
                .iter()
                .filter_map(|g| g.trim().parse::<Ipv4Addr>().ok())
                .any(|gw| gw == target_ip)
        }
        NetworkTriggerCondition::LocalSubnet { cidr } => {
            let Ok(rule_cidr) = parse_normalized_cidr(cidr) else {
                return false;
            };
            ctx.adapters
                .iter()
                .filter(|adapter| !is_wsl_adapter(adapter))
                .any(|adapter| {
                    adapter
                        .ipv4_cidrs
                        .iter()
                        .chain(adapter.ipv6_cidrs.iter())
                        .filter_map(|raw| parse_normalized_cidr(raw).ok())
                        .any(|adapter_cidr| cidrs_overlap(adapter_cidr, rule_cidr))
                })
        }
        NetworkTriggerCondition::Adapter { name, match_mode } => {
            let target = name.trim().to_lowercase();
            if target.is_empty() {
                return false;
            }
            ctx.adapters.iter().any(|adapter| {
                let friendly = adapter.friendly_name.to_lowercase();
                let desc = adapter.description.to_lowercase();
                match match_mode {
                    AdapterMatchMode::Contains => {
                        friendly.contains(&target) || desc.contains(&target)
                    }
                    AdapterMatchMode::Exact => friendly == target || desc == target,
                }
            })
        }
        NetworkTriggerCondition::DnsSuffix { suffix } => {
            let Ok(rule_suffix) = normalize_dns_suffix_value(suffix) else {
                return false;
            };
            let dot_suffix = format!(".{rule_suffix}");
            ctx.adapters
                .iter()
                .filter(|adapter| !is_wsl_adapter(adapter))
                .filter_map(|adapter| adapter.dns_suffix.as_deref())
                .filter_map(|raw| normalize_dns_suffix_value(raw).ok())
                .any(|a_suffix| a_suffix == rule_suffix || a_suffix.ends_with(&dot_suffix))
        }
        NetworkTriggerCondition::NetworkCategory { category } => match &ctx.category_state {
            NetworkCategoryProbeState::Resolved { categories, .. } => {
                categories.contains(category)
            }
            NetworkCategoryProbeState::NoConnectedNetwork
            | NetworkCategoryProbeState::Unavailable { .. } => false,
        },
    }
}

/// Returns the first enabled rule in `config.rules` matching `ctx`.
/// Call `config.migrate_legacy_wifi_rules()` first when working with unmigrated legacy configs.
pub fn find_matching_rule<'a>(
    config: &'a AutomationConfig,
    ctx: &NetworkContextSnapshot,
) -> Option<&'a NetworkAutomationRule> {
    config
        .rules
        .iter()
        .find(|rule| rule.enabled && rule_matches_context(rule, ctx))
}

fn find_matching_effective_rule(
    config: &AutomationConfig,
    ctx: &NetworkContextSnapshot,
) -> Option<NetworkAutomationRule> {
    config
        .effective_rules()
        .iter()
        .find(|rule| rule.enabled && rule_matches_context(rule, ctx))
        .cloned()
}

/// Formats a concise display label for a rule (prefers `rule.name`, falls back to condition summary).
pub fn format_rule_label(rule: &NetworkAutomationRule) -> String {
    if let Some(name) = rule.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return name.to_string();
    }
    match &rule.condition {
        NetworkTriggerCondition::WifiSsid { ssid } => {
            normalize_ssid(ssid).unwrap_or_else(|| ssid.clone())
        }
        NetworkTriggerCondition::DefaultGateway { gateway } => format!("GW {}", gateway.trim()),
        NetworkTriggerCondition::LocalSubnet { cidr } => cidr.trim().to_string(),
        NetworkTriggerCondition::Adapter { name, .. } => name.trim().to_string(),
        NetworkTriggerCondition::DnsSuffix { suffix } => suffix.trim().to_string(),
        NetworkTriggerCondition::NetworkCategory { category } => match category {
            NetworkProfileCategory::Public => "Public".to_string(),
            NetworkProfileCategory::Private => "Private".to_string(),
            NetworkProfileCategory::Domain => "Domain".to_string(),
        },
    }
}

/// Evaluates whether LAN-exposed inbound listeners must be suppressed under the current network context.
pub fn evaluate_lan_guard(
    config: &AutomationConfig,
    ctx: &NetworkContextSnapshot,
) -> LanGuardDecision {
    if !config.lan_guard.enabled {
        return LanGuardDecision {
            suppressed: false,
            reason: None,
        };
    }

    match &ctx.category_state {
        NetworkCategoryProbeState::Unavailable { .. } => {
            return LanGuardDecision {
                suppressed: true,
                reason: Some(LanGuardReason::CategoryUnavailable),
            };
        }
        NetworkCategoryProbeState::Resolved { categories, .. }
            if categories.contains(&NetworkProfileCategory::Public) =>
        {
            return LanGuardDecision {
                suppressed: true,
                reason: Some(LanGuardReason::PublicNetwork),
            };
        }
        NetworkCategoryProbeState::Resolved { .. }
        | NetworkCategoryProbeState::NoConnectedNetwork => {}
    }

    match config.lan_guard.mode {
        LanGuardMode::PublicNetworkOnly => LanGuardDecision {
            suppressed: false,
            reason: None,
        },
        LanGuardMode::StrictTrustedOnly => {
            let matches_trusted = config
                .effective_rules()
                .iter()
                .any(|rule| rule.enabled && rule.trusted_for_lan && rule_matches_context(rule, ctx));
            if matches_trusted {
                LanGuardDecision {
                    suppressed: false,
                    reason: None,
                }
            } else {
                LanGuardDecision {
                    suppressed: true,
                    reason: Some(LanGuardReason::UntrustedNetwork),
                }
            }
        }
    }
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

fn context_from_wlan_outcome(probe: &WlanProbeOutcome) -> NetworkContextSnapshot {
    NetworkContextSnapshot {
        wlan_supported: probe.wlan_supported,
        wlan_state: probe.state.clone(),
        gateways_v4: Vec::new(),
        gateways_error: None,
        adapters: Vec::new(),
        adapters_error: None,
        category_state: NetworkCategoryProbeState::NoConnectedNetwork,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AdapterFingerprint {
    friendly_name: String,
    description: String,
    if_type: u32,
    is_vpn_like: bool,
    ipv4_cidrs: Vec<String>,
    ipv6_cidrs: Vec<String>,
    dns_suffix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NetworkContextFingerprint {
    ssids: Option<BTreeSet<String>>,
    gateways_v4: Option<BTreeSet<String>>,
    adapters: Option<Vec<AdapterFingerprint>>,
    categories: Option<BTreeSet<NetworkProfileCategory>>,
}

impl NetworkContextFingerprint {
    fn from_snapshot(ctx: &NetworkContextSnapshot) -> Self {
        let ssids = match &ctx.wlan_state {
            WlanProbeState::Connected { ssids } => Some(normalize_ssids(ssids)),
            WlanProbeState::Disconnected => Some(BTreeSet::new()),
            WlanProbeState::Unavailable { .. } => None,
        };
        let gateways_v4 = if ctx.gateways_error.is_some() {
            None
        } else {
            Some(
                ctx.gateways_v4
                    .iter()
                    .map(|g| g.trim().to_string())
                    .filter(|g| !g.is_empty())
                    .collect(),
            )
        };
        let adapters = if ctx.adapters_error.is_some() {
            None
        } else {
            let mut list: Vec<AdapterFingerprint> = ctx
                .adapters
                .iter()
                .map(|a| {
                    let mut v4 = a.ipv4_cidrs.clone();
                    v4.sort();
                    v4.dedup();
                    let mut v6 = a.ipv6_cidrs.clone();
                    v6.sort();
                    v6.dedup();
                    AdapterFingerprint {
                        friendly_name: a.friendly_name.clone(),
                        description: a.description.clone(),
                        if_type: a.if_type,
                        is_vpn_like: a.is_vpn_like,
                        ipv4_cidrs: v4,
                        ipv6_cidrs: v6,
                        dns_suffix: a
                            .dns_suffix
                            .as_deref()
                            .and_then(|s| normalize_dns_suffix_value(s).ok()),
                    }
                })
                .collect();
            list.sort_by(|a, b| {
                a.friendly_name
                    .cmp(&b.friendly_name)
                    .then_with(|| a.description.cmp(&b.description))
            });
            Some(list)
        };
        let categories = match &ctx.category_state {
            NetworkCategoryProbeState::Resolved { categories, .. } => {
                Some(categories.iter().copied().collect())
            }
            NetworkCategoryProbeState::NoConnectedNetwork => Some(BTreeSet::new()),
            NetworkCategoryProbeState::Unavailable { .. } => None,
        };
        Self {
            ssids,
            gateways_v4,
            adapters,
            categories,
        }
    }

    fn has_effective_change_from(&self, prev: &Self) -> bool {
        fn field_changed<T: Eq>(prev: &Option<T>, curr: &Option<T>) -> bool {
            match (prev, curr) {
                (Some(p), Some(c)) => p != c,
                (None, Some(_)) => true,
                (_, None) => false,
            }
        }
        field_changed(&prev.ssids, &self.ssids)
            || field_changed(&prev.gateways_v4, &self.gateways_v4)
            || field_changed(&prev.adapters, &self.adapters)
            || field_changed(&prev.categories, &self.categories)
    }

    fn merge_over(&self, prev: &Self) -> Self {
        Self {
            ssids: self.ssids.clone().or_else(|| prev.ssids.clone()),
            gateways_v4: self
                .gateways_v4
                .clone()
                .or_else(|| prev.gateways_v4.clone()),
            adapters: self.adapters.clone().or_else(|| prev.adapters.clone()),
            categories: self.categories.clone().or_else(|| prev.categories.clone()),
        }
    }
}

fn has_unavailable_relevant_source(
    old_config: &AutomationConfig,
    new_config: &AutomationConfig,
    ctx: &NetworkContextSnapshot,
) -> bool {
    let any_unavailable = |cfg: &AutomationConfig| {
        cfg.effective_rules().iter().any(|rule| {
            rule.enabled && required_source_unavailable(condition_kind(&rule.condition), ctx)
        })
    };
    any_unavailable(old_config) || any_unavailable(new_config)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProbeAvailability {
    wlan_ok: bool,
    gateways_ok: bool,
    adapters_ok: bool,
    categories_ok: bool,
}

impl ProbeAvailability {
    fn from_snapshot(ctx: &NetworkContextSnapshot) -> Self {
        Self {
            wlan_ok: !matches!(ctx.wlan_state, WlanProbeState::Unavailable { .. }),
            gateways_ok: ctx.gateways_error.is_none(),
            adapters_ok: ctx.adapters_error.is_none(),
            categories_ok: !matches!(
                ctx.category_state,
                NetworkCategoryProbeState::Unavailable { .. }
            ),
        }
    }

    fn any_recovered_from(&self, prev: Self) -> bool {
        (!prev.wlan_ok && self.wlan_ok)
            || (!prev.gateways_ok && self.gateways_ok)
            || (!prev.adapters_ok && self.adapters_ok)
            || (!prev.categories_ok && self.categories_ok)
    }
}

fn first_rule_probe_error(
    config: &AutomationConfig,
    ctx: &NetworkContextSnapshot,
) -> Option<String> {
    let effective = config.effective_rules();
    let has_enabled = |kind: ConditionKind| {
        effective
            .iter()
            .any(|r| r.enabled && condition_kind(&r.condition) == kind)
    };

    if has_enabled(ConditionKind::WifiSsid) {
        if let WlanProbeState::Unavailable { reason } = &ctx.wlan_state {
            return Some(reason.clone());
        }
    }
    if has_enabled(ConditionKind::DefaultGateway) {
        if let Some(ref err) = ctx.gateways_error {
            return Some(err.clone());
        }
    }
    if has_enabled(ConditionKind::LocalSubnet)
        || has_enabled(ConditionKind::Adapter)
        || has_enabled(ConditionKind::DnsSuffix)
    {
        if let Some(ref err) = ctx.adapters_error {
            return Some(err.clone());
        }
    }
    if has_enabled(ConditionKind::NetworkCategory) {
        if let NetworkCategoryProbeState::Unavailable { reason } = &ctx.category_state {
            return Some(reason.clone());
        }
    }
    None
}

fn lan_guard_probe_error(
    config: &AutomationConfig,
    ctx: &NetworkContextSnapshot,
) -> Option<String> {
    if !config.lan_guard.enabled {
        return None;
    }
    if let NetworkCategoryProbeState::Unavailable { reason } = &ctx.category_state {
        return Some(reason.clone());
    }
    if config.lan_guard.mode == LanGuardMode::StrictTrustedOnly {
        let effective = config.effective_rules();
        for rule in effective.iter() {
            if !rule.enabled || !rule.trusted_for_lan {
                continue;
            }
            match &rule.condition {
                NetworkTriggerCondition::WifiSsid { .. } => {
                    if let WlanProbeState::Unavailable { reason } = &ctx.wlan_state {
                        return Some(reason.clone());
                    }
                }
                NetworkTriggerCondition::DefaultGateway { .. } => {
                    if let Some(ref err) = ctx.gateways_error {
                        return Some(err.clone());
                    }
                }
                NetworkTriggerCondition::LocalSubnet { .. }
                | NetworkTriggerCondition::Adapter { .. }
                | NetworkTriggerCondition::DnsSuffix { .. } => {
                    if let Some(ref err) = ctx.adapters_error {
                        return Some(err.clone());
                    }
                }
                NetworkTriggerCondition::NetworkCategory { .. } => {}
            }
        }
    }
    None
}

fn compute_display_probe_error(
    config: &AutomationConfig,
    ctx: &NetworkContextSnapshot,
) -> Option<String> {
    if config.enabled {
        first_rule_probe_error(config, ctx).or_else(|| lan_guard_probe_error(config, ctx))
    } else {
        lan_guard_probe_error(config, ctx)
    }
}

#[derive(Debug, Clone, Default)]
pub struct AutomationStateMachine {
    last_evaluated_ssids: Option<BTreeSet<String>>,
    last_fingerprint: Option<NetworkContextFingerprint>,
    last_probe_availability: Option<ProbeAvailability>,
    last_matched_rule_id: Option<Uuid>,
    last_matched_condition_kind: Option<ConditionKind>,
    pre_automation_preset_id: Option<Uuid>,
    pending_pre_automation_preset_id: Option<Uuid>,
    manual_override_active: bool,
    pending_config_reeval_baseline: Option<AutomationConfig>,
    pending_manual_override_clear: bool,
    runtime_status: AutomationRuntimeStatus,
    network_context_revision: u64,
    last_triggered_rule_label: Option<String>,
    config_load_error: Option<String>,
    switch_error: Option<String>,
    probe_error: Option<String>,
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

    pub fn pre_automation_preset_id(&self) -> Option<Uuid> {
        self.pre_automation_preset_id
    }

    pub fn is_manual_override_active(&self) -> bool {
        self.manual_override_active
    }

    pub fn runtime_status(&self) -> &AutomationRuntimeStatus {
        &self.runtime_status
    }

    pub fn network_context_revision(&self) -> u64 {
        self.network_context_revision
    }

    fn recompute_last_error(&mut self) {
        self.runtime_status.last_error = self
            .config_load_error
            .clone()
            .or_else(|| self.switch_error.clone())
            .or_else(|| self.runtime_status.lan_guard_apply_error.clone())
            .or_else(|| self.probe_error.clone());
    }

    pub fn set_config_load_error(&mut self, error: Option<String>) {
        self.config_load_error = error;
        self.recompute_last_error();
    }

    pub fn apply_lan_guard_runtime_state(
        &mut self,
        config: &AutomationConfig,
        active: bool,
        reason: Option<LanGuardReason>,
        apply_error: Option<String>,
    ) {
        self.runtime_status.lan_guard_active = active;
        self.runtime_status.lan_guard_reason = reason;
        self.runtime_status.lan_guard_apply_error = apply_error;
        self.runtime_status.has_enabled_wifi_rules = config.has_enabled_wifi_rules();
        self.recompute_last_error();
    }

    pub fn apply_lan_guard_decision(
        &mut self,
        config: &AutomationConfig,
        decision: &LanGuardDecision,
    ) {
        self.apply_lan_guard_runtime_state(config, decision.suppressed, decision.reason, None);
    }

    pub fn runtime_summary(&self, config: &AutomationConfig) -> AutomationRuntimeSummary {
        let last_triggered_rule = self.last_matched_rule_id.and_then(|rule_id| {
            config
                .effective_rules()
                .iter()
                .find(|r| r.id == rule_id)
                .map(format_rule_label)
                .or_else(|| self.last_triggered_rule_label.clone())
        });
        let network_categories = self
            .runtime_status
            .network
            .as_ref()
            .and_then(|n| match &n.category_state {
                NetworkCategoryProbeState::Resolved { categories, .. } => Some(categories.clone()),
                _ => None,
            })
            .unwrap_or_default();
        AutomationRuntimeSummary {
            enabled: config.enabled,
            wlan_state: self.runtime_status.wlan_state.clone(),
            current_ssids: self.runtime_status.current_ssids.clone(),
            last_triggered_rule,
            last_error: self.runtime_status.last_error.clone(),
            lan_guard_enabled: config.lan_guard.enabled,
            lan_guard_active: self.runtime_status.lan_guard_active,
            lan_guard_reason: self.runtime_status.lan_guard_reason,
            lan_guard_apply_error: self.runtime_status.lan_guard_apply_error.clone(),
            has_enabled_wifi_rules: config.has_enabled_wifi_rules(),
            network_categories,
            network_context_revision: self.network_context_revision,
        }
    }

    pub fn status_snapshot(&self, config: &AutomationConfig) -> AutomationStatusSnapshot {
        AutomationStatusSnapshot {
            config: config.clone(),
            runtime: self.runtime_status.clone(),
        }
    }

    fn update_runtime_from_context(&mut self, ctx: &NetworkContextSnapshot) {
        if self.runtime_status.network.as_ref() != Some(ctx) {
            self.network_context_revision = self.network_context_revision.saturating_add(1);
        }
        self.runtime_status.wlan_supported = ctx.wlan_supported;
        self.runtime_status.network = Some(ctx.clone());
        match &ctx.wlan_state {
            WlanProbeState::Connected { ssids } => {
                let set = normalize_ssids(ssids);
                let sorted: Vec<String> = set.iter().cloned().collect();
                self.runtime_status.wlan_state = Some(WlanProbeState::Connected {
                    ssids: sorted.clone(),
                });
                self.runtime_status.current_ssid = sorted.first().cloned();
                self.runtime_status.current_ssids = sorted;
                self.last_evaluated_ssids = Some(set);
            }
            WlanProbeState::Disconnected => {
                self.runtime_status.wlan_state = Some(WlanProbeState::Disconnected);
                self.runtime_status.current_ssids.clear();
                self.runtime_status.current_ssid = None;
                self.last_evaluated_ssids = Some(BTreeSet::new());
            }
            WlanProbeState::Unavailable { reason } => {
                self.runtime_status.wlan_state = Some(WlanProbeState::Unavailable {
                    reason: reason.clone(),
                });
                self.runtime_status.current_ssids.clear();
                self.runtime_status.current_ssid = None;
            }
        }
    }

    fn clear_matched_and_restore_state(&mut self) {
        self.last_matched_rule_id = None;
        self.last_matched_condition_kind = None;
        self.pre_automation_preset_id = None;
        self.pending_pre_automation_preset_id = None;
        self.runtime_status.last_matched_rule_id = None;
        self.runtime_status.pre_automation_preset_id = None;
        self.last_triggered_rule_label = None;
    }

    /// Marks that the user manually switched the active preset while the current network context
    /// remains unchanged, suppressing automatic pull-back until a network edge or config update.
    pub fn notify_manual_preset_switch(&mut self, _active_preset_id: Uuid) {
        self.manual_override_active = true;
        self.pending_config_reeval_baseline = None;
        self.pending_manual_override_clear = false;
        self.pre_automation_preset_id = None;
        self.pending_pre_automation_preset_id = None;
        self.runtime_status.pre_automation_preset_id = None;
    }

    /// Marks that the user manually switched the active preset and binds the override to the
    /// live [`NetworkContextSnapshot`] while deriving probe errors from `config`.
    pub fn notify_manual_preset_switch_with_config_and_context(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        ctx: &NetworkContextSnapshot,
    ) {
        self.notify_manual_preset_switch(active_preset_id);
        self.update_runtime_from_context(ctx);
        let fp = NetworkContextFingerprint::from_snapshot(ctx);
        self.last_fingerprint = Some(match &self.last_fingerprint {
            Some(prev) => fp.merge_over(prev),
            None => fp,
        });
        self.last_probe_availability = Some(ProbeAvailability::from_snapshot(ctx));
        self.runtime_status.has_enabled_wifi_rules = config.has_enabled_wifi_rules();
        self.probe_error = compute_display_probe_error(config, ctx);
        self.recompute_last_error();
    }

    /// Marks that the user manually switched the active preset and binds the override to the
    /// live [`NetworkContextSnapshot`].
    pub fn notify_manual_preset_switch_with_context(
        &mut self,
        active_preset_id: Uuid,
        ctx: &NetworkContextSnapshot,
    ) {
        self.notify_manual_preset_switch(active_preset_id);
        self.update_runtime_from_context(ctx);
        let fp = NetworkContextFingerprint::from_snapshot(ctx);
        self.last_fingerprint = Some(match &self.last_fingerprint {
            Some(prev) => fp.merge_over(prev),
            None => fp,
        });
        self.last_probe_availability = Some(ProbeAvailability::from_snapshot(ctx));
        self.probe_error = match &ctx.wlan_state {
            WlanProbeState::Unavailable { reason } => Some(reason.clone()),
            _ => None,
        };
        self.recompute_last_error();
    }

    /// Marks that the user manually switched the active preset and binds the override to the
    /// live WLAN probe snapshot so an in-flight network transition is recorded as the baseline.
    pub fn notify_manual_preset_switch_with_outcome(
        &mut self,
        active_preset_id: Uuid,
        probe: &WlanProbeOutcome,
    ) {
        let ctx = context_from_wlan_outcome(probe);
        self.notify_manual_preset_switch_with_context(active_preset_id, &ctx);
    }

    pub fn evaluate_context(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        ctx: &NetworkContextSnapshot,
    ) -> AutomationDecision {
        self.evaluate_context_inner(config, active_preset_id, ctx, false)
    }

    pub fn refresh_evaluate_context(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        ctx: &NetworkContextSnapshot,
    ) -> AutomationDecision {
        self.evaluate_context_inner(config, active_preset_id, ctx, true)
    }

    pub fn force_re_evaluate_context(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        ctx: &NetworkContextSnapshot,
    ) -> AutomationDecision {
        self.manual_override_active = false;
        self.pending_config_reeval_baseline = None;
        self.pending_manual_override_clear = false;
        self.last_evaluated_ssids = None;
        self.last_fingerprint = None;
        self.last_probe_availability = None;
        self.evaluate_context_inner(config, active_preset_id, ctx, true)
    }

    pub fn on_config_updated_with_context(
        &mut self,
        old_config: &AutomationConfig,
        new_config: &AutomationConfig,
        active_preset_id: Uuid,
        ctx: &NetworkContextSnapshot,
    ) -> AutomationDecision {
        self.runtime_status.has_enabled_wifi_rules = new_config.has_enabled_wifi_rules();
        if !new_config.enabled {
            self.manual_override_active = false;
            self.last_evaluated_ssids = None;
            self.last_fingerprint = None;
            self.pending_config_reeval_baseline = None;
            self.pending_manual_override_clear = false;
            self.clear_matched_and_restore_state();
            return self.evaluate_context_inner(new_config, active_preset_id, ctx, true);
        }

        let effective_baseline_ref = self
            .pending_config_reeval_baseline
            .as_ref()
            .unwrap_or(old_config);
        if has_unavailable_relevant_source(effective_baseline_ref, new_config, ctx) {
            if !old_config.enabled {
                self.pending_manual_override_clear = true;
            }
            self.pending_config_reeval_baseline
                .get_or_insert_with(|| old_config.clone());
            return self.evaluate_context_inner(new_config, active_preset_id, ctx, true);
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
                ctx,
            )
        {
            self.manual_override_active = false;
        }
        self.evaluate_context_inner(new_config, active_preset_id, ctx, true)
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
        self.evaluate_outcome(config, active_preset_id, &outcome)
    }

    pub fn evaluate_outcome(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        probe: &WlanProbeOutcome,
    ) -> AutomationDecision {
        let ctx = context_from_wlan_outcome(probe);
        self.evaluate_context(config, active_preset_id, &ctx)
    }

    /// Re-evaluates against `probe` even if the SSID set has not changed, while still respecting `manual_override_active`.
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
        self.refresh_evaluate_outcome(config, active_preset_id, &outcome)
    }

    pub fn refresh_evaluate_outcome(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        probe: &WlanProbeOutcome,
    ) -> AutomationDecision {
        let ctx = context_from_wlan_outcome(probe);
        self.refresh_evaluate_context(config, active_preset_id, &ctx)
    }

    /// Clears `manual_override_active` and forces immediate evaluation against `probe`.
    pub fn force_re_evaluate(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        probe: &WlanProbeState,
    ) -> AutomationDecision {
        let outcome = WlanProbeOutcome {
            wlan_supported: infer_wlan_supported(probe),
            state: probe.clone(),
        };
        let ctx = context_from_wlan_outcome(&outcome);
        self.force_re_evaluate_context(config, active_preset_id, &ctx)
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
        let ctx = context_from_wlan_outcome(probe);
        self.on_config_updated_with_context(old_config, new_config, active_preset_id, &ctx)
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
                if self.pre_automation_preset_id.is_none() {
                    self.pre_automation_preset_id = self.pending_pre_automation_preset_id.take();
                } else {
                    self.pending_pre_automation_preset_id = None;
                }
                self.runtime_status.pre_automation_preset_id = self.pre_automation_preset_id;
                self.last_matched_rule_id = *matched_rule_id;
                self.runtime_status.last_matched_rule_id = *matched_rule_id;
                self.runtime_status.last_switched_preset_id = Some(*preset_id);
                self.runtime_status.last_switch_at_ms = Some(now_ms);
                self.switch_error = None;
                self.recompute_last_error();
                let matched_rule = matched_rule_id.and_then(|id| {
                    config
                        .effective_rules()
                        .iter()
                        .find(|r| r.id == id)
                        .cloned()
                });
                self.last_matched_condition_kind =
                    matched_rule.as_ref().map(|r| condition_kind(&r.condition));
                self.last_triggered_rule_label = matched_rule.as_ref().map(format_rule_label);
            }
            AutomationDecision::FallbackToDefault { preset_id }
            | AutomationDecision::RestorePreviousPreset { preset_id } => {
                self.clear_matched_and_restore_state();
                self.runtime_status.last_switched_preset_id = Some(*preset_id);
                self.runtime_status.last_switch_at_ms = Some(now_ms);
                self.switch_error = None;
                self.recompute_last_error();
            }
        }
    }

    pub fn record_switch_failure(
        &mut self,
        decision: &AutomationDecision,
        error: impl Into<String>,
    ) {
        if matches!(decision, AutomationDecision::SwitchPreset { .. }) {
            self.pending_pre_automation_preset_id = None;
        }
        self.switch_error = Some(error.into());
        self.recompute_last_error();
    }

    fn evaluate_context_inner(
        &mut self,
        config: &AutomationConfig,
        active_preset_id: Uuid,
        ctx: &NetworkContextSnapshot,
        force_re_eval: bool,
    ) -> AutomationDecision {
        self.update_runtime_from_context(ctx);
        self.runtime_status.has_enabled_wifi_rules = config.has_enabled_wifi_rules();

        let lan_guard_err = lan_guard_probe_error(config, ctx);
        if !config.enabled {
            self.last_evaluated_ssids = None;
            self.last_fingerprint = None;
            self.last_probe_availability = None;
            self.manual_override_active = false;
            self.pending_config_reeval_baseline = None;
            self.pending_manual_override_clear = false;
            self.clear_matched_and_restore_state();
            self.switch_error = None;
            self.probe_error = lan_guard_err;
            self.recompute_last_error();
            return AutomationDecision::Noop;
        }

        let rule_probe_err = first_rule_probe_error(config, ctx);
        let display_probe_err = rule_probe_err.clone().or(lan_guard_err);
        let curr_avail = ProbeAvailability::from_snapshot(ctx);

        let source_recovered = self
            .last_probe_availability
            .is_some_and(|prev| curr_avail.any_recovered_from(prev));
        self.last_probe_availability = Some(curr_avail);

        let new_fp = NetworkContextFingerprint::from_snapshot(ctx);
        let fp_changed = match &self.last_fingerprint {
            None => true,
            Some(prev) => new_fp.has_effective_change_from(prev),
        };
        if fp_changed && self.last_fingerprint.is_some() {
            self.manual_override_active = false;
        }
        let merged_fp = match &self.last_fingerprint {
            Some(prev) => new_fp.merge_over(prev),
            None => new_fp.clone(),
        };

        let mut effective_force_re_eval = force_re_eval;
        let baseline_blocked = self
            .pending_config_reeval_baseline
            .as_ref()
            .is_some_and(|b| has_unavailable_relevant_source(b, config, ctx));
        if !baseline_blocked {
            if std::mem::take(&mut self.pending_manual_override_clear) {
                effective_force_re_eval = true;
                self.manual_override_active = false;
            }
            if let Some(baseline_config) = self.pending_config_reeval_baseline.take() {
                effective_force_re_eval = true;
                if should_clear_manual_override_on_config_update(&baseline_config, config, ctx) {
                    self.manual_override_active = false;
                }
            }
        }

        let matched_rule = find_matching_effective_rule(config, ctx);

        // Partial-probe safety: only freeze fallback when the previously matched rule's own
        // required source is unavailable (never due to LAN Guard or unrelated rule errors).
        if matched_rule.is_none()
            && self
                .last_matched_condition_kind
                .is_some_and(|kind| required_source_unavailable(kind, ctx))
        {
            self.probe_error = display_probe_err;
            self.recompute_last_error();
            return AutomationDecision::Noop;
        }

        if matched_rule.is_none() && self.last_matched_rule_id.is_none() && rule_probe_err.is_some()
        {
            self.probe_error = display_probe_err;
            self.recompute_last_error();
            return AutomationDecision::Noop;
        }

        if !fp_changed && !effective_force_re_eval && !source_recovered {
            self.probe_error = display_probe_err;
            self.recompute_last_error();
            return AutomationDecision::Noop;
        }

        if self.manual_override_active {
            self.probe_error = display_probe_err;
            self.recompute_last_error();
            self.last_fingerprint = Some(merged_fp);
            return AutomationDecision::Noop;
        }

        self.switch_error = None;
        self.probe_error = display_probe_err;
        self.recompute_last_error();
        self.last_fingerprint = Some(merged_fp);

        if let Some(rule) = matched_rule {
            if rule.target_preset_id != active_preset_id {
                if self.last_matched_rule_id.is_none() || self.pre_automation_preset_id.is_none() {
                    self.pending_pre_automation_preset_id = Some(active_preset_id);
                } else {
                    self.pending_pre_automation_preset_id = None;
                }
                return AutomationDecision::SwitchPreset {
                    preset_id: rule.target_preset_id,
                    matched_rule_id: Some(rule.id),
                };
            }
            if self.pre_automation_preset_id.is_none() {
                self.pre_automation_preset_id = Some(active_preset_id);
                self.runtime_status.pre_automation_preset_id = self.pre_automation_preset_id;
            }
            self.pending_pre_automation_preset_id = None;
            self.last_matched_rule_id = Some(rule.id);
            self.last_matched_condition_kind = Some(condition_kind(&rule.condition));
            self.runtime_status.last_matched_rule_id = Some(rule.id);
            self.last_triggered_rule_label = Some(format_rule_label(&rule));
            return AutomationDecision::Noop;
        }

        if self.last_matched_rule_id.is_some() {
            match config.fallback {
                AutomationFallback::SwitchToDefault => {
                    if active_preset_id != DEFAULT_PRESET_ID {
                        return AutomationDecision::FallbackToDefault {
                            preset_id: DEFAULT_PRESET_ID,
                        };
                    }
                }
                AutomationFallback::RestorePrevious => {
                    if let Some(target) = self.pre_automation_preset_id {
                        if target != active_preset_id {
                            return AutomationDecision::RestorePreviousPreset { preset_id: target };
                        }
                    }
                }
                AutomationFallback::KeepCurrent => {}
            }
        }

        self.clear_matched_and_restore_state();
        AutomationDecision::Noop
    }
}

fn should_clear_manual_override_on_config_update(
    old_config: &AutomationConfig,
    new_config: &AutomationConfig,
    ctx: &NetworkContextSnapshot,
) -> bool {
    if !old_config.enabled && new_config.enabled {
        return true;
    }

    let old_match = find_matching_effective_rule(old_config, ctx);
    let new_match = find_matching_effective_rule(new_config, ctx);

    match (old_match, new_match) {
        (None, None) => old_config.fallback != new_config.fallback,
        (Some(_), None) | (None, Some(_)) => true,
        (Some(old_rule), Some(new_rule)) => {
            old_rule.id != new_rule.id
                || old_rule.condition != new_rule.condition
                || old_rule.target_preset_id != new_rule.target_preset_id
        }
    }
}

/// Waits for an initial raw event on `rx` and then coalesces any burst of follow-up
/// events within a trailing `debounce` quiet window (`WLAN_EVENT_DEBOUNCE` = 1500ms).
/// Returns `None` if `rx` is closed while idle; returns `Some(count)` once the quiet
/// window elapses (or immediately if `rx` closes while a pending batch is coalescing).
pub async fn wait_debounced_event_batch<T>(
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

/// Compatibility wrapper delegating to [`wait_debounced_event_batch`].
pub async fn wait_debounced_wlan_batch<T>(
    rx: &mut mpsc::Receiver<T>,
    debounce: Duration,
) -> Option<usize> {
    wait_debounced_event_batch(rx, debounce).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use antlane_common::{
        is_wifi_permission_required, ConnectedNetworkProfile, LanGuardConfig, WifiAutomationRule,
        WIFI_PERMISSION_REQUIRED,
    };

    fn make_legacy_rule(ssid: &str, target_preset_id: Uuid) -> WifiAutomationRule {
        WifiAutomationRule {
            id: Uuid::new_v4(),
            enabled: true,
            ssid: ssid.to_string(),
            target_preset_id,
        }
    }

    fn make_rule(condition: NetworkTriggerCondition, target_preset_id: Uuid) -> NetworkAutomationRule {
        NetworkAutomationRule {
            id: Uuid::new_v4(),
            enabled: true,
            name: None,
            condition,
            target_preset_id,
            trusted_for_lan: false,
        }
    }

    fn legacy_cfg(
        enabled: bool,
        fallback: AutomationFallback,
        wifi_rules: Vec<WifiAutomationRule>,
    ) -> AutomationConfig {
        AutomationConfig {
            enabled,
            fallback,
            rules: Vec::new(),
            wifi_rules,
            lan_guard: LanGuardConfig::default(),
        }
    }

    fn sample_adapter(
        friendly_name: &str,
        description: &str,
        ipv4_cidrs: &[&str],
        ipv6_cidrs: &[&str],
        dns_suffix: Option<&str>,
    ) -> ActiveNetworkAdapter {
        ActiveNetworkAdapter {
            friendly_name: friendly_name.to_string(),
            description: description.to_string(),
            if_type: 6,
            is_vpn_like: false,
            ipv4_cidrs: ipv4_cidrs.iter().map(|s| s.to_string()).collect(),
            ipv6_cidrs: ipv6_cidrs.iter().map(|s| s.to_string()).collect(),
            dns_suffix: dns_suffix.map(|s| s.to_string()),
        }
    }

    #[test]
    fn load_save_and_emergency_unlock_preserve_lan_guard_and_rules() {
        let dir = std::env::temp_dir().join(format!("antlane-auto-test-{}", Uuid::new_v4()));
        let cfg_path = dir.join("config.json");
        let auto_path = automation_config_path(&cfg_path);

        let initial = load_automation_config(&auto_path).unwrap();
        assert_eq!(initial, AutomationConfig::default());

        let work_preset = Uuid::new_v4();
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::RestorePrevious,
            rules: vec![NetworkAutomationRule {
                id: Uuid::new_v4(),
                enabled: true,
                name: Some("Office LAN".into()),
                condition: NetworkTriggerCondition::DefaultGateway {
                    gateway: "10.0.0.1".into(),
                },
                target_preset_id: work_preset,
                trusted_for_lan: true,
            }],
            wifi_rules: Vec::new(),
            lan_guard: LanGuardConfig {
                enabled: true,
                mode: LanGuardMode::StrictTrustedOnly,
            },
        };
        save_automation_config(&auto_path, &cfg).unwrap();
        let loaded = load_automation_config(&auto_path).unwrap();
        assert_eq!(loaded, cfg);

        // Emergency unlock disables automation while preserving rules, fallback, and lan_guard
        assert!(disable_automation_for_emergency_unlock(&auto_path).unwrap());
        let unlocked = load_automation_config(&auto_path).unwrap();
        assert!(!unlocked.enabled);
        assert_eq!(unlocked.fallback, AutomationFallback::RestorePrevious);
        assert_eq!(unlocked.rules.len(), 1);
        assert!(unlocked.rules[0].trusted_for_lan);
        assert!(unlocked.lan_guard.enabled);
        assert_eq!(unlocked.lan_guard.mode, LanGuardMode::StrictTrustedOnly);

        // Second emergency unlock call is idempotent
        assert!(!disable_automation_for_emergency_unlock(&auto_path).unwrap());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_and_normalizes_all_six_condition_types_and_migrates_legacy() {
        let target = Uuid::new_v4();
        let mut cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            rules: Vec::new(),
            wifi_rules: vec![WifiAutomationRule {
                id: Uuid::nil(),
                enabled: true,
                ssid: "  Office-5G\0  ".into(),
                target_preset_id: target,
            }],
            lan_guard: LanGuardConfig::default(),
        };
        let migrated = normalize_and_validate_automation_config(cfg.clone()).unwrap();
        assert!(migrated.wifi_rules.is_empty());
        assert_eq!(migrated.rules.len(), 1);
        assert!(!migrated.rules[0].id.is_nil());
        assert_eq!(
            migrated.rules[0].condition,
            NetworkTriggerCondition::WifiSsid {
                ssid: "Office-5G".into()
            }
        );

        // All 6 condition types normalized properly
        cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::RestorePrevious,
            rules: vec![
                NetworkAutomationRule {
                    id: Uuid::nil(),
                    enabled: true,
                    name: Some("  ".into()),
                    condition: NetworkTriggerCondition::WifiSsid {
                        ssid: "  Cafe  ".into(),
                    },
                    target_preset_id: target,
                    trusted_for_lan: false,
                },
                NetworkAutomationRule {
                    id: Uuid::new_v4(),
                    enabled: true,
                    name: Some("  Corp GW  ".into()),
                    condition: NetworkTriggerCondition::DefaultGateway {
                        gateway: " 192.168.10.1 ".into(),
                    },
                    target_preset_id: target,
                    trusted_for_lan: true,
                },
                make_rule(
                    NetworkTriggerCondition::LocalSubnet {
                        cidr: "10.20.30.40/16".into(),
                    },
                    target,
                ),
                make_rule(
                    NetworkTriggerCondition::LocalSubnet {
                        cidr: "2001:db8:1234:5678::99/64".into(),
                    },
                    target,
                ),
                make_rule(
                    NetworkTriggerCondition::Adapter {
                        name: "  Tailscale  ".into(),
                        match_mode: AdapterMatchMode::Contains,
                    },
                    target,
                ),
                make_rule(
                    NetworkTriggerCondition::DnsSuffix {
                        suffix: " .Corp.Example.COM. ".into(),
                    },
                    target,
                ),
                make_rule(
                    NetworkTriggerCondition::NetworkCategory {
                        category: NetworkProfileCategory::Domain,
                    },
                    target,
                ),
            ],
            wifi_rules: Vec::new(),
            lan_guard: LanGuardConfig::default(),
        };
        let norm = normalize_and_validate_automation_config(cfg).unwrap();
        assert_eq!(norm.rules[0].name, None);
        assert_eq!(norm.rules[1].name.as_deref(), Some("Corp GW"));
        assert_eq!(
            norm.rules[1].condition,
            NetworkTriggerCondition::DefaultGateway {
                gateway: "192.168.10.1".into()
            }
        );
        assert_eq!(
            norm.rules[2].condition,
            NetworkTriggerCondition::LocalSubnet {
                cidr: "10.20.0.0/16".into()
            }
        );
        assert_eq!(
            norm.rules[3].condition,
            NetworkTriggerCondition::LocalSubnet {
                cidr: "2001:db8:1234:5678::/64".into()
            }
        );
        assert_eq!(
            norm.rules[4].condition,
            NetworkTriggerCondition::Adapter {
                name: "Tailscale".into(),
                match_mode: AdapterMatchMode::Contains
            }
        );
        assert_eq!(
            norm.rules[5].condition,
            NetworkTriggerCondition::DnsSuffix {
                suffix: "corp.example.com".into()
            }
        );

        // Invalid conditions rejected
        let bad_cases = vec![
            NetworkTriggerCondition::WifiSsid { ssid: "   ".into() },
            NetworkTriggerCondition::WifiSsid {
                ssid: "Bad\nSSID".into(),
            },
            NetworkTriggerCondition::DefaultGateway {
                gateway: "0.0.0.0".into(),
            },
            NetworkTriggerCondition::DefaultGateway {
                gateway: "127.0.0.1".into(),
            },
            NetworkTriggerCondition::DefaultGateway {
                gateway: "::1".into(),
            },
            NetworkTriggerCondition::LocalSubnet {
                cidr: "192.168.1.0/0".into(),
            },
            NetworkTriggerCondition::LocalSubnet {
                cidr: "192.168.1.0/33".into(),
            },
            NetworkTriggerCondition::LocalSubnet {
                cidr: "fe80::1/129".into(),
            },
            NetworkTriggerCondition::Adapter {
                name: "   ".into(),
                match_mode: AdapterMatchMode::Exact,
            },
            NetworkTriggerCondition::DnsSuffix {
                suffix: "...".into(),
            },
            NetworkTriggerCondition::DnsSuffix {
                suffix: "a".repeat(MAX_DNS_SUFFIX_CHARS + 1),
            },
        ];
        for bad in bad_cases {
            assert!(
                normalize_trigger_condition(&bad).is_err(),
                "expected error for {bad:?}"
            );
        }

        // Rule count cap enforced
        let too_many = AutomationConfig {
            enabled: true,
            rules: (0..=MAX_AUTOMATION_RULES)
                .map(|i| {
                    make_rule(
                        NetworkTriggerCondition::WifiSsid {
                            ssid: format!("S-{i}"),
                        },
                        target,
                    )
                })
                .collect(),
            ..AutomationConfig::default()
        };
        assert!(normalize_and_validate_automation_config(too_many).is_err());

        // Rule name > MAX_RULE_NAME_CHARS rejected
        let long_name_cfg = AutomationConfig {
            enabled: true,
            rules: vec![NetworkAutomationRule {
                id: Uuid::new_v4(),
                enabled: true,
                name: Some("N".repeat(MAX_RULE_NAME_CHARS + 1)),
                condition: NetworkTriggerCondition::NetworkCategory {
                    category: NetworkProfileCategory::Private,
                },
                target_preset_id: target,
                trusted_for_lan: false,
            }],
            ..AutomationConfig::default()
        };
        assert!(normalize_and_validate_automation_config(long_name_cfg).is_err());
    }

    #[test]
    fn matches_all_condition_types_and_excludes_wsl_from_subnet_and_dns_matching() {
        let target = Uuid::new_v4();
        let ctx = NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Connected {
                ssids: vec!["Office-5G".into()],
            },
            gateways_v4: vec!["10.10.0.1".into()],
            gateways_error: None,
            adapters: vec![
                sample_adapter(
                    "Ethernet",
                    "Intel Ethernet",
                    &["192.168.10.0/24"],
                    &["2001:db8:1::/64"],
                    Some("internal.corp.example.com"),
                ),
                sample_adapter(
                    "vEthernet (WSL (Hyper-V firewall))",
                    "Hyper-V Virtual Ethernet Adapter",
                    &["172.20.112.0/20"],
                    &[],
                    Some("wsl.local"),
                ),
                sample_adapter("Tailscale", "Tailscale Tunnel", &["100.64.0.1/32"], &[], None),
            ],
            adapters_error: None,
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Domain],
                profiles: vec![ConnectedNetworkProfile {
                    name: "corp.example.com".into(),
                    category: NetworkProfileCategory::Domain,
                }],
            },
        };

        assert!(rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::WifiSsid {
                    ssid: "Office-5G".into()
                },
                target
            ),
            &ctx
        ));
        assert!(rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::DefaultGateway {
                    gateway: "10.10.0.1".into()
                },
                target
            ),
            &ctx
        ));
        // Subnet containment: adapter 192.168.10.0/24 overlaps rule 192.168.0.0/16
        assert!(rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::LocalSubnet {
                    cidr: "192.168.0.0/16".into()
                },
                target
            ),
            &ctx
        ));
        assert!(rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::LocalSubnet {
                    cidr: "2001:db8:1::/48".into()
                },
                target
            ),
            &ctx
        ));
        // WSL bridge excluded from subnet and DNS suffix matching
        assert!(!rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::LocalSubnet {
                    cidr: "172.20.0.0/16".into()
                },
                target
            ),
            &ctx
        ));
        assert!(!rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::DnsSuffix {
                    suffix: "wsl.local".into()
                },
                target
            ),
            &ctx
        ));
        // Explicit adapter match still finds WSL or VPN adapters
        assert!(rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::Adapter {
                    name: "tailscale".into(),
                    match_mode: AdapterMatchMode::Exact
                },
                target
            ),
            &ctx
        ));
        assert!(rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::Adapter {
                    name: "hyper-v".into(),
                    match_mode: AdapterMatchMode::Contains
                },
                target
            ),
            &ctx
        ));
        assert!(!rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::Adapter {
                    name: "tail".into(),
                    match_mode: AdapterMatchMode::Exact
                },
                target
            ),
            &ctx
        ));
        // DNS suffix subdomain match
        assert!(rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::DnsSuffix {
                    suffix: "corp.example.com".into()
                },
                target
            ),
            &ctx
        ));
        assert!(!rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::DnsSuffix {
                    suffix: "xample.com".into()
                },
                target
            ),
            &ctx
        ));
        // Category match
        assert!(rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::NetworkCategory {
                    category: NetworkProfileCategory::Domain
                },
                target
            ),
            &ctx
        ));
        assert!(!rule_matches_context(
            &make_rule(
                NetworkTriggerCondition::NetworkCategory {
                    category: NetworkProfileCategory::Public
                },
                target
            ),
            &ctx
        ));
    }

    #[test]
    fn restore_previous_semantics_a_to_b_to_unmatch_returns_to_original() {
        let original = Uuid::new_v4();
        let preset_a = Uuid::new_v4();
        let preset_b = Uuid::new_v4();
        let rule_a = make_rule(
            NetworkTriggerCondition::DefaultGateway {
                gateway: "10.0.0.1".into(),
            },
            preset_a,
        );
        let rule_b = make_rule(
            NetworkTriggerCondition::DefaultGateway {
                gateway: "10.0.1.1".into(),
            },
            preset_b,
        );
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::RestorePrevious,
            rules: vec![rule_a.clone(), rule_b.clone()],
            wifi_rules: Vec::new(),
            lan_guard: LanGuardConfig::default(),
        };

        let ctx_a = NetworkContextSnapshot {
            gateways_v4: vec!["10.0.0.1".into()],
            ..NetworkContextSnapshot::default()
        };
        let ctx_b = NetworkContextSnapshot {
            gateways_v4: vec!["10.0.1.1".into()],
            ..NetworkContextSnapshot::default()
        };
        let ctx_other = NetworkContextSnapshot {
            gateways_v4: vec!["192.168.99.1".into()],
            ..NetworkContextSnapshot::default()
        };

        let mut sm = AutomationStateMachine::new();
        // Start on original -> match A -> switch to A, remember original
        let d1 = sm.evaluate_context(&cfg, original, &ctx_a);
        assert_eq!(
            d1,
            AutomationDecision::SwitchPreset {
                preset_id: preset_a,
                matched_rule_id: Some(rule_a.id),
            }
        );
        sm.record_switch_success(&d1, &cfg, 100);
        assert_eq!(sm.pre_automation_preset_id(), Some(original));

        // Direct transition A -> B keeps pre_automation_preset_id = original
        let d2 = sm.evaluate_context(&cfg, preset_a, &ctx_b);
        assert_eq!(
            d2,
            AutomationDecision::SwitchPreset {
                preset_id: preset_b,
                matched_rule_id: Some(rule_b.id),
            }
        );
        sm.record_switch_success(&d2, &cfg, 200);
        assert_eq!(sm.pre_automation_preset_id(), Some(original));

        // Leave all matched rules -> RestorePreviousPreset(original)
        let d3 = sm.evaluate_context(&cfg, preset_b, &ctx_other);
        assert_eq!(
            d3,
            AutomationDecision::RestorePreviousPreset {
                preset_id: original,
            }
        );
        sm.record_switch_success(&d3, &cfg, 300);
        assert_eq!(sm.pre_automation_preset_id(), None);
        assert_eq!(sm.last_matched_rule_id(), None);
    }

    #[test]
    fn desktop_without_wireless_nic_runs_non_wifi_rules_without_error() {
        let work = Uuid::new_v4();
        let rule = make_rule(
            NetworkTriggerCondition::DefaultGateway {
                gateway: "10.0.0.1".into(),
            },
            work,
        );
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            rules: vec![rule.clone()],
            wifi_rules: Vec::new(),
            lan_guard: LanGuardConfig::default(),
        };
        let desktop_ctx = NetworkContextSnapshot {
            wlan_supported: false,
            wlan_state: WlanProbeState::Unavailable {
                reason: "no_wireless_interface: none".into(),
            },
            gateways_v4: vec!["10.0.0.1".into()],
            gateways_error: None,
            adapters: Vec::new(),
            adapters_error: None,
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Private],
                profiles: Vec::new(),
            },
        };

        let mut sm = AutomationStateMachine::new();
        let d = sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &desktop_ctx);
        assert_eq!(
            d,
            AutomationDecision::SwitchPreset {
                preset_id: work,
                matched_rule_id: Some(rule.id),
            }
        );
        assert_eq!(sm.runtime_status().last_error, None);
        assert!(!sm.runtime_summary(&cfg).has_enabled_wifi_rules);
    }

    #[test]
    fn partial_probe_failure_does_not_trigger_fallback() {
        let work = Uuid::new_v4();
        let rule = make_rule(
            NetworkTriggerCondition::DefaultGateway {
                gateway: "10.0.0.1".into(),
            },
            work,
        );
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::SwitchToDefault,
            rules: vec![rule.clone()],
            wifi_rules: Vec::new(),
            lan_guard: LanGuardConfig::default(),
        };
        let ok_ctx = NetworkContextSnapshot {
            gateways_v4: vec!["10.0.0.1".into()],
            ..NetworkContextSnapshot::default()
        };
        let err_ctx = NetworkContextSnapshot {
            gateways_v4: Vec::new(),
            gateways_error: Some("gateway_probe_failed: Win32 error 5".into()),
            ..NetworkContextSnapshot::default()
        };

        let mut sm = AutomationStateMachine::new();
        let d1 = sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &ok_ctx);
        sm.record_switch_success(&d1, &cfg, 100);
        sm.notify_manual_preset_switch_with_context(DEFAULT_PRESET_ID, &ok_ctx);

        // Transient gateway probe failure must NOT trigger fallback or clear override
        assert_eq!(
            sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &err_ctx),
            AutomationDecision::Noop
        );
        assert_eq!(sm.last_matched_rule_id(), Some(rule.id));
        assert!(sm.is_manual_override_active());
        assert!(sm
            .runtime_status()
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("gateway_probe_failed")));

        // Recovery to same gateway clears error and preserves manual override
        assert_eq!(
            sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &ok_ctx),
            AutomationDecision::Noop
        );
        assert!(sm.is_manual_override_active());
        assert_eq!(sm.runtime_status().last_error, None);
    }

    #[test]
    fn evaluate_lan_guard_both_modes_and_fail_closed() {
        let trusted_rule = NetworkAutomationRule {
            id: Uuid::new_v4(),
            enabled: true,
            name: Some("Home".into()),
            condition: NetworkTriggerCondition::DefaultGateway {
                gateway: "192.168.1.1".into(),
            },
            target_preset_id: DEFAULT_PRESET_ID,
            trusted_for_lan: true,
        };
        let disabled_cfg = AutomationConfig {
            lan_guard: LanGuardConfig {
                enabled: false,
                mode: LanGuardMode::StrictTrustedOnly,
            },
            ..AutomationConfig::default()
        };
        let public_only_cfg = AutomationConfig {
            rules: vec![trusted_rule.clone()],
            lan_guard: LanGuardConfig {
                enabled: true,
                mode: LanGuardMode::PublicNetworkOnly,
            },
            ..AutomationConfig::default()
        };
        let strict_cfg = AutomationConfig {
            rules: vec![trusted_rule],
            lan_guard: LanGuardConfig {
                enabled: true,
                mode: LanGuardMode::StrictTrustedOnly,
            },
            ..AutomationConfig::default()
        };

        let ctx_public = NetworkContextSnapshot {
            gateways_v4: vec!["192.168.1.1".into()],
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Public],
                profiles: Vec::new(),
            },
            ..NetworkContextSnapshot::default()
        };
        let ctx_private_trusted = NetworkContextSnapshot {
            gateways_v4: vec!["192.168.1.1".into()],
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Private],
                profiles: Vec::new(),
            },
            ..NetworkContextSnapshot::default()
        };
        let ctx_private_untrusted = NetworkContextSnapshot {
            gateways_v4: vec!["10.99.99.1".into()],
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Private],
                profiles: Vec::new(),
            },
            ..NetworkContextSnapshot::default()
        };
        let ctx_unavailable = NetworkContextSnapshot {
            gateways_v4: vec!["192.168.1.1".into()],
            category_state: NetworkCategoryProbeState::Unavailable {
                reason: "nlm down".into(),
            },
            ..NetworkContextSnapshot::default()
        };

        // Disabled -> never suppressed
        assert_eq!(
            evaluate_lan_guard(&disabled_cfg, &ctx_public),
            LanGuardDecision {
                suppressed: false,
                reason: None
            }
        );

        // PublicNetworkOnly
        assert_eq!(
            evaluate_lan_guard(&public_only_cfg, &ctx_public),
            LanGuardDecision {
                suppressed: true,
                reason: Some(LanGuardReason::PublicNetwork)
            }
        );
        assert_eq!(
            evaluate_lan_guard(&public_only_cfg, &ctx_unavailable),
            LanGuardDecision {
                suppressed: true,
                reason: Some(LanGuardReason::CategoryUnavailable)
            }
        );
        assert_eq!(
            evaluate_lan_guard(&public_only_cfg, &ctx_private_untrusted),
            LanGuardDecision {
                suppressed: false,
                reason: None
            }
        );

        // StrictTrustedOnly
        assert_eq!(
            evaluate_lan_guard(&strict_cfg, &ctx_public),
            LanGuardDecision {
                suppressed: true,
                reason: Some(LanGuardReason::PublicNetwork)
            }
        );
        assert_eq!(
            evaluate_lan_guard(&strict_cfg, &ctx_unavailable),
            LanGuardDecision {
                suppressed: true,
                reason: Some(LanGuardReason::CategoryUnavailable)
            }
        );
        assert_eq!(
            evaluate_lan_guard(&strict_cfg, &ctx_private_untrusted),
            LanGuardDecision {
                suppressed: true,
                reason: Some(LanGuardReason::UntrustedNetwork)
            }
        );
        assert_eq!(
            evaluate_lan_guard(&strict_cfg, &ctx_private_trusted),
            LanGuardDecision {
                suppressed: false,
                reason: None
            }
        );
    }

    #[test]
    fn unavailable_state_never_switches_or_fallbacks_and_preserves_permission_hint() {
        let work_preset = Uuid::new_v4();
        let rule = make_legacy_rule("Office-5G", work_preset);
        let rule_id = rule.id;
        let cfg = legacy_cfg(true, AutomationFallback::SwitchToDefault, vec![rule]);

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

        let other_preset = Uuid::new_v4();
        sm.notify_manual_preset_switch(other_preset);
        assert!(sm.is_manual_override_active());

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

        let no_nic = WlanProbeState::Unavailable {
            reason: "no_wireless_interface: none".into(),
        };
        let d3 = sm.evaluate(&cfg, other_preset, &no_nic);
        assert_eq!(d3, AutomationDecision::Noop);
        assert!(!sm.runtime_status().wlan_supported);
        assert_eq!(sm.last_matched_rule_id(), Some(rule_id));
        assert!(sm.is_manual_override_active());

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
        let rule_office = make_legacy_rule("Office-5G", preset_a);
        let rule_corp = make_legacy_rule("Corp-Guest", preset_b);
        let office_id = rule_office.id;

        let cfg = legacy_cfg(
            true,
            AutomationFallback::KeepCurrent,
            vec![disabled_rule, rule_office, rule_corp],
        );

        let mut sm = AutomationStateMachine::new();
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
        let mut rule_work = make_legacy_rule("Office-5G", preset_work);
        let rule_home = make_legacy_rule("Home-5G", Uuid::new_v4());

        let old_cfg = legacy_cfg(
            false,
            AutomationFallback::KeepCurrent,
            vec![rule_work.clone(), rule_home.clone()],
        );
        let probe = WlanProbeState::Connected {
            ssids: vec!["Office-5G".into()],
        };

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

        sm.notify_manual_preset_switch(preset_manual);
        assert!(sm.is_manual_override_active());

        let mut edited_unrelated = enabled_cfg.clone();
        edited_unrelated.wifi_rules[1].target_preset_id = Uuid::new_v4();
        let d_unrelated =
            sm.on_config_updated(&enabled_cfg, &edited_unrelated, preset_manual, &probe);
        assert_eq!(d_unrelated, AutomationDecision::Noop);
        assert!(sm.is_manual_override_active());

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
        let rule = make_legacy_rule("Office-5G", preset_work);
        let rule_id = rule.id;
        let cfg = legacy_cfg(true, AutomationFallback::SwitchToDefault, vec![rule]);

        let mut sm = AutomationStateMachine::new();
        let office = WlanProbeState::Connected {
            ssids: vec!["Office-5G".into()],
        };
        let d1 = sm.evaluate(&cfg, DEFAULT_PRESET_ID, &office);
        sm.record_switch_success(&d1, &cfg, 100);

        sm.notify_manual_preset_switch(preset_manual);
        assert_eq!(
            sm.evaluate(&cfg, preset_manual, &office),
            AutomationDecision::Noop
        );
        assert_eq!(
            sm.refresh_evaluate(&cfg, preset_manual, &office),
            AutomationDecision::Noop
        );
        assert!(sm.is_manual_override_active());

        let d_disc = sm.evaluate(&cfg, preset_manual, &WlanProbeState::Disconnected);
        assert!(!sm.is_manual_override_active());
        assert_eq!(
            d_disc,
            AutomationDecision::FallbackToDefault {
                preset_id: DEFAULT_PRESET_ID,
            }
        );
        sm.record_switch_success(&d_disc, &cfg, 200);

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
        let rule = make_legacy_rule("Office-5G", broken_preset);
        let rule_id = rule.id;
        let cfg = legacy_cfg(true, AutomationFallback::SwitchToDefault, vec![rule]);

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
        assert_eq!(sm.last_matched_rule_id(), None);

        assert_eq!(
            sm.evaluate(&cfg, DEFAULT_PRESET_ID, &office),
            AutomationDecision::Noop
        );
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("missing subscription")
        );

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
        let rule = make_legacy_rule("Office-5G", preset_work);
        let office = WlanProbeState::Connected {
            ssids: vec!["Office-5G".into()],
        };
        let cafe = WlanProbeState::Connected {
            ssids: vec!["Cafe-Free".into()],
        };

        let keep_cfg = legacy_cfg(true, AutomationFallback::KeepCurrent, vec![rule.clone()]);
        let mut sm_keep = AutomationStateMachine::new();
        let d1 = sm_keep.evaluate(&keep_cfg, DEFAULT_PRESET_ID, &office);
        sm_keep.record_switch_success(&d1, &keep_cfg, 100);
        assert_eq!(
            sm_keep.evaluate(&keep_cfg, preset_work, &cafe),
            AutomationDecision::Noop
        );
        assert_eq!(sm_keep.last_matched_rule_id(), None);

        let def_cfg = legacy_cfg(true, AutomationFallback::SwitchToDefault, vec![rule]);
        let mut sm_def = AutomationStateMachine::new();
        let user_preset = Uuid::new_v4();
        assert_eq!(
            sm_def.evaluate(&def_cfg, user_preset, &cafe),
            AutomationDecision::Noop
        );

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
        assert!(elapsed >= Duration::from_millis(110));
        assert_eq!(wait_debounced_wlan_batch(&mut rx, debounce).await, None);
        sender.await.unwrap();
    }

    #[test]
    fn validate_config_corrupted_json_summary_and_force_re_evaluate() {
        let dir = std::env::temp_dir().join(format!("antlane-auto-corrupt-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let bad_path = dir.join("automation.json");
        fs::write(&bad_path, "{ not valid json").unwrap();
        assert!(load_automation_config(&bad_path).is_err());
        let _ = fs::remove_dir_all(&dir);

        let work_preset = Uuid::new_v4();
        let rule = make_legacy_rule("Office-5G", work_preset);
        let cfg = legacy_cfg(true, AutomationFallback::KeepCurrent, vec![rule.clone()]);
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
        assert!(summary.has_enabled_wifi_rules);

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

        let mut office_rule = make_legacy_rule("Office", preset_a);
        let cfg_a = legacy_cfg(true, AutomationFallback::KeepCurrent, vec![office_rule.clone()]);
        office_rule.target_preset_id = preset_b;
        let cfg_b = legacy_cfg(true, AutomationFallback::KeepCurrent, vec![office_rule.clone()]);

        let mut sm = AutomationStateMachine::new();
        let d1 = sm.evaluate(&cfg_a, DEFAULT_PRESET_ID, &office);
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

        let mut sm2 = AutomationStateMachine::new();
        let d2 = sm2.evaluate(&cfg_a, DEFAULT_PRESET_ID, &office);
        sm2.record_switch_success(&d2, &cfg_a, 100);
        sm2.notify_manual_preset_switch(preset_c);
        assert!(sm2.is_manual_override_active());

        assert_eq!(
            sm2.evaluate(&cfg_a, preset_c, &unavailable),
            AutomationDecision::Noop
        );
        let home_rule = make_legacy_rule("Home", preset_b);
        let cfg_unrelated = legacy_cfg(
            true,
            AutomationFallback::KeepCurrent,
            vec![
                WifiAutomationRule {
                    target_preset_id: preset_a,
                    ..office_rule.clone()
                },
                home_rule,
            ],
        );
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
        let office_rule = make_legacy_rule("Office", work_preset);
        let cfg_keep = legacy_cfg(true, AutomationFallback::KeepCurrent, vec![office_rule.clone()]);
        let cfg_fallback_default =
            legacy_cfg(true, AutomationFallback::SwitchToDefault, vec![office_rule]);
        let office = WlanProbeState::Connected {
            ssids: vec!["Office".into()],
        };
        let cafe = WlanProbeState::Connected {
            ssids: vec!["Cafe".into()],
        };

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

        assert_eq!(
            sm.evaluate(&cfg_fallback_default, other_preset, &cafe),
            AutomationDecision::FallbackToDefault {
                preset_id: DEFAULT_PRESET_ID,
            }
        );
        assert!(!sm.is_manual_override_active());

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

        let mut office_rule = make_legacy_rule("Office", preset_a);
        let cfg_a = legacy_cfg(true, AutomationFallback::KeepCurrent, vec![office_rule.clone()]);
        office_rule.target_preset_id = preset_b;
        let cfg_b = legacy_cfg(true, AutomationFallback::KeepCurrent, vec![office_rule.clone()]);
        let cfg_b_fallback = legacy_cfg(true, AutomationFallback::SwitchToDefault, vec![office_rule]);

        let mut sm1 = AutomationStateMachine::new();
        let d1 = sm1.evaluate(&cfg_a, DEFAULT_PRESET_ID, &office);
        sm1.record_switch_success(&d1, &cfg_a, 100);
        sm1.notify_manual_preset_switch(preset_c);
        assert!(sm1.is_manual_override_active());
        assert_eq!(
            sm1.evaluate(&cfg_a, preset_c, &unavailable),
            AutomationDecision::Noop
        );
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

        let mut sm2 = AutomationStateMachine::new();
        let d2 = sm2.evaluate(&cfg_a, DEFAULT_PRESET_ID, &office);
        sm2.record_switch_success(&d2, &cfg_a, 100);
        sm2.notify_manual_preset_switch(preset_c);
        assert_eq!(
            sm2.evaluate(&cfg_a, preset_c, &unavailable),
            AutomationDecision::Noop
        );
        let cfg_unrelated = legacy_cfg(
            true,
            AutomationFallback::KeepCurrent,
            vec![cfg_a.wifi_rules[0].clone(), make_legacy_rule("Home", preset_b)],
        );
        let cfg_unrelated_fallback = legacy_cfg(
            true,
            AutomationFallback::SwitchToDefault,
            cfg_unrelated.wifi_rules.clone(),
        );
        assert_eq!(
            sm2.on_config_updated(&cfg_a, &cfg_unrelated, preset_c, &unavailable),
            AutomationDecision::Noop
        );
        assert_eq!(
            sm2.on_config_updated(&cfg_unrelated, &cfg_unrelated_fallback, preset_c, &office),
            AutomationDecision::Noop
        );
        assert!(sm2.is_manual_override_active());

        let mut sm3 = AutomationStateMachine::new();
        let d3 = sm3.evaluate(&cfg_a, DEFAULT_PRESET_ID, &office);
        sm3.record_switch_success(&d3, &cfg_a, 100);
        sm3.notify_manual_preset_switch(preset_c);
        assert_eq!(
            sm3.evaluate(&cfg_a, preset_c, &unavailable),
            AutomationDecision::Noop
        );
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
        let cfg = legacy_cfg(
            true,
            AutomationFallback::KeepCurrent,
            vec![
                make_legacy_rule("Office", preset_office),
                make_legacy_rule("Home", preset_home),
            ],
        );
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

    #[test]
    fn restore_previous_after_manual_override_restores_manual_or_stays_on_manual() {
        let initial = Uuid::new_v4();
        let office_preset = Uuid::new_v4();
        let manual_preset = Uuid::new_v4();
        let mobile_preset = Uuid::new_v4();

        let office_rule = make_rule(
            NetworkTriggerCondition::WifiSsid {
                ssid: "Office".into(),
            },
            office_preset,
        );
        let mobile_rule = make_rule(
            NetworkTriggerCondition::WifiSsid {
                ssid: "Mobile".into(),
            },
            mobile_preset,
        );
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::RestorePrevious,
            rules: vec![office_rule.clone(), mobile_rule.clone()],
            wifi_rules: Vec::new(),
            lan_guard: LanGuardConfig::default(),
        };

        let ctx_office = NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Connected {
                ssids: vec!["Office".into()],
            },
            ..NetworkContextSnapshot::default()
        };
        let ctx_mobile = NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Connected {
                ssids: vec!["Mobile".into()],
            },
            ..NetworkContextSnapshot::default()
        };
        let ctx_unmatched = NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Disconnected,
            ..NetworkContextSnapshot::default()
        };

        // Case 1: Office -> manual Manual -> Mobile -> unmatch restores Manual (NOT Default/initial)
        let mut sm1 = AutomationStateMachine::new();
        let d1 = sm1.evaluate_context(&cfg, initial, &ctx_office);
        sm1.record_switch_success(&d1, &cfg, 100);
        assert_eq!(sm1.pre_automation_preset_id(), Some(initial));

        sm1.notify_manual_preset_switch_with_context(manual_preset, &ctx_office);
        assert_eq!(sm1.pre_automation_preset_id(), None);
        assert_eq!(sm1.last_matched_rule_id(), Some(office_rule.id));

        let d2 = sm1.evaluate_context(&cfg, manual_preset, &ctx_mobile);
        assert_eq!(
            d2,
            AutomationDecision::SwitchPreset {
                preset_id: mobile_preset,
                matched_rule_id: Some(mobile_rule.id),
            }
        );
        sm1.record_switch_success(&d2, &cfg, 200);
        assert_eq!(sm1.pre_automation_preset_id(), Some(manual_preset));

        let d3 = sm1.evaluate_context(&cfg, mobile_preset, &ctx_unmatched);
        assert_eq!(
            d3,
            AutomationDecision::RestorePreviousPreset {
                preset_id: manual_preset,
            }
        );

        // Case 2: Office -> manual Manual -> unmatch stays on Manual (does NOT jump to Default)
        let mut sm2 = AutomationStateMachine::new();
        let d4 = sm2.evaluate_context(&cfg, initial, &ctx_office);
        sm2.record_switch_success(&d4, &cfg, 100);
        sm2.notify_manual_preset_switch_with_context(manual_preset, &ctx_office);
        assert_eq!(sm2.pre_automation_preset_id(), None);

        let d5 = sm2.evaluate_context(&cfg, manual_preset, &ctx_unmatched);
        assert_eq!(d5, AutomationDecision::Noop);
        assert_eq!(sm2.last_matched_rule_id(), None);
        assert_eq!(sm2.pre_automation_preset_id(), None);
    }

    #[test]
    fn probe_source_recovery_re_evaluates_rule_priority_without_clearing_manual_override() {
        let wifi_preset = Uuid::new_v4();
        let gw_preset = Uuid::new_v4();
        let manual_preset = Uuid::new_v4();

        let wifi_rule = make_rule(
            NetworkTriggerCondition::WifiSsid {
                ssid: "Office".into(),
            },
            wifi_preset,
        );
        let gw_rule = make_rule(
            NetworkTriggerCondition::DefaultGateway {
                gateway: "10.0.0.1".into(),
            },
            gw_preset,
        );
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            rules: vec![wifi_rule.clone(), gw_rule.clone()],
            wifi_rules: Vec::new(),
            lan_guard: LanGuardConfig::default(),
        };

        let ctx_both_priv = NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Connected {
                ssids: vec!["Office".into()],
            },
            gateways_v4: vec!["10.0.0.1".into()],
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Private],
                profiles: Vec::new(),
            },
            ..NetworkContextSnapshot::default()
        };
        let ctx_wifi_down_domain = NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Unavailable {
                reason: "wlan_query_failed: busy".into(),
            },
            gateways_v4: vec!["10.0.0.1".into()],
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Domain],
                profiles: Vec::new(),
            },
            ..NetworkContextSnapshot::default()
        };
        let ctx_recovered_same_domain = NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Connected {
                ssids: vec!["Office".into()],
            },
            gateways_v4: vec!["10.0.0.1".into()],
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Domain],
                profiles: Vec::new(),
            },
            ..NetworkContextSnapshot::default()
        };

        // 1) Wi-Fi > Gateway; Wi-Fi fails + category changes -> Gateway; Wi-Fi recovers with SAME SSID -> Wi-Fi reclaims
        let mut sm = AutomationStateMachine::new();
        let d1 = sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &ctx_both_priv);
        assert_eq!(
            d1,
            AutomationDecision::SwitchPreset {
                preset_id: wifi_preset,
                matched_rule_id: Some(wifi_rule.id),
            }
        );
        sm.record_switch_success(&d1, &cfg, 100);

        let d2 = sm.evaluate_context(&cfg, wifi_preset, &ctx_wifi_down_domain);
        assert_eq!(
            d2,
            AutomationDecision::SwitchPreset {
                preset_id: gw_preset,
                matched_rule_id: Some(gw_rule.id),
            }
        );
        sm.record_switch_success(&d2, &cfg, 200);

        // Now Wi-Fi recovers with the exact same SSID ("Office") that was cached in merged_fp.
        let d3 = sm.evaluate_context(&cfg, gw_preset, &ctx_recovered_same_domain);
        assert_eq!(
            d3,
            AutomationDecision::SwitchPreset {
                preset_id: wifi_preset,
                matched_rule_id: Some(wifi_rule.id),
            }
        );
        sm.record_switch_success(&d3, &cfg, 300);
        assert_eq!(sm.runtime_status().last_error, None);

        // 2) Manual override must NOT be cleared by source_recovered alone.
        let mut sm2 = AutomationStateMachine::new();
        let d4 = sm2.evaluate_context(&cfg, DEFAULT_PRESET_ID, &ctx_wifi_down_domain);
        sm2.record_switch_success(&d4, &cfg, 100);
        sm2.notify_manual_preset_switch_with_context(manual_preset, &ctx_wifi_down_domain);
        // Pre-seed SSID so recovery produces fp_changed == false, source_recovered == true
        sm2.last_fingerprint = Some(NetworkContextFingerprint::from_snapshot(
            &ctx_recovered_same_domain,
        ));
        assert!(sm2.is_manual_override_active());
        assert_eq!(
            sm2.evaluate_context(&cfg, manual_preset, &ctx_recovered_same_domain),
            AutomationDecision::Noop
        );
        assert!(sm2.is_manual_override_active());
    }

    #[test]
    fn lan_guard_category_unavailable_does_not_block_rule_restore_previous() {
        let original = Uuid::new_v4();
        let work = Uuid::new_v4();
        let gw_rule = make_rule(
            NetworkTriggerCondition::DefaultGateway {
                gateway: "10.0.0.1".into(),
            },
            work,
        );
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::RestorePrevious,
            rules: vec![gw_rule.clone()],
            wifi_rules: Vec::new(),
            lan_guard: LanGuardConfig {
                enabled: true,
                mode: LanGuardMode::PublicNetworkOnly,
            },
        };

        let ctx_gw = NetworkContextSnapshot {
            gateways_v4: vec!["10.0.0.1".into()],
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Private],
                profiles: Vec::new(),
            },
            ..NetworkContextSnapshot::default()
        };
        let ctx_gw_gone_cat_unavail = NetworkContextSnapshot {
            gateways_v4: Vec::new(),
            gateways_error: None,
            category_state: NetworkCategoryProbeState::Unavailable {
                reason: "nlm_probe_failed: service stopped".into(),
            },
            ..NetworkContextSnapshot::default()
        };

        let mut sm = AutomationStateMachine::new();
        let d1 = sm.evaluate_context(&cfg, original, &ctx_gw);
        sm.record_switch_success(&d1, &cfg, 100);
        assert_eq!(sm.pre_automation_preset_id(), Some(original));

        // Category probe failed (LAN Guard error), but gateway rule source succeeded and GW is gone -> must STILL restore!
        let d2 = sm.evaluate_context(&cfg, work, &ctx_gw_gone_cat_unavail);
        assert_eq!(
            d2,
            AutomationDecision::RestorePreviousPreset {
                preset_id: original,
            }
        );
        assert!(sm
            .runtime_status()
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("nlm_probe_failed")));
    }

    #[test]
    fn network_context_revision_increments_and_apply_lan_guard_runtime_state_surfaces_error() {
        let cfg = AutomationConfig {
            enabled: true,
            lan_guard: LanGuardConfig {
                enabled: true,
                mode: LanGuardMode::PublicNetworkOnly,
            },
            ..AutomationConfig::default()
        };
        let base_ctx = NetworkContextSnapshot {
            wlan_supported: true,
            wlan_state: WlanProbeState::Connected {
                ssids: vec!["Home".into()],
            },
            gateways_v4: vec!["192.168.1.1".into()],
            adapters: vec![sample_adapter(
                "Ethernet",
                "Intel NIC",
                &["192.168.1.0/24"],
                &[],
                Some("home.local"),
            )],
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Private],
                profiles: Vec::new(),
            },
            ..NetworkContextSnapshot::default()
        };

        let mut sm = AutomationStateMachine::new();
        assert_eq!(sm.network_context_revision(), 0);
        sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &base_ctx);
        let r1 = sm.network_context_revision();
        assert_eq!(r1, 1);

        // Identical snapshot does not increment revision
        sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &base_ctx);
        assert_eq!(sm.network_context_revision(), r1);

        // Adding VPN adapter with same SSID & category increments revision
        let mut with_vpn = base_ctx.clone();
        with_vpn.adapters.push(sample_adapter(
            "WireGuard",
            "WireGuard Tunnel",
            &["10.8.0.0/24"],
            &[],
            None,
        ));
        sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &with_vpn);
        assert_eq!(sm.network_context_revision(), r1 + 1);

        // Gateway change with same SSID & category increments revision
        let mut new_gw = with_vpn.clone();
        new_gw.gateways_v4 = vec!["192.168.2.1".into()];
        sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &new_gw);
        assert_eq!(sm.network_context_revision(), r1 + 2);

        // DNS suffix change increments revision
        let mut new_dns = new_gw.clone();
        new_dns.adapters[0].dns_suffix = Some("corp.example.com".into());
        sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &new_dns);
        assert_eq!(sm.network_context_revision(), r1 + 3);

        // Subnet change increments revision
        let mut new_subnet = new_dns.clone();
        new_subnet.adapters[0].ipv4_cidrs = vec!["10.20.0.0/16".into()];
        sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &new_subnet);
        assert_eq!(sm.network_context_revision(), r1 + 4);

        // apply_lan_guard_runtime_state surfaces apply error & revision in runtime_summary
        sm.apply_lan_guard_runtime_state(
            &cfg,
            false,
            None,
            Some("hot-reload failed".into()),
        );
        let summary = sm.runtime_summary(&cfg);
        assert!(!summary.lan_guard_active);
        assert_eq!(summary.lan_guard_reason, None);
        assert_eq!(
            summary.lan_guard_apply_error.as_deref(),
            Some("hot-reload failed")
        );
        assert_eq!(summary.network_context_revision, r1 + 4);
    }

    #[test]
    fn lan_guard_retry_success_clears_last_error_while_preserving_switch_and_config_errors() {
        let cfg = AutomationConfig {
            enabled: true,
            lan_guard: LanGuardConfig {
                enabled: true,
                mode: LanGuardMode::PublicNetworkOnly,
            },
            ..AutomationConfig::default()
        };
        let ctx = NetworkContextSnapshot {
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Public],
                profiles: Vec::new(),
            },
            ..NetworkContextSnapshot::default()
        };

        // 1) LAN Guard error is set, survives same-network re-eval, and clears completely when retry succeeds.
        let mut sm = AutomationStateMachine::new();
        sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &ctx);
        assert_eq!(sm.runtime_status().last_error, None);

        sm.apply_lan_guard_runtime_state(&cfg, false, None, Some("reload failed".into()));
        assert_eq!(
            sm.runtime_status().lan_guard_apply_error.as_deref(),
            Some("reload failed")
        );
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("reload failed")
        );

        // Unchanged network evaluation must not wipe active LAN Guard apply error.
        sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &ctx);
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("reload failed")
        );

        // Retry succeeds -> BOTH lan_guard_apply_error AND last_error clear.
        sm.apply_lan_guard_runtime_state(
            &cfg,
            true,
            Some(LanGuardReason::PublicNetwork),
            None,
        );
        assert!(sm.runtime_status().lan_guard_active);
        assert_eq!(sm.runtime_status().lan_guard_apply_error, None);
        assert_eq!(sm.runtime_status().last_error, None);

        // 2) Real Switch error is NOT cleared by LAN Guard succeeding.
        let dummy_decision = AutomationDecision::SwitchPreset {
            preset_id: Uuid::new_v4(),
            matched_rule_id: None,
        };
        sm.record_switch_failure(&dummy_decision, "missing subscription");
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("missing subscription")
        );
        sm.apply_lan_guard_runtime_state(
            &cfg,
            true,
            Some(LanGuardReason::PublicNetwork),
            None,
        );
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("missing subscription")
        );
        sm.apply_lan_guard_runtime_state(&cfg, false, None, Some("secondary lg err".into()));
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("missing subscription")
        );
        assert_eq!(
            sm.runtime_status().lan_guard_apply_error.as_deref(),
            Some("secondary lg err")
        );
        // Once switch succeeds, remaining LAN Guard error surfaces.
        sm.record_switch_success(&dummy_decision, &cfg, 1000);
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("secondary lg err")
        );

        // 3) ConfigLoad error overrides LAN Guard/Probe errors, survives LAN Guard success, and clears on None.
        let mut sm2 = AutomationStateMachine::new();
        sm2.apply_lan_guard_runtime_state(&cfg, false, None, Some("lg err".into()));
        sm2.set_config_load_error(Some("corrupted automation.json".into()));
        assert_eq!(
            sm2.runtime_status().last_error.as_deref(),
            Some("corrupted automation.json")
        );
        sm2.apply_lan_guard_runtime_state(
            &cfg,
            true,
            Some(LanGuardReason::PublicNetwork),
            None,
        );
        assert_eq!(sm2.runtime_status().lan_guard_apply_error, None);
        assert_eq!(
            sm2.runtime_status().last_error.as_deref(),
            Some("corrupted automation.json")
        );
        // Even disabling automation keeps ConfigLoad error visible.
        let disabled_cfg = AutomationConfig {
            enabled: false,
            ..cfg.clone()
        };
        sm2.evaluate_context(&disabled_cfg, DEFAULT_PRESET_ID, &ctx);
        assert_eq!(
            sm2.runtime_status().last_error.as_deref(),
            Some("corrupted automation.json")
        );
        sm2.set_config_load_error(None);
        assert_eq!(sm2.runtime_status().last_error, None);

        // Clearing ConfigLoad error restores pending LAN Guard error if still active.
        sm2.apply_lan_guard_runtime_state(&cfg, false, None, Some("still failing".into()));
        sm2.set_config_load_error(Some("corrupted again".into()));
        assert_eq!(
            sm2.runtime_status().last_error.as_deref(),
            Some("corrupted again")
        );
        sm2.set_config_load_error(None);
        assert_eq!(
            sm2.runtime_status().last_error.as_deref(),
            Some("still failing")
        );
    }

    #[test]
    fn lan_guard_recovery_restores_active_probe_error_until_probe_recovers() {
        let cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            rules: vec![make_rule(
                NetworkTriggerCondition::DefaultGateway {
                    gateway: "10.0.0.1".into(),
                },
                Uuid::new_v4(),
            )],
            wifi_rules: Vec::new(),
            lan_guard: LanGuardConfig {
                enabled: true,
                mode: LanGuardMode::PublicNetworkOnly,
            },
        };
        let failing_gw_ctx = NetworkContextSnapshot {
            gateways_v4: Vec::new(),
            gateways_error: Some("gateway probe failed".into()),
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Public],
                profiles: Vec::new(),
            },
            ..NetworkContextSnapshot::default()
        };
        let healthy_gw_ctx = NetworkContextSnapshot {
            gateways_v4: vec!["10.0.0.1".into()],
            gateways_error: None,
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Public],
                profiles: Vec::new(),
            },
            ..NetworkContextSnapshot::default()
        };

        let mut sm = AutomationStateMachine::new();

        // Eval 1: gateway probe failing + LAN Guard apply fails -> LAN Guard error wins priority
        sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &failing_gw_ctx);
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("gateway probe failed")
        );
        sm.apply_lan_guard_runtime_state(&cfg, false, None, Some("lan guard failed".into()));
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("lan guard failed")
        );

        // Eval 2: same failing gateway probe, LAN Guard recovers -> probe error resurfaces (NEVER None)
        sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &failing_gw_ctx);
        sm.apply_lan_guard_runtime_state(
            &cfg,
            true,
            Some(LanGuardReason::PublicNetwork),
            None,
        );
        assert_eq!(sm.runtime_status().lan_guard_apply_error, None);
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("gateway probe failed")
        );

        // Eval 3: gateway probe recovers -> last_error clears to None
        sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &healthy_gw_ctx);
        assert_eq!(sm.runtime_status().last_error, None);
    }

    #[test]
    fn manual_preset_switch_preserves_gateway_probe_error_and_ignores_unrelated_wlan_unavailable() {
        let gw_cfg = AutomationConfig {
            enabled: true,
            fallback: AutomationFallback::KeepCurrent,
            rules: vec![make_rule(
                NetworkTriggerCondition::DefaultGateway {
                    gateway: "10.0.0.1".into(),
                },
                Uuid::new_v4(),
            )],
            wifi_rules: Vec::new(),
            lan_guard: LanGuardConfig::default(),
        };
        let desktop_gw_err_ctx = NetworkContextSnapshot {
            wlan_supported: false,
            wlan_state: WlanProbeState::Unavailable {
                reason: "no_wireless_interface: none".into(),
            },
            gateways_v4: Vec::new(),
            gateways_error: Some("gateway probe failed".into()),
            adapters: Vec::new(),
            adapters_error: None,
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Private],
                profiles: Vec::new(),
            },
        };
        let desktop_healthy_ctx = NetworkContextSnapshot {
            wlan_supported: false,
            wlan_state: WlanProbeState::Unavailable {
                reason: "no_wireless_interface: none".into(),
            },
            gateways_v4: vec!["10.0.0.1".into()],
            gateways_error: None,
            adapters: Vec::new(),
            adapters_error: None,
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Private],
                profiles: Vec::new(),
            },
        };

        let mut sm = AutomationStateMachine::new();
        sm.notify_manual_preset_switch_with_config_and_context(
            &gw_cfg,
            DEFAULT_PRESET_ID,
            &desktop_gw_err_ctx,
        );
        assert!(sm.is_manual_override_active());
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("gateway probe failed")
        );

        // Desktop without wireless NIC + no Wi-Fi rules + healthy gateway -> last_error stays None
        sm.notify_manual_preset_switch_with_config_and_context(
            &gw_cfg,
            DEFAULT_PRESET_ID,
            &desktop_healthy_ctx,
        );
        assert!(sm.is_manual_override_active());
        assert_eq!(sm.runtime_status().last_error, None);
    }

    #[test]
    fn strict_lan_guard_only_surfaces_trusted_rule_probe_error_when_automation_disabled() {
        let mut trusted_rule = make_rule(
            NetworkTriggerCondition::DefaultGateway {
                gateway: "192.168.1.1".into(),
            },
            DEFAULT_PRESET_ID,
        );
        trusted_rule.trusted_for_lan = true;
        let cfg = AutomationConfig {
            enabled: false,
            fallback: AutomationFallback::KeepCurrent,
            rules: vec![trusted_rule],
            wifi_rules: Vec::new(),
            lan_guard: LanGuardConfig {
                enabled: true,
                mode: LanGuardMode::StrictTrustedOnly,
            },
        };
        let failing_gw_ctx = NetworkContextSnapshot {
            gateways_v4: Vec::new(),
            gateways_error: Some("gateway probe failed".into()),
            category_state: NetworkCategoryProbeState::Resolved {
                categories: vec![NetworkProfileCategory::Private],
                profiles: Vec::new(),
            },
            ..NetworkContextSnapshot::default()
        };

        let mut sm = AutomationStateMachine::new();
        assert_eq!(
            sm.evaluate_context(&cfg, DEFAULT_PRESET_ID, &failing_gw_ctx),
            AutomationDecision::Noop
        );
        assert_eq!(
            sm.runtime_status().last_error.as_deref(),
            Some("gateway probe failed")
        );
    }
}
