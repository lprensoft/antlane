use crate::engine::{harden_program_data_dir, harden_program_data_path};
use crate::mihomo::resolve_system_updater_fallback_proxy_id;
use crate::mihomo_profiles::now_unix_ms;
use antlane_common::{
    format_preset_changed_conflict, parse_custom_proxy_mihomo_name, AppConfig, AppRule,
    AutomationConfig, ConfigPreset, DefaultAppPolicy, ExitGuardAction, GroupSelectionsState,
    MihomoConfig, PresetRegistry, RuleAction, SplitLaneTarget, BUILTIN_MIHOMO_PROXY_ID,
    DEFAULT_PRESET_ID, MAX_PRESETS, MAX_PRESET_NAME_CHARS,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub const PRESETS_FILE_NAME: &str = "presets.json";
pub const PRESET_SWITCH_JOURNAL_FILE_NAME: &str = "pending_preset_switch.journal.json";
pub const EMERGENCY_UNLOCK_MARKER_FILE_NAME: &str = "pending_emergency_unlock.marker";
pub const AUTOMATION_CONFIG_FILE_NAME: &str = "automation.json";
pub const PENDING_FULL_SELECTOR_RESTORE_MARKER: &str = "*";

pub fn presets_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name(PRESETS_FILE_NAME)
}

pub fn pending_preset_switch_journal_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name(PRESET_SWITCH_JOURNAL_FILE_NAME)
}

pub fn pending_emergency_unlock_marker_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name(EMERGENCY_UNLOCK_MARKER_FILE_NAME)
}

pub fn automation_config_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name(AUTOMATION_CONFIG_FILE_NAME)
}

pub(crate) fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
        harden_program_data_dir(parent);
    }
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state");
    let tmp = target.with_file_name(format!("{file_name}.{}.tmp", Uuid::new_v4().simple()));
    fs::write(&tmp, bytes)?;
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    harden_program_data_path(target);
    Ok(())
}

pub(crate) fn remove_file_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub fn write_emergency_unlock_marker(config_path: &Path) -> Result<()> {
    let marker = pending_emergency_unlock_marker_path(config_path);
    let body = format!("pending_emergency_unlock={}\n", now_unix_ms());
    write_file_atomic(&marker, body.as_bytes())
}

pub fn remove_emergency_unlock_marker(config_path: &Path) -> Result<()> {
    remove_file_if_exists(&pending_emergency_unlock_marker_path(config_path))
}

pub fn has_emergency_unlock_marker(config_path: &Path) -> bool {
    pending_emergency_unlock_marker_path(config_path).exists()
}

pub fn load_automation_config_if_exists(config_path: &Path) -> Result<Option<AutomationConfig>> {
    let path = automation_config_path(config_path);
    match fs::read_to_string(&path) {
        Ok(text) => {
            let cfg: AutomationConfig = serde_json::from_str(&text)
                .with_context(|| format!("解析自动化配置 {} 失败", path.display()))?;
            Ok(Some(cfg))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("读取自动化配置 {} 失败: {e}", path.display())),
    }
}

pub fn save_automation_config_file(config_path: &Path, cfg: &AutomationConfig) -> Result<()> {
    let path = automation_config_path(config_path);
    let json = serde_json::to_string_pretty(cfg)?;
    write_file_atomic(&path, json.as_bytes())
}

/// Disables `automation.enabled` in `automation.json` if the file exists.
pub fn disable_automation_enabled_on_disk(config_path: &Path) -> Result<bool> {
    let path = automation_config_path(config_path);
    match fs::read_to_string(&path) {
        Ok(text) => {
            let mut cfg: AutomationConfig = serde_json::from_str(&text)
                .with_context(|| format!("解析自动化配置 {} 失败", path.display()))?;
            if !cfg.enabled {
                return Ok(false);
            }
            cfg.enabled = false;
            save_automation_config_file(config_path, &cfg)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(anyhow!("读取自动化配置 {} 失败: {e}", path.display())),
    }
}

pub fn sanitize_preset_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("配置方案名称不能为空");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        bail!("配置方案名称不能包含控制字符");
    }
    if trimmed.chars().count() > MAX_PRESET_NAME_CHARS {
        bail!("配置方案名称长度不能超过 {MAX_PRESET_NAME_CHARS} 个字符");
    }
    Ok(trimmed.to_string())
}

pub fn validate_preset_registry(reg: &PresetRegistry) -> Result<()> {
    if reg.revision == 0 {
        bail!("配置方案注册表 revision 不能为 0");
    }
    if reg.presets.is_empty() {
        bail!("配置方案注册表不能为空");
    }
    if reg.presets.len() > MAX_PRESETS {
        bail!("配置方案数量超过上限 ({MAX_PRESETS})");
    }
    let mut seen = HashSet::new();
    for p in &reg.presets {
        if !seen.insert(p.id) {
            bail!("配置方案注册表包含重复 ID: {}", p.id);
        }
    }
    if !reg.presets.iter().any(|p| p.id == reg.active_preset_id) {
        bail!(
            "配置方案注册表 active_preset_id ({}) 不存在于方案列表中",
            reg.active_preset_id
        );
    }
    Ok(())
}

pub fn load_presets_registry(path: &Path) -> Result<Option<PresetRegistry>> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let reg: PresetRegistry = serde_json::from_str(&text)
                .with_context(|| format!("解析配置方案文件 {} 失败", path.display()))?;
            validate_preset_registry(&reg)?;
            Ok(Some(reg))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("读取配置方案文件 {} 失败: {e}", path.display())),
    }
}

pub fn save_presets_registry(path: &Path, reg: &PresetRegistry) -> Result<()> {
    validate_preset_registry(reg)?;
    let json = serde_json::to_string_pretty(reg)?;
    write_file_atomic(path, json.as_bytes())
}

/// Loads `presets.json` or migrates legacy single-config state into the built-in `Default` preset.
pub fn load_or_migrate_presets(
    config_path: &Path,
    app_config: &AppConfig,
    mihomo_config: &MihomoConfig,
    live_group_selections: Option<HashMap<String, String>>,
    should_persist: bool,
) -> Result<(PresetRegistry, bool)> {
    let path = presets_path(config_path);
    if let Some(existing) = load_presets_registry(&path)? {
        return Ok((existing, false));
    }

    let now = now_unix_ms();
    let (group_selections, group_selections_state) = match live_group_selections {
        Some(map) if !map.is_empty() => (map, GroupSelectionsState::Snapshot),
        _ => (
            HashMap::new(),
            GroupSelectionsState::LegacyMigratedPendingCapture,
        ),
    };
    let default_preset = ConfigPreset {
        id: DEFAULT_PRESET_ID,
        name: "Default".to_string(),
        default_app_policy: app_config.default_app_policy.clone(),
        rules: app_config.rules.clone(),
        active_profile_id: mihomo_config.active_profile_id,
        active_routing_template_id: mihomo_config.active_routing_template_id,
        mihomo_mode: mihomo_config.mode,
        group_selections,
        group_selections_state,
        allow_standard_user_switch: false,
        pending_selection_caller_elevated: None,
        pending_unverified_groups: Vec::new(),
        created_at_ms: now,
        updated_at_ms: now,
    };
    let reg = PresetRegistry {
        active_preset_id: DEFAULT_PRESET_ID,
        revision: 1,
        presets: vec![default_preset],
    };
    if should_persist {
        save_presets_registry(&path, &reg)?;
    }
    Ok((reg, true))
}

pub fn active_preset_from_registry(reg: &PresetRegistry) -> Option<&ConfigPreset> {
    reg.presets.iter().find(|p| p.id == reg.active_preset_id)
}

pub fn active_preset_from_registry_mut(reg: &mut PresetRegistry) -> Option<&mut ConfigPreset> {
    let active_id = reg.active_preset_id;
    reg.presets.iter_mut().find(|p| p.id == active_id)
}

/// Applies the active preset's rules and default policy onto `AppConfig` (projection).
pub fn materialize_app_config_from_preset(app_config: &mut AppConfig, preset: &ConfigPreset) {
    app_config.rules = preset.rules.clone();
    app_config.default_app_policy = preset.default_app_policy.clone();
}

/// Applies the active preset's profile, template, and mode onto `MihomoConfig` (projection).
pub fn materialize_mihomo_config_from_preset(
    mihomo_config: &mut MihomoConfig,
    preset: &ConfigPreset,
    profile_name: Option<String>,
    template_name: Option<String>,
) {
    mihomo_config.active_profile_id = preset.active_profile_id;
    mihomo_config.active_profile_name = preset.active_profile_id.and(profile_name);
    mihomo_config.active_routing_template_id = preset.active_routing_template_id;
    mihomo_config.active_routing_template_name = preset.active_routing_template_id.and(template_name);
    mihomo_config.mode = preset.mihomo_mode;
}

/// Unlocks kill switches, enabled block rules, and `DefaultAppPolicy::Block` in `AppConfig`.
pub fn unlock_app_config_for_emergency(cfg: &mut AppConfig) -> usize {
    let mut changed = 0usize;
    if matches!(cfg.default_app_policy, DefaultAppPolicy::Block) {
        cfg.default_app_policy = DefaultAppPolicy::Direct;
        changed += 1;
    }
    for rule in &mut cfg.rules {
        let mut rule_changed = false;
        if rule.kill_switch {
            rule.kill_switch = false;
            rule_changed = true;
        }
        if matches!(rule.action, RuleAction::Block) && rule.enabled {
            rule.enabled = false;
            rule_changed = true;
        }
        if rule_changed {
            changed += 1;
        }
    }
    changed
}

/// Unlocks all presets in `presets.json` (used during emergency unlock).
pub fn unlock_all_presets_in_registry(reg: &mut PresetRegistry) -> usize {
    let mut changed = 0usize;
    let now = now_unix_ms();
    for preset in &mut reg.presets {
        let mut preset_changed = false;
        if matches!(preset.default_app_policy, DefaultAppPolicy::Block) {
            preset.default_app_policy = DefaultAppPolicy::Direct;
            preset_changed = true;
        }
        for rule in &mut preset.rules {
            if rule.kill_switch {
                rule.kill_switch = false;
                preset_changed = true;
            }
            if matches!(rule.action, RuleAction::Block) && rule.enabled {
                rule.enabled = false;
                preset_changed = true;
            }
        }
        if preset.pending_selection_caller_elevated.is_some()
            || !preset.pending_unverified_groups.is_empty()
        {
            preset.pending_selection_caller_elevated = None;
            preset.pending_unverified_groups.clear();
            preset_changed = true;
        }
        if preset_changed {
            preset.updated_at_ms = now;
            changed += 1;
        }
    }
    if changed > 0 {
        reg.revision = reg.revision.saturating_add(1);
    }
    changed
}

/// Clears deferred selection authorization context on a preset (§4.1 rule #4).
pub fn clear_pending_selection_auth(preset: &mut ConfigPreset) {
    preset.pending_selection_caller_elevated = None;
    preset.pending_unverified_groups.clear();
}

/// Strips deferred selection authorization context across all presets (v3 backup import §4.1 rule #3).
pub fn strip_pending_selection_auth_in_registry(reg: &mut PresetRegistry) {
    for preset in &mut reg.presets {
        clear_pending_selection_auth(preset);
    }
}

/// Checks optimistic concurrency tokens against the current `PresetRegistry`.
pub fn check_optimistic_concurrency(
    reg: &PresetRegistry,
    expected_preset_id: Option<Uuid>,
    expected_revision: Option<u64>,
) -> Result<()> {
    let active_name = active_preset_from_registry(reg)
        .map(|p| p.name.as_str())
        .unwrap_or("Default");
    if let Some(exp_id) = expected_preset_id {
        if reg.active_preset_id != exp_id {
            bail!(
                "{}",
                format_preset_changed_conflict(active_name, reg.active_preset_id, reg.revision)
            );
        }
    }
    if let Some(exp_rev) = expected_revision {
        if reg.revision != exp_rev {
            bail!(
                "{}",
                format_preset_changed_conflict(active_name, reg.active_preset_id, reg.revision)
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomProxyRefLocation {
    pub proxy_id: Uuid,
    pub preset_id: Option<Uuid>,
    pub preset_name: Option<String>,
    pub source_label: String,
    pub rule_enabled: bool,
    pub blocks_admin_delete: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CustomProxyReferences {
    /// All custom proxy IDs considered privileged/referenced (for standard-user auth & UserEngineStatus).
    pub all_ids: HashSet<Uuid>,
    /// Detailed locations for validation, error messages, and admin delete checks.
    pub locations: Vec<CustomProxyRefLocation>,
}

impl CustomProxyReferences {
    pub fn first_admin_delete_blocker(&self, proxy_id: Uuid) -> Option<&CustomProxyRefLocation> {
        self.locations
            .iter()
            .find(|loc| loc.proxy_id == proxy_id && loc.blocks_admin_delete)
    }

    pub fn first_privileged_location(&self, proxy_id: Uuid) -> Option<&CustomProxyRefLocation> {
        self.locations.iter().find(|loc| loc.proxy_id == proxy_id)
    }
}

pub fn collect_preset_custom_proxy_refs(
    preset: &ConfigPreset,
    include_disabled_rules: bool,
) -> Vec<CustomProxyRefLocation> {
    let mut out = Vec::new();
    for rule in &preset.rules {
        if !rule.enabled && !include_disabled_rules {
            continue;
        }
        let mut rule_pid = None;
        if let RuleAction::Proxy { proxy_id } = rule.action {
            if proxy_id != BUILTIN_MIHOMO_PROXY_ID {
                rule_pid = Some(proxy_id);
            }
        }
        if rule_pid.is_none() {
            rule_pid = rule
                .mihomo_target
                .as_deref()
                .and_then(parse_custom_proxy_mihomo_name);
        }
        if let Some(pid) = rule_pid {
            out.push(CustomProxyRefLocation {
                proxy_id: pid,
                preset_id: Some(preset.id),
                preset_name: Some(preset.name.clone()),
                source_label: format!("应用规则「{}」", rule.name),
                rule_enabled: rule.enabled,
                blocks_admin_delete: true,
            });
        }
        for lane in &rule.split_lanes {
            if !lane.enabled && !include_disabled_rules {
                continue;
            }
            if let SplitLaneTarget::Proxy { mihomo_target } = &lane.target {
                if let Some(pid) = parse_custom_proxy_mihomo_name(mihomo_target) {
                    out.push(CustomProxyRefLocation {
                        proxy_id: pid,
                        preset_id: Some(preset.id),
                        preset_name: Some(preset.name.clone()),
                        source_label: format!("应用规则「{}」副通道「{}」", rule.name, lane.name),
                        rule_enabled: rule.enabled && lane.enabled,
                        blocks_admin_delete: true,
                    });
                }
            }
        }
        if let Some(ref eg) = rule.exit_guard {
            if eg.enabled || include_disabled_rules {
                if let ExitGuardAction::Failover {
                    ref fallback_target,
                    ..
                } = eg.action
                {
                    if let Some(pid) = parse_custom_proxy_mihomo_name(fallback_target) {
                        out.push(CustomProxyRefLocation {
                            proxy_id: pid,
                            preset_id: Some(preset.id),
                            preset_name: Some(preset.name.clone()),
                            source_label: format!("应用规则「{}」Exit Guard 备用出口", rule.name),
                            rule_enabled: rule.enabled && eg.enabled,
                            blocks_admin_delete: true,
                        });
                    }
                }
            }
        }
    }
    if let DefaultAppPolicy::Proxy {
        mihomo_target: Some(ref target),
        ..
    } = preset.default_app_policy
    {
        if let Some(pid) = parse_custom_proxy_mihomo_name(target) {
            out.push(CustomProxyRefLocation {
                proxy_id: pid,
                preset_id: Some(preset.id),
                preset_name: Some(preset.name.clone()),
                source_label: "默认应用策略".to_string(),
                rule_enabled: true,
                blocks_admin_delete: true,
            });
        }
    }
    out
}

/// Collects all custom proxy references across ALL presets (active + inactive),
/// global `system_updater`, global `wsl_proxy`, global `custom_listeners`,
/// global `default_proxy_id` (when active), and global `mihomo.custom_rules`.
pub fn collect_custom_proxy_references(
    app_config: &AppConfig,
    mihomo_config: &MihomoConfig,
    presets: Option<&PresetRegistry>,
) -> CustomProxyReferences {
    let mut refs = CustomProxyReferences::default();

    if let Some(reg) = presets {
        for preset in &reg.presets {
            for loc in collect_preset_custom_proxy_refs(preset, true) {
                refs.all_ids.insert(loc.proxy_id);
                refs.locations.push(loc);
            }
        }
    } else {
        let synthetic = ConfigPreset {
            id: DEFAULT_PRESET_ID,
            name: "Default".to_string(),
            default_app_policy: app_config.default_app_policy.clone(),
            rules: app_config.rules.clone(),
            active_profile_id: mihomo_config.active_profile_id,
            active_routing_template_id: mihomo_config.active_routing_template_id,
            mihomo_mode: mihomo_config.mode,
            group_selections: HashMap::new(),
            group_selections_state: GroupSelectionsState::FreshBlank,
            allow_standard_user_switch: false,
            pending_selection_caller_elevated: None,
            pending_unverified_groups: Vec::new(),
            created_at_ms: 0,
            updated_at_ms: 0,
        };
        for loc in collect_preset_custom_proxy_refs(&synthetic, true) {
            refs.all_ids.insert(loc.proxy_id);
            refs.locations.push(loc);
        }
    }

    for rule in &mihomo_config.custom_rules {
        if let Some(target) = crate::mihomo::extract_custom_rule_target(rule) {
            if let Some(pid) = parse_custom_proxy_mihomo_name(target) {
                refs.all_ids.insert(pid);
                refs.locations.push(CustomProxyRefLocation {
                    proxy_id: pid,
                    preset_id: None,
                    preset_name: None,
                    source_label: format!("自定义分流规则「{rule}」"),
                    rule_enabled: true,
                    blocks_admin_delete: true,
                });
            }
        }
    }

    if let Some(pid) = app_config
        .system_updater
        .target_override
        .as_deref()
        .and_then(parse_custom_proxy_mihomo_name)
    {
        refs.all_ids.insert(pid);
        refs.locations.push(CustomProxyRefLocation {
            proxy_id: pid,
            preset_id: None,
            preset_name: None,
            source_label: "系统应用更新通道".to_string(),
            rule_enabled: true,
            blocks_admin_delete: true,
        });
    }
    if let Some(fb_id) = app_config.system_updater.fallback_proxy_id {
        refs.all_ids.insert(fb_id);
        refs.locations.push(CustomProxyRefLocation {
            proxy_id: fb_id,
            preset_id: None,
            preset_name: None,
            source_label: "系统应用更新通道回退代理".to_string(),
            rule_enabled: true,
            blocks_admin_delete: false,
        });
    }
    if app_config.system_updater.enabled {
        if let Some(def_id) = app_config.default_proxy_id {
            if app_config.proxies.iter().any(|p| p.id == def_id) {
                refs.all_ids.insert(def_id);
                refs.locations.push(CustomProxyRefLocation {
                    proxy_id: def_id,
                    preset_id: None,
                    preset_name: None,
                    source_label: "默认独立代理（系统更新通道）".to_string(),
                    rule_enabled: true,
                    blocks_admin_delete: false,
                });
            }
        }
        let has_override = app_config
            .system_updater
            .target_override
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !has_override {
            if let Some(fb) = resolve_system_updater_fallback_proxy_id(
                &app_config.system_updater,
                app_config.default_proxy_id,
                &app_config.proxies,
            ) {
                refs.all_ids.insert(fb);
                refs.locations.push(CustomProxyRefLocation {
                    proxy_id: fb,
                    preset_id: None,
                    preset_name: None,
                    source_label: "系统应用更新通道自动回退代理".to_string(),
                    rule_enabled: true,
                    blocks_admin_delete: false,
                });
            }
        }
    }

    if let Some(pid) = app_config
        .wsl_proxy
        .target_override
        .as_deref()
        .and_then(parse_custom_proxy_mihomo_name)
    {
        refs.all_ids.insert(pid);
        refs.locations.push(CustomProxyRefLocation {
            proxy_id: pid,
            preset_id: None,
            preset_name: None,
            source_label: "WSL 代理".to_string(),
            rule_enabled: true,
            blocks_admin_delete: true,
        });
    }
    if let Some(fb_id) = app_config.wsl_proxy.fallback_proxy_id {
        refs.all_ids.insert(fb_id);
        refs.locations.push(CustomProxyRefLocation {
            proxy_id: fb_id,
            preset_id: None,
            preset_name: None,
            source_label: "WSL 代理回退代理".to_string(),
            rule_enabled: true,
            blocks_admin_delete: false,
        });
    }
    if app_config.wsl_proxy.enabled {
        if let Some(def_id) = app_config.default_proxy_id {
            if app_config.proxies.iter().any(|p| p.id == def_id) {
                refs.all_ids.insert(def_id);
                refs.locations.push(CustomProxyRefLocation {
                    proxy_id: def_id,
                    preset_id: None,
                    preset_name: None,
                    source_label: "默认独立代理（WSL 代理）".to_string(),
                    rule_enabled: true,
                    blocks_admin_delete: false,
                });
            }
        }
        let has_wsl_override = app_config
            .wsl_proxy
            .target_override
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !has_wsl_override {
            let wsl_view = antlane_common::SystemUpdaterProxyConfig {
                enabled: app_config.wsl_proxy.enabled,
                target_override: app_config.wsl_proxy.target_override.clone(),
                fallback_proxy_id: app_config.wsl_proxy.fallback_proxy_id,
                bypass_microsoft_update: false,
            };
            if let Some(fb) = resolve_system_updater_fallback_proxy_id(
                &wsl_view,
                app_config.default_proxy_id,
                &app_config.proxies,
            ) {
                refs.all_ids.insert(fb);
                refs.locations.push(CustomProxyRefLocation {
                    proxy_id: fb,
                    preset_id: None,
                    preset_name: None,
                    source_label: "WSL 代理自动回退代理".to_string(),
                    rule_enabled: true,
                    blocks_admin_delete: false,
                });
            }
        }
    }

    for listener in &app_config.custom_listeners {
        if let Some(pid) = listener
            .target_override
            .as_deref()
            .and_then(parse_custom_proxy_mihomo_name)
        {
            refs.all_ids.insert(pid);
            refs.locations.push(CustomProxyRefLocation {
                proxy_id: pid,
                preset_id: None,
                preset_name: None,
                source_label: format!("自定义入站监听器「{}」", listener.name),
                rule_enabled: listener.enabled,
                blocks_admin_delete: true,
            });
        }
    }

    refs
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetSwitchStage {
    Prepared,
    RuntimePrepared,
    Committed,
    ProjectionsApplied,
    WfpSynchronized,
    Completed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetSwitchRollbackSnapshot {
    #[serde(default)]
    pub prev_default_app_policy: DefaultAppPolicy,
    #[serde(default)]
    pub prev_rules: Vec<AppRule>,
    pub prev_mihomo_config: MihomoConfig,
    pub prev_active_profile_id: Option<Uuid>,
    pub prev_active_template_id: Option<Uuid>,
    #[serde(default)]
    pub prev_group_selections: HashMap<String, String>,
    #[serde(default)]
    pub prev_group_selections_state: GroupSelectionsState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetSwitchJournal {
    pub schema_version: u32,
    pub from_id: Uuid,
    pub to_id: Uuid,
    pub from_revision: u64,
    pub to_revision: u64,
    pub stage: PresetSwitchStage,
    pub pre_switch_snapshot: PresetSwitchRollbackSnapshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalCommitFact {
    UncommittedRollback,
    CommittedRollForward,
    CorruptOrDiverged,
}

/// Determines commit fact strictly from authoritative `presets.json` `(active_preset_id, revision)` (§4.5.1).
pub fn determine_journal_commit_fact(
    journal: &PresetSwitchJournal,
    reg: &PresetRegistry,
) -> JournalCommitFact {
    if reg.active_preset_id == journal.from_id && reg.revision == journal.from_revision {
        JournalCommitFact::UncommittedRollback
    } else if reg.active_preset_id == journal.to_id && reg.revision == journal.to_revision {
        JournalCommitFact::CommittedRollForward
    } else {
        JournalCommitFact::CorruptOrDiverged
    }
}

pub fn read_preset_switch_journal(config_path: &Path) -> Result<Option<PresetSwitchJournal>> {
    let path = pending_preset_switch_journal_path(config_path);
    match fs::read_to_string(&path) {
        Ok(text) => {
            let j: PresetSwitchJournal = serde_json::from_str(&text)
                .with_context(|| format!("解析方案切换事务日志 {} 失败", path.display()))?;
            if j.schema_version != 1 {
                bail!(
                    "方案切换事务日志 {} 版本不受支持: schema_version={}",
                    path.display(),
                    j.schema_version
                );
            }
            Ok(Some(j))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("读取方案切换事务日志 {} 失败: {e}", path.display())),
    }
}

pub fn write_preset_switch_journal(
    config_path: &Path,
    journal: &PresetSwitchJournal,
) -> Result<()> {
    let path = pending_preset_switch_journal_path(config_path);
    let json = serde_json::to_string_pretty(journal)?;
    write_file_atomic(&path, json.as_bytes())
}

pub fn remove_preset_switch_journal(config_path: &Path) -> Result<()> {
    remove_file_if_exists(&pending_preset_switch_journal_path(config_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use antlane_common::{
        custom_proxy_mihomo_name, AppRule, MatchMode, MihomoMode, ProxyProtocol, ProxyServerConfig,
    };

    fn dummy_proxy(id: Uuid, name: &str) -> ProxyServerConfig {
        ProxyServerConfig {
            id,
            name: name.to_string(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_string(),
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
        }
    }

    fn dummy_rule(id: Uuid, name: &str, enabled: bool, target: Option<String>, proxy_id: Uuid) -> AppRule {
        AppRule {
            id,
            name: name.to_string(),
            enabled,
            match_mode: MatchMode::ProcessName,
            pattern: "app.exe".to_string(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy { proxy_id },
            mihomo_target: target,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        }
    }

    #[test]
    fn load_or_migrate_presets_respects_should_persist_and_sets_legacy_pending_capture() {
        let dir = std::env::temp_dir().join(format!("antlane-preset-mig-{}", Uuid::new_v4().simple()));
        let cfg_path = dir.join("config.json");
        let app = AppConfig {
            default_app_policy: DefaultAppPolicy::Block,
            ..AppConfig::default()
        };
        let mut mihomo = MihomoConfig::default();
        mihomo.mode = MihomoMode::Global;

        // should_persist = false -> returns Default in memory without writing file
        let (reg_mem, migrated) =
            load_or_migrate_presets(&cfg_path, &app, &mihomo, None, false).unwrap();
        assert!(migrated);
        assert!(!presets_path(&cfg_path).exists());
        assert_eq!(reg_mem.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(reg_mem.revision, 1);
        assert!(!reg_mem.presets[0].allow_standard_user_switch);
        assert_eq!(
            reg_mem.presets[0].group_selections_state,
            GroupSelectionsState::LegacyMigratedPendingCapture
        );

        // should_persist = true with live selections -> Snapshot persisted
        let mut live = HashMap::new();
        live.insert("Proxy".to_string(), "HK-01".to_string());
        let (reg_disk, migrated2) =
            load_or_migrate_presets(&cfg_path, &app, &mihomo, Some(live), true).unwrap();
        assert!(migrated2);
        assert!(presets_path(&cfg_path).exists());
        assert_eq!(
            reg_disk.presets[0].group_selections_state,
            GroupSelectionsState::Snapshot
        );
        assert_eq!(
            reg_disk.presets[0].group_selections.get("Proxy").map(String::as_str),
            Some("HK-01")
        );

        // Second call reads from disk
        let (reg_reload, migrated3) =
            load_or_migrate_presets(&cfg_path, &app, &mihomo, None, true).unwrap();
        assert!(!migrated3);
        assert_eq!(reg_reload, reg_disk);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_custom_proxy_references_covers_all_presets_legacy_normalized_and_default_policy() {
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let p3 = Uuid::new_v4();
        let p4 = Uuid::new_v4();
        let p5 = Uuid::new_v4();
        let mut app = AppConfig::default();
        app.proxies = vec![
            dummy_proxy(p1, "P1"),
            dummy_proxy(p2, "P2"),
            dummy_proxy(p3, "P3"),
            dummy_proxy(p4, "P4"),
            dummy_proxy(p5, "P5"),
        ];
        app.default_proxy_id = Some(p4);
        app.system_updater.enabled = true;

        let mut mihomo = MihomoConfig::default();
        mihomo.custom_rules = vec![format!("DOMAIN,a.com,{}", custom_proxy_mihomo_name(p5))];

        let reg = PresetRegistry {
            active_preset_id: DEFAULT_PRESET_ID,
            revision: 1,
            presets: vec![
                ConfigPreset {
                    id: DEFAULT_PRESET_ID,
                    name: "Default".into(),
                    default_app_policy: DefaultAppPolicy::Direct,
                    rules: vec![dummy_rule(
                        Uuid::new_v4(),
                        "LegacyRule",
                        true,
                        None,
                        p1,
                    )],
                    active_profile_id: None,
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: false,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: 0,
                    updated_at_ms: 0,
                },
                ConfigPreset {
                    id: Uuid::new_v4(),
                    name: "InactiveWork".into(),
                    default_app_policy: DefaultAppPolicy::Proxy {
                        mihomo_target: Some(custom_proxy_mihomo_name(p3)),
                        allow_quic: false,
                    },
                    rules: vec![dummy_rule(
                        Uuid::new_v4(),
                        "DisabledNormRule",
                        false,
                        Some(custom_proxy_mihomo_name(p2)),
                        BUILTIN_MIHOMO_PROXY_ID,
                    )],
                    active_profile_id: None,
                    active_routing_template_id: None,
                    mihomo_mode: MihomoMode::Rule,
                    group_selections: HashMap::new(),
                    group_selections_state: GroupSelectionsState::FreshBlank,
                    allow_standard_user_switch: false,
                    pending_selection_caller_elevated: None,
                    pending_unverified_groups: Vec::new(),
                    created_at_ms: 0,
                    updated_at_ms: 0,
                },
            ],
        };

        let refs = collect_custom_proxy_references(&app, &mihomo, Some(&reg));
        assert!(refs.all_ids.contains(&p1));
        assert!(refs.all_ids.contains(&p2));
        assert!(refs.all_ids.contains(&p3));
        assert!(refs.all_ids.contains(&p4));
        assert!(refs.all_ids.contains(&p5));
        assert!(refs.first_admin_delete_blocker(p1).is_some());
        assert!(refs.first_admin_delete_blocker(p2).is_some());
        assert!(refs.first_admin_delete_blocker(p3).is_some());
        assert!(refs.first_admin_delete_blocker(p4).is_none());
        assert!(refs.first_admin_delete_blocker(p5).is_some());
    }

    #[test]
    fn collect_custom_proxy_references_includes_custom_listeners() {
        let p_enabled = Uuid::new_v4();
        let p_disabled = Uuid::new_v4();
        let mut app = AppConfig::default();
        app.proxies = vec![
            dummy_proxy(p_enabled, "ListenerEnabledProxy"),
            dummy_proxy(p_disabled, "ListenerDisabledProxy"),
        ];
        app.custom_listeners = vec![
            antlane_common::CustomListenerConfig {
                id: Uuid::new_v4(),
                name: "LAN Socks".to_string(),
                enabled: true,
                protocol: antlane_common::InboundListenerProtocol::Socks5,
                port: 10808,
                listen_scope: antlane_common::InboundListenScope::Lan,
                udp: true,
                username: None,
                password: None,
                target_override: Some(custom_proxy_mihomo_name(p_enabled)),
                bypass_lan: true,
                fail_closed: false,
            },
            antlane_common::CustomListenerConfig {
                id: Uuid::new_v4(),
                name: "Disabled Mixed".to_string(),
                enabled: false,
                protocol: antlane_common::InboundListenerProtocol::Mixed,
                port: 10809,
                listen_scope: antlane_common::InboundListenScope::Loopback,
                udp: true,
                username: None,
                password: None,
                target_override: Some(custom_proxy_mihomo_name(p_disabled)),
                bypass_lan: true,
                fail_closed: false,
            },
        ];
        let mihomo = MihomoConfig::default();
        let refs = collect_custom_proxy_references(&app, &mihomo, None);

        assert!(refs.all_ids.contains(&p_enabled));
        assert!(refs.all_ids.contains(&p_disabled));
        let blocker_en = refs
            .first_admin_delete_blocker(p_enabled)
            .expect("enabled listener must block custom proxy delete");
        assert!(blocker_en.rule_enabled);
        assert!(blocker_en.source_label.contains("LAN Socks"));

        let blocker_dis = refs
            .first_admin_delete_blocker(p_disabled)
            .expect("disabled listener must still block custom proxy delete");
        assert!(!blocker_dis.rule_enabled);
        assert!(blocker_dis.source_label.contains("Disabled Mixed"));
    }

    #[test]
    fn journal_commit_fact_depends_only_on_authority_id_and_revision() {
        let to_id = Uuid::new_v4();
        let journal = PresetSwitchJournal {
            schema_version: 1,
            from_id: DEFAULT_PRESET_ID,
            to_id,
            from_revision: 3,
            to_revision: 4,
            stage: PresetSwitchStage::Prepared, // even if crash happened before stage updated!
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
        let mut reg = PresetRegistry {
            active_preset_id: DEFAULT_PRESET_ID,
            revision: 3,
            presets: vec![ConfigPreset {
                id: DEFAULT_PRESET_ID,
                name: "Default".into(),
                default_app_policy: DefaultAppPolicy::Direct,
                rules: Vec::new(),
                active_profile_id: None,
                active_routing_template_id: None,
                mihomo_mode: MihomoMode::Rule,
                group_selections: HashMap::new(),
                group_selections_state: GroupSelectionsState::FreshBlank,
                allow_standard_user_switch: false,
                pending_selection_caller_elevated: None,
                pending_unverified_groups: Vec::new(),
                created_at_ms: 0,
                updated_at_ms: 0,
            }],
        };
        assert_eq!(
            determine_journal_commit_fact(&journal, &reg),
            JournalCommitFact::UncommittedRollback
        );

        reg.active_preset_id = to_id;
        reg.revision = 4;
        assert_eq!(
            determine_journal_commit_fact(&journal, &reg),
            JournalCommitFact::CommittedRollForward
        );

        reg.revision = 99;
        assert_eq!(
            determine_journal_commit_fact(&journal, &reg),
            JournalCommitFact::CorruptOrDiverged
        );
    }

    #[test]
    fn preset_switch_journal_contains_no_app_config_or_proxy_credentials() {
        let journal = PresetSwitchJournal {
            schema_version: 1,
            from_id: DEFAULT_PRESET_ID,
            to_id: Uuid::new_v4(),
            from_revision: 1,
            to_revision: 2,
            stage: PresetSwitchStage::Prepared,
            pre_switch_snapshot: PresetSwitchRollbackSnapshot {
                prev_default_app_policy: DefaultAppPolicy::Direct,
                prev_rules: Vec::new(),
                prev_mihomo_config: MihomoConfig::default(),
                prev_active_profile_id: None,
                prev_active_template_id: None,
                prev_group_selections: HashMap::new(),
                prev_group_selections_state: GroupSelectionsState::Snapshot,
            },
        };
        let json = serde_json::to_string_pretty(&journal).unwrap();
        assert!(!json.contains("prev_app_config"));
        assert!(!json.contains("proxies"));
        assert!(!json.contains("password"));
        let decoded: PresetSwitchJournal = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.from_id, journal.from_id);
        assert_eq!(
            decoded.pre_switch_snapshot.prev_default_app_policy,
            DefaultAppPolicy::Direct
        );
    }

    #[test]
    fn disable_automation_enabled_on_disk_preserves_lan_guard_and_rules() {
        let dir = std::env::temp_dir().join(format!("antlane-preset-unlock-{}", Uuid::new_v4().simple()));
        let cfg_path = dir.join("config.json");
        let cfg = AutomationConfig {
            enabled: true,
            fallback: antlane_common::AutomationFallback::RestorePrevious,
            rules: vec![antlane_common::NetworkAutomationRule {
                id: Uuid::new_v4(),
                enabled: true,
                name: Some("Home".into()),
                condition: antlane_common::NetworkTriggerCondition::DefaultGateway {
                    gateway: "192.168.1.1".into(),
                },
                target_preset_id: DEFAULT_PRESET_ID,
                trusted_for_lan: true,
            }],
            wifi_rules: Vec::new(),
            lan_guard: antlane_common::LanGuardConfig {
                enabled: true,
                mode: antlane_common::LanGuardMode::StrictTrustedOnly,
            },
        };
        save_automation_config_file(&cfg_path, &cfg).unwrap();

        assert!(disable_automation_enabled_on_disk(&cfg_path).unwrap());
        let reloaded = load_automation_config_if_exists(&cfg_path).unwrap().unwrap();
        assert!(!reloaded.enabled);
        assert_eq!(reloaded.fallback, antlane_common::AutomationFallback::RestorePrevious);
        assert_eq!(reloaded.rules.len(), 1);
        assert!(reloaded.rules[0].trusted_for_lan);
        assert!(reloaded.lan_guard.enabled);
        assert_eq!(reloaded.lan_guard.mode, antlane_common::LanGuardMode::StrictTrustedOnly);

        // Idempotent second call
        assert!(!disable_automation_enabled_on_disk(&cfg_path).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_custom_proxy_references_tracks_split_lanes_across_inactive_presets() {
        use antlane_common::{
            custom_proxy_mihomo_name, AppSplitLaneRule, MatchMode, SplitLaneMatchCriteria,
        };

        let p_inactive = Uuid::new_v4();
        let inactive_preset = ConfigPreset {
            id: Uuid::new_v4(),
            name: "InactiveWork".into(),
            default_app_policy: DefaultAppPolicy::Direct,
            rules: vec![AppRule {
                id: Uuid::new_v4(),
                name: "Cursor".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "cursor.exe".into(),
                include_children: true,
                kill_switch: false,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: vec![AppSplitLaneRule {
                    id: Uuid::new_v4(),
                    name: "BulkLane".into(),
                    enabled: true,
                    criteria: SplitLaneMatchCriteria {
                        child_processes: vec!["cargo.exe".into()],
                        ..Default::default()
                    },
                    target: SplitLaneTarget::Proxy {
                        mihomo_target: custom_proxy_mihomo_name(p_inactive),
                    },
                }],
                exit_guard: None,
                process_filter: None,
                target_scope: None,
            }],
            active_profile_id: None,
            active_routing_template_id: None,
            mihomo_mode: antlane_common::MihomoMode::Rule,
            group_selections: HashMap::new(),
            group_selections_state: GroupSelectionsState::FreshBlank,
            allow_standard_user_switch: false,
            pending_selection_caller_elevated: None,
            pending_unverified_groups: Vec::new(),
            created_at_ms: 0,
            updated_at_ms: 0,
        };
        let active_preset = ConfigPreset {
            id: DEFAULT_PRESET_ID,
            name: "Default".into(),
            rules: Vec::new(),
            ..inactive_preset.clone()
        };
        let reg = PresetRegistry {
            active_preset_id: DEFAULT_PRESET_ID,
            revision: 1,
            presets: vec![active_preset, inactive_preset],
        };
        let refs = collect_custom_proxy_references(
            &AppConfig::default(),
            &MihomoConfig::default(),
            Some(&reg),
        );
        assert!(refs.all_ids.contains(&p_inactive));
        let blocker = refs
            .first_admin_delete_blocker(p_inactive)
            .expect("inactive preset split-lane custom proxy must block deletion");
        assert_eq!(blocker.preset_name.as_deref(), Some("InactiveWork"));
        assert!(blocker.source_label.contains("BulkLane"));
    }
}
