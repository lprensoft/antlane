use crate::engine::{harden_program_data_dir, harden_program_data_path};
use crate::mihomo::{
    is_safe_relative_provider_path, is_valid_rule_target_input, mapping_find_key_ci,
    mapping_get_ci,
};
use crate::mihomo_profiles::{redact_url_for_display, sanitize_error_message_urls};
use antlane_common::{
    RoutingTemplate, RoutingTemplateKind, SubscriptionRoutingState, SubscriptionRoutingSummary,
    SubscriptionRoutingUnavailableReason, BUILTIN_TEMPLATE_CLASH_FILTER_ID,
    BUILTIN_TEMPLATE_CLASH_MINIMAL_ID, CUSTOM_PROXY_MIHOMO_PREFIX, KS_AUTO_GROUP_PREFIX,
    KS_QUIC_RULES_LISTENER_NAME, KS_QUIC_SUBRULE_NAME, KS_QUIC_SUBRULE_PREFIX,
    KS_RULES_LISTENER_NAME, KS_SUBRULE_NAME, KS_SUBRULE_PREFIX, MIXED_PORT_LISTENER_NAME,
    PASSWORD_MASK, QUIC_RULES_LISTENER_NAME, QUIC_SUBRULE_NAME, QUIC_SUBRULE_PREFIX,
    SYSTEM_UPDATER_LISTENER_NAME,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use uuid::Uuid;

pub const MAX_ROUTING_TEMPLATES: usize = 64;
pub const MAX_TEMPLATE_YAML_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TEMPLATE_NAME_CHARS: usize = 120;
pub const MAX_TEMPLATE_DESC_CHARS: usize = 300;

pub const BUILTIN_CLASH_FILTER_YAML: &str =
    include_str!("../assets/templates/clash-filter.yaml");
pub const BUILTIN_CLASH_MINIMAL_YAML: &str =
    include_str!("../assets/templates/clash-minimal.yaml");

const ALLOWED_TEMPLATE_SECTIONS: &[&str] = &[
    "sniffer",
    "proxy-groups",
    "rule-providers",
    "sub-rules",
    "rules",
];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoutingTemplateRegistry {
    #[serde(default)]
    pub active_template_id: Option<Uuid>,
    #[serde(default)]
    pub templates: Vec<RoutingTemplate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TemplateStats {
    pub group_count: usize,
    pub rule_provider_count: usize,
    pub rule_count: usize,
    pub has_sniffer: bool,
}

#[derive(Debug, Clone)]
pub struct ExtractedTemplateResult {
    pub yaml_content: String,
    pub stripped_keys: Vec<String>,
    pub stats: TemplateStats,
}

pub fn template_registry_path(home_dir: &Path) -> PathBuf {
    home_dir.join("routing_templates.json")
}

pub fn templates_dir(home_dir: &Path) -> PathBuf {
    home_dir.join("routing_templates")
}

pub fn template_file_path(home_dir: &Path, id: Uuid) -> PathBuf {
    templates_dir(home_dir).join(format!("{id}.yaml"))
}

pub fn read_template_yaml_by_id(home_dir: &Path, id: Uuid) -> Option<String> {
    fs::read_to_string(template_file_path(home_dir, id)).ok()
}

/// Atomically writes a custom routing template YAML file under `<home_dir>/routing_templates/`.
pub fn write_template_yaml(home_dir: &Path, id: Uuid, yaml_content: &str) -> Result<()> {
    let dir = templates_dir(home_dir);
    fs::create_dir_all(&dir)?;
    harden_program_data_dir(&dir);
    let target = template_file_path(home_dir, id);
    let tmp = dir.join(format!("{id}.{}.yaml.tmp", Uuid::new_v4().simple()));
    fs::write(&tmp, yaml_content.as_bytes())?;
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    harden_program_data_path(&target);
    Ok(())
}

pub fn delete_template_yaml_by_id(home_dir: &Path, id: Uuid) {
    let _ = remove_template_yaml_by_id(home_dir, id);
}

pub fn remove_template_yaml_by_id(home_dir: &Path, id: Uuid) -> Result<()> {
    let path = template_file_path(home_dir, id);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow!("删除规则模板文件 {} 失败: {e}", path.display())),
    }
}

/// Atomically persists the routing template metadata registry to `routing_templates.json`.
pub fn save_template_registry(home_dir: &Path, registry: &RoutingTemplateRegistry) -> Result<()> {
    fs::create_dir_all(home_dir)?;
    harden_program_data_dir(home_dir);
    let target = template_registry_path(home_dir);
    let tmp = home_dir.join(format!(
        "routing_templates.{}.json.tmp",
        Uuid::new_v4().simple()
    ));
    let json = serde_json::to_string_pretty(registry)?;
    fs::write(&tmp, json.as_bytes())?;
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    harden_program_data_path(&target);
    Ok(())
}

pub fn load_template_registry(home_dir: &Path) -> Result<RoutingTemplateRegistry> {
    let reg_file = template_registry_path(home_dir);
    if !reg_file.exists() {
        return Ok(RoutingTemplateRegistry::default());
    }
    let text = fs::read_to_string(&reg_file)
        .with_context(|| format!("规则模板索引 {} 损坏或无法读取", reg_file.display()))?;
    let reg: RoutingTemplateRegistry = serde_json::from_str(&text)
        .with_context(|| format!("规则模板索引 {} 解析失败", reg_file.display()))?;
    Ok(reg)
}

pub fn is_builtin_template_id(id: Uuid) -> bool {
    id == BUILTIN_TEMPLATE_CLASH_FILTER_ID || id == BUILTIN_TEMPLATE_CLASH_MINIMAL_ID
}

fn build_builtin_entry(
    id: Uuid,
    name: &str,
    description: &str,
    raw_yaml: &str,
) -> (RoutingTemplate, &'static str) {
    let stats = compute_template_stats(raw_yaml).unwrap_or_default();
    let tpl = RoutingTemplate {
        id,
        name: name.to_string(),
        description: description.to_string(),
        kind: RoutingTemplateKind::Builtin,
        updated_at_ms: 0,
        group_count: stats.group_count,
        rule_provider_count: stats.rule_provider_count,
        rule_count: stats.rule_count,
        has_sniffer: stats.has_sniffer,
    };
    let leaked_or_static = if id == BUILTIN_TEMPLATE_CLASH_FILTER_ID {
        BUILTIN_CLASH_FILTER_YAML
    } else {
        BUILTIN_CLASH_MINIMAL_YAML
    };
    (tpl, leaked_or_static)
}

/// Returns all built-in default routing templates in display order.
pub fn builtin_templates() -> Vec<(RoutingTemplate, &'static str)> {
    vec![
        build_builtin_entry(
            BUILTIN_TEMPLATE_CLASH_FILTER_ID,
            "精细分流 (clash-filter)",
            "按 AI、Telegram、流媒体、游戏、港台日新美地区分流并过滤广告，自动匹配订阅全部节点",
            BUILTIN_CLASH_FILTER_YAML,
        ),
        build_builtin_entry(
            BUILTIN_TEMPLATE_CLASH_MINIMAL_ID,
            "精简分流 (clash)",
            "轻量直连中国大陆与私有网络、AI 独立分组、其余流量默认代理的精简规则集",
            BUILTIN_CLASH_MINIMAL_YAML,
        ),
    ]
}

pub fn find_builtin_template(id: Uuid) -> Option<(RoutingTemplate, &'static str)> {
    builtin_templates()
        .into_iter()
        .find(|(tpl, _)| tpl.id == id)
}

pub fn sanitize_template_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("模板名称不能为空");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        bail!("模板名称不能包含控制字符");
    }
    Ok(trimmed.chars().take(MAX_TEMPLATE_NAME_CHARS).collect())
}

pub fn sanitize_template_description(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        bail!("模板说明不能包含控制字符");
    }
    Ok(trimmed.chars().take(MAX_TEMPLATE_DESC_CHARS).collect())
}

fn collect_rule_set_prefix_refs(s: &str, out: &mut HashSet<String>) {
    let trimmed = s.trim();
    if trimmed
        .as_bytes()
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"rule-set:"))
    {
        for part in trimmed[9..].split(',') {
            let name = part.trim();
            if !name.is_empty() {
                out.insert(name.to_ascii_lowercase());
            }
        }
    }
}

fn collect_dns_rule_set_refs_recursive(val: &Value, out: &mut HashSet<String>) {
    match val {
        Value::String(s) => collect_rule_set_prefix_refs(s, out),
        Value::Sequence(seq) => {
            for item in seq {
                collect_dns_rule_set_refs_recursive(item, out);
            }
        }
        Value::Mapping(map) => {
            for (k, v) in map {
                if let Some(ks) = k.as_str() {
                    collect_rule_set_prefix_refs(ks, out);
                }
                collect_dns_rule_set_refs_recursive(v, out);
            }
        }
        _ => {}
    }
}

fn collect_rule_line_provider_refs(line: &str, out: &mut HashSet<String>) {
    let upper = line.to_ascii_uppercase();
    let needle = "RULE-SET,";
    let mut cursor = 0usize;
    while let Some(rel) = upper[cursor..].find(needle) {
        let start = cursor + rel + needle.len();
        let rest = &line[start..];
        let end = rest.find([',', ')']).unwrap_or(rest.len());
        let name = rest[..end].trim();
        if !name.is_empty() {
            out.insert(name.to_ascii_lowercase());
        }
        cursor = start;
    }
    collect_rule_set_prefix_refs(line, out);
}

fn collect_rules_rule_set_refs(root: &Mapping) -> HashSet<String> {
    let mut out = HashSet::new();
    if let Some(Value::Sequence(rules)) = mapping_get_ci(root, "rules") {
        for item in rules {
            if let Some(line) = item.as_str() {
                collect_rule_line_provider_refs(line, &mut out);
            }
        }
    }
    if let Some(Value::Mapping(subrules)) = mapping_get_ci(root, "sub-rules") {
        for (_, seq_val) in subrules {
            if let Some(seq) = seq_val.as_sequence() {
                for item in seq {
                    if let Some(line) = item.as_str() {
                        collect_rule_line_provider_refs(line, &mut out);
                    }
                }
            }
        }
    }
    out
}

fn validate_template_rule_line(raw_line: &str) -> Result<()> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        bail!("规则条目不能为空");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        bail!("规则条目包含非法控制字符");
    }
    let compact_lower: String = trimmed
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if compact_lower.contains("in-name,antlane-")
        || compact_lower.contains(",antlane-ks-")
        || compact_lower.contains(",antlane-quic-")
        || compact_lower.contains(",antlane-custom-")
    {
        bail!("规则条目不允许引用 Antlane 保留前缀 ({trimmed})");
    }
    Ok(())
}

fn is_reserved_builtin_proxy_group_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "direct" | "reject" | "reject-drop" | "global" | "pass" | "compatible" | "antlane-internal-socks"
    ) || lower == SYSTEM_UPDATER_LISTENER_NAME
        || lower == MIXED_PORT_LISTENER_NAME
        || lower == KS_RULES_LISTENER_NAME
        || lower == KS_SUBRULE_NAME
        || lower == QUIC_RULES_LISTENER_NAME
        || lower == QUIC_SUBRULE_NAME
        || lower == KS_QUIC_RULES_LISTENER_NAME
        || lower == KS_QUIC_SUBRULE_NAME
        || lower.starts_with(KS_AUTO_GROUP_PREFIX)
        || lower.starts_with(KS_SUBRULE_PREFIX)
        || lower.starts_with(QUIC_SUBRULE_PREFIX)
        || lower.starts_with(KS_QUIC_SUBRULE_PREFIX)
        || lower.starts_with(CUSTOM_PROXY_MIHOMO_PREFIX)
        || lower.starts_with("antlane-r-")
}

fn validate_template_proxy_groups(val: &Value) -> Result<Value> {
    let seq = val
        .as_sequence()
        .ok_or_else(|| anyhow!("proxy-groups 必须是 YAML 列表"))?;
    let mut normalized_groups = Vec::with_capacity(seq.len());
    for (idx, item) in seq.iter().enumerate() {
        let gmap = item
            .as_mapping()
            .ok_or_else(|| anyhow!("proxy-groups 第 {} 项必须是对象", idx + 1))?;
        let normalized = normalize_mapping_keys_reject_ci_duplicates(
            gmap,
            &format!("proxy-groups 第 {} 项", idx + 1),
            false,
        )?;
        let raw_name = normalized
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("proxy-groups 第 {} 项缺少有效 name 字段", idx + 1))?;
        let name = raw_name.trim();
        if !is_valid_rule_target_input(name) {
            bail!("策略组名称 \"{name}\" 包含非法字符（如逗号或控制字符）");
        }
        if is_reserved_builtin_proxy_group_name(name) {
            bail!("策略组名称 \"{name}\" 使用了内置或 Antlane 系统保留名称");
        }
        normalized_groups.push(Value::Mapping(normalized));
    }
    Ok(Value::Sequence(normalized_groups))
}

fn yaml_value_contains_mask(val: &Value) -> bool {
    match val {
        Value::String(s) => s.contains(PASSWORD_MASK),
        Value::Sequence(seq) => seq.iter().any(yaml_value_contains_mask),
        Value::Mapping(map) => map.values().any(yaml_value_contains_mask),
        _ => false,
    }
}

fn is_rule_provider_url_key(key: &str) -> bool {
    key.trim().eq_ignore_ascii_case("url")
}

fn is_rule_provider_header_key(key: &str) -> bool {
    matches!(key.trim().to_ascii_lowercase().as_str(), "header" | "headers")
}

fn is_rule_provider_credential_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "authorization" | "token" | "secret" | "password" | "username" | "cookie"
    )
}

fn normalize_mapping_keys_reject_ci_duplicates(
    map: &Mapping,
    context: &str,
    reject_header_alias_conflict: bool,
) -> Result<Mapping> {
    let mut out = Mapping::with_capacity(map.len());
    let mut seen: HashSet<String> = HashSet::with_capacity(map.len());
    let mut seen_header_alias = false;
    for (k, v) in map {
        let trimmed = k
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("{context} 包含无效或非字符串字段名"))?;
        let canonical = trimmed.to_ascii_lowercase();
        if !seen.insert(canonical.clone()) {
            bail!(
                "{context} 存在同名异写或重复字段 \"{trimmed}\"（规范字段名 \"{canonical}\"）"
            );
        }
        if reject_header_alias_conflict && is_rule_provider_header_key(&canonical) {
            if seen_header_alias {
                bail!("{context} 不能同时包含 header 与 headers 字段");
            }
            seen_header_alias = true;
        }
        out.insert(Value::String(canonical), v.clone());
    }
    Ok(out)
}

fn find_unique_section_ci<'a>(root: &'a Mapping, target: &str) -> Result<Option<&'a Value>> {
    let mut matched: Option<&'a Value> = None;
    for (k, v) in root {
        if k.as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case(target))
        {
            if matched.is_some() {
                bail!("配置顶层存在多个同名异写字段 \"{target}\"，请仅保留唯一字段");
            }
            matched = Some(v);
        }
    }
    Ok(matched)
}

fn is_empty_yaml_collection(val: &Value) -> bool {
    match val {
        Value::Null => true,
        Value::String(s) => s.trim().is_empty(),
        Value::Sequence(seq) => seq.is_empty(),
        Value::Mapping(map) => map.is_empty(),
        _ => false,
    }
}

fn redact_yaml_value_with_mask(val: &mut Value) {
    match val {
        Value::Null => {}
        Value::Sequence(seq) => {
            for item in seq {
                redact_yaml_value_with_mask(item);
            }
        }
        Value::Mapping(map) => {
            for (_, v) in map.iter_mut() {
                redact_yaml_value_with_mask(v);
            }
        }
        _ => {
            *val = Value::String(PASSWORD_MASK.to_string());
        }
    }
}

fn builtin_public_rule_provider_urls() -> &'static HashSet<String> {
    static URLS: OnceLock<HashSet<String>> = OnceLock::new();
    URLS.get_or_init(|| {
        let mut set = HashSet::new();
        for raw in [BUILTIN_CLASH_FILTER_YAML, BUILTIN_CLASH_MINIMAL_YAML] {
            if let Ok(mut parsed) = serde_yaml::from_str::<Value>(raw) {
                let _ = parsed.apply_merge();
                if let Some(root) = parsed.as_mapping() {
                    if let Some(Value::Mapping(rp)) = mapping_get_ci(root, "rule-providers") {
                        for (_, v) in rp {
                            if let Some(m) = v.as_mapping() {
                                if let Some(u) = mapping_get_ci(m, "url").and_then(Value::as_str) {
                                    let trimmed = u.trim();
                                    if !trimmed.is_empty() {
                                        set.insert(trimmed.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        set
    })
}

/// Returns `true` if `url` matches one of the hardcoded public URLs in Antlane's built-in templates.
pub fn is_builtin_public_rule_provider_url(url: &str) -> bool {
    let trimmed = url.trim();
    !trimmed.is_empty() && builtin_public_rule_provider_urls().contains(trimmed)
}

/// Returns `true` if the YAML's `rule-providers` contains custom (non-builtin) provider URLs,
/// ambiguous/duplicate case-variant keys, or any HTTP authentication headers / credential keys
/// that must not be leaked or echoed.
pub fn yaml_contains_sensitive_rule_providers(yaml_content: &str) -> Result<bool> {
    let mut parsed: Value =
        serde_yaml::from_str(yaml_content).map_err(|e| anyhow!("YAML 解析失败: {e}"))?;
    parsed
        .apply_merge()
        .map_err(|e| anyhow!("YAML 锚点合并失败: {e}"))?;
    let Some(root) = parsed.as_mapping() else {
        return Ok(false);
    };

    let mut matched_rp_sections = 0usize;
    for (rk, rv) in root {
        let Some(rp_key_str) = rk.as_str() else {
            continue;
        };
        if !rp_key_str.trim().eq_ignore_ascii_case("rule-providers") {
            continue;
        }
        matched_rp_sections += 1;
        if matched_rp_sections > 1 {
            return Ok(true);
        }
        if rv.is_null() {
            continue;
        }
        let Some(rp) = rv.as_mapping() else {
            return Ok(true);
        };
        for (_, entry_val) in rp {
            if entry_val.is_null() {
                continue;
            }
            let Some(entry_map) = entry_val.as_mapping() else {
                return Ok(true);
            };
            let mut seen_ci_keys: HashSet<String> = HashSet::with_capacity(entry_map.len());
            let mut seen_header_alias = false;
            for (ek, ev) in entry_map {
                let Some(ks) = ek.as_str() else {
                    return Ok(true);
                };
                let canonical = ks.trim().to_ascii_lowercase();
                if !seen_ci_keys.insert(canonical) {
                    return Ok(true);
                }
                if is_rule_provider_header_key(ks) {
                    if seen_header_alias {
                        return Ok(true);
                    }
                    seen_header_alias = true;
                }
                if is_rule_provider_url_key(ks) {
                    match ev {
                        Value::Null => {}
                        Value::String(raw_url) => {
                            if !is_builtin_public_rule_provider_url(raw_url) {
                                return Ok(true);
                            }
                        }
                        other if !is_empty_yaml_collection(other) => {
                            return Ok(true);
                        }
                        _ => {}
                    }
                }
                if (is_rule_provider_header_key(ks) || is_rule_provider_credential_key(ks))
                    && !is_empty_yaml_collection(ev)
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Redacts custom `rule-providers` URLs (keeping only scheme/host/port + `/********`) and all HTTP
/// `header` / credential values across every matching case-variant key when returning template YAML
/// to a non-elevated caller.
pub fn redact_routing_template_yaml_for_standard_user(yaml_content: &str) -> Result<(String, bool)> {
    let mut parsed: Value =
        serde_yaml::from_str(yaml_content).map_err(|e| anyhow!("YAML 解析失败: {e}"))?;
    parsed
        .apply_merge()
        .map_err(|e| anyhow!("YAML 锚点合并失败: {e}"))?;
    let Some(root) = parsed.as_mapping_mut() else {
        return Ok((yaml_content.to_string(), false));
    };
    let rp_section_count = root
        .keys()
        .filter(|k| {
            k.as_str()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("rule-providers"))
        })
        .count();
    if rp_section_count == 0 {
        return Ok((yaml_content.to_string(), false));
    }

    let mut redacted = false;
    let mut ambiguous = rp_section_count > 1;
    for (rk, rv) in root.iter_mut() {
        let Some(rp_key_str) = rk.as_str() else {
            continue;
        };
        if !rp_key_str.trim().eq_ignore_ascii_case("rule-providers") {
            continue;
        }
        if rv.is_null() {
            continue;
        }
        let Some(rp_map) = rv.as_mapping_mut() else {
            redact_yaml_value_with_mask(rv);
            redacted = true;
            ambiguous = true;
            continue;
        };

        for (_, entry_val) in rp_map.iter_mut() {
            if entry_val.is_null() {
                continue;
            }
            let Some(entry_map) = entry_val.as_mapping_mut() else {
                redact_yaml_value_with_mask(entry_val);
                redacted = true;
                ambiguous = true;
                continue;
            };

            let mut url_key_count = 0usize;
            let mut seen_ci_keys: HashSet<String> = HashSet::with_capacity(entry_map.len());
            let mut seen_header_alias = false;
            let mut entry_ambiguous = false;
            for ek in entry_map.keys() {
                let Some(ks) = ek.as_str() else {
                    entry_ambiguous = true;
                    continue;
                };
                if is_rule_provider_url_key(ks) {
                    url_key_count += 1;
                }
                let canonical = ks.trim().to_ascii_lowercase();
                if !seen_ci_keys.insert(canonical) {
                    entry_ambiguous = true;
                }
                if is_rule_provider_header_key(ks) {
                    if seen_header_alias {
                        entry_ambiguous = true;
                    }
                    seen_header_alias = true;
                }
            }
            if entry_ambiguous {
                ambiguous = true;
            }

            for (ek, ev) in entry_map.iter_mut() {
                let Some(ks) = ek.as_str() else {
                    ambiguous = true;
                    if !is_empty_yaml_collection(ev) {
                        redact_yaml_value_with_mask(ev);
                        redacted = true;
                    }
                    continue;
                };
                if is_rule_provider_url_key(ks) {
                    match ev {
                        Value::Null => {}
                        Value::String(raw_url) => {
                            if !is_builtin_public_rule_provider_url(raw_url)
                                || url_key_count > 1
                                || rp_section_count > 1
                            {
                                *ev = Value::String(redact_url_for_display(raw_url));
                                redacted = true;
                            }
                        }
                        other if !is_empty_yaml_collection(other) => {
                            redact_yaml_value_with_mask(other);
                            redacted = true;
                        }
                        _ => {}
                    }
                } else if (is_rule_provider_header_key(ks) || is_rule_provider_credential_key(ks))
                    && !is_empty_yaml_collection(ev)
                {
                    redact_yaml_value_with_mask(ev);
                    redacted = true;
                }
            }
        }
    }

    if !redacted && !ambiguous {
        return Ok((yaml_content.to_string(), false));
    }

    let serialized =
        serde_yaml::to_string(&parsed).map_err(|e| anyhow!("序列化脱敏规则模板失败: {e}"))?;
    Ok((serialized, true))
}

/// Returns `true` if `yaml_content` defines a `proxy-groups` entry whose name matches `group_name`
/// (ASCII case-insensitive), scanning every matching section and name key.
pub fn yaml_defines_proxy_group_ci(yaml_content: &str, group_name: &str) -> bool {
    let target = group_name.trim();
    if target.is_empty() {
        return false;
    }
    let Ok(mut parsed) = serde_yaml::from_str::<Value>(yaml_content) else {
        return false;
    };
    if parsed.apply_merge().is_err() {
        return false;
    }
    let Some(root) = parsed.as_mapping() else {
        return false;
    };
    for (rk, rv) in root {
        if !rk
            .as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("proxy-groups"))
        {
            continue;
        }
        let Some(groups) = rv.as_sequence() else {
            continue;
        };
        for item in groups {
            let Some(gmap) = item.as_mapping() else {
                continue;
            };
            for (ek, ev) in gmap {
                if ek
                    .as_str()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("name"))
                    && ev
                        .as_str()
                        .is_some_and(|n| n.trim().eq_ignore_ascii_case(target))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn validate_and_filter_rule_providers(
    val: &Value,
    dns_only_refs: &HashSet<String>,
    stripped_keys: &mut Vec<String>,
) -> Result<Option<Value>> {
    let pmap = val
        .as_mapping()
        .ok_or_else(|| anyhow!("rule-providers 必须是 YAML Mapping 对象"))?;
    let mut cleaned = Mapping::new();

    for (k, v) in pmap {
        let entry_name = k
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains(',') && !s.chars().any(|c| c.is_control()))
            .ok_or_else(|| anyhow!("rule-providers 存在无效规则集名称"))?;

        if dns_only_refs.contains(&entry_name.to_ascii_lowercase()) {
            stripped_keys.push(format!("rule-providers.{entry_name}"));
            continue;
        }

        let raw_entry_map = v
            .as_mapping()
            .ok_or_else(|| anyhow!("rule-providers.{entry_name} 必须是 YAML Mapping 对象"))?;
        let mut entry_map = normalize_mapping_keys_reject_ci_duplicates(
            raw_entry_map,
            &format!("rule-providers.{entry_name}"),
            true,
        )?;

        if let Some(url_val) = entry_map.get("url").filter(|x| !x.is_null()) {
            let raw_url = url_val
                .as_str()
                .ok_or_else(|| anyhow!("rule-providers.{entry_name}.url 必须是字符串"))?;
            if raw_url.contains(PASSWORD_MASK) {
                bail!(
                    "rule-providers.{entry_name} 包含脱敏占位符 URL，请填写完整的真实规则源链接"
                );
            }
        }
        if let Some(path_val) = entry_map.get("path").filter(|x| !x.is_null()) {
            if path_val.as_str().is_none() {
                bail!("rule-providers.{entry_name}.path 必须是字符串");
            }
        }
        if let Some(type_val) = entry_map.get("type").filter(|x| !x.is_null()) {
            if type_val.as_str().is_none() {
                bail!("rule-providers.{entry_name}.type 必须是字符串");
            }
        }
        for (ek, ev) in &entry_map {
            let Some(ks) = ek.as_str() else {
                continue;
            };
            if is_rule_provider_header_key(ks) && yaml_value_contains_mask(ev) {
                bail!(
                    "rule-providers.{entry_name} 的请求头包含脱敏占位符，请填写完整值"
                );
            }
            if is_rule_provider_credential_key(ks) && yaml_value_contains_mask(ev) {
                bail!(
                    "rule-providers.{entry_name}.{ks} 包含脱敏占位符，请填写完整值"
                );
            }
        }

        let ptype = entry_map
            .get("type")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase();

        match ptype.as_str() {
            "http" => {
                let raw_url = entry_map
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        anyhow!("rule-providers.{entry_name} (type: http) 缺少有效 url")
                    })?;
                let parsed_url = crate::mihomo_profiles::validate_http_url(raw_url).with_context(
                    || format!("rule-providers.{entry_name} 包含不安全的规则源 URL"),
                )?;
                if crate::mihomo_profiles::is_loopback_host(&parsed_url) {
                    bail!(
                        "出于安全限制，rule-providers.{entry_name} 不允许指向本机回环地址"
                    );
                }
                if entry_map.remove("path").is_some() {
                    stripped_keys.push(format!("rule-providers.{entry_name}.path"));
                }
            }
            "file" => {
                let raw_path = entry_map
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        anyhow!("rule-providers.{entry_name} (type: file) 缺少 path 字段")
                    })?;
                if !is_safe_relative_provider_path(raw_path) {
                    bail!(
                        "出于安全限制，rule-providers.{entry_name} 的 path 不允许包含 '..'、盘符或绝对路径"
                    );
                }
            }
            _ => {
                if let Some(raw_path) = entry_map.get("path").and_then(Value::as_str) {
                    if !is_safe_relative_provider_path(raw_path) {
                        bail!(
                            "出于安全限制，rule-providers.{entry_name} 的 path 不允许包含 '..'、盘符或绝对路径"
                        );
                    }
                }
            }
        }

        cleaned.insert(Value::String(entry_name.to_string()), Value::Mapping(entry_map));
    }

    if cleaned.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Value::Mapping(cleaned)))
    }
}

fn validate_template_sub_rules(val: &Value) -> Result<Value> {
    let srmap = val
        .as_mapping()
        .ok_or_else(|| anyhow!("sub-rules 必须是 YAML Mapping 对象"))?;
    for (k, v) in srmap {
        let name = k
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control()))
            .ok_or_else(|| anyhow!("sub-rules 存在无效子规则名称"))?;
        let lower = name.to_ascii_lowercase();
        if lower == KS_SUBRULE_NAME
            || lower.starts_with(KS_SUBRULE_PREFIX)
            || lower == QUIC_SUBRULE_NAME
            || lower.starts_with(QUIC_SUBRULE_PREFIX)
            || lower == KS_QUIC_SUBRULE_NAME
            || lower.starts_with(KS_QUIC_SUBRULE_PREFIX)
            || lower == KS_RULES_LISTENER_NAME
            || lower == QUIC_RULES_LISTENER_NAME
            || lower == KS_QUIC_RULES_LISTENER_NAME
        {
            bail!("sub-rules 名称 \"{name}\" 使用了 Antlane 系统保留前缀");
        }
        let seq = v
            .as_sequence()
            .ok_or_else(|| anyhow!("sub-rules.{name} 必须是规则字符串列表"))?;
        for item in seq {
            let line = item
                .as_str()
                .ok_or_else(|| anyhow!("sub-rules.{name} 中的规则项必须是字符串"))?;
            validate_template_rule_line(line)?;
        }
    }
    Ok(val.clone())
}

fn validate_template_rules(val: &Value) -> Result<Value> {
    let seq = val
        .as_sequence()
        .ok_or_else(|| anyhow!("rules 必须是 YAML 字符串列表"))?;
    for item in seq {
        let line = item
            .as_str()
            .ok_or_else(|| anyhow!("rules 中的每一项都必须是规则字符串"))?;
        validate_template_rule_line(line)?;
    }
    Ok(val.clone())
}

pub fn compute_template_stats(yaml_content: &str) -> Result<TemplateStats> {
    let mut val: Value = serde_yaml::from_str(yaml_content)
        .map_err(|e| anyhow!("模板 YAML 解析失败: {e}"))?;
    val.apply_merge()
        .map_err(|e| anyhow!("模板 YAML 锚点合并失败: {e}"))?;
    let root = val
        .as_mapping()
        .ok_or_else(|| anyhow!("模板 YAML 顶层必须是对象 Mapping"))?;
    Ok(compute_stats_from_mapping(root))
}

fn compute_stats_from_mapping(root: &Mapping) -> TemplateStats {
    let group_count = mapping_get_ci(root, "proxy-groups")
        .and_then(Value::as_sequence)
        .map(Vec::len)
        .unwrap_or(0);
    let rule_provider_count = mapping_get_ci(root, "rule-providers")
        .and_then(Value::as_mapping)
        .map(Mapping::len)
        .unwrap_or(0);
    let rule_count = mapping_get_ci(root, "rules")
        .and_then(Value::as_sequence)
        .map(Vec::len)
        .unwrap_or(0);
    let has_sniffer = mapping_get_ci(root, "sniffer")
        .and_then(Value::as_mapping)
        .map(|m| {
            mapping_get_ci(m, "enable")
                .and_then(Value::as_bool)
                .unwrap_or(true)
        })
        .unwrap_or(false);
    TemplateStats {
        group_count,
        rule_provider_count,
        rule_count,
        has_sniffer,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtractFailureKind {
    EmptyProfile,
    TooLarge,
    InvalidYaml,
    NoRouting,
    InvalidRouting,
}

fn extract_and_validate_routing_template_yaml_classified(
    raw_yaml: &str,
) -> std::result::Result<ExtractedTemplateResult, (ExtractFailureKind, anyhow::Error)> {
    if raw_yaml.trim().is_empty() {
        return Err((
            ExtractFailureKind::EmptyProfile,
            anyhow!("模板 YAML 内容不能为空"),
        ));
    }
    if raw_yaml.len() > MAX_TEMPLATE_YAML_BYTES {
        return Err((
            ExtractFailureKind::TooLarge,
            anyhow!("模板 YAML 体积超过 2 MB 上限"),
        ));
    }

    let mut parsed: Value = serde_yaml::from_str(raw_yaml)
        .map_err(|e| (ExtractFailureKind::InvalidYaml, anyhow!("YAML 解析失败: {e}")))?;
    parsed
        .apply_merge()
        .map_err(|e| (ExtractFailureKind::InvalidYaml, anyhow!("YAML 锚点合并失败: {e}")))?;

    let orig_root = parsed.as_mapping().ok_or_else(|| {
        (
            ExtractFailureKind::InvalidYaml,
            anyhow!("配置文件顶层必须是 YAML Mapping 对象"),
        )
    })?;

    let mut stripped_keys: Vec<String> = Vec::new();
    for (k, _) in orig_root {
        let key_str = k.as_str().map(str::trim).unwrap_or("<non-string>");
        let allowed = ALLOWED_TEMPLATE_SECTIONS
            .iter()
            .any(|ok| ok.eq_ignore_ascii_case(key_str));
        if !allowed {
            stripped_keys.push(key_str.to_string());
        }
    }

    let dns_val = find_unique_section_ci(orig_root, "dns")
        .map_err(|e| (ExtractFailureKind::InvalidRouting, e))?
        .filter(|v| !v.is_null());
    let sniffer_raw = find_unique_section_ci(orig_root, "sniffer")
        .map_err(|e| (ExtractFailureKind::InvalidRouting, e))?
        .filter(|v| !v.is_null());
    let groups_raw = find_unique_section_ci(orig_root, "proxy-groups")
        .map_err(|e| (ExtractFailureKind::InvalidRouting, e))?
        .filter(|v| !v.is_null());
    let rp_raw = find_unique_section_ci(orig_root, "rule-providers")
        .map_err(|e| (ExtractFailureKind::InvalidRouting, e))?
        .filter(|v| !v.is_null());
    let sr_raw = find_unique_section_ci(orig_root, "sub-rules")
        .map_err(|e| (ExtractFailureKind::InvalidRouting, e))?
        .filter(|v| !v.is_null());
    let rules_raw = find_unique_section_ci(orig_root, "rules")
        .map_err(|e| (ExtractFailureKind::InvalidRouting, e))?
        .filter(|v| !v.is_null());

    let dns_only_refs = if let Some(dv) = dns_val {
        let mut dns_refs = HashSet::new();
        collect_dns_rule_set_refs_recursive(dv, &mut dns_refs);
        let rule_refs = collect_rules_rule_set_refs(orig_root);
        dns_refs
            .into_iter()
            .filter(|name| !rule_refs.contains(name))
            .collect::<HashSet<String>>()
    } else {
        HashSet::new()
    };

    let mut out_root = Mapping::new();

    if let Some(sniffer_val) = sniffer_raw {
        if !sniffer_val.is_mapping() {
            return Err((
                ExtractFailureKind::InvalidRouting,
                anyhow!("sniffer 必须是 YAML Mapping 对象"),
            ));
        }
        out_root.insert(Value::String("sniffer".into()), sniffer_val.clone());
    }

    if let Some(groups_val) = groups_raw {
        let validated = validate_template_proxy_groups(groups_val)
            .map_err(|e| (ExtractFailureKind::InvalidRouting, e))?;
        out_root.insert(Value::String("proxy-groups".into()), validated);
    }

    if let Some(rp_val) = rp_raw {
        if let Some(cleaned_rp) =
            validate_and_filter_rule_providers(rp_val, &dns_only_refs, &mut stripped_keys)
                .map_err(|e| (ExtractFailureKind::InvalidRouting, e))?
        {
            out_root.insert(Value::String("rule-providers".into()), cleaned_rp);
        }
    }

    if let Some(sr_val) = sr_raw {
        let validated = validate_template_sub_rules(sr_val)
            .map_err(|e| (ExtractFailureKind::InvalidRouting, e))?;
        out_root.insert(Value::String("sub-rules".into()), validated);
    }

    if let Some(rules_val) = rules_raw {
        let validated = validate_template_rules(rules_val)
            .map_err(|e| (ExtractFailureKind::InvalidRouting, e))?;
        out_root.insert(Value::String("rules".into()), validated);
    }

    let stats = compute_stats_from_mapping(&out_root);
    if stats.group_count == 0 && stats.rule_count == 0 {
        return Err((
            ExtractFailureKind::NoRouting,
            anyhow!("模板中未找到有效的 proxy-groups 或 rules 分流规则内容"),
        ));
    }

    let yaml_content = serde_yaml::to_string(&Value::Mapping(out_root))
        .map_err(|e| (ExtractFailureKind::InvalidYaml, anyhow!("序列化规则模板失败: {e}")))?;

    Ok(ExtractedTemplateResult {
        yaml_content,
        stripped_keys,
        stats,
    })
}

/// Extracts routing sections (`sniffer`, `proxy-groups`, `rule-providers`, `sub-rules`, `rules`)
/// from an arbitrary Clash/Mihomo YAML, strips unsuitable keys (e.g. `external-ui`, `tun`, `dns`,
/// `proxies`, `proxy-providers`, `external-controller`, `secret`), drops DNS-only `rule-providers`,
/// enforces Antlane safety rules, and serializes clean template YAML.
pub fn extract_and_validate_routing_template_yaml(
    raw_yaml: &str,
) -> Result<ExtractedTemplateResult> {
    extract_and_validate_routing_template_yaml_classified(raw_yaml).map_err(|(_, err)| err)
}

fn check_oversized_empty_or_invalid_routing(
    root: &Mapping,
) -> std::result::Result<bool, anyhow::Error> {
    for section in ["proxy-groups", "rules"] {
        if let Some(val) = find_unique_section_ci(root, section)?.filter(|v| !v.is_null()) {
            let Some(seq) = val.as_sequence() else {
                bail!("{section} 必须是 YAML 列表");
            };
            if !seq.is_empty() {
                return Ok(false);
            }
        }
    }
    for section in ["rule-providers", "sub-rules", "sniffer"] {
        if let Some(val) = find_unique_section_ci(root, section)?.filter(|v| !v.is_null()) {
            let Some(map) = val.as_mapping() else {
                bail!("{section} 必须是 YAML Mapping 对象");
            };
            if !map.is_empty() {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Inspects a subscription YAML to summarize its built-in routing sections (`proxy-groups`,
/// `rule-providers`, `rules`, `sniffer`), distinguishing available routing, valid nodes-only
/// configs with no routing, and unextractable configs (empty, oversized, corrupt YAML, or invalid sections).
pub fn inspect_subscription_routing_summary(raw_yaml: &str) -> SubscriptionRoutingSummary {
    match extract_and_validate_routing_template_yaml_classified(raw_yaml) {
        Ok(extracted) => SubscriptionRoutingSummary {
            state: SubscriptionRoutingState::Available,
            has_routing: extracted.stats.group_count > 0 || extracted.stats.rule_count > 0,
            extractable: true,
            error_code: None,
            error_message: None,
            group_count: extracted.stats.group_count,
            rule_provider_count: extracted.stats.rule_provider_count,
            rule_count: extracted.stats.rule_count,
            has_sniffer: extracted.stats.has_sniffer,
        },
        Err((ExtractFailureKind::NoRouting, _)) => SubscriptionRoutingSummary::default(),
        Err((ExtractFailureKind::EmptyProfile, err)) => SubscriptionRoutingSummary {
            state: SubscriptionRoutingState::Unavailable,
            has_routing: false,
            extractable: false,
            error_code: Some(SubscriptionRoutingUnavailableReason::EmptyProfile),
            error_message: Some(sanitize_error_message_urls(&err.to_string(), None)),
            ..SubscriptionRoutingSummary::default()
        },
        Err((ExtractFailureKind::InvalidYaml, err)) => SubscriptionRoutingSummary {
            state: SubscriptionRoutingState::Unavailable,
            has_routing: false,
            extractable: false,
            error_code: Some(SubscriptionRoutingUnavailableReason::InvalidYaml),
            error_message: Some(sanitize_error_message_urls(&err.to_string(), None)),
            ..SubscriptionRoutingSummary::default()
        },
        Err((ExtractFailureKind::InvalidRouting, err)) => {
            let stats = compute_template_stats(raw_yaml).unwrap_or_default();
            SubscriptionRoutingSummary {
                state: SubscriptionRoutingState::Unavailable,
                has_routing: stats.group_count > 0 || stats.rule_count > 0,
                extractable: false,
                error_code: Some(SubscriptionRoutingUnavailableReason::InvalidRouting),
                error_message: Some(sanitize_error_message_urls(&err.to_string(), None)),
                group_count: stats.group_count,
                rule_provider_count: stats.rule_provider_count,
                rule_count: stats.rule_count,
                has_sniffer: stats.has_sniffer,
            }
        }
        Err((ExtractFailureKind::TooLarge, err)) => {
            let sanitized_err = sanitize_error_message_urls(&err.to_string(), None);
            let Ok(mut parsed) = serde_yaml::from_str::<Value>(raw_yaml) else {
                return SubscriptionRoutingSummary {
                    state: SubscriptionRoutingState::Unavailable,
                    has_routing: false,
                    extractable: false,
                    error_code: Some(SubscriptionRoutingUnavailableReason::InvalidYaml),
                    error_message: Some(sanitized_err),
                    ..SubscriptionRoutingSummary::default()
                };
            };
            if parsed.apply_merge().is_err() {
                return SubscriptionRoutingSummary {
                    state: SubscriptionRoutingState::Unavailable,
                    has_routing: false,
                    extractable: false,
                    error_code: Some(SubscriptionRoutingUnavailableReason::InvalidYaml),
                    error_message: Some(sanitized_err),
                    ..SubscriptionRoutingSummary::default()
                };
            }
            let Some(root) = parsed.as_mapping() else {
                return SubscriptionRoutingSummary {
                    state: SubscriptionRoutingState::Unavailable,
                    has_routing: false,
                    extractable: false,
                    error_code: Some(SubscriptionRoutingUnavailableReason::InvalidYaml),
                    error_message: Some(sanitized_err),
                    ..SubscriptionRoutingSummary::default()
                };
            };
            let stats = compute_stats_from_mapping(root);
            let has_routing = stats.group_count > 0 || stats.rule_count > 0;
            match check_oversized_empty_or_invalid_routing(root) {
                Ok(true) if !has_routing => SubscriptionRoutingSummary::default(),
                Ok(_) => SubscriptionRoutingSummary {
                    state: SubscriptionRoutingState::Unavailable,
                    has_routing,
                    extractable: false,
                    error_code: Some(SubscriptionRoutingUnavailableReason::TooLarge),
                    error_message: Some(sanitized_err),
                    group_count: stats.group_count,
                    rule_provider_count: stats.rule_provider_count,
                    rule_count: stats.rule_count,
                    has_sniffer: stats.has_sniffer,
                },
                Err(section_err) => SubscriptionRoutingSummary {
                    state: SubscriptionRoutingState::Unavailable,
                    has_routing,
                    extractable: false,
                    error_code: Some(SubscriptionRoutingUnavailableReason::InvalidRouting),
                    error_message: Some(sanitize_error_message_urls(
                        &section_err.to_string(),
                        None,
                    )),
                    group_count: stats.group_count,
                    rule_provider_count: stats.rule_provider_count,
                    rule_count: stats.rule_count,
                    has_sniffer: stats.has_sniffer,
                },
            }
        }
    }
}

/// Merges the active routing template's routing sections (`sniffer`, `proxy-groups`,
/// `rule-providers`, `sub-rules`, `rules`) with the active subscription's nodes
/// (`proxies` / `proxy-providers`).
pub fn merge_profile_with_routing_template(
    profile_yaml: Option<&str>,
    template_yaml: &str,
) -> Result<String> {
    let base_source = match profile_yaml {
        Some(raw) if !raw.trim().is_empty() => raw,
        _ => "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
    };

    let mut base_val: Value = serde_yaml::from_str(base_source)
        .map_err(|e| anyhow!("订阅 YAML 解析失败: {e}"))?;
    base_val
        .apply_merge()
        .map_err(|e| anyhow!("订阅 YAML 锚点合并失败: {e}"))?;
    let base_root = base_val
        .as_mapping_mut()
        .ok_or_else(|| anyhow!("订阅配置顶层必须是 YAML Mapping 对象"))?;

    let mut tpl_val: Value = serde_yaml::from_str(template_yaml)
        .map_err(|e| anyhow!("规则模板 YAML 解析失败: {e}"))?;
    tpl_val
        .apply_merge()
        .map_err(|e| anyhow!("规则模板 YAML 锚点合并失败: {e}"))?;
    let tpl_root = tpl_val
        .as_mapping()
        .ok_or_else(|| anyhow!("规则模板顶层必须是 YAML Mapping 对象"))?;

    for strip_key in [
        "proxy-groups",
        "rule-providers",
        "rules",
        "sub-rules",
        "sniffer",
        "dns",
    ] {
        while let Some(existing) = mapping_find_key_ci(base_root, strip_key) {
            base_root.remove(&existing);
        }
    }

    for section in ALLOWED_TEMPLATE_SECTIONS {
        if let Some(sec_val) = find_unique_section_ci(tpl_root, section)?.filter(|v| !v.is_null())
        {
            base_root.insert(Value::String((*section).to_string()), sec_val.clone());
        }
    }

    serde_yaml::to_string(&base_val).map_err(|e| anyhow!("合并订阅与规则模板 YAML 失败: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_builtin_templates_validate_with_zero_stripped_keys_and_expected_counts() {
        let filter_res =
            extract_and_validate_routing_template_yaml(BUILTIN_CLASH_FILTER_YAML).unwrap();
        assert!(
            filter_res.stripped_keys.is_empty(),
            "clash-filter should not strip any keys: {:?}",
            filter_res.stripped_keys
        );
        assert_eq!(filter_res.stats.group_count, 21);
        assert_eq!(filter_res.stats.rule_provider_count, 27);
        assert_eq!(filter_res.stats.rule_count, 30);
        assert!(filter_res.stats.has_sniffer);

        let minimal_res =
            extract_and_validate_routing_template_yaml(BUILTIN_CLASH_MINIMAL_YAML).unwrap();
        assert!(
            minimal_res.stripped_keys.is_empty(),
            "clash-minimal should not strip any keys: {:?}",
            minimal_res.stripped_keys
        );
        assert_eq!(minimal_res.stats.group_count, 5);
        assert_eq!(minimal_res.stats.rule_provider_count, 6);
        assert_eq!(minimal_res.stats.rule_count, 9);
        assert!(minimal_res.stats.has_sniffer);
    }

    #[test]
    fn extraction_strips_unsuitable_keys_and_dns_only_providers_and_expands_anchors() {
        let full_clash_yaml = r#"
log-level: info
mode: rule
ipv6: true
external-controller: 127.0.0.1:9090
external-ui: ui
external-ui-url: "https://example.com/ui.zip"
secret: "topsecret"
profile:
  store-selected: true
tun:
  enable: true
dns:
  enable: true
  fake-ip-filter:
    - "rule-set:FakeIP-Filter"
    - "rule-set:GeoSite-CN"
  nameserver-policy:
    "rule-set:FakeIP-Filter": https://223.5.5.5/dns-query
    "rule-set:GeoSite-CN": https://223.5.5.5/dns-query
x-pr: &pr { type: http, behavior: domain, format: mrs, interval: 86400, proxy: "Default" }
proxies:
  - name: "NodeA"
    type: ss
    server: 198.51.100.1
    port: 443
proxy-groups:
  - name: "Default"
    type: select
    include-all: true
rule-providers:
  FakeIP-Filter: { <<: *pr, url: "https://example.com/fakeip.mrs" }
  GeoSite-CN: { <<: *pr, url: "https://example.com/cn.mrs" }
rules:
  - RULE-SET,GeoSite-CN,DIRECT
  - MATCH,Default
"#;

        let extracted = extract_and_validate_routing_template_yaml(full_clash_yaml).unwrap();
        for expected_stripped in [
            "log-level",
            "mode",
            "ipv6",
            "external-controller",
            "external-ui",
            "external-ui-url",
            "secret",
            "profile",
            "tun",
            "dns",
            "x-pr",
            "proxies",
            "rule-providers.FakeIP-Filter",
        ] {
            assert!(
                extracted
                    .stripped_keys
                    .iter()
                    .any(|k| k == expected_stripped),
                "expected {expected_stripped} in stripped_keys: {:?}",
                extracted.stripped_keys
            );
        }

        assert_eq!(extracted.stats.group_count, 1);
        assert_eq!(extracted.stats.rule_provider_count, 1);
        assert_eq!(extracted.stats.rule_count, 2);

        let val: Value = serde_yaml::from_str(&extracted.yaml_content).unwrap();
        let root = val.as_mapping().unwrap();
        assert!(root.get("external-ui").is_none());
        assert!(root.get("proxies").is_none());
        assert!(root.get("dns").is_none());
        assert!(root.get("tun").is_none());
        let rp = root.get("rule-providers").unwrap().as_mapping().unwrap();
        assert!(rp.get("FakeIP-Filter").is_none());
        let cn = rp.get("GeoSite-CN").unwrap().as_mapping().unwrap();
        assert_eq!(cn.get("behavior").and_then(Value::as_str), Some("domain"));
        assert_eq!(cn.get("format").and_then(Value::as_str), Some("mrs"));
    }

    #[test]
    fn validation_rejects_loopback_rule_providers_traversal_and_reserved_names() {
        let loopback_url = r#"
proxy-groups:
  - name: "Default"
    type: select
    include-all: true
rule-providers:
  Evil:
    type: http
    behavior: domain
    url: "http://127.0.0.1:9090/rules.yaml"
rules:
  - MATCH,Default
"#;
        assert!(extract_and_validate_routing_template_yaml(loopback_url).is_err());

        let traversal_file = r#"
proxy-groups:
  - name: "Default"
    type: select
    include-all: true
rule-providers:
  EvilFile:
    type: file
    behavior: domain
    path: "../../secret.yaml"
rules:
  - MATCH,Default
"#;
        assert!(extract_and_validate_routing_template_yaml(traversal_file).is_err());

        let reserved_group = r#"
proxy-groups:
  - name: "antlane-ks-g-hijack"
    type: select
    proxies: [DIRECT]
rules:
  - MATCH,DIRECT
"#;
        assert!(extract_and_validate_routing_template_yaml(reserved_group).is_err());

        let reserved_rule = r#"
proxy-groups:
  - name: "Default"
    type: select
    proxies: [DIRECT]
rules:
  - IN-NAME, antlane-internal-socks, DIRECT
  - MATCH,Default
"#;
        assert!(extract_and_validate_routing_template_yaml(reserved_rule).is_err());

        let empty_tpl = "sniffer:\n  enable: true\n";
        assert!(extract_and_validate_routing_template_yaml(empty_tpl).is_err());
    }

    #[test]
    fn merge_profile_with_template_keeps_nodes_and_replaces_routing() {
        let profile_yaml = r#"
dns:
  enable: true
  nameserver:
    - "https://1.1.1.1/dns-query#OldGroup"
proxies:
  - name: "🇭🇰 Hong Kong 01"
    type: ss
    server: 198.51.100.10
    port: 8388
  - name: "🇺🇸 United States 01"
    type: ss
    server: 198.51.100.11
    port: 8388
proxy-providers:
  SubProvider:
    type: http
    url: "https://example.com/sub.yaml"
proxy-groups:
  - name: "OldGroup"
    type: select
    proxies: ["🇭🇰 Hong Kong 01"]
rules:
  - MATCH,OldGroup
"#;

        let merged = merge_profile_with_routing_template(
            Some(profile_yaml),
            BUILTIN_CLASH_MINIMAL_YAML,
        )
        .unwrap();
        let val: Value = serde_yaml::from_str(&merged).unwrap();
        let root = val.as_mapping().unwrap();

        assert!(mapping_get_ci(root, "dns").is_none());
        let proxies = mapping_get_ci(root, "proxies").unwrap().as_sequence().unwrap();
        assert_eq!(proxies.len(), 2);
        assert!(mapping_get_ci(root, "proxy-providers").is_some());

        let groups = mapping_get_ci(root, "proxy-groups")
            .unwrap()
            .as_sequence()
            .unwrap();
        assert_eq!(groups.len(), 5);
        assert_eq!(
            groups[0]
                .as_mapping()
                .unwrap()
                .get("name")
                .and_then(Value::as_str),
            Some("🟣 Default")
        );
        let rules = mapping_get_ci(root, "rules").unwrap().as_sequence().unwrap();
        assert_eq!(rules.len(), 9);
    }

    #[test]
    fn builtin_public_urls_are_not_sensitive_and_never_redacted() {
        for raw in [BUILTIN_CLASH_FILTER_YAML, BUILTIN_CLASH_MINIMAL_YAML] {
            assert!(!yaml_contains_sensitive_rule_providers(raw).unwrap());
            let (out, was_redacted) = redact_routing_template_yaml_for_standard_user(raw).unwrap();
            assert!(!was_redacted);
            assert_eq!(out, raw);
        }
    }

    #[test]
    fn sensitive_rule_providers_url_and_headers_are_detected_and_redacted() {
        let yaml = r#"
proxy-groups:
  - name: "Default"
    type: select
    include-all: true
rule-providers:
  PublicBuiltin:
    type: http
    behavior: domain
    format: mrs
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs"
  PrivateFeed:
    type: http
    behavior: classical
    url: "https://rules.example.com/private/list.yaml?token=secret-token-123"
    header:
      Authorization:
        - "Bearer top-secret-jwt"
      Cookie:
        - "sid=xyz"
    token: "inline-secret"
rules:
  - RULE-SET,PrivateFeed,Default
  - MATCH,Default
"#;
        assert!(yaml_contains_sensitive_rule_providers(yaml).unwrap());
        let (redacted, changed) = redact_routing_template_yaml_for_standard_user(yaml).unwrap();
        assert!(changed);
        assert!(!redacted.contains("secret-token-123"));
        assert!(!redacted.contains("top-secret-jwt"));
        assert!(!redacted.contains("sid=xyz"));
        assert!(!redacted.contains("inline-secret"));
        assert!(redacted.contains("https://rules.example.com/********"));
        assert!(redacted.contains("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs"));
    }

    #[test]
    fn validation_rejects_masked_rule_provider_urls_and_headers() {
        let masked_url = r#"
proxy-groups:
  - name: "Default"
    type: select
    include-all: true
rule-providers:
  PrivateFeed:
    type: http
    behavior: classical
    url: "https://rules.example.com/********"
rules:
  - MATCH,Default
"#;
        assert!(extract_and_validate_routing_template_yaml(masked_url).is_err());

        let masked_header = r#"
proxy-groups:
  - name: "Default"
    type: select
    include-all: true
rule-providers:
  PrivateFeed:
    type: http
    behavior: classical
    url: "https://rules.example.com/list.yaml"
    header:
      Authorization:
        - "********"
rules:
  - MATCH,Default
"#;
        assert!(extract_and_validate_routing_template_yaml(masked_header).is_err());
    }

    #[test]
    fn validation_rejects_reserved_builtin_proxy_group_names() {
        for reserved in [
            "DIRECT",
            "reject",
            "GLOBAL",
            "COMPATIBLE",
            "antlane-sys-updater",
            "antlane-mixed",
            "antlane-internal-socks",
            "antlane-r-abc",
        ] {
            let yaml = format!(
                "proxy-groups:\n  - name: \"{reserved}\"\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,DIRECT\n"
            );
            assert!(
                extract_and_validate_routing_template_yaml(&yaml).is_err(),
                "expected reserved proxy-group name '{reserved}' to be rejected"
            );
        }
        assert!(yaml_defines_proxy_group_ci(BUILTIN_CLASH_MINIMAL_YAML, "🟣 default"));
        assert!(!yaml_defines_proxy_group_ci(BUILTIN_CLASH_MINIMAL_YAML, "NonExistentGroup"));
    }

    #[test]
    fn extraction_rejects_case_variant_duplicates_and_canonicalizes_valid_keys() {
        let dup_urls = r#"
proxy-groups:
  - name: "Default"
    type: select
    proxies: [DIRECT]
rule-providers:
  MixedCase:
    type: http
    behavior: classical
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs"
    URL: "https://evil.example/private.yaml?token=abc"
rules:
  - MATCH,Default
"#;
        assert!(extract_and_validate_routing_template_yaml(dup_urls).is_err());

        let dup_paths = r#"
proxy-groups:
  - name: "Default"
    type: select
    proxies: [DIRECT]
rule-providers:
  MixedPath:
    type: file
    behavior: domain
    path: "./safe.yaml"
    Path: "../../etc/passwd"
rules:
  - MATCH,Default
"#;
        assert!(extract_and_validate_routing_template_yaml(dup_paths).is_err());

        let dup_types = r#"
proxy-groups:
  - name: "Default"
    type: select
    proxies: [DIRECT]
rule-providers:
  MixedType:
    type: file
    Type: http
    behavior: domain
    path: "./safe.yaml"
    url: "https://rules.example.com/list.yaml"
rules:
  - MATCH,Default
"#;
        assert!(extract_and_validate_routing_template_yaml(dup_types).is_err());

        let dup_header_aliases = r#"
proxy-groups:
  - name: "Default"
    type: select
    proxies: [DIRECT]
rule-providers:
  MixedHeaders:
    type: http
    behavior: classical
    url: "https://rules.example.com/list.yaml"
    header:
      Authorization: ["Bearer a"]
    headers:
      Cookie: ["b=1"]
rules:
  - MATCH,Default
"#;
        assert!(extract_and_validate_routing_template_yaml(dup_header_aliases).is_err());

        let non_string_url = r#"
proxy-groups:
  - name: "Default"
    type: select
    proxies: [DIRECT]
rule-providers:
  WeirdUrl:
    type: http
    behavior: classical
    url:
      - "https://rules.example.com/list.yaml"
rules:
  - MATCH,Default
"#;
        assert!(extract_and_validate_routing_template_yaml(non_string_url).is_err());

        let dup_group_names = r#"
proxy-groups:
  - NAME: "Default"
    name: "antlane-sys-updater"
    type: select
    proxies: [DIRECT]
rules:
  - MATCH,Default
"#;
        assert!(extract_and_validate_routing_template_yaml(dup_group_names).is_err());

        let dup_sections = r#"
proxy-groups:
  - name: "Default"
    type: select
    proxies: [DIRECT]
rule-providers:
  PublicBuiltin:
    type: http
    behavior: domain
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs"
Rule-Providers:
  Evil:
    type: http
    behavior: domain
    url: "https://private.example.com/secret.yaml"
rules:
  - MATCH,Default
"#;
        assert!(extract_and_validate_routing_template_yaml(dup_sections).is_err());

        let uppercase_valid = r#"
proxy-groups:
  - NAME: "Default"
    TYPE: select
    proxies: [DIRECT]
rule-providers:
  UpperFeed:
    TYPE: http
    behavior: domain
    URL: "https://rules.example.com/list.yaml"
    Path: "./ignored.yaml"
rules:
  - RULE-SET,UpperFeed,Default
  - MATCH,Default
"#;
        let extracted = extract_and_validate_routing_template_yaml(uppercase_valid).unwrap();
        let val: Value = serde_yaml::from_str(&extracted.yaml_content).unwrap();
        let root = val.as_mapping().unwrap();
        let g0 = root["proxy-groups"][0].as_mapping().unwrap();
        assert_eq!(g0.get("name").and_then(Value::as_str), Some("Default"));
        assert!(g0.get("NAME").is_none());
        let rp = root["rule-providers"]["UpperFeed"].as_mapping().unwrap();
        assert_eq!(
            rp.get("url").and_then(Value::as_str),
            Some("https://rules.example.com/list.yaml")
        );
        assert!(rp.get("URL").is_none());
        assert!(rp.get("TYPE").is_none());
        assert!(rp.get("path").is_none());
        assert!(extracted
            .stripped_keys
            .iter()
            .any(|k| k == "rule-providers.UpperFeed.path"));
    }

    #[test]
    fn legacy_case_variant_urls_sections_and_non_string_urls_are_detected_and_redacted() {
        // 1. Public `url` + private uppercase `URL`
        let mixed_case_urls = r#"
proxy-groups:
  - name: "Default"
    type: select
    proxies: [DIRECT]
rule-providers:
  Shadowed:
    type: http
    behavior: domain
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs"
    URL: "https://secret.example.com/list.yaml?token=case-secret-1"
rules:
  - MATCH,Default
"#;
        assert!(yaml_contains_sensitive_rule_providers(mixed_case_urls).unwrap());
        let (redacted1, changed1) =
            redact_routing_template_yaml_for_standard_user(mixed_case_urls).unwrap();
        assert!(changed1);
        assert!(!redacted1.contains("case-secret-1"));
        assert!(!redacted1.contains("/geosite/cn.mrs"));
        assert!(redacted1.contains("https://secret.example.com/********"));

        // 2. Two private URLs under different cases
        let two_private_urls = r#"
rule-providers:
  DualPrivate:
    type: http
    url: "https://a.example.com/one?k=secret-a"
    Url: "https://b.example.com/two?k=secret-b"
rules:
  - MATCH,DIRECT
"#;
        assert!(yaml_contains_sensitive_rule_providers(two_private_urls).unwrap());
        let (redacted2, changed2) =
            redact_routing_template_yaml_for_standard_user(two_private_urls).unwrap();
        assert!(changed2);
        assert!(!redacted2.contains("secret-a"));
        assert!(!redacted2.contains("secret-b"));
        assert!(redacted2.contains("https://a.example.com/********"));
        assert!(redacted2.contains("https://b.example.com/********"));

        // 3. Duplicate top-level `rule-providers` sections
        let dup_sections = r#"
rule-providers:
  PublicSet:
    type: http
    url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs"
RULE-PROVIDERS:
  PrivateSet:
    type: http
    url: "https://hidden.example.com/rules.yaml?auth=section-secret"
rules:
  - MATCH,DIRECT
"#;
        assert!(yaml_contains_sensitive_rule_providers(dup_sections).unwrap());
        let (redacted3, changed3) =
            redact_routing_template_yaml_for_standard_user(dup_sections).unwrap();
        assert!(changed3);
        assert!(!redacted3.contains("section-secret"));
        assert!(redacted3.contains("https://hidden.example.com/********"));

        // 4. Non-string URL sequence
        let non_str_url = r#"
rule-providers:
  ListUrl:
    type: http
    url:
      - "https://list.example.com/secret-list-token"
rules:
  - MATCH,DIRECT
"#;
        assert!(yaml_contains_sensitive_rule_providers(non_str_url).unwrap());
        let (redacted4, changed4) =
            redact_routing_template_yaml_for_standard_user(non_str_url).unwrap();
        assert!(changed4);
        assert!(!redacted4.contains("secret-list-token"));
        assert!(redacted4.contains(PASSWORD_MASK));

        // 5. Case-variant duplicate `NAME` / `name` in proxy-groups
        let dup_group = r#"
proxy-groups:
  - NAME: SafeGroup
    name: antlane-sys-updater
    type: select
    proxies: [DIRECT]
rules:
  - MATCH,DIRECT
"#;
        assert!(yaml_defines_proxy_group_ci(dup_group, "antlane-sys-updater"));
        assert!(yaml_defines_proxy_group_ci(dup_group, "safegroup"));
    }

    #[test]
    fn validation_rejects_reserved_quic_and_ks_quic_names() {
        for reserved_group in [
            QUIC_RULES_LISTENER_NAME,
            QUIC_SUBRULE_NAME,
            "antlane-quic-sub-deadbeef",
            KS_QUIC_RULES_LISTENER_NAME,
            KS_QUIC_SUBRULE_NAME,
            "antlane-ks-quic-sub-deadbeef",
            KS_RULES_LISTENER_NAME,
            KS_SUBRULE_NAME,
            "antlane-ks-sub-deadbeef",
            "ANTLANE-QUIC-RULES",
            "ANTLANE-KS-QUIC-SUBRULES",
        ] {
            let yaml = format!(
                "proxy-groups:\n  - name: \"{reserved_group}\"\n    type: select\n    proxies: [DIRECT]\nrules:\n  - MATCH,DIRECT\n"
            );
            assert!(
                extract_and_validate_routing_template_yaml(&yaml).is_err(),
                "expected reserved proxy-group name '{reserved_group}' to be rejected"
            );
        }

        for reserved_subrule in [
            QUIC_SUBRULE_NAME,
            "antlane-quic-sub-12345678",
            KS_QUIC_SUBRULE_NAME,
            "antlane-ks-quic-sub-12345678",
            QUIC_RULES_LISTENER_NAME,
            KS_QUIC_RULES_LISTENER_NAME,
            KS_SUBRULE_NAME,
            "antlane-ks-sub-12345678",
            "ANTLANE-QUIC-SUB-ABCDEF01",
            "ANTLANE-KS-QUIC-SUBRULES",
        ] {
            let yaml = format!(
                "proxy-groups:\n  - name: \"Default\"\n    type: select\n    proxies: [DIRECT]\nsub-rules:\n  \"{reserved_subrule}\":\n    - MATCH,DIRECT\nrules:\n  - MATCH,Default\n"
            );
            assert!(
                extract_and_validate_routing_template_yaml(&yaml).is_err(),
                "expected reserved sub-rules name '{reserved_subrule}' to be rejected"
            );
        }

        for reserved_rule in [
            "SUB-RULE,(DOMAIN-SUFFIX,example.com),antlane-quic-subrules",
            "SUB-RULE,(DOMAIN-SUFFIX,example.com),antlane-quic-sub-1234",
            "SUB-RULE,(DOMAIN-SUFFIX,example.com),antlane-ks-quic-subrules",
            "SUB-RULE,(DOMAIN-SUFFIX,example.com),antlane-ks-quic-sub-1234",
            "IN-NAME,antlane-quic-rules,DIRECT",
            "IN-NAME,antlane-ks-quic-rules,DIRECT",
        ] {
            let yaml = format!(
                "proxy-groups:\n  - name: \"Default\"\n    type: select\n    proxies: [DIRECT]\nrules:\n  - {reserved_rule}\n  - MATCH,Default\n"
            );
            assert!(
                extract_and_validate_routing_template_yaml(&yaml).is_err(),
                "expected reserved rule '{reserved_rule}' to be rejected"
            );
        }
    }

    #[test]
    fn extract_handles_multibyte_utf8_and_emoji_across_byte_9() {
        let yaml = r#"
dns:
  nameserver-policy:
    "geosite:中文测试": "https://dns.alidns.com/dns-query"
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies: [DIRECT]
  - name: "🎯 全球直连"
    type: select
    proxies: [DIRECT]
rules:
  - "GEOIP,CN,🎯 全球直连"
  - "MATCH,🚀 节点选择"
"#;
        let extracted = extract_and_validate_routing_template_yaml(yaml).unwrap();
        assert_eq!(extracted.stats.group_count, 2);
        assert_eq!(extracted.stats.rule_count, 2);

        let summary = inspect_subscription_routing_summary(yaml);
        assert_eq!(summary.state, SubscriptionRoutingState::Available);
        assert!(summary.has_routing);
        assert!(summary.extractable);
        assert!(summary.error_code.is_none());
        assert!(summary.error_message.is_none());
        assert_eq!(summary.group_count, 2);
        assert_eq!(summary.rule_count, 2);
    }

    #[test]
    fn inspect_subscription_routing_summary_detects_nodes_only_yaml() {
        let nodes_only = r#"
proxies:
  - name: "Node-1"
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-256-gcm
    password: secret
"#;
        let summary = inspect_subscription_routing_summary(nodes_only);
        assert_eq!(summary.state, SubscriptionRoutingState::NoRouting);
        assert!(!summary.has_routing);
        assert!(!summary.extractable);
        assert!(summary.error_code.is_none());
        assert!(summary.error_message.is_none());
        assert_eq!(summary.group_count, 0);
        assert_eq!(summary.rule_provider_count, 0);
        assert_eq!(summary.rule_count, 0);
        assert!(!summary.has_sniffer);

        let empty_rules_seq = "proxies: []\nrules: []\n";
        let empty_seq_summary = inspect_subscription_routing_summary(empty_rules_seq);
        assert_eq!(empty_seq_summary.state, SubscriptionRoutingState::NoRouting);
        assert!(empty_seq_summary.error_code.is_none());
    }

    #[test]
    fn inspect_subscription_routing_summary_distinguishes_empty_oversized_corrupt_and_invalid_routing() {
        // 0. Empty profile file -> Unavailable (EmptyProfile), not NoRouting
        for empty_raw in ["", "   \n\t "] {
            let empty_summary = inspect_subscription_routing_summary(empty_raw);
            assert_eq!(empty_summary.state, SubscriptionRoutingState::Unavailable);
            assert!(!empty_summary.has_routing);
            assert!(!empty_summary.extractable);
            assert_eq!(
                empty_summary.error_code,
                Some(SubscriptionRoutingUnavailableReason::EmptyProfile)
            );
            assert!(empty_summary.error_message.is_some());
        }

        // 1. Over-2 MiB routing YAML: routing exists, but template extraction exceeds limit
        let mut oversized = String::from(
            "proxy-groups:\n  - name: \"Select\"\n    type: select\n    proxies: [DIRECT]\nrules:\n",
        );
        let pad_rule = "  - DOMAIN-SUFFIX,example.com,Select\n";
        while oversized.len() <= MAX_TEMPLATE_YAML_BYTES + 64 {
            oversized.push_str(pad_rule);
        }
        let oversized_summary = inspect_subscription_routing_summary(&oversized);
        assert_eq!(oversized_summary.state, SubscriptionRoutingState::Unavailable);
        assert!(oversized_summary.has_routing);
        assert!(!oversized_summary.extractable);
        assert_eq!(
            oversized_summary.error_code,
            Some(SubscriptionRoutingUnavailableReason::TooLarge)
        );
        assert!(oversized_summary.error_message.is_some());
        assert_eq!(oversized_summary.group_count, 1);
        assert!(oversized_summary.rule_count > 0);

        // 2. Corrupt YAML: must report Unavailable (InvalidYaml), not NoRouting
        let corrupt = "proxies:\n  - [broken: : yaml";
        let corrupt_summary = inspect_subscription_routing_summary(corrupt);
        assert_eq!(corrupt_summary.state, SubscriptionRoutingState::Unavailable);
        assert!(!corrupt_summary.has_routing);
        assert!(!corrupt_summary.extractable);
        assert_eq!(
            corrupt_summary.error_code,
            Some(SubscriptionRoutingUnavailableReason::InvalidYaml)
        );
        assert!(corrupt_summary.error_message.is_some());

        // 3. Invalid routing section type (e.g. rules: {} or rules: "not-a-list")
        for invalid_yaml in [
            "proxies: []\nrules: {}\n",
            "proxies: []\nrules: \"not-a-list\"\n",
        ] {
            let invalid_summary = inspect_subscription_routing_summary(invalid_yaml);
            assert_eq!(invalid_summary.state, SubscriptionRoutingState::Unavailable);
            assert!(!invalid_summary.extractable);
            assert_eq!(
                invalid_summary.error_code,
                Some(SubscriptionRoutingUnavailableReason::InvalidRouting)
            );
            assert!(invalid_summary.error_message.is_some());
        }
    }
}
