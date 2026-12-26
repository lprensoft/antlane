use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const SHIM_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const MAX_SHIM_CHAIN_DEPTH: usize = 4;
pub const SHIM_CHAIN_ENV: &str = "ANTLANE_SHIM_CHAIN";
pub const SHIM_DEBUG_ENV: &str = "ANTLANE_SHIM_DEBUG";

pub const RESERVED_SHIM_NAMES: &[&str] = &[
    // Antlane binaries
    "antlane",
    "antlane-service",
    "antlane-cli",
    "mihomo",
    // Windows shells & critical system binaries
    "cmd",
    "powershell",
    "pwsh",
    "explorer",
    "svchost",
    "conhost",
    "csrss",
    "wininit",
    "winlogon",
    "lsass",
    "services",
    "smss",
    "system",
    "dwm",
    "taskmgr",
    "regedit",
    "reg",
    "sc",
    "net",
    "netsh",
    "ipconfig",
    "whoami",
    "where",
    "findstr",
    "tasklist",
    "taskkill",
    "wt",
    "notepad",
    "calc",
    "mmc",
    "msiexec",
    "rundll32",
    "wscript",
    "cscript",
    "schtasks",
    "sfc",
    "dism",
    "shutdown",
    "bcdedit",
    "diskpart",
    "chkdsk",
    "format",
    "robocopy",
    "xcopy",
    "certutil",
    "bitsadmin",
    "icacls",
    "takeown",
    // Windows reserved device names
    "con",
    "prn",
    "aux",
    "nul",
    "com1",
    "com2",
    "com3",
    "com4",
    "com5",
    "com6",
    "com7",
    "com8",
    "com9",
    "lpt1",
    "lpt2",
    "lpt3",
    "lpt4",
    "lpt5",
    "lpt6",
    "lpt7",
    "lpt8",
    "lpt9",
];

fn default_true() -> bool {
    true
}

fn default_schema_version() -> u32 {
    SHIM_MANIFEST_SCHEMA_VERSION
}

pub fn is_reserved_shim_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    RESERVED_SHIM_NAMES.iter().any(|&r| r == lower)
}

/// Normalizes and validates a shim command stem (Windows executable basename without `.exe`).
pub fn normalize_shim_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("垫片命令名称不能为空".to_string());
    }
    if trimmed.contains('\\') || trimmed.contains('/') || trimmed.contains(':') {
        return Err(format!(
            "垫片命令名称 '{trimmed}' 不能包含路径分隔符或盘符"
        ));
    }
    if trimmed.contains('.') {
        return Err(format!(
            "垫片命令名称 '{trimmed}' 不能包含扩展名或点号（请填写命令名，如 claude 而非 claude.exe）"
        ));
    }
    let normalized = trimmed.to_ascii_lowercase();
    if normalized.len() > 64 {
        return Err(format!(
            "垫片命令名称 '{normalized}' 过长（最多 64 个字符）"
        ));
    }
    let mut chars = normalized.chars();
    let Some(first) = chars.next() else {
        return Err("垫片命令名称不能为空".to_string());
    };
    if !first.is_ascii_alphanumeric() {
        return Err(format!(
            "垫片命令名称 '{normalized}' 必须以英文字母或数字开头"
        ));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(format!(
            "垫片命令名称 '{normalized}' 仅支持英文字母、数字、连字符 (-) 和下划线 (_)"
        ));
    }
    if is_reserved_shim_name(&normalized) {
        return Err(format!(
            "垫片命令名称 '{normalized}' 是系统或 Antlane 保留名称，不允许创建"
        ));
    }
    Ok(normalized)
}

fn clean_opt_string(opt: &Option<String>) -> Option<String> {
    opt.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimConfig {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub target_command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_selector: Option<String>,
    #[serde(default)]
    pub fail_closed: bool,
    #[serde(default = "default_true")]
    pub include_children: bool,
    #[serde(default)]
    pub allow_quic: bool,
    #[serde(default)]
    pub bypass_tailscale: bool,
    #[serde(default)]
    pub bypass_lan_direct: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
}

impl ShimConfig {
    pub fn normalized(mut self) -> Result<Self, String> {
        self.name = normalize_shim_name(&self.name)?;
        self.target_command = self.target_command.trim().to_string();
        self.mihomo_target = clean_opt_string(&self.mihomo_target);
        self.proxy_selector = clean_opt_string(&self.proxy_selector);
        self.cwd = clean_opt_string(&self.cwd);
        validate_shim_config(&self)?;
        Ok(self)
    }
}

pub fn validate_shim_config(config: &ShimConfig) -> Result<(), String> {
    let normalized = normalize_shim_name(&config.name)?;
    if normalized != config.name {
        return Err(format!(
            "垫片命令名称 '{}' 必须规范化为小写 '{normalized}'",
            config.name
        ));
    }
    if config.target_command.trim().is_empty() {
        return Err(format!(
            "垫片 '{normalized}' 的目标命令 (target_command) 不能为空"
        ));
    }
    let has_mihomo = clean_opt_string(&config.mihomo_target).is_some();
    let has_proxy = clean_opt_string(&config.proxy_selector).is_some();
    if has_mihomo && has_proxy {
        return Err(format!(
            "垫片 '{normalized}' 不能同时指定 mihomo_target (-t) 与 proxy_selector (-p)"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOrphanCleanup {
    pub name: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_expected_sha256s: Vec<String>,
    #[serde(default = "default_true")]
    pub verified: bool,
}

impl PendingOrphanCleanup {
    pub fn matches_hash(&self, hash: &str) -> bool {
        self.sha256.eq_ignore_ascii_case(hash)
            || self
                .extra_expected_sha256s
                .iter()
                .any(|h| h.eq_ignore_ascii_case(hash))
    }

    pub fn all_expected_hashes(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.sha256.as_str())
            .chain(self.extra_expected_sha256s.iter().map(String::as_str))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimManifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub cli_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_sha256: Option<String>,
    #[serde(default)]
    pub shims: Vec<ShimConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_orphan_cleanups: Vec<PendingOrphanCleanup>,
}

impl Default for ShimManifest {
    fn default() -> Self {
        Self {
            schema_version: SHIM_MANIFEST_SCHEMA_VERSION,
            cli_version: String::new(),
            cli_sha256: None,
            shims: Vec::new(),
            pending_orphan_cleanups: Vec::new(),
        }
    }
}

impl ShimManifest {
    pub fn find(&self, name: &str) -> Option<&ShimConfig> {
        let lower = name.trim().to_ascii_lowercase();
        self.shims.iter().find(|s| s.name.eq_ignore_ascii_case(&lower))
    }

    pub fn find_mut(&mut self, name: &str) -> Option<&mut ShimConfig> {
        let lower = name.trim().to_ascii_lowercase();
        self.shims
            .iter_mut()
            .find(|s| s.name.eq_ignore_ascii_case(&lower))
    }

    pub fn is_pending_orphan(&self, name: &str, sha256: &str) -> bool {
        let lower_name = name.trim().to_ascii_lowercase();
        self.pending_orphan_cleanups
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(&lower_name) && p.matches_hash(sha256))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ShimPathStatus {
    pub shims_dir: String,
    pub hkcu_enabled: bool,
    pub effective_in_process_path: bool,
    pub shims_dir_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hkcu_position: Option<usize>,
    #[serde(default)]
    pub shadowed_by_system_path_shims: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShimIssueSeverity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimDiagnosticIssue {
    pub severity: ShimIssueSeverity,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shim_name: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ShimDoctorReport {
    pub shims_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_source_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_source_sha256: Option<String>,
    #[serde(default)]
    pub cli_source_version: String,
    pub path_status: ShimPathStatus,
    pub healthy: bool,
    #[serde(default)]
    pub outdated_shims: Vec<String>,
    #[serde(default)]
    pub missing_binary_shims: Vec<String>,
    #[serde(default)]
    pub missing_target_shims: Vec<String>,
    #[serde(default)]
    pub shadowed_shims: Vec<String>,
    #[serde(default)]
    pub resolved_targets: HashMap<String, Option<String>>,
    #[serde(default)]
    pub issues: Vec<ShimDiagnosticIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredCliTool {
    pub name: String,
    pub display_name: String,
    pub command_path: String,
    pub extension: String,
    pub is_batch: bool,
    pub shadowed_by_system_path: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_path_hit: Option<String>,
    pub already_shimmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimCommandCandidate {
    pub command_path: String,
    pub extension: String,
    pub is_batch: bool,
    pub source: String,
    pub shadowed_by_system_path: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimSaveInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_name: Option<String>,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_updated_at_ms: Option<u64>,
    pub config: ShimConfig,
    #[serde(default)]
    pub auto_detect_target: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimSnapshot {
    pub manifest: ShimManifest,
    pub path_status: ShimPathStatus,
    pub doctor: ShimDoctorReport,
    pub discovered_tools: Vec<DiscoveredCliTool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_shim_name_accepts_valid_stems_and_lowercases() {
        assert_eq!(normalize_shim_name("claude").unwrap(), "claude");
        assert_eq!(normalize_shim_name("  Codex  ").unwrap(), "codex");
        assert_eq!(normalize_shim_name("my-tool_2").unwrap(), "my-tool_2");
        assert_eq!(normalize_shim_name("7z").unwrap(), "7z");
    }

    #[test]
    fn normalize_shim_name_rejects_reserved_and_invalid_names() {
        for bad in [
            "",
            "   ",
            "antlane",
            "Antlane-Service",
            "cmd",
            "PowerShell",
            "pwsh",
            "explorer",
            "svchost",
            "conhost",
            "CON",
            "nul",
            "claude.exe",
            "sub/claude",
            "sub\\claude",
            "c:claude",
            "-flag",
            "_lead",
            "bad name",
            "a@b",
        ] {
            assert!(
                normalize_shim_name(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
        let long = "a".repeat(65);
        assert!(normalize_shim_name(&long).is_err());
    }

    #[test]
    fn shim_config_validates_target_and_route_exclusivity() {
        let cfg = ShimConfig {
            name: "claude".to_string(),
            enabled: true,
            target_command: r"C:\Users\dev\.local\bin\claude.exe".to_string(),
            mihomo_target: Some("Japan".to_string()),
            proxy_selector: None,
            fail_closed: true,
            include_children: true,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: true,
            extra_args: vec!["--flag".to_string()],
            cwd: None,
            created_at_ms: 100,
            updated_at_ms: 200,
        };
        assert!(validate_shim_config(&cfg).is_ok());

        let mut both = cfg.clone();
        both.proxy_selector = Some("MySOCKS".to_string());
        assert!(validate_shim_config(&both).is_err());

        let mut empty_target = cfg.clone();
        empty_target.target_command = "   ".to_string();
        assert!(validate_shim_config(&empty_target).is_err());

        let mut upper = cfg.clone();
        upper.name = "Claude".to_string();
        assert!(validate_shim_config(&upper).is_err());
        assert_eq!(upper.normalized().unwrap().name, "claude");
    }

    #[test]
    fn shim_manifest_round_trips_json_with_defaults() {
        let empty: ShimManifest = serde_json::from_str("{}").unwrap();
        assert_eq!(empty.schema_version, SHIM_MANIFEST_SCHEMA_VERSION);
        assert!(empty.shims.is_empty());

        let manifest = ShimManifest {
            schema_version: SHIM_MANIFEST_SCHEMA_VERSION,
            cli_version: "1.6.2".to_string(),
            cli_sha256: Some("abc123".to_string()),
            shims: vec![ShimConfig {
                name: "gemini".to_string(),
                enabled: false,
                target_command: "gemini.cmd".to_string(),
                mihomo_target: None,
                proxy_selector: Some("US".to_string()),
                fail_closed: false,
                include_children: true,
                allow_quic: true,
                bypass_tailscale: true,
                bypass_lan_direct: false,
                extra_args: vec![],
                cwd: Some(r"D:\work".to_string()),
                created_at_ms: 1,
                updated_at_ms: 2,
            }],
            pending_orphan_cleanups: vec![PendingOrphanCleanup {
                name: "oldtool".to_string(),
                sha256: "deadbeef".to_string(),
                extra_expected_sha256s: vec!["cafebabe".to_string()],
                verified: false,
            }],
        };
        let encoded = serde_json::to_string_pretty(&manifest).unwrap();
        let decoded: ShimManifest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, manifest);

        // Backward-compat: legacy PendingOrphanCleanup JSON without extra/verified fields
        let legacy: PendingOrphanCleanup =
            serde_json::from_str(r#"{"name":"old","sha256":"abc123"}"#).unwrap();
        assert!(legacy.verified);
        assert!(legacy.extra_expected_sha256s.is_empty());
        assert!(legacy.matches_hash("ABC123"));
    }
}
