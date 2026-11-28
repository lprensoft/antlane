use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const BUILTIN_MIHOMO_PROXY_ID: Uuid =
    Uuid::from_u128(0x0000_0000_0000_4000_8000_6d69_686f_6d6f);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MihomoMode {
    #[default]
    Rule,
    Global,
    Direct,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub custom_binary_path: Option<String>,
    #[serde(default)]
    pub mode: MihomoMode,
    #[serde(default)]
    pub mixed_port_enabled: bool,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default)]
    pub active_profile_name: Option<String>,
}

impl Default for MihomoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            custom_binary_path: None,
            mode: MihomoMode::Rule,
            mixed_port_enabled: false,
            mixed_port: default_mixed_port(),
            active_profile_name: None,
        }
    }
}

fn default_mixed_port() -> u16 {
    7897
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    Socks5,
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyServerConfig {
    pub id: Uuid,
    pub name: String,
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default = "default_true")]
    pub udp_enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    ExecutablePath,
    DirectoryPrefix,
    ProcessName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleAction {
    Proxy { proxy_id: Uuid },
    Direct,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRule {
    pub id: Uuid,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub match_mode: MatchMode,
    pub pattern: String,
    #[serde(default = "default_true")]
    pub include_children: bool,
    #[serde(default = "default_true")]
    pub kill_switch: bool,
    pub action: RuleAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_true")]
    pub engine_enabled: bool,
    #[serde(default)]
    pub default_proxy_id: Option<Uuid>,
    #[serde(default)]
    pub proxies: Vec<ProxyServerConfig>,
    #[serde(default)]
    pub rules: Vec<AppRule>,
    #[serde(default = "default_true")]
    pub block_ipv6_on_proxy: bool,
    #[serde(default = "default_true")]
    pub scan_app_dir_for_kill_switch: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            engine_enabled: true,
            default_proxy_id: None,
            proxies: Vec::new(),
            rules: Vec::new(),
            block_ipv6_on_proxy: true,
            scan_app_dir_for_kill_switch: true,
        }
    }
}

impl AppConfig {
    pub fn normalize_pattern(mode: MatchMode, pattern: &str) -> String {
        let trimmed = pattern.trim().replace('/', "\\");
        let lowered = trimmed.to_ascii_lowercase();
        match mode {
            MatchMode::DirectoryPrefix => {
                if lowered.ends_with('\\') || lowered.is_empty() {
                    lowered
                } else {
                    format!("{lowered}\\")
                }
            }
            _ => lowered,
        }
    }

    pub fn find_proxy(&self, id: Uuid) -> Option<&ProxyServerConfig> {
        self.proxies.iter().find(|p| p.id == id)
    }
}

fn default_true() -> bool {
    true
}
