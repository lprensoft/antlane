use crate::config::{DirectBypassConfig, MAX_LAN_DIRECT_TARGETS};
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

const ALLOWED_PRIVATE_V4_RANGES: &[(u32, u32)] = &[
    (0x0A00_0000, 0x0AFF_FFFF), // 10.0.0.0/8
    (0xAC10_0000, 0xAC1F_FFFF), // 172.16.0.0/12
    (0xC0A8_0000, 0xC0A8_FFFF), // 192.168.0.0/16
    (0xA9FE_0000, 0xA9FE_FFFF), // 169.254.0.0/16
];

const TAILSCALE_V4_RANGE: (u32, u32) = (0x6440_0000, 0x647F_FFFF); // 100.64.0.0/10
const LOOPBACK_V4_RANGE: (u32, u32) = (0x7F00_0000, 0x7FFF_FFFF); // 127.0.0.0/8
const FAKE_IP_V4_RANGE: (u32, u32) = (0xC612_0000, 0xC613_FFFF); // 198.18.0.0/15

const ALLOWED_PRIVATE_V6_RANGES: &[(u128, u128)] = &[
    (
        0xFC00_0000_0000_0000_0000_0000_0000_0000,
        0xFDFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF,
    ), // fc00::/7
    (
        0xFE80_0000_0000_0000_0000_0000_0000_0000,
        0xFEBF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF,
    ), // fe80::/10
];

const TAILSCALE_V6_RANGE: (u128, u128) = (
    0xFD7A_115C_A1E0_0000_0000_0000_0000_0000,
    0xFD7A_115C_A1E0_FFFF_FFFF_FFFF_FFFF_FFFF,
); // fd7a:115c:a1e0::/48

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LanPortSpec {
    Any,
    Single(u16),
    Range(u16, u16),
}

impl LanPortSpec {
    pub fn matches_port(&self, port: u16) -> bool {
        match *self {
            Self::Any => true,
            Self::Single(p) => port == p,
            Self::Range(start, end) => port >= start && port <= end,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LanNetworkSpec {
    V4 { network: Ipv4Addr, prefix_len: u8 },
    V6 { network: Ipv6Addr, prefix_len: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ParsedLanTarget {
    pub network: LanNetworkSpec,
    pub port: LanPortSpec,
    pub is_explicit_host: bool,
    pub canonical: String,
}

impl ParsedLanTarget {
    /// Matches IPv4 destination `(ip, port)` against this LAN direct-bypass target.
    /// Always returns `false` for DNS ports `53` and `853` to prevent DNS leaks.
    pub fn matches_v4(&self, ip: Ipv4Addr, port: u16) -> bool {
        if matches!(port, 53 | 853) {
            return false;
        }
        self.contains_v4_ip(ip) && self.port.matches_port(port)
    }

    /// Matches IPv6 destination `(ip, port)` against this LAN direct-bypass target.
    /// Always returns `false` for DNS ports `53` and `853` to prevent DNS leaks.
    pub fn matches_v6(&self, ip: Ipv6Addr, port: u16) -> bool {
        if matches!(port, 53 | 853) {
            return false;
        }
        self.contains_v6_ip(ip) && self.port.matches_port(port)
    }

    pub fn contains_v4_ip(&self, ip: Ipv4Addr) -> bool {
        match self.network {
            LanNetworkSpec::V4 {
                network,
                prefix_len,
            } => {
                let mask = ipv4_prefix_mask(prefix_len);
                (u32::from(ip) & mask) == (u32::from(network) & mask)
            }
            LanNetworkSpec::V6 { .. } => false,
        }
    }

    pub fn contains_v6_ip(&self, ip: Ipv6Addr) -> bool {
        match self.network {
            LanNetworkSpec::V6 {
                network,
                prefix_len,
            } => {
                let mask = ipv6_prefix_mask(prefix_len);
                (u128::from(ip) & mask) == (u128::from(network) & mask)
            }
            LanNetworkSpec::V4 { .. } => false,
        }
    }

    /// Returns `(addr, mask)` in HOST byte order for WFP `FWP_V4_ADDR_AND_MASK`.
    pub fn v4_addr_and_mask(&self) -> Option<(u32, u32)> {
        match self.network {
            LanNetworkSpec::V4 {
                network,
                prefix_len,
            } => {
                let mask = ipv4_prefix_mask(prefix_len);
                Some((u32::from(network) & mask, mask))
            }
            LanNetworkSpec::V6 { .. } => None,
        }
    }

    /// Returns `(addr_bytes, prefix_len)` in network byte order for WFP `FWP_V6_ADDR_AND_MASK`.
    pub fn v6_addr_and_prefix(&self) -> Option<([u8; 16], u8)> {
        match self.network {
            LanNetworkSpec::V6 {
                network,
                prefix_len,
            } => {
                let masked = u128::from(network) & ipv6_prefix_mask(prefix_len);
                Some((Ipv6Addr::from(masked).octets(), prefix_len))
            }
            LanNetworkSpec::V4 { .. } => None,
        }
    }
}

/// Returns true if `ip` belongs to Tailscale's CGNAT IPv4 range (`100.64.0.0/10`).
pub fn is_tailscale_ipv4(ip: Ipv4Addr) -> bool {
    let v = u32::from(ip);
    v >= TAILSCALE_V4_RANGE.0 && v <= TAILSCALE_V4_RANGE.1
}

/// Returns true if `ip` belongs to Tailscale's ULA IPv6 range (`fd7a:115c:a1e0::/48`).
pub fn is_tailscale_ipv6(ip: Ipv6Addr) -> bool {
    let v = u128::from(ip);
    v >= TAILSCALE_V6_RANGE.0 && v <= TAILSCALE_V6_RANGE.1
}

/// Returns true if `ip` belongs to an allowed private IPv4 LAN range
/// (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`).
pub fn is_private_lan_ipv4(ip: Ipv4Addr) -> bool {
    let v = u32::from(ip);
    ALLOWED_PRIVATE_V4_RANGES
        .iter()
        .any(|&(lo, hi)| v >= lo && v <= hi)
}

/// Returns true if `ip` belongs to an allowed private IPv6 LAN range
/// (`fc00::/7`, `fe80::/10`).
pub fn is_private_lan_ipv6(ip: Ipv6Addr) -> bool {
    let v = u128::from(ip);
    ALLOWED_PRIVATE_V6_RANGES
        .iter()
        .any(|&(lo, hi)| v >= lo && v <= hi)
}

fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix_len)
    }
}

fn ipv6_prefix_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        !0u128 << (128 - prefix_len)
    }
}

fn parse_strict_u8(raw: &str) -> Option<u8> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u8>().ok()
}

fn parse_strict_u16(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok()
}

fn parse_port_spec(raw: &str) -> Result<LanPortSpec, String> {
    if raw.is_empty() {
        return Err("端口不能为空".to_string());
    }
    if let Some((start_str, end_str)) = raw.split_once('-') {
        let start = parse_strict_u16(start_str)
            .ok_or_else(|| format!("无效的起始端口「{start_str}」（必须为 1-65535 整数）"))?;
        let end = parse_strict_u16(end_str)
            .ok_or_else(|| format!("无效的结束端口「{end_str}」（必须为 1-65535 整数）"))?;
        if start == 0 || end == 0 {
            return Err("端口号不能为 0（有效范围为 1-65535）".to_string());
        }
        if start > end {
            return Err(format!("端口范围无效：起始端口 {start} 不能大于结束端口 {end}"));
        }
        if (start == 53 && end == 53) || (start == 853 && end == 853) {
            return Err(format!(
                "为防止 DNS 泄漏，禁止单独放行 DNS 端口 {start}（53/853 始终由代理或内置 DNS 托管）"
            ));
        }
        if start == end {
            Ok(LanPortSpec::Single(start))
        } else {
            Ok(LanPortSpec::Range(start, end))
        }
    } else {
        let port = parse_strict_u16(raw)
            .ok_or_else(|| format!("无效的端口「{raw}」（必须为 1-65535 整数或 起始-结束 范围）"))?;
        if port == 0 {
            return Err("端口号不能为 0（有效范围为 1-65535）".to_string());
        }
        if matches!(port, 53 | 853) {
            return Err(format!(
                "为防止 DNS 泄漏，禁止单独放行 DNS 端口 {port}（53/853 始终由代理或内置 DNS 托管）"
            ));
        }
        Ok(LanPortSpec::Single(port))
    }
}

fn format_port_suffix(port: LanPortSpec) -> Option<String> {
    match port {
        LanPortSpec::Any => None,
        LanPortSpec::Single(p) => Some(p.to_string()),
        LanPortSpec::Range(start, end) => Some(format!("{start}-{end}")),
    }
}

fn parse_ipv4_target(addr_part: &str, port: LanPortSpec) -> Result<ParsedLanTarget, String> {
    let (ip, prefix_len, has_cidr) = if let Some((ip_str, prefix_str)) = addr_part.split_once('/') {
        let ip = ip_str
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("无效的 IPv4 地址「{ip_str}」"))?;
        let prefix = parse_strict_u8(prefix_str)
            .filter(|&p| p <= 32)
            .ok_or_else(|| format!("无效的 IPv4 前缀长度「/{prefix_str}」（必须为 0-32）"))?;
        (ip, prefix, true)
    } else {
        let ip = addr_part
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("无效的目标地址「{addr_part}」（仅支持私有 IPv4/IPv6 地址或 CIDR）"))?;
        (ip, 32, false)
    };

    let raw_u32 = u32::from(ip);
    let mask = ipv4_prefix_mask(prefix_len);
    let network_u32 = raw_u32 & mask;
    if has_cidr && raw_u32 != network_u32 {
        let suggested = Ipv4Addr::from(network_u32);
        return Err(format!(
            "CIDR 网段「{ip}/{prefix_len}」包含非零主机位，请使用规范网段「{suggested}/{prefix_len}」或移除掩码改为单主机"
        ));
    }

    let start = network_u32;
    let end = network_u32 | !mask;

    let in_allowed_private = ALLOWED_PRIVATE_V4_RANGES
        .iter()
        .any(|&(lo, hi)| start >= lo && end <= hi);
    if !in_allowed_private {
        if start >= TAILSCALE_V4_RANGE.0 && end <= TAILSCALE_V4_RANGE.1 {
            return Err(
                "Tailscale 网段（100.64.0.0/10）请直接使用应用规则中的「放行 Tailscale IP 直连」开关，无需填入内网白名单"
                    .to_string(),
            );
        }
        if start >= LOOPBACK_V4_RANGE.0 && end <= LOOPBACK_V4_RANGE.1 {
            return Err("禁止将本机回环地址（127.0.0.0/8）加入内网直连白名单".to_string());
        }
        if start >= FAKE_IP_V4_RANGE.0 && end <= FAKE_IP_V4_RANGE.1 {
            return Err(
                "禁止将 Fake-IP 保留网段（198.18.0.0/15）加入内网直连白名单".to_string(),
            );
        }
        return Err(format!(
            "仅允许私有内网 IPv4 地址（10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、169.254.0.0/16），目标「{addr_part}」包含公网或非私有内网地址"
        ));
    }

    let network = Ipv4Addr::from(network_u32);
    let is_explicit_host = prefix_len == 32;
    let base = if is_explicit_host {
        network.to_string()
    } else {
        format!("{network}/{prefix_len}")
    };
    let canonical = match format_port_suffix(port) {
        Some(p) => format!("{base}:{p}"),
        None => base,
    };

    Ok(ParsedLanTarget {
        network: LanNetworkSpec::V4 {
            network,
            prefix_len,
        },
        port,
        is_explicit_host,
        canonical,
    })
}

fn parse_ipv6_target(addr_part: &str, port: LanPortSpec) -> Result<ParsedLanTarget, String> {
    let (ip, prefix_len, has_cidr) = if let Some((ip_str, prefix_str)) = addr_part.split_once('/') {
        let ip = ip_str
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("无效的 IPv6 地址「{ip_str}」"))?;
        let prefix = parse_strict_u8(prefix_str)
            .filter(|&p| p <= 128)
            .ok_or_else(|| {
                if prefix_str.contains(':') {
                    format!(
                        "IPv6 CIDR 指定端口时请使用方括号格式，例如 [{ip}/64]:445（无效前缀「/{prefix_str}」）"
                    )
                } else {
                    format!("无效的 IPv6 前缀长度「/{prefix_str}」（必须为 0-128）")
                }
            })?;
        (ip, prefix, true)
    } else {
        let ip = addr_part
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("无效的 IPv6 地址「{addr_part}」"))?;
        (ip, 128, false)
    };

    let raw_u128 = u128::from(ip);
    let mask = ipv6_prefix_mask(prefix_len);
    let network_u128 = raw_u128 & mask;
    if has_cidr && raw_u128 != network_u128 {
        let suggested = Ipv6Addr::from(network_u128);
        return Err(format!(
            "CIDR 网段「{ip}/{prefix_len}」包含非零主机位，请使用规范网段「{suggested}/{prefix_len}」或移除掩码改为单主机"
        ));
    }

    let start = network_u128;
    let end = network_u128 | !mask;

    let in_allowed_private = ALLOWED_PRIVATE_V6_RANGES
        .iter()
        .any(|&(lo, hi)| start >= lo && end <= hi);
    if !in_allowed_private {
        if start == 1 && end == 1 {
            return Err("禁止将本机回环地址（::1）加入内网直连白名单".to_string());
        }
        return Err(format!(
            "仅允许私有内网 IPv6 地址（fc00::/7、fe80::/10），目标「{addr_part}」包含公网或非私有内网地址"
        ));
    }

    if start <= TAILSCALE_V6_RANGE.1 && TAILSCALE_V6_RANGE.0 <= end {
        return Err(
            "Tailscale IPv6 网段（fd7a:115c:a1e0::/48）请直接使用应用规则中的「放行 Tailscale IP 直连」开关，无需填入内网白名单"
                .to_string(),
        );
    }

    let network = Ipv6Addr::from(network_u128);
    let is_explicit_host = prefix_len == 128;
    let base = if is_explicit_host {
        network.to_string()
    } else {
        format!("{network}/{prefix_len}")
    };
    let canonical = match format_port_suffix(port) {
        Some(p) => format!("[{base}]:{p}"),
        None => base,
    };

    Ok(ParsedLanTarget {
        network: LanNetworkSpec::V6 {
            network,
            prefix_len,
        },
        port,
        is_explicit_host,
        canonical,
    })
}

/// Strictly parses and validates a single private LAN direct-bypass target.
pub fn parse_and_validate_lan_target(raw: &str) -> Result<ParsedLanTarget, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("内网直连目标不能为空".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("内网直连目标「{trimmed}」包含非法空白或控制字符"));
    }

    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(format!("IPv6 目标「{trimmed}」缺少闭合方括号 ']'"));
        };
        let inner = &after_open[..close_idx];
        let rest = &after_open[close_idx + 1..];
        let port = if rest.is_empty() {
            LanPortSpec::Any
        } else if let Some(port_str) = rest.strip_prefix(':') {
            parse_port_spec(port_str)?
        } else {
            return Err(format!(
                "IPv6 目标「{trimmed}」方括号后仅支持 ':端口' 或 ':起始端口-结束端口'"
            ));
        };
        return parse_ipv6_target(inner, port);
    }

    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    match colon_count {
        0 => parse_ipv4_target(trimmed, LanPortSpec::Any),
        1 => {
            let (addr_part, port_part) = trimmed.split_once(':').unwrap();
            let port = parse_port_spec(port_part)?;
            parse_ipv4_target(addr_part, port)
        }
        _ => parse_ipv6_target(trimmed, LanPortSpec::Any),
    }
}

/// Validates, trims, canonicalizes, deduplicates (preserving order), and enforces the
/// `MAX_LAN_DIRECT_TARGETS` limit on a `DirectBypassConfig`.
pub fn normalize_and_validate_direct_bypass_config(
    cfg: &DirectBypassConfig,
) -> Result<(DirectBypassConfig, Vec<ParsedLanTarget>), String> {
    let mut seen = HashSet::new();
    let mut normalized_targets = Vec::new();
    let mut parsed_targets = Vec::new();

    for raw in &cfg.lan_targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = parse_and_validate_lan_target(trimmed)?;
        if seen.insert(parsed.canonical.clone()) {
            if parsed_targets.len() >= MAX_LAN_DIRECT_TARGETS {
                return Err(format!(
                    "内网直连白名单目标数量不能超过 {MAX_LAN_DIRECT_TARGETS} 条"
                ));
            }
            normalized_targets.push(parsed.canonical.clone());
            parsed_targets.push(parsed);
        }
    }

    let normalized = DirectBypassConfig {
        lan_targets: normalized_targets,
        exclude_default_gateway: cfg.exclude_default_gateway,
        allow_during_kill_switch: cfg.allow_during_kill_switch,
    };
    Ok((normalized, parsed_targets))
}

/// Defensively compiles valid LAN direct-bypass targets from raw strings, skipping empty or
/// invalid entries, deduplicating by canonical form, and capping at `MAX_LAN_DIRECT_TARGETS`.
pub fn compile_valid_lan_targets(targets: &[String]) -> Vec<ParsedLanTarget> {
    let mut seen = HashSet::new();
    let mut compiled = Vec::new();
    for raw in targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = parse_and_validate_lan_target(trimmed) {
            if seen.insert(parsed.canonical.clone()) {
                compiled.push(parsed);
                if compiled.len() >= MAX_LAN_DIRECT_TARGETS {
                    break;
                }
            }
        }
    }
    compiled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_range_predicates_cover_boundaries() {
        assert!(is_tailscale_ipv4(Ipv4Addr::new(100, 64, 0, 0)));
        assert!(is_tailscale_ipv4(Ipv4Addr::new(100, 100, 100, 100)));
        assert!(is_tailscale_ipv4(Ipv4Addr::new(100, 127, 255, 255)));
        assert!(!is_tailscale_ipv4(Ipv4Addr::new(100, 63, 255, 255)));
        assert!(!is_tailscale_ipv4(Ipv4Addr::new(100, 128, 0, 0)));

        assert!(is_tailscale_ipv6("fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(is_tailscale_ipv6(
            "fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff".parse().unwrap()
        ));
        assert!(!is_tailscale_ipv6("fd7a:115c:a1e1::1".parse().unwrap()));
        assert!(!is_tailscale_ipv6("fd00::1".parse().unwrap()));

        assert!(is_private_lan_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(172, 31, 255, 254)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(172, 15, 255, 255)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(172, 32, 0, 0)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(192, 168, 8, 100)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(8, 8, 8, 8)));

        assert!(is_private_lan_ipv6("fc00::1".parse().unwrap()));
        assert!(is_private_lan_ipv6("fd00::10".parse().unwrap()));
        assert!(is_private_lan_ipv6("fe80::1".parse().unwrap()));
        assert!(is_private_lan_ipv6("febf::1".parse().unwrap()));
        assert!(!is_private_lan_ipv6("fec0::1".parse().unwrap()));
        assert!(!is_private_lan_ipv6("::1".parse().unwrap()));
        assert!(!is_private_lan_ipv6("2001:4860:4860::8888".parse().unwrap()));
    }

    #[test]
    fn valid_ipv4_and_ipv6_targets_parse_canonicalize_and_match() {
        let host = parse_and_validate_lan_target("192.168.8.100").unwrap();
        assert!(host.is_explicit_host);
        assert_eq!(host.canonical, "192.168.8.100");
        assert_eq!(host.port, LanPortSpec::Any);
        assert_eq!(host.v4_addr_and_mask(), Some((0xC0A8_0864, 0xFFFF_FFFF)));
        assert_eq!(host.v6_addr_and_prefix(), None);
        assert!(host.contains_v4_ip(Ipv4Addr::new(192, 168, 8, 100)));
        assert!(!host.contains_v4_ip(Ipv4Addr::new(192, 168, 8, 101)));
        assert!(host.matches_v4(Ipv4Addr::new(192, 168, 8, 100), 445));
        // DNS ports 53 & 853 must always return false even for LanPortSpec::Any
        assert!(!host.matches_v4(Ipv4Addr::new(192, 168, 8, 100), 53));
        assert!(!host.matches_v4(Ipv4Addr::new(192, 168, 8, 100), 853));

        let host32 = parse_and_validate_lan_target(" 192.168.8.100/32 ").unwrap();
        assert!(host32.is_explicit_host);
        assert_eq!(host32.canonical, "192.168.8.100");
        assert_eq!(host32, host);

        let cidr = parse_and_validate_lan_target("192.168.8.0/24").unwrap();
        assert!(!cidr.is_explicit_host);
        assert_eq!(cidr.canonical, "192.168.8.0/24");
        assert_eq!(cidr.v4_addr_and_mask(), Some((0xC0A8_0800, 0xFFFF_FF00)));
        assert!(cidr.matches_v4(Ipv4Addr::new(192, 168, 8, 1), 80));
        assert!(cidr.matches_v4(Ipv4Addr::new(192, 168, 8, 254), 443));
        assert!(!cidr.matches_v4(Ipv4Addr::new(192, 168, 9, 1), 80));
        assert!(!cidr.matches_v4(Ipv4Addr::new(192, 168, 8, 1), 53));
        assert!(!cidr.matches_v4(Ipv4Addr::new(192, 168, 8, 1), 853));

        let host_port = parse_and_validate_lan_target("192.168.8.100:445").unwrap();
        assert!(host_port.is_explicit_host);
        assert_eq!(host_port.port, LanPortSpec::Single(445));
        assert_eq!(host_port.canonical, "192.168.8.100:445");
        assert!(host_port.matches_v4(Ipv4Addr::new(192, 168, 8, 100), 445));
        assert!(!host_port.matches_v4(Ipv4Addr::new(192, 168, 8, 100), 446));

        let host_range = parse_and_validate_lan_target("192.168.8.100:5000-5001").unwrap();
        assert!(host_range.is_explicit_host);
        assert_eq!(host_range.port, LanPortSpec::Range(5000, 5001));
        assert_eq!(host_range.canonical, "192.168.8.100:5000-5001");
        assert!(host_range.matches_v4(Ipv4Addr::new(192, 168, 8, 100), 5000));
        assert!(host_range.matches_v4(Ipv4Addr::new(192, 168, 8, 100), 5001));
        assert!(!host_range.matches_v4(Ipv4Addr::new(192, 168, 8, 100), 5002));

        let cidr_port = parse_and_validate_lan_target("192.168.8.0/24:445").unwrap();
        assert!(!cidr_port.is_explicit_host);
        assert_eq!(cidr_port.canonical, "192.168.8.0/24:445");
        assert!(cidr_port.matches_v4(Ipv4Addr::new(192, 168, 8, 42), 445));

        let cidr_range = parse_and_validate_lan_target("10.10.0.0/16:1-1024").unwrap();
        assert!(!cidr_range.is_explicit_host);
        assert_eq!(cidr_range.canonical, "10.10.0.0/16:1-1024");
        assert!(cidr_range.matches_v4(Ipv4Addr::new(10, 10, 1, 2), 80));
        assert!(cidr_range.matches_v4(Ipv4Addr::new(10, 10, 1, 2), 443));
        // Wide port range still never matches DNS ports 53/853
        assert!(!cidr_range.matches_v4(Ipv4Addr::new(10, 10, 1, 2), 53));
        assert!(!cidr_range.matches_v4(Ipv4Addr::new(10, 10, 1, 2), 853));

        // Single-element range normalizes to Single
        let same_range = parse_and_validate_lan_target("172.16.1.5:8080-8080").unwrap();
        assert_eq!(same_range.port, LanPortSpec::Single(8080));
        assert_eq!(same_range.canonical, "172.16.1.5:8080");

        // IPv6 host, CIDR, bracketed host+port, bracketed CIDR+range
        let v6_host = parse_and_validate_lan_target("FD00:0000::10").unwrap();
        assert!(v6_host.is_explicit_host);
        assert_eq!(v6_host.canonical, "fd00::10");
        assert_eq!(v6_host.v4_addr_and_mask(), None);
        let expected_v6: Ipv6Addr = "fd00::10".parse().unwrap();
        assert_eq!(v6_host.v6_addr_and_prefix(), Some((expected_v6.octets(), 128)));
        assert!(v6_host.matches_v6(expected_v6, 445));
        assert!(!v6_host.matches_v6(expected_v6, 53));
        assert!(!v6_host.matches_v6(expected_v6, 853));

        let v6_cidr = parse_and_validate_lan_target("fd00::/64").unwrap();
        assert!(!v6_cidr.is_explicit_host);
        assert_eq!(v6_cidr.canonical, "fd00::/64");
        assert!(v6_cidr.matches_v6("fd00::1234".parse().unwrap(), 8080));
        assert!(!v6_cidr.matches_v6("fd00:0:0:1::1".parse().unwrap(), 8080));
        assert!(!v6_cidr.matches_v6("fd00::1234".parse().unwrap(), 53));
        assert!(!v6_cidr.matches_v6("fd00::1234".parse().unwrap(), 853));

        let v6_port = parse_and_validate_lan_target("[fd00::10]:445").unwrap();
        assert!(v6_port.is_explicit_host);
        assert_eq!(v6_port.canonical, "[fd00::10]:445");
        assert!(v6_port.matches_v6(expected_v6, 445));
        assert!(!v6_port.matches_v6(expected_v6, 446));

        let v6_cidr_range = parse_and_validate_lan_target("[fd00::/64]:5000-5001").unwrap();
        assert!(!v6_cidr_range.is_explicit_host);
        assert_eq!(v6_cidr_range.canonical, "[fd00::/64]:5000-5001");
        assert!(v6_cidr_range.matches_v6("fd00::99".parse().unwrap(), 5000));
        assert!(v6_cidr_range.matches_v6("fd00::99".parse().unwrap(), 5001));
        assert!(!v6_cidr_range.matches_v6("fd00::99".parse().unwrap(), 4999));

        let v6_link_local = parse_and_validate_lan_target("[fe80::1]:8443").unwrap();
        assert!(v6_link_local.is_explicit_host);
        assert_eq!(v6_link_local.canonical, "[fe80::1]:8443");
    }

    #[test]
    fn rejects_invalid_public_spanning_hostbits_loopback_fakeip_tailscale_and_ports() {
        // Public IPs and spanning CIDRs
        for bad in [
            "0.0.0.0/0",
            "8.8.8.8",
            "1.1.1.1:443",
            "192.168.0.0/15",
            "172.16.0.0/11",
            "10.0.0.0/7",
            "::/0",
            "2001:4860:4860::8888",
            "fc00::/6",
            "::ffff:192.168.8.100",
        ] {
            assert!(
                parse_and_validate_lan_target(bad).is_err(),
                "expected public/spanning rejection for {bad}"
            );
        }

        // Non-zero host bits in CIDR
        let err_v4 = parse_and_validate_lan_target("192.168.8.100/24").unwrap_err();
        assert!(err_v4.contains("非零主机位"), "unexpected error: {err_v4}");
        assert!(err_v4.contains("192.168.8.0/24"), "unexpected error: {err_v4}");

        let err_v6 = parse_and_validate_lan_target("fd00::10/64").unwrap_err();
        assert!(err_v6.contains("非零主机位"), "unexpected error: {err_v6}");

        // Loopback
        assert!(parse_and_validate_lan_target("127.0.0.1")
            .unwrap_err()
            .contains("回环"));
        assert!(parse_and_validate_lan_target("127.0.0.0/8")
            .unwrap_err()
            .contains("回环"));
        assert!(parse_and_validate_lan_target("::1")
            .unwrap_err()
            .contains("回环"));

        // Fake-IP
        assert!(parse_and_validate_lan_target("198.18.0.1")
            .unwrap_err()
            .contains("Fake-IP"));
        assert!(parse_and_validate_lan_target("198.18.0.0/15")
            .unwrap_err()
            .contains("Fake-IP"));

        // Tailscale (v4 and v6)
        for ts in [
            "100.64.0.1",
            "100.64.0.0/10",
            "100.100.100.100:445",
            "fd7a:115c:a1e0::1",
            "fd7a:115c:a1e0::/48",
            "[fd7a:115c:a1e0::1]:445",
            "fd00::/8",
        ] {
            let err = parse_and_validate_lan_target(ts).unwrap_err();
            assert!(
                err.contains("Tailscale"),
                "expected Tailscale hint for {ts}, got: {err}"
            );
        }

        // Invalid ports and DNS ports 53 / 853
        for bad_port in [
            "192.168.8.100:0",
            "192.168.8.100:0-100",
            "192.168.8.100:5001-5000",
            "192.168.8.100:",
            "192.168.8.100:+445",
            "192.168.8.100:65536",
            "[fd00::10]:0",
            "[fd00::10]:9000-8000",
            "192.168.8.100/24/16",
            "192.168.8.0/+24",
            "nas.local",
            "",
        ] {
            assert!(
                parse_and_validate_lan_target(bad_port).is_err(),
                "expected error for {bad_port}"
            );
        }

        for dns_target in [
            "192.168.8.100:53",
            "192.168.8.100:853",
            "192.168.8.100:53-53",
            "192.168.8.100:853-853",
            "192.168.8.0/24:53",
            "[fd00::10]:53",
            "[fd00::10]:853",
            "[fd00::/64]:53-53",
        ] {
            let err = parse_and_validate_lan_target(dns_target).unwrap_err();
            assert!(
                err.contains("DNS"),
                "expected DNS-leak rejection for {dns_target}, got: {err}"
            );
        }
    }

    #[test]
    fn normalize_dedups_trims_preserves_order_and_enforces_max_limit() {
        let cfg = DirectBypassConfig {
            lan_targets: vec![
                "   ".to_string(),
                "192.168.8.100/32".to_string(),
                "192.168.8.100".to_string(),
                "192.168.8.0/24:445".to_string(),
                "".to_string(),
                "FD00:0000::10".to_string(),
                "fd00::10/128".to_string(),
            ],
            exclude_default_gateway: false,
            allow_during_kill_switch: true,
        };
        let (normalized, parsed) = normalize_and_validate_direct_bypass_config(&cfg).unwrap();
        assert_eq!(
            normalized.lan_targets,
            vec!["192.168.8.100", "192.168.8.0/24:445", "fd00::10"]
        );
        assert_eq!(parsed.len(), 3);
        assert!(!normalized.exclude_default_gateway);
        assert!(normalized.allow_during_kill_switch);

        // Exactly MAX_LAN_DIRECT_TARGETS (32) succeeds (plus duplicates still dedup cleanly)
        let mut at_limit: Vec<String> = (1..=MAX_LAN_DIRECT_TARGETS)
            .map(|i| format!("192.168.8.{i}"))
            .collect();
        at_limit.push("192.168.8.1/32".to_string());
        let ok_cfg = DirectBypassConfig {
            lan_targets: at_limit,
            ..Default::default()
        };
        let (ok_norm, ok_parsed) = normalize_and_validate_direct_bypass_config(&ok_cfg).unwrap();
        assert_eq!(ok_norm.lan_targets.len(), MAX_LAN_DIRECT_TARGETS);
        assert_eq!(ok_parsed.len(), MAX_LAN_DIRECT_TARGETS);

        // 33 distinct entries fails
        let over_limit: Vec<String> = (1..=MAX_LAN_DIRECT_TARGETS + 1)
            .map(|i| format!("192.168.8.{i}"))
            .collect();
        let bad_cfg = DirectBypassConfig {
            lan_targets: over_limit,
            ..Default::default()
        };
        let err = normalize_and_validate_direct_bypass_config(&bad_cfg).unwrap_err();
        assert!(err.contains("32"), "expected max-32 error, got: {err}");

        // compile_valid_lan_targets skips invalid targets and dedups
        let compiled = compile_valid_lan_targets(&[
            "8.8.8.8".to_string(),
            "192.168.8.100/32".to_string(),
            "192.168.8.100".to_string(),
            "192.168.8.100:53".to_string(),
            "10.0.0.0/24:5000-5001".to_string(),
        ]);
        assert_eq!(compiled.len(), 2);
        assert_eq!(compiled[0].canonical, "192.168.8.100");
        assert_eq!(compiled[1].canonical, "10.0.0.0/24:5000-5001");
    }
}
