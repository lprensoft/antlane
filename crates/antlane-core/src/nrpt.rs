use antlane_common::DnsNameserverPolicyEntry;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

const MAX_NRPT_POLICIES: usize = 128;
const MAX_NRPT_SERVERS_PER_POLICY: usize = 16;
const MAX_NRPT_PATTERN_LEN: usize = 256;
/// Windows `DNS_POLICY_CONFIG_GENERIC` flag in `ConfigOptions`.
#[cfg(any(windows, test))]
const DNS_POLICY_CONFIG_GENERIC: u32 = 0x8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawNrptRule {
    /// Lower number wins (`0` = Group Policy, `1` = Local).
    pub source_priority: u8,
    pub subkey_name: String,
    pub config_options: Option<u32>,
    pub names: Vec<String>,
    pub generic_dns_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NrptSnapshot {
    pub policies: Vec<DnsNameserverPolicyEntry>,
    pub exemptions: Vec<String>,
}

impl NrptSnapshot {
    pub fn is_empty(&self) -> bool {
        self.policies.is_empty() && self.exemptions.is_empty()
    }
}

fn normalize_nrpt_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if trimmed.contains(':') || trimmed.contains("..") {
        return None;
    }
    if matches!(trimmed, "." | "*" | "**" | "*." | "+.") {
        return None;
    }
    let normalized = if let Some(rest) = trimmed.strip_prefix('.') {
        let body = rest.trim_matches('.');
        if body.is_empty() || matches!(body, "*" | "**") {
            return None;
        }
        format!("+.{body}")
    } else {
        let body = trimmed.trim_end_matches('.');
        if body.is_empty() || body.starts_with('.') || matches!(body, "*" | "**") {
            return None;
        }
        body.to_string()
    };
    if normalized.len() > MAX_NRPT_PATTERN_LEN {
        return None;
    }
    Some(normalized)
}

fn canonicalize_nrpt_server(raw: &str, block_ipv6: bool) -> Option<String> {
    let tok = raw.trim();
    if tok.is_empty() || tok.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    // Strictly accept bare IP or IP:port only — reject URLs, hostnames, and `#tag` fragments.
    let (ip, port) = if let Ok(ip) = tok.parse::<IpAddr>() {
        (ip, None)
    } else if let Ok(sa) = tok.parse::<SocketAddr>() {
        (sa.ip(), Some(sa.port()))
    } else {
        return None;
    };
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    if block_ipv6 && ip.is_ipv6() {
        return None;
    }
    let formatted = match (ip, port) {
        (IpAddr::V4(v4), None) | (IpAddr::V4(v4), Some(53)) => v4.to_string(),
        (IpAddr::V4(v4), Some(p)) if p > 0 => format!("{v4}:{p}"),
        (IpAddr::V6(v6), None) | (IpAddr::V6(v6), Some(53)) => format!("[{v6}]"),
        (IpAddr::V6(v6), Some(p)) if p > 0 => format!("[{v6}]:{p}"),
        _ => return None,
    };
    Some(formatted)
}

fn parse_nrpt_servers(raw_servers: &[String], block_ipv6: bool) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in raw_servers {
        for tok in entry.split(|c: char| c == ';' || c == ',' || c.is_ascii_whitespace()) {
            if let Some(canonical) = canonicalize_nrpt_server(tok, block_ipv6) {
                if seen.insert(canonical.clone()) {
                    out.push(canonical);
                    if out.len() >= MAX_NRPT_SERVERS_PER_POLICY {
                        return out;
                    }
                }
            }
        }
    }
    out
}

fn nrpt_specificity_key(
    pattern: &str,
) -> (u8, std::cmp::Reverse<usize>, std::cmp::Reverse<usize>, String) {
    let is_suffix = u8::from(pattern.starts_with("+."));
    let bare = pattern.strip_prefix("+.").unwrap_or(pattern);
    let label_count = bare.split('.').filter(|s| !s.is_empty()).count();
    (
        is_suffix,
        std::cmp::Reverse(label_count),
        std::cmp::Reverse(pattern.len()),
        pattern.to_ascii_lowercase(),
    )
}

fn exemption_carves_out_policy(exemption_lower: &str, policy_plus_apexes: &[String]) -> bool {
    if let Some(ex_apex) = exemption_lower.strip_prefix("+.") {
        return policy_plus_apexes.iter().any(|parent| {
            ex_apex.len() > parent.len()
                && ex_apex.ends_with(parent.as_str())
                && ex_apex.as_bytes()[ex_apex.len() - parent.len() - 1] == b'.'
        });
    }
    if let Some(ex_sub) = exemption_lower.strip_prefix('.') {
        return policy_plus_apexes.iter().any(|parent| {
            ex_sub == parent
                || (ex_sub.len() > parent.len()
                    && ex_sub.ends_with(parent.as_str())
                    && ex_sub.as_bytes()[ex_sub.len() - parent.len() - 1] == b'.')
        });
    }
    if let Some(ex_wc) = exemption_lower.strip_prefix("*.") {
        return policy_plus_apexes.iter().any(|parent| {
            ex_wc == parent
                || (ex_wc.len() > parent.len()
                    && ex_wc.ends_with(parent.as_str())
                    && ex_wc.as_bytes()[ex_wc.len() - parent.len() - 1] == b'.')
        });
    }
    policy_plus_apexes.iter().any(|parent| {
        exemption_lower == parent
            || (exemption_lower.len() > parent.len()
                && exemption_lower.ends_with(parent.as_str())
                && exemption_lower.as_bytes()[exemption_lower.len() - parent.len() - 1] == b'.')
    })
}

pub fn parse_nrpt_raw_rules_snapshot(raw_rules: &[RawNrptRule], block_ipv6: bool) -> NrptSnapshot {
    // Windows DNS Client NRPT semantics: when Group Policy defines any NRPT rule,
    // ALL local NRPT rules are completely ignored.
    let has_gpo = raw_rules
        .iter()
        .any(|r| r.source_priority == 0 && r.names.iter().any(|n| !n.trim().is_empty()));

    let mut ordered: Vec<&RawNrptRule> = raw_rules
        .iter()
        .filter(|r| !has_gpo || r.source_priority == 0)
        .collect();
    ordered.sort_by(|a, b| {
        a.source_priority.cmp(&b.source_priority).then_with(|| {
            a.subkey_name
                .to_ascii_lowercase()
                .cmp(&b.subkey_name.to_ascii_lowercase())
        })
    });

    let mut seen_server_patterns = HashSet::new();
    let mut seen_exemption_patterns = HashSet::new();
    let mut policies = Vec::new();
    let mut exemption_candidates = Vec::new();

    for rule in ordered {
        let has_raw_servers = rule.generic_dns_servers.iter().any(|s| !s.trim().is_empty());
        let generic_enabled = rule
            .config_options
            .is_none_or(|bits| (bits & DNS_POLICY_CONFIG_GENERIC) != 0);

        if !has_raw_servers {
            // Explicit exemption rule (no GenericDNSServers configured).
            for raw_name in &rule.names {
                let Some(pattern) = normalize_nrpt_name(raw_name) else {
                    continue;
                };
                if seen_exemption_patterns.insert(pattern.to_ascii_lowercase()) {
                    exemption_candidates.push(pattern);
                }
            }
            continue;
        }
        if !generic_enabled {
            // Non-generic rule (e.g. DNSSEC-only 0x2) must not shadow generic DNS server rules.
            continue;
        }

        let servers = parse_nrpt_servers(&rule.generic_dns_servers, block_ipv6);
        if servers.is_empty() {
            // Do NOT convert an IPv6-only or invalid server rule into an exemption.
            continue;
        }
        for raw_name in &rule.names {
            let Some(pattern) = normalize_nrpt_name(raw_name) else {
                continue;
            };
            if seen_server_patterns.insert(pattern.to_ascii_lowercase()) {
                policies.push(DnsNameserverPolicyEntry {
                    pattern,
                    servers: servers.clone(),
                });
            }
        }
    }

    policies.sort_by(|a, b| nrpt_specificity_key(&a.pattern).cmp(&nrpt_specificity_key(&b.pattern)));
    policies.truncate(MAX_NRPT_POLICIES);

    let active_server_keys: HashSet<String> = policies
        .iter()
        .map(|p| p.pattern.to_ascii_lowercase())
        .collect();
    let policy_plus_apexes: Vec<String> = policies
        .iter()
        .filter_map(|p| {
            p.pattern
                .strip_prefix("+.")
                .map(|apex| apex.to_ascii_lowercase())
        })
        .collect();
    let mut exemptions: Vec<String> = exemption_candidates
        .into_iter()
        .filter(|ex| {
            let lower = ex.to_ascii_lowercase();
            !active_server_keys.contains(&lower)
                && exemption_carves_out_policy(&lower, &policy_plus_apexes)
        })
        .collect();
    exemptions.sort_by(|a, b| nrpt_specificity_key(a).cmp(&nrpt_specificity_key(b)));
    exemptions.truncate(MAX_NRPT_POLICIES);

    NrptSnapshot {
        policies,
        exemptions,
    }
}

pub fn parse_nrpt_raw_rules(
    raw_rules: &[RawNrptRule],
    block_ipv6: bool,
) -> Vec<DnsNameserverPolicyEntry> {
    parse_nrpt_raw_rules_snapshot(raw_rules, block_ipv6).policies
}

#[cfg(any(windows, test))]
fn decode_reg_multi_sz_utf16(units: &[u16]) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < units.len() {
        let Some(rel_end) = units[start..].iter().position(|&u| u == 0) else {
            let s = String::from_utf16_lossy(&units[start..]);
            if !s.is_empty() {
                out.push(s);
            }
            break;
        };
        if rel_end == 0 {
            break;
        }
        let s = String::from_utf16_lossy(&units[start..start + rel_end]);
        if !s.is_empty() {
            out.push(s);
        }
        start += rel_end + 1;
    }
    out
}

#[cfg(windows)]
pub fn read_windows_nrpt_snapshot(block_ipv6: bool) -> NrptSnapshot {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_DWORD, REG_MULTI_SZ, REG_SZ,
    };

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn query_reg_strings(hkey: HKEY, value_name: &str) -> Vec<String> {
        let name_w = to_wide_nul(value_name);
        let mut reg_type: u32 = 0;
        let mut buf_bytes: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut buf_bytes,
            )
        };
        if rc != ERROR_SUCCESS || buf_bytes == 0 || buf_bytes > 65536 {
            return Vec::new();
        }
        if reg_type != REG_SZ && reg_type != REG_MULTI_SZ {
            return Vec::new();
        }
        let mut raw = vec![0u8; buf_bytes as usize];
        let mut actual_bytes = buf_bytes;
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                raw.as_mut_ptr(),
                &mut actual_bytes,
            )
        };
        if rc2 != ERROR_SUCCESS {
            return Vec::new();
        }
        let unit_count = (actual_bytes as usize).min(raw.len()) / 2;
        let units: Vec<u16> = raw[..unit_count * 2]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if reg_type == REG_MULTI_SZ {
            decode_reg_multi_sz_utf16(&units)
        } else {
            let trimmed_len = units.iter().position(|&u| u == 0).unwrap_or(units.len());
            let s = String::from_utf16_lossy(&units[..trimmed_len]);
            if s.is_empty() {
                Vec::new()
            } else {
                vec![s]
            }
        }
    }

    fn query_reg_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
        let name_w = to_wide_nul(value_name);
        let mut reg_type: u32 = 0;
        let mut val: u32 = 0;
        let mut buf_bytes: u32 = std::mem::size_of::<u32>() as u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                (&mut val as *mut u32).cast::<u8>(),
                &mut buf_bytes,
            )
        };
        if rc == ERROR_SUCCESS && reg_type == REG_DWORD && buf_bytes == 4 {
            Some(val)
        } else {
            None
        }
    }

    fn read_nrpt_source(priority: u8, root_path: &str) -> Vec<RawNrptRule> {
        let root_w = to_wide_nul(root_path);
        let mut root_key: HKEY = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, root_w.as_ptr(), 0, KEY_READ, &mut root_key) }
            != ERROR_SUCCESS
        {
            return Vec::new();
        }
        let mut rules = Vec::new();
        let mut index = 0u32;
        loop {
            let mut name_buf = [0u16; 260];
            let mut name_len = name_buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    root_key,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            index = index.wrapping_add(1);
            if rc != ERROR_SUCCESS {
                break;
            }
            let subkey_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let sub_w = to_wide_nul(&subkey_name);
            let mut sub_key: HKEY = std::ptr::null_mut();
            if unsafe { RegOpenKeyExW(root_key, sub_w.as_ptr(), 0, KEY_READ, &mut sub_key) }
                != ERROR_SUCCESS
            {
                continue;
            }
            let config_options = query_reg_dword(sub_key, "ConfigOptions");
            let names = query_reg_strings(sub_key, "Name");
            let generic_dns_servers = query_reg_strings(sub_key, "GenericDNSServers");
            unsafe {
                RegCloseKey(sub_key);
            }
            if names.iter().any(|n| !n.trim().is_empty()) {
                rules.push(RawNrptRule {
                    source_priority: priority,
                    subkey_name,
                    config_options,
                    names,
                    generic_dns_servers,
                });
            }
        }
        unsafe {
            RegCloseKey(root_key);
        }
        rules
    }

    let gpo_rules = read_nrpt_source(
        0,
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
    );
    let raw_rules = if !gpo_rules.is_empty() {
        // When GPO NRPT rules exist, Windows completely ignores local NRPT rules.
        gpo_rules
    } else {
        read_nrpt_source(
            1,
            r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
        )
    };

    parse_nrpt_raw_rules_snapshot(&raw_rules, block_ipv6)
}

#[cfg(not(windows))]
pub fn read_windows_nrpt_snapshot(_block_ipv6: bool) -> NrptSnapshot {
    NrptSnapshot::default()
}

pub fn read_windows_nrpt_policies(block_ipv6: bool) -> Vec<DnsNameserverPolicyEntry> {
    read_windows_nrpt_snapshot(block_ipv6).policies
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(
        priority: u8,
        name: &str,
        config_options: Option<u32>,
        names: &[&str],
        servers: &[&str],
    ) -> RawNrptRule {
        RawNrptRule {
            source_priority: priority,
            subkey_name: name.to_string(),
            config_options,
            names: names.iter().map(|s| (*s).to_string()).collect(),
            generic_dns_servers: servers.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn parses_tailscale_magic_dns_with_ipv6_filtering() {
        let raw = vec![rule(
            1,
            "{TAILSCALE-1}",
            Some(DNS_POLICY_CONFIG_GENERIC),
            &[".ts.net", ".tail1234.ts.net."],
            &["100.100.100.100;fd7a:115c:a1e0::53"],
        )];

        let v4_only = parse_nrpt_raw_rules(&raw, true);
        assert_eq!(
            v4_only,
            vec![
                DnsNameserverPolicyEntry {
                    pattern: "+.tail1234.ts.net".into(),
                    servers: vec!["100.100.100.100".into()],
                },
                DnsNameserverPolicyEntry {
                    pattern: "+.ts.net".into(),
                    servers: vec!["100.100.100.100".into()],
                },
            ]
        );

        let dual_stack = parse_nrpt_raw_rules(&raw, false);
        assert_eq!(
            dual_stack[0].servers,
            vec!["100.100.100.100", "[fd7a:115c:a1e0::53]"]
        );
    }

    #[test]
    fn rejects_global_catch_all_disabled_flags_and_unsafe_servers() {
        let raw = vec![
            // Global root catch-alls must NEVER be synced
            rule(
                0,
                "root-catchall",
                Some(0x8),
                &[".", "..", "*", "**", "*.", "+."],
                &["10.0.0.53"],
            ),
            // DNSSEC-only without DNS_POLICY_CONFIG_GENERIC (0x8)
            rule(0, "dnssec-only", Some(0x2), &[".corp.example.com"], &["10.0.0.53"]),
            // None config_options accepted; unsafe server tokens stripped
            rule(
                0,
                "gpo-corp",
                None,
                &["dc01.corp.example.com.", ".corp.example.com"],
                &[
                    "0.0.0.0;::;224.0.0.1;https://evil.example/dns-query;10.0.0.53#Proxy;10.0.0.53:53;10.0.0.54:5353;10.0.0.53\nX:1"
                ],
            ),
            // GPO rule with only invalid/IPv6 servers under block_ipv6=true is dropped (NOT an exemption)
            rule(0, "ipv6-only", Some(0x8), &[".v6.corp.example.com"], &["fd7a:115c:a1e0::53"]),
        ];

        let snapshot = parse_nrpt_raw_rules_snapshot(&raw, true);
        assert_eq!(
            snapshot.policies,
            vec![
                // Exact FQDN sorts before suffix +.
                DnsNameserverPolicyEntry {
                    pattern: "dc01.corp.example.com".into(),
                    servers: vec!["10.0.0.53".into(), "10.0.0.54:5353".into()],
                },
                DnsNameserverPolicyEntry {
                    pattern: "+.corp.example.com".into(),
                    servers: vec!["10.0.0.53".into(), "10.0.0.54:5353".into()],
                },
            ]
        );
        assert!(snapshot.exemptions.is_empty());
    }

    #[test]
    fn gpo_exclusively_overrides_all_local_rules() {
        // GPO with a server rule suppresses ALL local rules (even unrelated namespaces)
        let gpo_and_local = vec![
            rule(0, "gpo-corp", Some(0x8), &[".corp.example"], &["10.0.0.53"]),
            rule(1, "local-old-vpn", Some(0x8), &[".old-vpn.example"], &["10.9.0.53"]),
            rule(1, "local-dup", Some(0x8), &[".corp.example"], &["10.1.0.53"]),
        ];
        let snap1 = parse_nrpt_raw_rules_snapshot(&gpo_and_local, true);
        assert_eq!(
            snap1.policies,
            vec![DnsNameserverPolicyEntry {
                pattern: "+.corp.example".into(),
                servers: vec!["10.0.0.53".into()],
            }]
        );
        assert!(snap1.exemptions.is_empty());

        // Even a GPO exemption-only rule disables all local NRPT rules
        let gpo_exempt_only = vec![
            rule(0, "gpo-exempt", Some(0x0), &[".corp.example"], &[]),
            rule(1, "local-old-vpn", Some(0x8), &[".old-vpn.example"], &["10.9.0.53"]),
        ];
        let snap2 = parse_nrpt_raw_rules_snapshot(&gpo_exempt_only, true);
        assert!(snap2.is_empty());

        // Without GPO, local rules load normally
        let local_only = vec![rule(
            1,
            "local-ts",
            Some(0x8),
            &[".ts.net"],
            &["100.100.100.100"],
        )];
        let snap3 = parse_nrpt_raw_rules_snapshot(&local_only, true);
        assert_eq!(snap3.policies.len(), 1);
        assert_eq!(snap3.policies[0].pattern, "+.ts.net");
    }

    #[test]
    fn preserves_relevant_exemptions_and_decodes_multi_sz() {
        let raw = vec![
            rule(1, "corp", Some(0x8), &[".corp.example"], &["10.0.0.53"]),
            rule(1, "exempt-exact", Some(0x8), &["public.corp.example"], &[]),
            rule(1, "exempt-sub", Some(0x0), &[".open.corp.example"], &[]),
            rule(1, "exempt-unrelated", Some(0x8), &["other.example"], &[]),
            rule(
                1,
                "ipv6-only-not-exemption",
                Some(0x8),
                &["v6only.corp.example"],
                &["fd7a:115c:a1e0::53"],
            ),
        ];
        let snap = parse_nrpt_raw_rules_snapshot(&raw, true);
        assert_eq!(
            snap.policies,
            vec![DnsNameserverPolicyEntry {
                pattern: "+.corp.example".into(),
                servers: vec!["10.0.0.53".into()],
            }]
        );
        assert_eq!(
            snap.exemptions,
            vec!["public.corp.example", "+.open.corp.example"]
        );

        let multi: Vec<u16> = ".ts.net\0.tail1234.ts.net\0\0"
            .encode_utf16()
            .collect();
        assert_eq!(
            decode_reg_multi_sz_utf16(&multi),
            vec![".ts.net", ".tail1234.ts.net"]
        );
        let empty_multi = vec![0u16, 0u16];
        assert!(decode_reg_multi_sz_utf16(&empty_multi).is_empty());
    }
}
