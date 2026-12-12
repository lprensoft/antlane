use antlane_common::config::WslProxyMode;
use antlane_common::ipc::{WslAdapterInfo, WslEffectiveMode, WslNetworkMode, WslRuntimeStatus};
use antlane_common::WslProxyConfig;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    IP_ADAPTER_UNICAST_ADDRESS_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_EXPAND_SZ, REG_SZ,
};

const MAX_ADAPTER_RETRIES: usize = 5;
const ADAPTER_HEADROOM_BYTES: usize = 16 * 1024;
const MAX_ADAPTER_BUFFER_BYTES: usize = 16 * 1024 * 1024;
const MAX_WSLCONFIG_BYTES: u64 = 64 * 1024;
const PROFILE_LIST_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const WSL_SERVICE_KEYS: &[&str] = &[
    r"SYSTEM\CurrentControlSet\Services\LxssManager",
    r"SYSTEM\CurrentControlSet\Services\WSLService",
    r"SYSTEM\CurrentControlSet\Services\WslSystem",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslAdapterSubnet {
    pub name: String,
    pub if_idx: u32,
    pub host_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub network_ip: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub subnet_cidr: String,
    pub ipv6_subnets: Vec<(Ipv6Addr, u8)>,
}

impl WslAdapterSubnet {
    pub fn contains_client_ip(&self, ip: Ipv4Addr) -> bool {
        ip != self.host_ip && (u32::from(ip) & u32::from(self.mask)) == u32::from(self.network_ip)
    }

    pub fn contains_client_ipv6(&self, ip: Ipv6Addr) -> bool {
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        if (ip.segments()[0] & 0xffc0) == 0xfe80 {
            return false;
        }
        self.ipv6_subnets.iter().any(|(network, prefix)| {
            let prefix = (*prefix).min(128);
            ipv6_prefix_matches(ip, *network, prefix)
        })
    }

    pub fn to_info(&self) -> WslAdapterInfo {
        WslAdapterInfo {
            name: self.name.clone(),
            if_idx: self.if_idx,
            host_ip: self.host_ip.to_string(),
            subnet_cidr: self.subnet_cidr.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WslEnvironment {
    pub wsl_installed: bool,
    pub wslconfig_mode: Option<WslNetworkMode>,
    pub adapters: Vec<WslAdapterSubnet>,
    pub resolved_mode: WslNetworkMode,
    pub last_error: Option<String>,
}

impl WslEnvironment {
    pub fn adapter_cidrs(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .adapters
            .iter()
            .map(|a| a.subnet_cidr.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn find_adapter_for_client(&self, ip: Ipv4Addr) -> Option<&WslAdapterSubnet> {
        self.adapters.iter().find(|a| a.contains_client_ip(ip))
    }
}

pub fn is_wsl_adapter_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with("vethernet (wsl")
        || lower.contains("vethernet (wsl")
        || lower.starts_with("v ethernet (wsl")
        || lower.contains("wsl (hyper-v firewall)")
}

pub fn ipv6_prefix_matches(ip: Ipv6Addr, network: Ipv6Addr, prefix_len: u8) -> bool {
    let prefix = prefix_len.min(128) as u32;
    if prefix == 0 {
        return true;
    }
    let ip_bits = u128::from(ip);
    let net_bits = u128::from(network);
    let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
    (ip_bits & mask) == (net_bits & mask)
}

fn is_usable_ipv6_ip(ip: Ipv6Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && (ip.segments()[0] & 0xffc0) != 0xfe80
}

pub fn subnet_from_ip_prefix(
    name: &str,
    if_idx: u32,
    host_ip: Ipv4Addr,
    prefix_len: u8,
) -> Option<WslAdapterSubnet> {
    if host_ip.is_loopback()
        || host_ip.is_unspecified()
        || host_ip.is_link_local()
        || !(1..=30).contains(&prefix_len)
    {
        return None;
    }
    let mask_u32 = (!0u32).checked_shl(32 - prefix_len as u32).unwrap_or(0);
    let mask = Ipv4Addr::from(mask_u32);
    let network_ip = Ipv4Addr::from(u32::from(host_ip) & mask_u32);
    Some(WslAdapterSubnet {
        name: name.to_string(),
        if_idx,
        host_ip,
        prefix_len,
        network_ip,
        mask,
        subnet_cidr: format!("{network_ip}/{prefix_len}"),
        ipv6_subnets: Vec::new(),
    })
}

/// Parses `networkingMode` from a `.wslconfig` file body.
///
/// Only the `[wsl2]` section is considered. Keys/values are case-insensitive,
/// inline `#`/`;` comments are stripped and duplicate sections are tolerated.
pub fn parse_wslconfig_network_mode(content: &str) -> Option<WslNetworkMode> {
    let mut in_wsl2 = false;
    let mut result = None;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_wsl2 = section.eq_ignore_ascii_case("wsl2");
            continue;
        }
        if !in_wsl2 {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("networkingMode") {
            continue;
        }
        let value = strip_ini_comment(value).trim();
        let mode = if value.eq_ignore_ascii_case("mirrored") {
            Some(WslNetworkMode::Mirrored)
        } else if value.eq_ignore_ascii_case("nat") {
            Some(WslNetworkMode::Nat)
        } else if value.eq_ignore_ascii_case("virtioproxy") {
            Some(WslNetworkMode::Unknown)
        } else {
            None
        };
        if mode.is_some() {
            // Last valid occurrence wins, matching INI override semantics.
            result = mode;
        }
    }
    result
}

fn strip_ini_comment(value: &str) -> &str {
    let mut cut = value.len();
    for (idx, ch) in value.char_indices() {
        if ch == '#' || ch == ';' {
            cut = idx;
            break;
        }
    }
    &value[..cut]
}

pub fn resolve_wsl_network_mode(
    adapters: &[WslAdapterSubnet],
    wslconfig_mode: Option<WslNetworkMode>,
    wsl_installed: bool,
) -> WslNetworkMode {
    if !adapters.is_empty() {
        return WslNetworkMode::Nat;
    }
    match wslconfig_mode {
        Some(WslNetworkMode::Mirrored) => WslNetworkMode::Mirrored,
        Some(WslNetworkMode::Nat) => WslNetworkMode::Nat,
        Some(WslNetworkMode::Unknown) => WslNetworkMode::Unknown,
        Some(WslNetworkMode::NotDetected) | None => {
            if wsl_installed {
                WslNetworkMode::Nat
            } else {
                WslNetworkMode::NotDetected
            }
        }
    }
}

pub fn resolve_wsl_effective_mode(
    cfg: &WslProxyConfig,
    detected: WslNetworkMode,
    has_adapters: bool,
) -> WslEffectiveMode {
    if !cfg.enabled {
        return WslEffectiveMode::Disabled;
    }
    match cfg.mode {
        WslProxyMode::Port => WslEffectiveMode::PortOnly,
        WslProxyMode::Transparent => {
            if has_adapters {
                if cfg.port_enabled {
                    WslEffectiveMode::TransparentAndPort
                } else {
                    WslEffectiveMode::TransparentNat
                }
            } else if cfg.port_enabled {
                WslEffectiveMode::PortOnly
            } else {
                WslEffectiveMode::WaitingForWsl
            }
        }
        WslProxyMode::Auto => {
            if detected == WslNetworkMode::Mirrored {
                WslEffectiveMode::PortOnly
            } else if has_adapters {
                if cfg.port_enabled {
                    WslEffectiveMode::TransparentAndPort
                } else {
                    WslEffectiveMode::TransparentNat
                }
            } else if cfg.port_enabled {
                WslEffectiveMode::PortOnly
            } else {
                WslEffectiveMode::WaitingForWsl
            }
        }
    }
}

pub fn should_enable_wsl_mixed_port(cfg: &WslProxyConfig, detected: WslNetworkMode) -> bool {
    if !cfg.enabled {
        return false;
    }
    cfg.mode == WslProxyMode::Port
        || cfg.port_enabled
        || (cfg.mode == WslProxyMode::Auto && detected == WslNetworkMode::Mirrored)
}

/// Returns `true` when the WSL configuration reserves `cfg.port` for mixed-port
/// listening (either immediately in `Port` / `port_enabled` mode, or potentially
/// in `Auto` mode if WSL switches to Mirrored networking).
pub fn wsl_config_reserves_mixed_port(cfg: &WslProxyConfig) -> bool {
    cfg.enabled
        && (cfg.mode == WslProxyMode::Port
            || cfg.port_enabled
            || cfg.mode == WslProxyMode::Auto)
}

pub fn detect_wsl_installed() -> bool {
    let system_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    if system_root.join("System32").join("wsl.exe").is_file() {
        return true;
    }
    WSL_SERVICE_KEYS.iter().any(|key| registry_key_exists(key))
}

fn registry_key_exists(subkey: &str) -> bool {
    let wide = wide_str(subkey);
    let mut key: HKEY = std::ptr::null_mut();
    let res = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, KEY_READ, &mut key) };
    if res == NO_ERROR {
        unsafe {
            RegCloseKey(key);
        }
        true
    } else {
        false
    }
}

fn wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_registry_string(key: HKEY, value_name: &str) -> Option<(String, u32)> {
    let wide = wide_str(value_name);
    let mut value_type = 0u32;
    let mut size = 0u32;
    let res = unsafe {
        RegQueryValueExW(
            key,
            wide.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if res != NO_ERROR || size == 0 || size > 32 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let res = unsafe {
        RegQueryValueExW(
            key,
            wide.as_ptr(),
            std::ptr::null(),
            &mut value_type,
            buf.as_mut_ptr(),
            &mut size,
        )
    };
    if res != NO_ERROR {
        return None;
    }
    buf.truncate(size as usize);
    if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
        return None;
    }
    let units: Vec<u16> = buf
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .take_while(|u| *u != 0)
        .collect();
    if units.is_empty() {
        return None;
    }
    let value = String::from_utf16_lossy(&units);
    Some((value, value_type))
}

/// Enumerates real interactive user profile directories from
/// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`.
pub fn enumerate_user_profile_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let list_key = wide_str(PROFILE_LIST_KEY);
    let mut root: HKEY = std::ptr::null_mut();
    let res = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            list_key.as_ptr(),
            0,
            KEY_READ,
            &mut root,
        )
    };
    if res == NO_ERROR {
        let mut index = 0u32;
        loop {
            let mut name_buf = vec![0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let res = unsafe {
                RegEnumKeyExW(
                    root,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if res != NO_ERROR {
                break;
            }
            index += 1;
            let sid = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if !sid.starts_with("S-1-5-21-") {
                continue;
            }
            let sid_key_path = format!(r"{PROFILE_LIST_KEY}\{sid}");
            let sid_key_wide = wide_str(&sid_key_path);
            let mut sid_key: HKEY = std::ptr::null_mut();
            let res = unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    sid_key_wide.as_ptr(),
                    0,
                    KEY_READ,
                    &mut sid_key,
                )
            };
            if res != NO_ERROR {
                continue;
            }
            let profile = read_registry_string(sid_key, "ProfileImagePath").map(|(value, kind)| {
                let expanded = if kind == REG_EXPAND_SZ {
                    expand_system_drive(&value)
                } else {
                    value
                };
                PathBuf::from(expanded)
            });
            unsafe {
                RegCloseKey(sid_key);
            }
            if let Some(path) = profile {
                let lower = path.to_string_lossy().to_ascii_lowercase();
                if lower.contains("systemprofile")
                    || lower.contains(r"\windows\system32")
                    || lower.contains(r"\default")
                {
                    continue;
                }
                out.push(path);
            }
        }
        unsafe {
            RegCloseKey(root);
        }
    }

    if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        let lower = profile.to_string_lossy().to_ascii_lowercase();
        if !lower.contains("systemprofile") && profile.is_dir() && !out.contains(&profile) {
            out.push(profile);
        }
    }
    out.sort();
    out.dedup();
    out
}

fn expand_system_drive(raw: &str) -> String {
    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    raw.replace("%SystemDrive%", &system_drive)
        .replace("%systemdrive%", &system_drive)
}

fn has_reparse_point(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    std::fs::symlink_metadata(path)
        .map(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
        .unwrap_or(true)
}

fn path_has_reparse_ancestor(path: &Path) -> bool {
    let mut current = path.parent();
    while let Some(parent) = current {
        if parent.as_os_str().is_empty() {
            break;
        }
        if has_reparse_point(parent) {
            return true;
        }
        current = parent.parent();
    }
    false
}

/// Reads `.wslconfig` from a profile directory, rejecting symlink/reparse points
/// and bounding the file size to 64 KiB.
pub fn read_wslconfig_network_mode_from_profile(profile: &Path) -> Option<WslNetworkMode> {
    let path = profile.join(".wslconfig");
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || has_reparse_point(&path) || path_has_reparse_ancestor(&path) {
        return None;
    }
    if meta.len() > MAX_WSLCONFIG_BYTES {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    parse_wslconfig_network_mode(&text)
}

pub fn detect_wslconfig_network_mode() -> Option<WslNetworkMode> {
    // Prefer an explicit mirrored mode across user profiles; WSL uses the
    // invoking user's `.wslconfig`, but System Session 0 cannot resolve that
    // reliably, so a mirrored declaration is treated as authoritative.
    let mut fallback = None;
    for profile in enumerate_user_profile_dirs() {
        if let Some(mode) = read_wslconfig_network_mode_from_profile(&profile) {
            if mode == WslNetworkMode::Mirrored {
                return Some(mode);
            }
            if fallback.is_none() {
                fallback = Some(mode);
            }
        }
    }
    fallback
}

fn enumerate_active_wsl_adapters() -> Result<Vec<WslAdapterSubnet>, u32> {
    let mut size: u32 = 0;
    let first = unsafe {
        GetAdaptersAddresses(
            AF_INET as u32,
            GAA_FLAG_INCLUDE_PREFIX,
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if first == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if first != ERROR_BUFFER_OVERFLOW || size == 0 {
        return Err(first);
    }

    for _ in 0..MAX_ADAPTER_RETRIES {
        let alloc = (size as usize).saturating_add(ADAPTER_HEADROOM_BYTES);
        if alloc > MAX_ADAPTER_BUFFER_BYTES {
            return Err(ERROR_BUFFER_OVERFLOW);
        }
        let mut buf = vec![0u64; alloc.div_ceil(8)];
        let mut buf_size = (buf.len() * 8) as u32;
        let res = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_size,
            )
        };
        match res {
            NO_ERROR => {
                let mut adapters = Vec::new();
                let mut current = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
                let mut guard = 0usize;
                while !current.is_null() && guard < 4096 {
                    guard += 1;
                    let adapter = unsafe { &*current };
                    let friendly = unsafe { pwstr_to_string(adapter.FriendlyName) };
                    let description = unsafe { pwstr_to_string(adapter.Description) };
                    let display_name = if !friendly.trim().is_empty() {
                        friendly.clone()
                    } else {
                        description.clone()
                    };
                    if adapter.OperStatus == IfOperStatusUp
                        && (is_wsl_adapter_name(&friendly) || is_wsl_adapter_name(&description))
                    {
                        let if_idx = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
                        let mut unicast = adapter.FirstUnicastAddress;
                        let mut u_guard = 0usize;
                        while !unicast.is_null() && u_guard < 64 {
                            u_guard += 1;
                            let item = unsafe { &*unicast };
                            if let Some((ip, prefix)) = unsafe { unicast_ipv4(item) } {
                                if let Some(subnet) =
                                    subnet_from_ip_prefix(&display_name, if_idx, ip, prefix)
                                {
                                    if !adapters.iter().any(|a: &WslAdapterSubnet| {
                                        a.if_idx == subnet.if_idx && a.host_ip == subnet.host_ip
                                    }) {
                                        adapters.push(subnet);
                                    }
                                }
                            }
                            unicast = item.Next;
                        }
                    }
                    current = adapter.Next;
                }
                merge_ipv6_subnets(&mut adapters);
                adapters.sort_by_key(|a| (a.if_idx, u32::from(a.host_ip)));
                adapters.dedup_by_key(|a| (a.if_idx, a.host_ip));
                return Ok(adapters);
            }
            ERROR_NO_DATA => return Ok(Vec::new()),
            ERROR_BUFFER_OVERFLOW => {
                if buf_size == 0 {
                    return Err(ERROR_BUFFER_OVERFLOW);
                }
                size = buf_size.max(size.saturating_add(ADAPTER_HEADROOM_BYTES as u32));
            }
            other => return Err(other),
        }
    }
    Err(ERROR_BUFFER_OVERFLOW)
}

fn merge_ipv6_subnets(adapters: &mut [WslAdapterSubnet]) {
    if adapters.is_empty() {
        return;
    }
    let subnets = match enumerate_wsl_ipv6_subnets() {
        Ok(list) => list,
        Err(_) => return,
    };
    for (name, if_idx, ip, prefix) in subnets {
        if !is_usable_ipv6_ip(ip) || prefix > 128 {
            continue;
        }
        let Some(adapter) = adapters
            .iter_mut()
            .find(|a| a.if_idx == if_idx || a.name.eq_ignore_ascii_case(&name))
        else {
            continue;
        };
        if !adapter.ipv6_subnets.iter().any(|(existing, _)| *existing == ip) {
            adapter.ipv6_subnets.push((ip, prefix));
        }
    }
    for adapter in adapters.iter_mut() {
        adapter.ipv6_subnets.sort();
        adapter.ipv6_subnets.dedup();
    }
}

fn enumerate_wsl_ipv6_subnets() -> Result<Vec<(String, u32, Ipv6Addr, u8)>, u32> {
    let mut size: u32 = 0;
    let first = unsafe {
        GetAdaptersAddresses(
            AF_INET6 as u32,
            GAA_FLAG_INCLUDE_PREFIX,
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if first == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if first != ERROR_BUFFER_OVERFLOW || size == 0 {
        return Err(first);
    }
    for _ in 0..MAX_ADAPTER_RETRIES {
        let alloc = (size as usize).saturating_add(ADAPTER_HEADROOM_BYTES);
        if alloc > MAX_ADAPTER_BUFFER_BYTES {
            return Err(ERROR_BUFFER_OVERFLOW);
        }
        let mut buf = vec![0u64; alloc.div_ceil(8)];
        let mut buf_size = (buf.len() * 8) as u32;
        let res = unsafe {
            GetAdaptersAddresses(
                AF_INET6 as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_size,
            )
        };
        match res {
            NO_ERROR => {
                let mut out = Vec::new();
                let mut current = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
                let mut guard = 0usize;
                while !current.is_null() && guard < 4096 {
                    guard += 1;
                    let adapter = unsafe { &*current };
                    let friendly = unsafe { pwstr_to_string(adapter.FriendlyName) };
                    let description = unsafe { pwstr_to_string(adapter.Description) };
                    if adapter.OperStatus == IfOperStatusUp
                        && (is_wsl_adapter_name(&friendly) || is_wsl_adapter_name(&description))
                    {
                        let display_name = if !friendly.trim().is_empty() {
                            friendly
                        } else {
                            description
                        };
                        let if_idx = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
                        let mut unicast = adapter.FirstUnicastAddress;
                        let mut u_guard = 0usize;
                        while !unicast.is_null() && u_guard < 64 {
                            u_guard += 1;
                            let item = unsafe { &*unicast };
                            if let Some((ip, prefix)) = unsafe { unicast_ipv6(item) } {
                                if is_usable_ipv6_ip(ip) {
                                    out.push((display_name.clone(), if_idx, ip, prefix));
                                }
                            }
                            unicast = item.Next;
                        }
                    }
                    current = adapter.Next;
                }
                out.sort_by_key(|(_, if_idx, ip, prefix)| (*if_idx, u128::from(*ip), *prefix));
                out.dedup_by_key(|(_, if_idx, ip, _)| (*if_idx, *ip));
                return Ok(out);
            }
            ERROR_NO_DATA => return Ok(Vec::new()),
            ERROR_BUFFER_OVERFLOW => {
                if buf_size == 0 {
                    return Err(ERROR_BUFFER_OVERFLOW);
                }
                size = buf_size.max(size.saturating_add(ADAPTER_HEADROOM_BYTES as u32));
            }
            other => return Err(other),
        }
    }
    Err(ERROR_BUFFER_OVERFLOW)
}

unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 && len < 512 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

unsafe fn unicast_ipv4(item: &IP_ADAPTER_UNICAST_ADDRESS_LH) -> Option<(Ipv4Addr, u8)> {
    let sockaddr = item.Address.lpSockaddr;
    if sockaddr.is_null()
        || item.Address.iSockaddrLength < std::mem::size_of::<SOCKADDR_IN>() as i32
    {
        return None;
    }
    let addr = &*(sockaddr as *const SOCKADDR_IN);
    if addr.sin_family != AF_INET as u16 {
        return None;
    }
    let octets = addr.sin_addr.S_un.S_addr.to_ne_bytes();
    Some((Ipv4Addr::from(octets), item.OnLinkPrefixLength))
}

unsafe fn unicast_ipv6(item: &IP_ADAPTER_UNICAST_ADDRESS_LH) -> Option<(Ipv6Addr, u8)> {
    let sockaddr = item.Address.lpSockaddr;
    if sockaddr.is_null()
        || item.Address.iSockaddrLength < std::mem::size_of::<SOCKADDR_IN6>() as i32
    {
        return None;
    }
    let addr = &*(sockaddr as *const SOCKADDR_IN6);
    if addr.sin6_family != AF_INET6 as u16 {
        return None;
    }
    let octets = addr.sin6_addr.u.Byte;
    Some((Ipv6Addr::from(octets), item.OnLinkPrefixLength))
}

pub fn detect_wsl_environment() -> WslEnvironment {
    let (adapters, adapter_error) = match enumerate_active_wsl_adapters() {
        Ok(list) => (list, None),
        Err(code) => (
            Vec::new(),
            Some(format!(
                "WSL adapter enumeration failed (Win32 error {code})"
            )),
        ),
    };
    let wsl_installed = detect_wsl_installed();
    let wslconfig_mode = detect_wslconfig_network_mode();
    let resolved_mode = resolve_wsl_network_mode(&adapters, wslconfig_mode, wsl_installed);
    WslEnvironment {
        wsl_installed,
        wslconfig_mode,
        adapters,
        resolved_mode,
        last_error: adapter_error,
    }
}

pub fn build_runtime_status(
    cfg: &WslProxyConfig,
    env: &WslEnvironment,
    target_stale: bool,
    firewall_rule_synced: bool,
    active_port: Option<u16>,
    active_listen_ips: Vec<String>,
    transparent_active: bool,
    last_error: Option<String>,
) -> WslRuntimeStatus {
    WslRuntimeStatus {
        wsl_installed: env.wsl_installed,
        detected_network_mode: env.resolved_mode,
        effective_mode: resolve_wsl_effective_mode(
            cfg,
            env.resolved_mode,
            !env.adapters.is_empty(),
        ),
        adapters: env.adapters.iter().map(WslAdapterSubnet::to_info).collect(),
        transparent_active,
        active_port,
        active_listen_ips,
        firewall_rule_synced,
        target_stale,
        last_error: last_error.or_else(|| env.last_error.clone()),
    }
}

/// Clears transient runtime fields while preserving the user-visible WSL config.
pub fn disabled_status(env: &WslEnvironment) -> WslRuntimeStatus {
    WslRuntimeStatus {
        wsl_installed: env.wsl_installed,
        detected_network_mode: env.resolved_mode,
        effective_mode: WslEffectiveMode::Disabled,
        adapters: env.adapters.iter().map(WslAdapterSubnet::to_info).collect(),
        transparent_active: false,
        active_port: None,
        active_listen_ips: Vec::new(),
        firewall_rule_synced: false,
        target_stale: false,
        last_error: env.last_error.clone(),
    }
}

/// Best-effort cleanup helper for WSL runtime state associated with an engine stop.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_subnet_matching_rejects_link_local_and_matches_prefix() {
        let mut subnet = subnet_from_ip_prefix(
            "vEthernet (WSL)",
            17,
            Ipv4Addr::new(172, 20, 112, 1),
            20,
        )
        .unwrap();
        let network: Ipv6Addr = "fd00:1234:5678::".parse().unwrap();
        subnet.ipv6_subnets.push((network, 48));

        assert!(subnet.contains_client_ipv6("fd00:1234:5678::abcd".parse().unwrap()));
        assert!(!subnet.contains_client_ipv6("fd00:1234:9999::1".parse().unwrap()));
        assert!(!subnet.contains_client_ipv6("fe80::1".parse().unwrap()));
        assert!(!subnet.contains_client_ipv6(Ipv6Addr::LOCALHOST));
        assert!(!subnet.contains_client_ipv6("ff02::1".parse().unwrap()));

        assert!(ipv6_prefix_matches(
            "2001:db8::1".parse().unwrap(),
            "2001:db8::".parse().unwrap(),
            32
        ));
        assert!(!ipv6_prefix_matches(
            "2001:db9::1".parse().unwrap(),
            "2001:db8::".parse().unwrap(),
            32
        ));
        assert!(ipv6_prefix_matches(
            "2001:db8::1".parse().unwrap(),
            "::".parse().unwrap(),
            0
        ));
    }

    #[test]
    fn enumerate_active_wsl_adapters_and_ipv6_succeed_against_live_windows_api() {
        let adapters = enumerate_active_wsl_adapters()
            .expect("live GetAdaptersAddresses(AF_INET) WSL enumeration should succeed");
        let _ipv6 = enumerate_wsl_ipv6_subnets()
            .expect("live GetAdaptersAddresses(AF_INET6) WSL enumeration should succeed");
        let env = detect_wsl_environment();
        assert!(
            env.last_error.is_none(),
            "live WSL environment detection should not report an adapter error: {:?}",
            env.last_error
        );
        for adapter in adapters {
            assert!(!adapter.host_ip.is_loopback());
            assert!(!adapter.host_ip.is_unspecified());
        }
    }

    #[test]
    fn wsl_config_reservation_covers_auto_port_and_port_enabled_but_not_pure_transparent() {
        let mut cfg = WslProxyConfig::default();
        assert!(!wsl_config_reserves_mixed_port(&cfg));
        cfg.enabled = true;
        cfg.mode = WslProxyMode::Transparent;
        cfg.port_enabled = false;
        assert!(!wsl_config_reserves_mixed_port(&cfg));
        cfg.port_enabled = true;
        assert!(wsl_config_reserves_mixed_port(&cfg));
        cfg.port_enabled = false;
        cfg.mode = WslProxyMode::Auto;
        assert!(wsl_config_reserves_mixed_port(&cfg));
        cfg.mode = WslProxyMode::Port;
        assert!(wsl_config_reserves_mixed_port(&cfg));
        cfg.enabled = false;
        cfg.mode = WslProxyMode::Auto;
        assert!(!wsl_config_reserves_mixed_port(&cfg));
    }

    #[test]
    fn wslconfig_parsing_handles_comments_case_and_sections() {
        let text = r#"
# top-level comment
[wsl2]
memory=8GB
networkingMode = Mirrored # inline comment
[experimental]
autoMemoryReclaim=gradual
"#;
        assert_eq!(
            parse_wslconfig_network_mode(text),
            Some(WslNetworkMode::Mirrored)
        );

        assert_eq!(
            parse_wslconfig_network_mode("[WSL2]\nNETWORKINGMODE=nat\n"),
            Some(WslNetworkMode::Nat)
        );
        assert_eq!(
            parse_wslconfig_network_mode("[wsl2]\nnetworkingMode=virtioProxy ; note\n"),
            Some(WslNetworkMode::Unknown)
        );
        // Value from a different section must be ignored.
        assert_eq!(
            parse_wslconfig_network_mode("[experimental]\nnetworkingMode=mirrored\n"),
            None
        );
        assert_eq!(parse_wslconfig_network_mode(""), None);
        assert_eq!(
            parse_wslconfig_network_mode("[wsl2]\nnetworkingMode=bogus\n"),
            None
        );
    }

    #[test]
    fn wsl_adapter_name_matching_is_case_insensitive_and_scoped() {
        assert!(is_wsl_adapter_name("vEthernet (WSL)"));
        assert!(is_wsl_adapter_name("vEthernet (WSL (Hyper-V firewall))"));
        assert!(is_wsl_adapter_name("VEthernet (WSLCore)"));
        assert!(!is_wsl_adapter_name("Ethernet"));
        assert!(!is_wsl_adapter_name("vEthernet (Default Switch)"));
    }

    #[test]
    fn subnet_math_rejects_invalid_addresses_and_computes_cidr() {
        let subnet =
            subnet_from_ip_prefix("vEthernet (WSL)", 17, Ipv4Addr::new(172, 20, 112, 1), 20)
                .expect("valid RFC1918 host/prefix");
        assert_eq!(subnet.network_ip, Ipv4Addr::new(172, 20, 112, 0));
        assert_eq!(subnet.mask, Ipv4Addr::new(255, 255, 240, 0));
        assert_eq!(subnet.subnet_cidr, "172.20.112.0/20");
        assert!(subnet.contains_client_ip(Ipv4Addr::new(172, 20, 118, 42)));
        assert!(!subnet.contains_client_ip(Ipv4Addr::new(172, 20, 112, 1)));
        assert!(!subnet.contains_client_ip(Ipv4Addr::new(10, 0, 0, 2)));

        assert!(
            subnet_from_ip_prefix("vEthernet (WSL)", 1, Ipv4Addr::new(169, 254, 1, 1), 16)
                .is_none()
        );
        assert!(
            subnet_from_ip_prefix("vEthernet (WSL)", 1, Ipv4Addr::new(192, 168, 1, 1), 31)
                .is_none()
        );
        assert!(subnet_from_ip_prefix("vEthernet (WSL)", 1, Ipv4Addr::LOCALHOST, 8).is_none());
    }

    #[test]
    fn network_mode_resolution_prefers_live_adapters_then_wslconfig() {
        let adapter =
            subnet_from_ip_prefix("vEthernet (WSL)", 7, Ipv4Addr::new(172, 24, 0, 1), 20).unwrap();
        assert_eq!(
            resolve_wsl_network_mode(&[adapter], Some(WslNetworkMode::Mirrored), true),
            WslNetworkMode::Nat
        );
        assert_eq!(
            resolve_wsl_network_mode(&[], Some(WslNetworkMode::Mirrored), true),
            WslNetworkMode::Mirrored
        );
        assert_eq!(
            resolve_wsl_network_mode(&[], Some(WslNetworkMode::Nat), true),
            WslNetworkMode::Nat
        );
        assert_eq!(
            resolve_wsl_network_mode(&[], None, true),
            WslNetworkMode::Nat
        );
        assert_eq!(
            resolve_wsl_network_mode(&[], None, false),
            WslNetworkMode::NotDetected
        );
    }

    #[test]
    fn effective_mode_resolution_matches_spec() {
        let mut cfg = WslProxyConfig::default();
        assert_eq!(
            resolve_wsl_effective_mode(&cfg, WslNetworkMode::Nat, true),
            WslEffectiveMode::Disabled
        );

        cfg.enabled = true;
        cfg.mode = WslProxyMode::Transparent;
        assert_eq!(
            resolve_wsl_effective_mode(&cfg, WslNetworkMode::Nat, true),
            WslEffectiveMode::TransparentNat
        );
        cfg.port_enabled = true;
        assert_eq!(
            resolve_wsl_effective_mode(&cfg, WslNetworkMode::Nat, true),
            WslEffectiveMode::TransparentAndPort
        );
        assert_eq!(
            resolve_wsl_effective_mode(&cfg, WslNetworkMode::Nat, false),
            WslEffectiveMode::PortOnly
        );

        cfg.mode = WslProxyMode::Port;
        assert_eq!(
            resolve_wsl_effective_mode(&cfg, WslNetworkMode::Nat, true),
            WslEffectiveMode::PortOnly
        );

        cfg.mode = WslProxyMode::Auto;
        cfg.port_enabled = false;
        assert_eq!(
            resolve_wsl_effective_mode(&cfg, WslNetworkMode::Mirrored, false),
            WslEffectiveMode::PortOnly
        );
        assert_eq!(
            resolve_wsl_effective_mode(&cfg, WslNetworkMode::Nat, false),
            WslEffectiveMode::WaitingForWsl
        );
        assert_eq!(
            resolve_wsl_effective_mode(&cfg, WslNetworkMode::Nat, true),
            WslEffectiveMode::TransparentNat
        );
    }

    #[test]
    fn mixed_port_enablement_tracks_mode_and_port_toggle() {
        let mut cfg = WslProxyConfig::default();
        assert!(!should_enable_wsl_mixed_port(&cfg, WslNetworkMode::Nat));
        cfg.enabled = true;
        assert!(!should_enable_wsl_mixed_port(&cfg, WslNetworkMode::Nat));
        assert!(should_enable_wsl_mixed_port(&cfg, WslNetworkMode::Mirrored));
        cfg.mode = WslProxyMode::Port;
        assert!(should_enable_wsl_mixed_port(&cfg, WslNetworkMode::Nat));
        cfg.mode = WslProxyMode::Transparent;
        cfg.port_enabled = true;
        assert!(should_enable_wsl_mixed_port(&cfg, WslNetworkMode::Nat));
    }

    #[test]
    fn wslconfig_reader_rejects_missing_and_oversized_files() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-wsl-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_wslconfig_network_mode_from_profile(&dir), None);

        let path = dir.join(".wslconfig");
        std::fs::write(&path, "[wsl2]\nnetworkingMode=mirrored\n").unwrap();
        assert_eq!(
            read_wslconfig_network_mode_from_profile(&dir),
            Some(WslNetworkMode::Mirrored)
        );

        let big = vec![b'a'; (MAX_WSLCONFIG_BYTES + 1) as usize];
        std::fs::write(&path, big).unwrap();
        assert_eq!(read_wslconfig_network_mode_from_profile(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
