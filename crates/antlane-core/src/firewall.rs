use anyhow::{anyhow, bail, Context, Result};
use std::ffi::c_void;
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::time::{Duration, Instant};
use tracing::debug;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

pub const RELAY_FIREWALL_RULE_NAME: &str = "Antlane Service Transparent Relay";
pub const WSL_MIXED_TCP_FIREWALL_RULE_NAME: &str = "Antlane WSL Mixed Proxy (TCP)";
pub const WSL_MIXED_UDP_FIREWALL_RULE_NAME: &str = "Antlane WSL Mixed Proxy (UDP)";
pub const CUSTOM_LISTENERS_LAN_TCP_FIREWALL_RULE_NAME: &str =
    "Antlane Custom Inbound Listeners (TCP)";
pub const CUSTOM_LISTENERS_LAN_UDP_FIREWALL_RULE_NAME: &str =
    "Antlane Custom Inbound Listeners (UDP)";

const CUSTOM_LISTENERS_LAN_REMOTE_IP: &str =
    "localsubnet,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10";

const RELAY_FIREWALL_RULE_DESCRIPTION: &str =
    "Allows reflected local transparent proxy traffic for AntlaneService";
const NETSH_TIMEOUT: Duration = Duration::from_secs(5);
const CP_OEMCP: u32 = 1;

#[link(name = "kernel32")]
extern "system" {
    fn MultiByteToWideChar(
        code_page: u32,
        dw_flags: u32,
        lp_multi_byte_str: *const u8,
        cb_multi_byte: i32,
        lp_wide_char_str: *mut u16,
        cch_wide_char: i32,
    ) -> i32;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NetshOutcome {
    success: bool,
    exit_code: Option<i32>,
    detail: String,
}

/// Strips Windows `\\?\` and `\\?\UNC\` verbatim prefixes while preserving original casing.
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
    {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

fn validate_firewall_program_path(exe_path: &Path) -> Result<String> {
    let clean = strip_verbatim_prefix(exe_path);
    let raw = clean.to_string_lossy();
    if raw.chars().any(|c| c.is_control()) {
        bail!("Firewall program path contains invalid control characters");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Firewall program path cannot be empty");
    }
    if crate::wfp::has_parent_traversal(&clean) {
        bail!("Firewall program path cannot contain '..' traversal");
    }
    let normalized = trimmed.replace('/', "\\");
    if normalized.starts_with(r"\\") {
        bail!("Firewall program path cannot be a UNC path");
    }
    let bytes = normalized.as_bytes();
    if !(bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\')
    {
        bail!("Firewall program path must be a local drive absolute path: {trimmed}");
    }
    if !normalized.to_ascii_lowercase().ends_with(".exe") {
        bail!("Firewall program path must point to an .exe executable: {trimmed}");
    }
    Ok(normalized)
}

fn build_delete_relay_rule_args() -> Vec<String> {
    vec![
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        format!("name={RELAY_FIREWALL_RULE_NAME}"),
    ]
}

fn validate_wsl_subnet_cidrs(subnet_cidrs: &[String]) -> Result<String> {
    if subnet_cidrs.is_empty() {
        bail!("WSL firewall rules require at least one WSL subnet CIDR");
    }
    let mut valid = Vec::with_capacity(subnet_cidrs.len());
    for raw in subnet_cidrs {
        let trimmed = raw.trim();
        let Some((ip_part, prefix_part)) = trimmed.split_once('/') else {
            bail!("Invalid WSL subnet CIDR: {trimmed}");
        };
        let ip: std::net::Ipv4Addr = ip_part
            .parse()
            .with_context(|| format!("Invalid WSL subnet IPv4 address: {trimmed}"))?;
        let prefix: u8 = prefix_part
            .parse()
            .with_context(|| format!("Invalid WSL subnet prefix: {trimmed}"))?;
        if prefix == 0 || prefix > 32 {
            bail!("Invalid WSL subnet prefix length: {trimmed}");
        }
        if ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
        {
            bail!("WSL subnet CIDR must be a usable local IPv4 subnet: {trimmed}");
        }
        valid.push(format!("{ip}/{prefix}"));
    }
    valid.sort();
    valid.dedup();
    Ok(valid.join(","))
}

fn build_delete_wsl_mixed_rule_args(rule_name: &str) -> Vec<String> {
    vec![
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        format!("name={rule_name}"),
    ]
}

fn build_add_wsl_mixed_rule_args(
    mihomo_exe: &Path,
    port: u16,
    protocol: &str,
    subnet_cidrs: &[String],
) -> Result<Vec<String>> {
    if port == 0 {
        bail!("Firewall WSL mixed port must be non-zero");
    }
    let clean_exe = validate_firewall_program_path(mihomo_exe)?;
    let remote_ip = validate_wsl_subnet_cidrs(subnet_cidrs)?;
    let protocol = protocol.trim().to_ascii_uppercase();
    if protocol != "TCP" && protocol != "UDP" {
        bail!("WSL mixed firewall protocol must be TCP or UDP");
    }
    let rule_name = if protocol == "TCP" {
        WSL_MIXED_TCP_FIREWALL_RULE_NAME
    } else {
        WSL_MIXED_UDP_FIREWALL_RULE_NAME
    };
    Ok(vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={rule_name}"),
        "dir=in".into(),
        "action=allow".into(),
        format!("program={clean_exe}"),
        format!("protocol={protocol}"),
        format!("localport={port}"),
        "profile=any".into(),
        "enable=yes".into(),
        format!("remoteip={remote_ip}"),
        "description=Allows WSL 2 clients to reach the Antlane WSL mixed proxy".into(),
    ])
}

fn ensure_wsl_mixed_inbound_rules_with<F>(
    mihomo_exe: &Path,
    port: u16,
    subnet_cidrs: &[String],
    mut runner: F,
) -> Result<()>
where
    F: FnMut(&[String]) -> Result<NetshOutcome>,
{
    // Validate everything before issuing any netsh command.
    let tcp_args = build_add_wsl_mixed_rule_args(mihomo_exe, port, "TCP", subnet_cidrs)?;
    let udp_args = build_add_wsl_mixed_rule_args(mihomo_exe, port, "UDP", subnet_cidrs)?;

    for rule_name in [
        WSL_MIXED_TCP_FIREWALL_RULE_NAME,
        WSL_MIXED_UDP_FIREWALL_RULE_NAME,
    ] {
        let outcome = runner(&build_delete_wsl_mixed_rule_args(rule_name))?;
        if !outcome.success {
            debug!(
                "Pre-cleanup delete of WSL firewall rule '{}' returned {:?}: {}",
                rule_name, outcome.exit_code, outcome.detail
            );
        }
    }

    for args in [&tcp_args, &udp_args] {
        let outcome = runner(args)?;
        if !outcome.success {
            let code = outcome
                .exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unknown".into());
            let detail = if outcome.detail.is_empty() {
                "no output".to_string()
            } else {
                outcome.detail
            };
            return Err(anyhow!(
                "netsh advfirewall add WSL mixed rule failed (exit={code}): {detail}"
            ));
        }
    }
    Ok(())
}

fn remove_wsl_mixed_inbound_rules_with<F>(mut runner: F) -> Result<bool>
where
    F: FnMut(&[String]) -> Result<NetshOutcome>,
{
    let mut removed_any = false;
    for rule_name in [
        WSL_MIXED_TCP_FIREWALL_RULE_NAME,
        WSL_MIXED_UDP_FIREWALL_RULE_NAME,
    ] {
        let outcome = runner(&build_delete_wsl_mixed_rule_args(rule_name))?;
        if outcome.success {
            removed_any = true;
        } else {
            debug!(
                "netsh advfirewall delete WSL rule '{}' returned {:?}: {}",
                rule_name, outcome.exit_code, outcome.detail
            );
        }
    }
    Ok(removed_any)
}

fn normalize_custom_listener_ports(ports: &[u16]) -> Vec<u16> {
    let mut normalized: Vec<u16> = ports.iter().copied().filter(|&p| p > 0).collect();
    normalized.sort_unstable();
    normalized.dedup();
    normalized
}

fn build_delete_custom_listeners_rule_args(rule_name: &str) -> Vec<String> {
    vec![
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        format!("name={rule_name}"),
    ]
}

fn build_add_custom_listeners_rule_args(
    mihomo_exe: &Path,
    ports: &[u16],
    protocol: &str,
) -> Result<Vec<String>> {
    let clean_exe = validate_firewall_program_path(mihomo_exe)?;
    let normalized = normalize_custom_listener_ports(ports);
    if normalized.is_empty() {
        bail!("Custom inbound listener firewall rule requires at least one non-zero port");
    }
    let protocol = protocol.trim().to_ascii_uppercase();
    if protocol != "TCP" && protocol != "UDP" {
        bail!("Custom inbound listener firewall protocol must be TCP or UDP");
    }
    let rule_name = if protocol == "TCP" {
        CUSTOM_LISTENERS_LAN_TCP_FIREWALL_RULE_NAME
    } else {
        CUSTOM_LISTENERS_LAN_UDP_FIREWALL_RULE_NAME
    };
    let port_csv = normalized
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    Ok(vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={rule_name}"),
        "dir=in".into(),
        "action=allow".into(),
        format!("program={clean_exe}"),
        format!("protocol={protocol}"),
        format!("localport={port_csv}"),
        "profile=any".into(),
        "enable=yes".into(),
        format!("remoteip={CUSTOM_LISTENERS_LAN_REMOTE_IP}"),
        "description=Allows LAN clients to reach Antlane custom inbound listeners".into(),
    ])
}

fn ensure_custom_listeners_lan_inbound_rules_with<F, E>(
    mihomo_exe: &Path,
    tcp_ports: &[u16],
    udp_ports: &[u16],
    mut runner: F,
    mut rule_exists: E,
) -> Result<()>
where
    F: FnMut(&[String]) -> Result<NetshOutcome>,
    E: FnMut(&str) -> Result<bool>,
{
    // Validate executable path and build add arguments before deleting any existing rules.
    let _ = validate_firewall_program_path(mihomo_exe)?;
    let tcp_norm = normalize_custom_listener_ports(tcp_ports);
    let udp_norm = normalize_custom_listener_ports(udp_ports);
    let tcp_args = if tcp_norm.is_empty() {
        None
    } else {
        Some(build_add_custom_listeners_rule_args(
            mihomo_exe, &tcp_norm, "TCP",
        )?)
    };
    let udp_args = if udp_norm.is_empty() {
        None
    } else {
        Some(build_add_custom_listeners_rule_args(
            mihomo_exe, &udp_norm, "UDP",
        )?)
    };

    let _ = remove_custom_listeners_lan_inbound_rules_with(&mut runner, &mut rule_exists)?;

    for args in [tcp_args, udp_args].into_iter().flatten() {
        let outcome = runner(&args)?;
        if !outcome.success {
            let code = outcome
                .exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unknown".into());
            let detail = if outcome.detail.is_empty() {
                "no output".to_string()
            } else {
                outcome.detail
            };
            return Err(anyhow!(
                "netsh advfirewall add custom inbound listener rule failed (exit={code}): {detail}"
            ));
        }
    }
    Ok(())
}

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

// {E2B3C97F-6AE1-41AC-817A-F6F92166D7DD}
const CLSID_NET_FW_POLICY2: Guid = Guid {
    data1: 0xE2B3_C97F,
    data2: 0x6AE1,
    data3: 0x41AC,
    data4: [0x81, 0x7A, 0xF6, 0xF9, 0x21, 0x66, 0xD7, 0xDD],
};

// {98325047-C671-4174-8D81-DEFCD3F03186}
const IID_INET_FW_POLICY2: Guid = Guid {
    data1: 0x9832_5047,
    data2: 0xC671,
    data3: 0x4174,
    data4: [0x8D, 0x81, 0xDE, 0xFC, 0xD3, 0xF0, 0x31, 0x86],
};

const COINIT_MULTITHREADED: u32 = 0x0;
const CLSCTX_INPROC_SERVER: u32 = 0x1;
const S_OK: i32 = 0;
const S_FALSE: i32 = 1;
const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
const HRESULT_FILE_NOT_FOUND: i32 = 0x8007_0002u32 as i32;

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(
        rclsid: *const Guid,
        p_unk_outer: *mut c_void,
        dw_cls_context: u32,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32;
}

#[link(name = "oleaut32")]
extern "system" {
    fn SysAllocStringLen(str_in: *const u16, ui: u32) -> *mut u16;
    fn SysFreeString(bstr_string: *mut u16);
}

struct ComInitGuard {
    should_uninit: bool,
}

impl ComInitGuard {
    fn init() -> Result<Self> {
        let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(anyhow!("CoInitializeEx failed: HRESULT 0x{:08X}", hr as u32))
        }
    }
}

impl Drop for ComInitGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe { CoUninitialize() };
        }
    }
}

struct ComPtr(*mut c_void);

impl Drop for ComPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let vtbl = *(self.0 as *const *const usize);
                let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*vtbl.add(2));
                release(self.0);
            }
        }
    }
}

struct Bstr(*mut u16);

impl Bstr {
    fn from_str(s: &str) -> Result<Self> {
        let utf16: Vec<u16> = s.encode_utf16().collect();
        let len = u32::try_from(utf16.len()).context("BSTR length overflow")?;
        let ptr = unsafe { SysAllocStringLen(utf16.as_ptr(), len) };
        if ptr.is_null() {
            bail!("SysAllocStringLen returned null");
        }
        Ok(Self(ptr))
    }
}

impl Drop for Bstr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { SysFreeString(self.0) };
        }
    }
}

/// Checks whether a Windows Firewall rule exists by exact name via the COM `INetFwPolicy2` API.
/// Returns `Ok(false)` strictly when `INetFwRules::Item` returns `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`.
fn win_firewall_rule_exists(rule_name: &str) -> Result<bool> {
    let _com = ComInitGuard::init()?;

    let mut policy_raw: *mut c_void = ptr::null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_NET_FW_POLICY2,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_INET_FW_POLICY2,
            &mut policy_raw,
        )
    };
    if hr < 0 || policy_raw.is_null() {
        bail!(
            "CoCreateInstance(NetFwPolicy2) failed: HRESULT 0x{:08X}",
            hr as u32
        );
    }
    let policy = ComPtr(policy_raw);

    // INetFwPolicy2::get_Rules is vtable slot 18 (3 IUnknown + 4 IDispatch + 11 policy props).
    let mut rules_raw: *mut c_void = ptr::null_mut();
    let hr = unsafe {
        let vtbl = *(policy.0 as *const *const usize);
        let get_rules: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vtbl.add(18));
        get_rules(policy.0, &mut rules_raw)
    };
    if hr < 0 || rules_raw.is_null() {
        bail!(
            "INetFwPolicy2::get_Rules failed: HRESULT 0x{:08X}",
            hr as u32
        );
    }
    let rules = ComPtr(rules_raw);

    let bstr_name = Bstr::from_str(rule_name)?;
    // INetFwRules::Item is vtable slot 10 (3 IUnknown + 4 IDispatch + get_Count + Add + Remove).
    let mut item_raw: *mut c_void = ptr::null_mut();
    let hr = unsafe {
        let vtbl = *(rules.0 as *const *const usize);
        let item: unsafe extern "system" fn(*mut c_void, *const u16, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vtbl.add(10));
        item(rules.0, bstr_name.0, &mut item_raw)
    };
    let _item = ComPtr(item_raw);
    if hr == S_OK {
        Ok(true)
    } else if hr == HRESULT_FILE_NOT_FOUND {
        Ok(false)
    } else {
        Err(anyhow!(
            "INetFwRules::Item('{rule_name}') failed: HRESULT 0x{:08X}",
            hr as u32
        ))
    }
}

fn remove_custom_listeners_lan_inbound_rules_with<F, E>(
    mut runner: F,
    mut rule_exists: E,
) -> Result<bool>
where
    F: FnMut(&[String]) -> Result<NetshOutcome>,
    E: FnMut(&str) -> Result<bool>,
{
    let mut removed_any = false;
    let mut errors: Vec<String> = Vec::new();
    for rule_name in [
        CUSTOM_LISTENERS_LAN_TCP_FIREWALL_RULE_NAME,
        CUSTOM_LISTENERS_LAN_UDP_FIREWALL_RULE_NAME,
    ] {
        let outcome = runner(&build_delete_custom_listeners_rule_args(rule_name))?;
        if outcome.success {
            removed_any = true;
            continue;
        }
        let code = outcome
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".into());
        let detail = if outcome.detail.is_empty() {
            "no output".to_string()
        } else {
            outcome.detail
        };
        match rule_exists(rule_name) {
            Ok(false) => {
                debug!(
                    "netsh advfirewall delete custom listener rule '{}' returned exit={}: {} (confirmed absent via Windows Firewall API)",
                    rule_name, code, detail
                );
            }
            Ok(true) => {
                errors.push(format!(
                    "'{rule_name}' still exists after delete (exit={code}): {detail}"
                ));
            }
            Err(probe_err) => {
                errors.push(format!(
                    "'{rule_name}' delete failed (exit={code}): {detail}; existence check failed: {probe_err}"
                ));
            }
        }
    }
    if !errors.is_empty() {
        return Err(anyhow!(
            "netsh advfirewall delete custom listener rule failed: {}",
            errors.join("; ")
        ));
    }
    Ok(removed_any)
}

fn build_add_relay_rule_args(exe_path: &Path, relay_port: u16) -> Result<Vec<String>> {
    if relay_port == 0 {
        bail!("Firewall relay port must be non-zero");
    }
    let clean_exe = validate_firewall_program_path(exe_path)?;
    Ok(vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={RELAY_FIREWALL_RULE_NAME}"),
        "dir=in".into(),
        "action=allow".into(),
        format!("program={clean_exe}"),
        "protocol=TCP".into(),
        format!("localport={relay_port}"),
        "profile=any".into(),
        "enable=yes".into(),
        format!("description={RELAY_FIREWALL_RULE_DESCRIPTION}"),
    ])
}

fn netsh_exe_path() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("netsh.exe")
}

fn decode_console_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.trim().to_string();
    }
    if let Ok(len) = i32::try_from(bytes.len()) {
        unsafe {
            let needed = MultiByteToWideChar(
                CP_OEMCP,
                0,
                bytes.as_ptr(),
                len,
                std::ptr::null_mut(),
                0,
            );
            if needed > 0 {
                let mut wide = vec![0u16; needed as usize];
                let written = MultiByteToWideChar(
                    CP_OEMCP,
                    0,
                    bytes.as_ptr(),
                    len,
                    wide.as_mut_ptr(),
                    needed,
                );
                if written > 0 {
                    return String::from_utf16_lossy(&wide[..written as usize])
                        .trim()
                        .to_string();
                }
            }
        }
    }
    String::from_utf8_lossy(bytes).trim().to_string()
}

fn format_netsh_output(stdout: &[u8], stderr: &[u8]) -> String {
    let out = decode_console_bytes(stdout);
    let err = decode_console_bytes(stderr);
    match (out.is_empty(), err.is_empty()) {
        (true, true) => String::new(),
        (false, true) => out,
        (true, false) => err,
        (false, false) => format!("{out} | {err}"),
    }
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    })
}

fn run_command_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<NetshOutcome> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().context("Failed spawning command")?;
    let stdout_thread = spawn_pipe_reader(child.stdout.take());
    let stderr_thread = spawn_pipe_reader(child.stderr.take());

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    bail!("Command timed out after {}ms", timeout.as_millis());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(err.into());
            }
        }
    };

    let stdout_bytes = stdout_thread.join().unwrap_or_default();
    let stderr_bytes = stderr_thread.join().unwrap_or_default();
    Ok(NetshOutcome {
        success: status.success(),
        exit_code: status.code(),
        detail: format_netsh_output(&stdout_bytes, &stderr_bytes),
    })
}

fn run_netsh(args: &[String]) -> Result<NetshOutcome> {
    let netsh = netsh_exe_path();
    let mut cmd = Command::new(&netsh);
    cmd.args(args).creation_flags(CREATE_NO_WINDOW);
    run_command_with_timeout(&mut cmd, NETSH_TIMEOUT)
        .with_context(|| format!("Failed executing {}", netsh.display()))
}

fn ensure_relay_inbound_rule_with<F>(
    exe_path: &Path,
    relay_port: u16,
    mut runner: F,
) -> Result<()>
where
    F: FnMut(&[String]) -> Result<NetshOutcome>,
{
    let add_args = build_add_relay_rule_args(exe_path, relay_port)?;
    let delete_args = build_delete_relay_rule_args();

    // Remove any previous rule (e.g. stale portable path or old dynamic port) before adding.
    // Abort immediately if spawning netsh fails or times out so we do not double-wait on add.
    let del_outcome = runner(&delete_args)?;
    if !del_outcome.success {
        debug!(
            "Pre-cleanup delete of firewall rule '{}' returned {:?}: {}",
            RELAY_FIREWALL_RULE_NAME, del_outcome.exit_code, del_outcome.detail
        );
    }

    let add_outcome = runner(&add_args)?;
    if !add_outcome.success {
        let code = add_outcome
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".into());
        let detail = if add_outcome.detail.is_empty() {
            "no output".to_string()
        } else {
            add_outcome.detail
        };
        return Err(anyhow!(
            "netsh advfirewall add rule failed (exit={code}): {detail}"
        ));
    }
    Ok(())
}

fn remove_relay_inbound_rule_with<F>(mut runner: F) -> Result<bool>
where
    F: FnMut(&[String]) -> Result<NetshOutcome>,
{
    let delete_args = build_delete_relay_rule_args();
    let outcome = runner(&delete_args)?;
    if outcome.success {
        return Ok(true);
    }
    debug!(
        "netsh advfirewall delete rule '{}' returned {:?}: {}",
        RELAY_FIREWALL_RULE_NAME, outcome.exit_code, outcome.detail
    );
    Ok(false)
}

/// Ensures Windows Defender Firewall allows inbound TCP traffic on `relay_port` for `exe_path`
/// across all network profiles so Session 0 WinDivert packet reflection is never silently dropped.
pub fn ensure_relay_inbound_rule(exe_path: &Path, relay_port: u16) -> Result<()> {
    ensure_relay_inbound_rule_with(exe_path, relay_port, run_netsh)
}

/// Removes the managed Windows Defender Firewall relay rule if present.
/// Returns `Ok(true)` if deleted, `Ok(false)` if no matching rule existed or firewall returned non-zero.
pub fn remove_relay_inbound_rule() -> Result<bool> {
    remove_relay_inbound_rule_with(run_netsh)
}

/// Ensures inbound TCP+UDP rules for the Mihomo WSL mixed listeners are scoped to
/// the active WSL virtual subnets (`remoteip=`) and the Mihomo executable.
pub fn ensure_wsl_mixed_inbound_rules(
    mihomo_exe: &Path,
    port: u16,
    subnet_cidrs: &[String],
) -> Result<()> {
    ensure_wsl_mixed_inbound_rules_with(mihomo_exe, port, subnet_cidrs, run_netsh)
}

/// Removes managed WSL mixed listener firewall rules.
pub fn remove_wsl_mixed_inbound_rules() -> Result<bool> {
    remove_wsl_mixed_inbound_rules_with(run_netsh)
}

/// Ensures inbound LAN TCP/UDP firewall rules for managed custom inbound listeners.
/// Always deletes existing rules first for idempotent cleanup; omits rules whose port list is empty.
pub fn ensure_custom_listeners_lan_inbound_rules(
    mihomo_exe: &Path,
    tcp_ports: &[u16],
    udp_ports: &[u16],
) -> Result<()> {
    ensure_custom_listeners_lan_inbound_rules_with(
        mihomo_exe,
        tcp_ports,
        udp_ports,
        run_netsh,
        win_firewall_rule_exists,
    )
}

/// Removes managed custom inbound listener LAN firewall rules.
pub fn remove_custom_listeners_lan_inbound_rules() -> Result<bool> {
    remove_custom_listeners_lan_inbound_rules_with(run_netsh, win_firewall_rule_exists)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_verbatim_prefix_preserves_casing_and_spaces() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(
                r"\\?\C:\Program Files\Antlane\antlane-service.exe"
            )),
            PathBuf::from(r"C:\Program Files\Antlane\antlane-service.exe")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\antlane-service.exe")),
            PathBuf::from(r"\\server\share\antlane-service.exe")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"D:\Portable\Antlane\antlane-service.exe")),
            PathBuf::from(r"D:\Portable\Antlane\antlane-service.exe")
        );
    }

    #[test]
    fn build_add_relay_rule_args_validates_inputs_and_builds_expected_flags() {
        let args = build_add_relay_rule_args(
            Path::new(r"\\?\C:\Program Files\Antlane\antlane-service.exe"),
            19081,
        )
        .expect("valid path and port should build netsh args");

        assert_eq!(
            args,
            vec![
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=Antlane Service Transparent Relay",
                "dir=in",
                "action=allow",
                r"program=C:\Program Files\Antlane\antlane-service.exe",
                "protocol=TCP",
                "localport=19081",
                "profile=any",
                "enable=yes",
                "description=Allows reflected local transparent proxy traffic for AntlaneService",
            ]
        );

        for (bad_path, bad_port) in [
            (r"C:\Program Files\Antlane\antlane-service.exe", 0),
            (r"antlane-service.exe", 19081),
            (r"\\server\share\antlane-service.exe", 19081),
            (r"C:\Program Files\..\Antlane\antlane-service.exe", 19081),
            (r"C:\Program Files\Antlane\antlane-service.dll", 19081),
            ("C:\\Program Files\\Antlane\\antlane-service.exe\n", 19081),
        ] {
            assert!(
                build_add_relay_rule_args(Path::new(bad_path), bad_port).is_err(),
                "expected rejection for path={bad_path:?}, port={bad_port}"
            );
        }
    }

    #[test]
    fn ensure_relay_inbound_rule_with_deletes_then_adds_and_tolerates_missing_prior_rule() {
        let mut recorded_calls: Vec<Vec<String>> = Vec::new();
        ensure_relay_inbound_rule_with(
            Path::new(r"\\?\C:\Program Files\Antlane\antlane-service.exe"),
            19081,
            |args| {
                recorded_calls.push(args.to_vec());
                if args.get(2).map(String::as_str) == Some("delete") {
                    Ok(NetshOutcome {
                        success: false,
                        exit_code: Some(1),
                        detail: "No rules match the specified criteria.".into(),
                    })
                } else {
                    Ok(NetshOutcome {
                        success: true,
                        exit_code: Some(0),
                        detail: "Ok.".into(),
                    })
                }
            },
        )
        .expect("missing prior rule on delete should not fail ensure");

        assert_eq!(recorded_calls.len(), 2);
        assert_eq!(recorded_calls[0], build_delete_relay_rule_args());
        assert_eq!(recorded_calls[1][2], "add");
    }

    #[test]
    fn ensure_relay_inbound_rule_with_validates_before_deleting_and_propagates_add_error() {
        let mut called = false;
        let validation_err =
            ensure_relay_inbound_rule_with(Path::new(r"relative\antlane-service.exe"), 19081, |_| {
                called = true;
                Ok(NetshOutcome {
                    success: true,
                    exit_code: Some(0),
                    detail: String::new(),
                })
            })
            .unwrap_err();
        assert!(!called, "invalid input must fail before invoking netsh delete");
        assert!(validation_err.to_string().contains("absolute path"));

        let add_err = ensure_relay_inbound_rule_with(
            Path::new(r"C:\Program Files\Antlane\antlane-service.exe"),
            19081,
            |args| {
                if args.get(2).map(String::as_str) == Some("delete") {
                    Ok(NetshOutcome {
                        success: true,
                        exit_code: Some(0),
                        detail: String::new(),
                    })
                } else {
                    Ok(NetshOutcome {
                        success: false,
                        exit_code: Some(1),
                        detail: "The Windows Defender Firewall service is not running.".into(),
                    })
                }
            },
        )
        .unwrap_err();
        assert!(add_err.to_string().contains("exit=1"));
        assert!(add_err
            .to_string()
            .contains("Windows Defender Firewall service is not running"));
    }

    #[test]
    fn remove_relay_inbound_rule_with_maps_success_and_missing() {
        let mut seen_args = Vec::new();
        let removed = remove_relay_inbound_rule_with(|args| {
            seen_args = args.to_vec();
            Ok(NetshOutcome {
                success: true,
                exit_code: Some(0),
                detail: "Deleted 1 rule(s).".into(),
            })
        })
        .unwrap();
        assert!(removed);
        assert_eq!(seen_args, build_delete_relay_rule_args());

        let missing = remove_relay_inbound_rule_with(|_| {
            Ok(NetshOutcome {
                success: false,
                exit_code: Some(1),
                detail: "No rules match".into(),
            })
        })
        .unwrap();
        assert!(!missing);
    }

    #[test]
    fn ensure_relay_inbound_rule_with_aborts_when_delete_runner_errors() {
        let mut calls = 0usize;
        let err = ensure_relay_inbound_rule_with(
            Path::new(r"C:\Program Files\Antlane\antlane-service.exe"),
            19081,
            |_| {
                calls += 1;
                Err(anyhow!("Command timed out after 5000ms"))
            },
        )
        .unwrap_err();

        assert_eq!(calls, 1, "must abort immediately without calling add");
        assert!(err.to_string().contains("timed out"));
    }

    #[test]
    fn build_add_wsl_mixed_rule_args_validates_and_scopes_both_protocols() {
        let cidrs = vec![
            "172.20.112.0/20".to_string(),
            "172.20.112.0/20".to_string(),
            "192.168.50.0/24".to_string(),
        ];
        let tcp = build_add_wsl_mixed_rule_args(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            7898,
            "TCP",
            &cidrs,
        )
        .expect("valid TCP args");
        assert!(tcp.contains(&"name=Antlane WSL Mixed Proxy (TCP)".to_string()));
        assert!(tcp.contains(&"protocol=TCP".to_string()));
        assert!(tcp.contains(&"localport=7898".to_string()));
        assert!(tcp.contains(&"remoteip=172.20.112.0/20,192.168.50.0/24".to_string()));
        assert!(!tcp.iter().any(|a| a == "profile=domain"));

        let udp = build_add_wsl_mixed_rule_args(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            7898,
            "udp",
            &cidrs,
        )
        .expect("valid UDP args");
        assert!(udp.contains(&"name=Antlane WSL Mixed Proxy (UDP)".to_string()));
        assert!(udp.contains(&"protocol=UDP".to_string()));

        for bad_cidr in [
            "172.20.112.0",
            "172.20.112.0/33",
            "0.0.0.0/0",
            "127.0.0.1/8",
            "169.254.0.0/16",
            "not-a-cidr/24",
        ] {
            let err = build_add_wsl_mixed_rule_args(
                Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
                7898,
                "TCP",
                &[bad_cidr.to_string()],
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("WSL subnet") || err.to_string().contains("Invalid"),
                "unexpected error for {bad_cidr}: {err}"
            );
        }

        assert!(build_add_wsl_mixed_rule_args(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            7898,
            "TCP",
            &[]
        )
        .is_err());
        assert!(build_add_wsl_mixed_rule_args(
            Path::new(r"relative\mihomo.exe"),
            7898,
            "TCP",
            &cidrs
        )
        .is_err());
        assert!(build_add_wsl_mixed_rule_args(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            0,
            "TCP",
            &cidrs
        )
        .is_err());
        assert!(build_add_wsl_mixed_rule_args(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            7898,
            "SCTP",
            &cidrs
        )
        .is_err());
    }

    #[test]
    fn ensure_and_remove_wsl_mixed_rules_call_delete_then_add_both_protocols() {
        let cidrs = vec!["172.20.112.0/20".to_string()];
        let mut calls: Vec<Vec<String>> = Vec::new();
        ensure_wsl_mixed_inbound_rules_with(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            7898,
            &cidrs,
            |args| {
                calls.push(args.to_vec());
                Ok(NetshOutcome {
                    success: !args.iter().any(|a| a == "delete"),
                    exit_code: Some(0),
                    detail: String::new(),
                })
            },
        )
        .expect("ensure should tolerate missing prior rules");
        assert_eq!(calls.len(), 4);
        assert!(calls[0]
            .iter()
            .any(|a| a == "name=Antlane WSL Mixed Proxy (TCP)"));
        assert!(calls[1]
            .iter()
            .any(|a| a == "name=Antlane WSL Mixed Proxy (UDP)"));
        assert!(calls[2].iter().any(|a| a == "protocol=TCP"));
        assert!(calls[3].iter().any(|a| a == "protocol=UDP"));

        let mut removed = Vec::new();
        let ok = remove_wsl_mixed_inbound_rules_with(|args| {
            removed.push(args.to_vec());
            Ok(NetshOutcome {
                success: true,
                exit_code: Some(0),
                detail: String::new(),
            })
        })
        .unwrap();
        assert!(ok);
        assert_eq!(removed.len(), 2);
    }

    #[test]
    fn build_add_custom_listeners_rule_args_dedups_sorts_and_validates() {
        let tcp = build_add_custom_listeners_rule_args(
            Path::new(r"\\?\C:\Program Files\Antlane\mihomo.exe"),
            &[10809, 0, 10808, 10809, 7899],
            "TCP",
        )
        .expect("valid TCP custom listener args");
        assert_eq!(
            tcp,
            vec![
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=Antlane Custom Inbound Listeners (TCP)",
                "dir=in",
                "action=allow",
                r"program=C:\Program Files\Antlane\mihomo.exe",
                "protocol=TCP",
                "localport=7899,10808,10809",
                "profile=any",
                "enable=yes",
                "remoteip=localsubnet,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10",
                "description=Allows LAN clients to reach Antlane custom inbound listeners",
            ]
        );

        let udp = build_add_custom_listeners_rule_args(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            &[10808, 10808],
            "udp",
        )
        .expect("valid UDP custom listener args");
        assert!(udp.contains(&"name=Antlane Custom Inbound Listeners (UDP)".to_string()));
        assert!(udp.contains(&"protocol=UDP".to_string()));
        assert!(udp.contains(&"localport=10808".to_string()));

        assert!(build_add_custom_listeners_rule_args(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            &[],
            "TCP",
        )
        .is_err());
        assert!(build_add_custom_listeners_rule_args(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            &[0],
            "TCP",
        )
        .is_err());
        assert!(build_add_custom_listeners_rule_args(
            Path::new(r"relative\mihomo.exe"),
            &[10808],
            "TCP",
        )
        .is_err());
        assert!(build_add_custom_listeners_rule_args(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            &[10808],
            "ICMP",
        )
        .is_err());
    }

    #[test]
    fn win_firewall_rule_exists_returns_false_for_missing_rule() {
        let probe_name = "Antlane-Nonexistent-Rule-Probe-9f8e7d6c-5b4a-3210";
        assert!(!win_firewall_rule_exists(probe_name).unwrap());
    }

    #[test]
    fn ensure_and_remove_custom_listeners_rules_handle_cleanup_and_errors() {
        // Both TCP & UDP populated: deletes both (confirmed absent even with arbitrary locale text) then adds both.
        let mut calls: Vec<Vec<String>> = Vec::new();
        ensure_custom_listeners_lan_inbound_rules_with(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            &[9002, 9001, 0, 9001],
            &[9002],
            |args| {
                calls.push(args.to_vec());
                let is_delete = args.get(2).map(String::as_str) == Some("delete");
                Ok(NetshOutcome {
                    success: !is_delete,
                    exit_code: Some(if is_delete { 1 } else { 0 }),
                    detail: if is_delete {
                        "Unknown locale missing-rule message.".into()
                    } else {
                        "Ok.".into()
                    },
                })
            },
            |_| Ok(false),
        )
        .expect("ensure with TCP and UDP should succeed when COM reports rules absent");
        assert_eq!(calls.len(), 4);
        assert!(calls[0]
            .iter()
            .any(|a| a == "name=Antlane Custom Inbound Listeners (TCP)"));
        assert!(calls[1]
            .iter()
            .any(|a| a == "name=Antlane Custom Inbound Listeners (UDP)"));
        assert!(calls[2].iter().any(|a| a == "protocol=TCP"));
        assert!(calls[2].iter().any(|a| a == "localport=9001,9002"));
        assert!(calls[3].iter().any(|a| a == "protocol=UDP"));
        assert!(calls[3].iter().any(|a| a == "localport=9002"));

        // Empty port lists still clean up both existing rules without adding any.
        let mut cleanup_calls: Vec<Vec<String>> = Vec::new();
        ensure_custom_listeners_lan_inbound_rules_with(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            &[],
            &[0],
            |args| {
                cleanup_calls.push(args.to_vec());
                Ok(NetshOutcome {
                    success: false,
                    exit_code: Some(1),
                    detail: "Localized missing-rule text".into(),
                })
            },
            |_| Ok(false),
        )
        .expect("empty ports should clean up existing rules only");
        assert_eq!(cleanup_calls.len(), 2);
        assert!(cleanup_calls
            .iter()
            .all(|c| c.get(2).map(String::as_str) == Some("delete")));

        // Invalid executable fails before any netsh delete runs.
        let mut invalid_called = false;
        assert!(ensure_custom_listeners_lan_inbound_rules_with(
            Path::new(r"relative\mihomo.exe"),
            &[9001],
            &[],
            |_| {
                invalid_called = true;
                Ok(NetshOutcome {
                    success: true,
                    exit_code: Some(0),
                    detail: String::new(),
                })
            },
            |_| Ok(false),
        )
        .is_err());
        assert!(!invalid_called);

        // Add failure propagates exit code and detail.
        let err = ensure_custom_listeners_lan_inbound_rules_with(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            &[9001],
            &[],
            |args| {
                if args.get(2).map(String::as_str) == Some("delete") {
                    Ok(NetshOutcome {
                        success: true,
                        exit_code: Some(0),
                        detail: String::new(),
                    })
                } else {
                    Ok(NetshOutcome {
                        success: false,
                        exit_code: Some(5),
                        detail: "Access is denied.".into(),
                    })
                }
            },
            |_| Ok(false),
        )
        .unwrap_err();
        assert!(err.to_string().contains("exit=5"));
        assert!(err.to_string().contains("Access is denied."));

        // Pre-cleanup delete failure where the old UDP rule still exists must abort before add.
        let mut add_called = false;
        let pre_err = ensure_custom_listeners_lan_inbound_rules_with(
            Path::new(r"C:\Program Files\Antlane\mihomo.exe"),
            &[9001],
            &[],
            |args| {
                if args.get(2).map(String::as_str) == Some("add") {
                    add_called = true;
                    return Ok(NetshOutcome {
                        success: true,
                        exit_code: Some(0),
                        detail: "Ok.".into(),
                    });
                }
                let is_udp = args
                    .iter()
                    .any(|a| a == "name=Antlane Custom Inbound Listeners (UDP)");
                if is_udp {
                    Ok(NetshOutcome {
                        success: false,
                        exit_code: Some(1),
                        detail: "Access is denied.".into(),
                    })
                } else {
                    Ok(NetshOutcome {
                        success: true,
                        exit_code: Some(0),
                        detail: "Ok.".into(),
                    })
                }
            },
            |rule_name| Ok(rule_name == CUSTOM_LISTENERS_LAN_UDP_FIREWALL_RULE_NAME),
        )
        .unwrap_err();
        assert!(
            !add_called,
            "ensure must not add rules if pre-cleanup delete leaves a rule present"
        );
        assert!(pre_err.to_string().contains("still exists"));
        assert!(pre_err.to_string().contains("Access is denied."));

        // Remove maps any deleted rule to true and all absent rules (any locale text) to false.
        let mut removed = Vec::new();
        assert!(remove_custom_listeners_lan_inbound_rules_with(
            |args| {
                removed.push(args.to_vec());
                let is_udp = args
                    .iter()
                    .any(|a| a == "name=Antlane Custom Inbound Listeners (UDP)");
                if is_udp {
                    Ok(NetshOutcome {
                        success: true,
                        exit_code: Some(0),
                        detail: "Ok.".into(),
                    })
                } else {
                    Ok(NetshOutcome {
                        success: false,
                        exit_code: Some(1),
                        detail: "Any unrecognized locale message".into(),
                    })
                }
            },
            |_| Ok(false),
        )
        .unwrap());
        assert_eq!(removed.len(), 2);

        assert!(!remove_custom_listeners_lan_inbound_rules_with(
            |_| {
                Ok(NetshOutcome {
                    success: false,
                    exit_code: Some(1),
                    detail: "Localized missing message".into(),
                })
            },
            |_| Ok(false),
        )
        .unwrap());

        // Partial delete failure where UDP still exists attempts both rules and returns Err.
        let mut attempted = Vec::new();
        let partial_err = remove_custom_listeners_lan_inbound_rules_with(
            |args| {
                attempted.push(args.to_vec());
                let is_udp = args
                    .iter()
                    .any(|a| a == "name=Antlane Custom Inbound Listeners (UDP)");
                if is_udp {
                    Ok(NetshOutcome {
                        success: false,
                        exit_code: Some(1),
                        detail: "Access is denied.".into(),
                    })
                } else {
                    Ok(NetshOutcome {
                        success: true,
                        exit_code: Some(0),
                        detail: "Ok.".into(),
                    })
                }
            },
            |rule_name| Ok(rule_name == CUSTOM_LISTENERS_LAN_UDP_FIREWALL_RULE_NAME),
        )
        .unwrap_err();
        assert_eq!(attempted.len(), 2);
        assert!(partial_err.to_string().contains("Access is denied."));

        // Existence probe failure fails closed.
        let probe_err = remove_custom_listeners_lan_inbound_rules_with(
            |_| {
                Ok(NetshOutcome {
                    success: false,
                    exit_code: Some(1),
                    detail: "Delete returned non-zero".into(),
                })
            },
            |_| Err(anyhow!("COM unavailable")),
        )
        .unwrap_err();
        assert!(probe_err.to_string().contains("COM unavailable"));
    }

    #[test]
    fn run_command_with_timeout_completes_fast_and_kills_slow_process() {
        let mut fast_cmd = Command::new("cmd");
        fast_cmd
            .args(["/C", "echo ok"])
            .creation_flags(CREATE_NO_WINDOW);
        let fast = run_command_with_timeout(&mut fast_cmd, Duration::from_secs(5))
            .expect("fast command should succeed");
        assert!(fast.success);
        assert_eq!(fast.detail, "ok");

        let mut slow_cmd = Command::new("powershell");
        slow_cmd
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 5"])
            .creation_flags(CREATE_NO_WINDOW);
        let started = Instant::now();
        let err = run_command_with_timeout(&mut slow_cmd, Duration::from_millis(150))
            .expect_err("slow command should time out");
        let elapsed = started.elapsed();

        assert!(err.to_string().contains("timed out"), "unexpected err: {err}");
        assert!(
            elapsed < Duration::from_secs(2),
            "timeout enforcement took too long: {elapsed:?}"
        );
    }
}
