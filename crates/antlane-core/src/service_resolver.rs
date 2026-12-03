use dashmap::DashMap;
use std::collections::HashMap;
use std::ffi::{c_void, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, HLOCAL, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetOwnerModuleFromTcp6Entry, GetOwnerModuleFromTcpEntry,
    MIB_TCP6ROW_OWNER_MODULE, MIB_TCP6TABLE_OWNER_MODULE, MIB_TCPROW_OWNER_MODULE,
    MIB_TCPTABLE_OWNER_MODULE, TCPIP_OWNER_MODULE_BASIC_INFO, TCPIP_OWNER_MODULE_INFO_BASIC,
    TCP_TABLE_OWNER_MODULE_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress, LoadLibraryA};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};

const TARGET_UPDATER_SERVICES: &[(&str, &str)] = &[
    ("appxsvc", "AppXSvc"),
    ("dosvc", "DoSvc"),
    ("bits", "BITS"),
    ("installservice", "InstallService"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpEndpointHint {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemUpdaterMatch {
    pub display_name: String,
    pub service_label: String,
    pub exe_path: String,
}

pub struct ServicePidResolver {
    pid_services: DashMap<u32, Vec<String>>,
    last_on_demand_refresh: Mutex<Option<Instant>>,
}

impl Default for ServicePidResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ServicePidResolver {
    pub fn new() -> Self {
        let resolver = Self {
            pid_services: DashMap::new(),
            last_on_demand_refresh: Mutex::new(None),
        };
        resolver.refresh_snapshot();
        resolver
    }

    pub fn refresh_snapshot(&self) {
        let Some(snapshot) = enumerate_active_service_pids() else {
            return;
        };

        let stale_pids: Vec<u32> = self
            .pid_services
            .iter()
            .filter(|kv| !snapshot.contains_key(kv.key()))
            .map(|kv| *kv.key())
            .collect();
        for pid in stale_pids {
            self.pid_services.remove(&pid);
        }
        for (pid, services) in snapshot {
            self.pid_services.insert(pid, services);
        }
    }

    pub fn match_system_updater(
        &self,
        pid: u32,
        exe_path: &str,
        exe_name: &str,
        package_family_name: Option<&str>,
        tcp_hint: Option<TcpEndpointHint>,
    ) -> Option<SystemUpdaterMatch> {
        if pid <= 4 {
            return None;
        }
        if exe_name.eq_ignore_ascii_case("svchost.exe") {
            if !is_trusted_svchost_path(exe_path) {
                return None;
            }
            if !self.pid_services.contains_key(&pid) {
                let should_refresh = {
                    let mut guard = self.last_on_demand_refresh.lock().unwrap();
                    let now = Instant::now();
                    let due = guard
                        .map(|prev| now.duration_since(prev) >= Duration::from_millis(200))
                        .unwrap_or(true);
                    if due {
                        *guard = Some(now);
                    }
                    due
                };
                if should_refresh {
                    self.refresh_snapshot();
                }
            }
            let services = self.pid_services.get(&pid)?;
            let matched_targets: Vec<&str> = services
                .iter()
                .filter_map(|svc| canonical_target_service_label(svc))
                .collect();
            if matched_targets.is_empty() {
                return None;
            }
            // Fast path: dedicated single-service svchost.exe (Win10 1703+ default on >= 3.5GB RAM)
            if services.len() == 1 {
                let label = matched_targets[0];
                return Some(SystemUpdaterMatch {
                    display_name: format!("svchost.exe [{label}]"),
                    service_label: label.to_string(),
                    exe_path: exe_path.to_string(),
                });
            }
            // Shared svchost.exe host: require exact 4-tuple socket-level module/service tag confirmation
            let hint = tcp_hint?;
            let owner_svc = resolve_tcp_service_name(hint, pid)?;
            let label = canonical_target_service_label(&owner_svc)?;
            return Some(SystemUpdaterMatch {
                display_name: format!("svchost.exe [{label}]"),
                service_label: label.to_string(),
                exe_path: exe_path.to_string(),
            });
        }

        let host_label = is_trusted_updater_host_path_with_family(exe_path, package_family_name)?;
        Some(SystemUpdaterMatch {
            display_name: exe_name.to_string(),
            service_label: host_label.to_string(),
            exe_path: exe_path.to_string(),
        })
    }

    #[cfg(test)]
    pub(crate) fn insert_pid_services_for_test(&self, pid: u32, services: Vec<String>) {
        self.pid_services.insert(pid, services);
    }
}

pub fn canonical_target_service_label(service_name: &str) -> Option<&'static str> {
    let lower = service_name.trim().to_ascii_lowercase();
    TARGET_UPDATER_SERVICES
        .iter()
        .find(|(k, _)| *k == lower)
        .map(|(_, label)| *label)
}

fn system_root_norm() -> String {
    if let Some(sr) = std::env::var_os("SystemRoot") {
        let sr_norm = crate::wfp::normalize_win_path(Path::new(&sr));
        if !sr_norm.is_empty() {
            return sr_norm;
        }
    }
    r"c:\windows".to_string()
}

fn program_files_norm() -> String {
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        let pf_norm = crate::wfp::normalize_win_path(Path::new(&pf));
        if !pf_norm.is_empty() {
            return pf_norm;
        }
    }
    r"c:\program files".to_string()
}

pub fn is_trusted_svchost_path(exe_path: &str) -> bool {
    let path_obj = Path::new(exe_path);
    if crate::wfp::has_parent_traversal(path_obj) {
        return false;
    }
    let norm = crate::wfp::normalize_win_path(path_obj);
    let sr = system_root_norm();
    norm == format!("{sr}\\system32\\svchost.exe") || norm == format!("{sr}\\syswow64\\svchost.exe")
}

pub fn is_trusted_updater_host_path(exe_path: &str) -> Option<&'static str> {
    is_trusted_updater_host_path_with_family(exe_path, None)
}

pub fn is_trusted_updater_host_path_with_family(
    exe_path: &str,
    package_family_name: Option<&str>,
) -> Option<&'static str> {
    let path_obj = Path::new(exe_path);
    if crate::wfp::has_parent_traversal(path_obj) {
        return None;
    }
    let norm = crate::wfp::normalize_win_path(path_obj);
    if norm.is_empty() || norm.starts_with("\\\\") {
        return None;
    }

    let sr = system_root_norm();
    if norm == format!("{sr}\\system32\\backgroundtransferhost.exe")
        || norm == format!("{sr}\\syswow64\\backgroundtransferhost.exe")
    {
        return Some("BackgroundTransferHost");
    }

    let is_appinstaller_exe = Path::new(&norm)
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("appinstaller.exe"));
    if is_appinstaller_exe
        && package_family_name
            .map(|p| {
                p.trim()
                    .eq_ignore_ascii_case("microsoft.desktopappinstaller_8wekyb3d8bbwe")
            })
            .unwrap_or(false)
    {
        return Some("AppInstaller");
    }

    let wa_prefix = format!("{}\\windowsapps\\", program_files_norm());
    if let Some(after_wa) = norm.strip_prefix(&wa_prefix) {
        if let Some((pkg_dir, rel)) = after_wa.split_once('\\') {
            if antlane_common::extract_package_family_from_folder_name(pkg_dir).as_deref()
                == Some("microsoft.desktopappinstaller_8wekyb3d8bbwe")
                && rel.eq_ignore_ascii_case("appinstaller.exe")
            {
                return Some("AppInstaller");
            }
        }
    }

    None
}

fn decode_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < 1024 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

fn enumerate_active_service_pids() -> Option<HashMap<u32, Vec<String>>> {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return None;
        }

        let mut bytes_needed: u32 = 0;
        let mut returned: u32 = 0;
        let mut resume: u32 = 0;
        let ok = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            std::ptr::null_mut(),
            0,
            &mut bytes_needed,
            &mut returned,
            &mut resume,
            std::ptr::null(),
        );
        let err = GetLastError();
        if ok != 0 || (err != ERROR_MORE_DATA && err != ERROR_INSUFFICIENT_BUFFER) || bytes_needed == 0 {
            CloseServiceHandle(scm);
            return if ok != 0 {
                Some(HashMap::new())
            } else {
                None
            };
        }

        let mut buf = vec![0u64; ((bytes_needed as usize + 8192) + 7) / 8];
        let mut map: HashMap<u32, Vec<String>> = HashMap::new();
        resume = 0;

        for _ in 0..64 {
            let mut loop_needed: u32 = 0;
            let mut loop_returned: u32 = 0;
            let buf_bytes = buf.len() * 8;
            let res = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_ptr() as *mut u8,
                buf_bytes as u32,
                &mut loop_needed,
                &mut loop_returned,
                &mut resume,
                std::ptr::null(),
            );
            let step_err = GetLastError();
            if res == 0 && step_err != ERROR_MORE_DATA {
                break;
            }
            if res == 0 && step_err == ERROR_MORE_DATA && loop_returned == 0 {
                if loop_needed > 0 && (loop_needed as usize) <= 4 * 1024 * 1024 {
                    let target_u64s = ((loop_needed as usize + 8192) + 7) / 8;
                    if target_u64s > buf.len() {
                        buf.resize(target_u64s, 0);
                        continue;
                    }
                }
                break;
            }
            let entry_size = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
            let max_entries = buf_bytes / entry_size;
            let count = (loop_returned as usize).min(max_entries);
            let entries = std::slice::from_raw_parts(
                buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                count,
            );
            for item in entries {
                let pid = item.ServiceStatusProcess.dwProcessId;
                if pid <= 4 {
                    continue;
                }
                let svc_name = decode_wide_ptr(item.lpServiceName).to_ascii_lowercase();
                if svc_name.is_empty() {
                    continue;
                }
                let list = map.entry(pid).or_default();
                if !list.contains(&svc_name) {
                    list.push(svc_name);
                }
            }
            if res != 0 {
                break;
            }
        }

        CloseServiceHandle(scm);
        Some(map)
    }
}

#[repr(C)]
#[allow(non_snake_case)]
struct ScServiceTagQuery {
    process_id: u32,
    service_tag: u32,
    reserved: u32,
    buffer: *mut c_void,
}

type FnIQueryTagInformation = unsafe extern "system" fn(
    psz_machine_name: *const u16,
    e_info_level: u32,
    p_tag_info: *mut ScServiceTagQuery,
) -> u32;

fn get_i_query_tag_information() -> Option<FnIQueryTagInformation> {
    static FN_PTR: OnceLock<Option<FnIQueryTagInformation>> = OnceLock::new();
    *FN_PTR.get_or_init(|| unsafe {
        let mut h = GetModuleHandleA(b"advapi32.dll\0".as_ptr());
        if h.is_null() {
            h = LoadLibraryA(b"advapi32.dll\0".as_ptr());
        }
        if h.is_null() {
            return None;
        }
        let name = CString::new("I_QueryTagInformation").ok()?;
        let p = GetProcAddress(h, name.as_ptr() as *const u8)?;
        Some(std::mem::transmute_copy(&p))
    })
}

fn query_service_name_from_tag(pid: u32, tag: u32) -> Option<String> {
    if tag == 0 {
        return None;
    }
    let query_fn = get_i_query_tag_information()?;
    unsafe {
        let mut query = ScServiceTagQuery {
            process_id: pid,
            service_tag: tag,
            reserved: 0,
            buffer: std::ptr::null_mut(),
        };
        // 1 = ServiceNameFromTagInformation
        let status = query_fn(std::ptr::null(), 1, &mut query);
        if status == NO_ERROR && !query.buffer.is_null() {
            let svc = decode_wide_ptr(query.buffer as *const u16).to_ascii_lowercase();
            LocalFree(query.buffer as HLOCAL);
            if !svc.is_empty() {
                return Some(svc);
            }
        } else if !query.buffer.is_null() {
            LocalFree(query.buffer as HLOCAL);
        }
        None
    }
}

fn resolve_tcp_service_name(hint: TcpEndpointHint, pid: u32) -> Option<String> {
    match (hint.src_ip, hint.dst_ip) {
        (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) => {
            resolve_tcp_service_name_v4(src_ip, hint.src_port, dst_ip, hint.dst_port, pid)
        }
        (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) => {
            resolve_tcp_service_name_v6(src_ip, hint.src_port, dst_ip, hint.dst_port, pid)
        }
        _ => None,
    }
}

unsafe fn query_v4_row_service(row: &MIB_TCPROW_OWNER_MODULE, pid: u32) -> Option<String> {
    let mut mod_size: u32 = 0;
    let r1 = GetOwnerModuleFromTcpEntry(
        row,
        TCPIP_OWNER_MODULE_INFO_BASIC,
        std::ptr::null_mut(),
        &mut mod_size,
    );
    if r1 == ERROR_INSUFFICIENT_BUFFER && mod_size > 0 {
        let mut mod_buf = vec![0u64; ((mod_size as usize + 128) + 7) / 8];
        let mut mod_buf_size = (mod_buf.len() * 8) as u32;
        if GetOwnerModuleFromTcpEntry(
            row,
            TCPIP_OWNER_MODULE_INFO_BASIC,
            mod_buf.as_mut_ptr() as *mut c_void,
            &mut mod_buf_size,
        ) == NO_ERROR
            && (mod_buf.len() * 8) >= std::mem::size_of::<TCPIP_OWNER_MODULE_BASIC_INFO>()
        {
            let info = &*(mod_buf.as_ptr() as *const TCPIP_OWNER_MODULE_BASIC_INFO);
            let name = decode_wide_ptr(info.pModuleName).to_ascii_lowercase();
            if !name.is_empty() && name != "svchost.exe" {
                return Some(name);
            }
        }
    }
    let tag = row.OwningModuleInfo[0] as u32;
    query_service_name_from_tag(pid, tag)
}

unsafe fn query_v6_row_service(row: &MIB_TCP6ROW_OWNER_MODULE, pid: u32) -> Option<String> {
    let mut mod_size: u32 = 0;
    let r1 = GetOwnerModuleFromTcp6Entry(
        row,
        TCPIP_OWNER_MODULE_INFO_BASIC,
        std::ptr::null_mut(),
        &mut mod_size,
    );
    if r1 == ERROR_INSUFFICIENT_BUFFER && mod_size > 0 {
        let mut mod_buf = vec![0u64; ((mod_size as usize + 128) + 7) / 8];
        let mut mod_buf_size = (mod_buf.len() * 8) as u32;
        if GetOwnerModuleFromTcp6Entry(
            row,
            TCPIP_OWNER_MODULE_INFO_BASIC,
            mod_buf.as_mut_ptr() as *mut c_void,
            &mut mod_buf_size,
        ) == NO_ERROR
            && (mod_buf.len() * 8) >= std::mem::size_of::<TCPIP_OWNER_MODULE_BASIC_INFO>()
        {
            let info = &*(mod_buf.as_ptr() as *const TCPIP_OWNER_MODULE_BASIC_INFO);
            let name = decode_wide_ptr(info.pModuleName).to_ascii_lowercase();
            if !name.is_empty() && name != "svchost.exe" {
                return Some(name);
            }
        }
    }
    let tag = row.OwningModuleInfo[0] as u32;
    query_service_name_from_tag(pid, tag)
}

fn resolve_tcp_service_name_v4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    pid: u32,
) -> Option<String> {
    let mut size: u32 = 0;
    unsafe {
        let res = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_MODULE_ALL,
            0,
        );
        if res != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }
        let mut buf: Vec<u64> = Vec::new();
        let mut buf_size: u32 = 0;
        let mut fetched = false;
        for _ in 0..2 {
            let u64_len = ((size as usize + 4096) + 7) / 8;
            buf.resize(u64_len, 0);
            buf_size = (buf.len() * 8) as u32;
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut buf_size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_MODULE_ALL,
                0,
            );
            if rc == NO_ERROR {
                fetched = true;
                break;
            }
            if rc != ERROR_INSUFFICIENT_BUFFER || buf_size == 0 {
                return None;
            }
            size = buf_size.max(size);
        }
        if !fetched {
            return None;
        }
        let buf_bytes = buf.len() * 8;
        let table_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_MODULE, table);
        let valid_bytes = (buf_size as usize).min(buf_bytes);
        if valid_bytes < table_offset {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_MODULE);
        let count = table.dwNumEntries as usize;
        let max_rows = (valid_bytes - table_offset) / std::mem::size_of::<MIB_TCPROW_OWNER_MODULE>();
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));

        let mut resolved_svc: Option<String> = None;
        for row in rows {
            if row.dwOwningPid != pid {
                continue;
            }
            let l_port = u16::from_be(row.dwLocalPort as u16);
            let r_port = u16::from_be(row.dwRemotePort as u16);
            if l_port != src_port || r_port != dst_port {
                continue;
            }
            let l_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            let r_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            if r_ip != dst_ip || !(l_ip == src_ip || l_ip.is_unspecified()) {
                continue;
            }
            let Some(svc) = query_v4_row_service(row, pid) else {
                return None;
            };
            match &resolved_svc {
                None => resolved_svc = Some(svc),
                Some(prev) if *prev == svc => {}
                Some(_) => return None,
            }
        }
        resolved_svc
    }
}

fn resolve_tcp_service_name_v6(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    pid: u32,
) -> Option<String> {
    let mut size: u32 = 0;
    unsafe {
        let res = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_MODULE_ALL,
            0,
        );
        if res != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }
        let mut buf: Vec<u64> = Vec::new();
        let mut buf_size: u32 = 0;
        let mut fetched = false;
        for _ in 0..2 {
            let u64_len = ((size as usize + 4096) + 7) / 8;
            buf.resize(u64_len, 0);
            buf_size = (buf.len() * 8) as u32;
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut buf_size,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_MODULE_ALL,
                0,
            );
            if rc == NO_ERROR {
                fetched = true;
                break;
            }
            if rc != ERROR_INSUFFICIENT_BUFFER || buf_size == 0 {
                return None;
            }
            size = buf_size.max(size);
        }
        if !fetched {
            return None;
        }
        let buf_bytes = buf.len() * 8;
        let table_offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_MODULE, table);
        let valid_bytes = (buf_size as usize).min(buf_bytes);
        if valid_bytes < table_offset {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_MODULE);
        let count = table.dwNumEntries as usize;
        let max_rows =
            (valid_bytes - table_offset) / std::mem::size_of::<MIB_TCP6ROW_OWNER_MODULE>();
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));

        let mut resolved_svc: Option<String> = None;
        for row in rows {
            if row.dwOwningPid != pid {
                continue;
            }
            let l_port = u16::from_be(row.dwLocalPort as u16);
            let r_port = u16::from_be(row.dwRemotePort as u16);
            if l_port != src_port || r_port != dst_port {
                continue;
            }
            let l_ip = Ipv6Addr::from(row.ucLocalAddr);
            let r_ip = Ipv6Addr::from(row.ucRemoteAddr);
            if r_ip != dst_ip || !(l_ip == src_ip || l_ip.is_unspecified()) {
                continue;
            }
            let Some(svc) = query_v6_row_service(row, pid) else {
                return None;
            };
            match &resolved_svc {
                None => resolved_svc = Some(svc),
                Some(prev) if *prev == svc => {}
                Some(_) => return None,
            }
        }
        resolved_svc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_updater_paths_accept_official_and_reject_spoofs() {
        let sr = system_root_norm();
        let pf = program_files_norm();
        let alt_drive = if sr.starts_with("z:") { "y" } else { "z" };

        assert!(is_trusted_svchost_path(&format!(r"{sr}\system32\svchost.exe")));
        assert!(is_trusted_svchost_path(&format!(r"{sr}\syswow64\svchost.exe")));
        assert!(!is_trusted_svchost_path(&format!(
            r"{alt_drive}:\windows\system32\svchost.exe"
        )));
        assert!(!is_trusted_svchost_path(r"C:\Temp\svchost.exe"));
        assert!(!is_trusted_svchost_path(&format!(
            r"{sr}\system32\..\temp\svchost.exe"
        )));

        assert_eq!(
            is_trusted_updater_host_path(&format!(
                r"{pf}\WindowsApps\Microsoft.DesktopAppInstaller_1.24.25200.0_x64__8wekyb3d8bbwe\AppInstaller.exe"
            )),
            Some("AppInstaller")
        );
        assert_eq!(
            is_trusted_updater_host_path(&format!(
                r"{sr}\system32\BackgroundTransferHost.exe"
            )),
            Some("BackgroundTransferHost")
        );
        // Non-system drive paths without kernel package identity must be rejected
        assert_eq!(
            is_trusted_updater_host_path(&format!(
                r"{alt_drive}:\Windows\System32\BackgroundTransferHost.exe"
            )),
            None
        );
        assert_eq!(
            is_trusted_updater_host_path(&format!(
                r"{alt_drive}:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.24.25200.0_x64__8wekyb3d8bbwe\AppInstaller.exe"
            )),
            None
        );
        // Non-system volume with kernel-verified PackageFamilyName is accepted
        assert_eq!(
            is_trusted_updater_host_path_with_family(
                &format!(
                    r"{alt_drive}:\WindowsApps\Microsoft.DesktopAppInstaller_1.24.25200.0_x64__8wekyb3d8bbwe\AppInstaller.exe"
                ),
                Some("microsoft.desktopappinstaller_8wekyb3d8bbwe")
            ),
            Some("AppInstaller")
        );
        assert_eq!(
            is_trusted_updater_host_path(r"C:\Users\Public\AppInstaller.exe"),
            None
        );
        assert_eq!(
            is_trusted_updater_host_path(&format!(
                r"{pf}\WindowsApps\EvilApp_1.0_x64__123\AppInstaller.exe"
            )),
            None
        );
        assert_eq!(
            is_trusted_updater_host_path(&format!(
                r"{pf}\WindowsApps\Microsoft.DesktopAppInstaller_1.24.25200.0_x64__evil123456789\AppInstaller.exe"
            )),
            None
        );
    }

    #[test]
    fn resolver_matches_single_service_and_guards_shared_hosts() {
        let sr = system_root_norm();
        let resolver = ServicePidResolver {
            pid_services: DashMap::new(),
            last_on_demand_refresh: Mutex::new(None),
        };
        resolver.insert_pid_services_for_test(1001, vec!["appxsvc".into()]);
        resolver.insert_pid_services_for_test(1002, vec!["dosvc".into()]);
        resolver.insert_pid_services_for_test(1003, vec!["wuauserv".into()]);
        resolver.insert_pid_services_for_test(1004, vec!["bits".into(), "themes".into()]);

        let hint_v4 = TcpEndpointHint {
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            src_port: 50000,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
        };
        let m1 = resolver
            .match_system_updater(
                1001,
                &format!(r"{sr}\system32\svchost.exe"),
                "svchost.exe",
                None,
                Some(hint_v4),
            )
            .expect("single-service AppXSvc should match");
        assert_eq!(m1.service_label, "AppXSvc");
        assert_eq!(m1.display_name, "svchost.exe [AppXSvc]");

        let m2 = resolver
            .match_system_updater(
                1002,
                &format!(r"{sr}\system32\svchost.exe"),
                "svchost.exe",
                None,
                None,
            )
            .expect("single-service DoSvc UDP should match");
        assert_eq!(m2.service_label, "DoSvc");

        // Unrelated Windows service must not match
        assert!(resolver
            .match_system_updater(
                1003,
                &format!(r"{sr}\system32\svchost.exe"),
                "svchost.exe",
                None,
                Some(TcpEndpointHint {
                    src_port: 50001,
                    ..hint_v4
                }),
            )
            .is_none());

        // Shared host without verified socket tag must fail-safe to None
        assert!(resolver
            .match_system_updater(
                1004,
                &format!(r"{sr}\system32\svchost.exe"),
                "svchost.exe",
                None,
                None,
            )
            .is_none());
        assert!(resolver
            .match_system_updater(
                1004,
                &format!(r"{sr}\system32\svchost.exe"),
                "svchost.exe",
                None,
                Some(TcpEndpointHint {
                    src_port: 59999,
                    ..hint_v4
                }),
            )
            .is_none());

        // Spoofed svchost path must be rejected even if PID were registered
        assert!(resolver
            .match_system_updater(1001, r"c:\temp\svchost.exe", "svchost.exe", None, None)
            .is_none());
    }

    #[test]
    fn live_service_enumeration_runs_without_panic() {
        let resolver = ServicePidResolver::new();
        resolver.refresh_snapshot();
    }
}
