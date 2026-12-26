use antlane_common::{
    extract_package_family_from_folder_name, is_shared_runtime_exe_name, redact_cmdline_secrets,
    RunningProcessInfo, RunningProcessInstance,
};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, CString};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress, LoadLibraryA};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

type FnGetPackageFamilyName = unsafe extern "system" fn(
    h_process: HANDLE,
    package_family_name_length: *mut u32,
    package_family_name: *mut u16,
) -> i32;

fn query_process_package_family_name(handle: HANDLE) -> Option<String> {
    static FN_PTR: std::sync::OnceLock<Option<FnGetPackageFamilyName>> =
        std::sync::OnceLock::new();
    let f = (*FN_PTR.get_or_init(|| unsafe {
        let mut h = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
        if h.is_null() {
            h = LoadLibraryA(b"kernel32.dll\0".as_ptr());
        }
        if h.is_null() {
            return None;
        }
        let name = CString::new("GetPackageFamilyName").ok()?;
        let p = GetProcAddress(h, name.as_ptr() as *const u8)?;
        Some(std::mem::transmute_copy(&p))
    }))?;
    let mut buf = [0u16; 128];
    let mut len = buf.len() as u32;
    let rc = unsafe { f(handle, &mut len, buf.as_mut_ptr()) };
    if rc as u32 == ERROR_SUCCESS && len > 1 {
        let s = String::from_utf16_lossy(&buf[..(len as usize - 1)])
            .trim_end_matches('\0')
            .to_ascii_lowercase();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

const PROTECTED_EXE_NAMES: &[&str] = &[
    "antlane.exe",
    "antlane-service.exe",
    "agentwall.exe",
    "agentwall-service.exe",
    "svchost.exe",
    "lsass.exe",
    "services.exe",
    "csrss.exe",
    "wininit.exe",
    "smss.exe",
    "winlogon.exe",
    "system",
];

fn strip_verbatim_prefix(path: &str) -> String {
    if let Some(rest) = path
        .strip_prefix("\\\\?\\UNC\\")
        .or_else(|| path.strip_prefix("\\\\?\\unc\\"))
    {
        format!("\\\\{rest}")
    } else if let Some(rest) = path.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else {
        path.to_string()
    }
}

pub(crate) fn normalize_exe_key(path: &str) -> String {
    let mut s = strip_verbatim_prefix(path.trim())
        .replace('/', "\\")
        .to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("\\\\.\\") {
        s = rest.to_string();
    }
    s.trim_end_matches('\\').to_string()
}

fn has_parent_traversal(path: &str) -> bool {
    path.replace('/', "\\").split('\\').any(|seg| seg == "..")
}

fn is_absolute_win_path(path: &str) -> bool {
    let norm = normalize_exe_key(path);
    let b = norm.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        return true;
    }
    if let Some(unc_body) = norm.strip_prefix("\\\\") {
        let parts: Vec<&str> = unc_body.split('\\').filter(|p| !p.is_empty()).collect();
        return parts.len() >= 2;
    }
    false
}

pub(crate) fn is_protected_exe_lexical(path: &str) -> bool {
    let norm = normalize_exe_key(path);
    if let Some(name) = norm.rsplit('\\').next() {
        if PROTECTED_EXE_NAMES.contains(&name) {
            return true;
        }
    }
    if let Ok(self_exe) = std::env::current_exe() {
        if norm == normalize_exe_key(&self_exe.to_string_lossy()) {
            return true;
        }
    }
    false
}

fn is_protected_exe(path: &str) -> bool {
    if is_protected_exe_lexical(path) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        if is_protected_exe_lexical(&canon.to_string_lossy()) {
            return true;
        }
    }
    false
}

fn is_windows_system_path(path: &str) -> bool {
    let norm = normalize_exe_key(path);
    if let Some((_, rest)) = norm.split_once(':') {
        if rest == "\\windows" || rest.starts_with("\\windows\\") {
            return true;
        }
    }
    if let Some(sr) = std::env::var_os("SystemRoot") {
        let sr_norm = normalize_exe_key(&sr.to_string_lossy());
        if !sr_norm.is_empty() && (norm == sr_norm || norm.starts_with(&format!("{sr_norm}\\"))) {
            return true;
        }
    }
    false
}

pub(crate) fn read_reg_sz_value(hkey: HKEY, name: &str) -> Option<String> {
    let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut reg_type: REG_VALUE_TYPE = 0;
    let mut data_len: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut data_len,
        )
    };
    if rc != ERROR_SUCCESS || data_len == 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return None;
    }
    let u16_len = (data_len as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_len];
    let mut actual_len = (buf.len() * 2) as u32;
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut actual_len,
        )
    };
    if rc2 != ERROR_SUCCESS || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return None;
    }
    let used_u16 = (actual_len as usize / 2).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..used_u16])
        .trim_end_matches('\0')
        .trim()
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub(crate) fn collect_registered_windowsapps_root_prefixes() -> Vec<String> {
    struct KeyGuard(HKEY);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    const APPX_VOLUMES_KEY: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\PackageVolumes";
    let mut prefixes = Vec::new();
    let mut seen = HashSet::new();

    let mut push_dir = |dir: PathBuf| {
        if !dir.is_dir() {
            return;
        }
        let norm = normalize_exe_key(&dir.to_string_lossy());
        if norm.is_empty() {
            return;
        }
        let prefix = format!("{norm}\\");
        if seen.insert(prefix.clone()) {
            prefixes.push(prefix);
        }
    };

    let key_w: Vec<u16> = APPX_VOLUMES_KEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut root_hkey: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_w.as_ptr(), 0, KEY_READ, &mut root_hkey) }
        == ERROR_SUCCESS
        && !root_hkey.is_null()
    {
        let _root_guard = KeyGuard(root_hkey);
        for index in 0u32..256u32 {
            let mut sub_buf = [0u16; 256];
            let mut sub_len = sub_buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    root_hkey,
                    index,
                    sub_buf.as_mut_ptr(),
                    &mut sub_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc != ERROR_SUCCESS || sub_len == 0 {
                continue;
            }
            let sub_w: Vec<u16> = sub_buf[..sub_len as usize]
                .iter()
                .copied()
                .chain(std::iter::once(0))
                .collect();
            let mut vol_hkey: HKEY = std::ptr::null_mut();
            if unsafe { RegOpenKeyExW(root_hkey, sub_w.as_ptr(), 0, KEY_READ, &mut vol_hkey) }
                != ERROR_SUCCESS
                || vol_hkey.is_null()
            {
                continue;
            }
            let _vol_guard = KeyGuard(vol_hkey);
            let candidate = if let Some(sis_path) = read_reg_sz_value(vol_hkey, "SISPath") {
                Some(PathBuf::from(sis_path))
            } else if let (Some(mount_point), Some(name)) = (
                read_reg_sz_value(vol_hkey, "MountPoint"),
                read_reg_sz_value(vol_hkey, "Name"),
            ) {
                Some(PathBuf::from(mount_point).join(name.trim_start_matches('\\')))
            } else {
                None
            };
            if let Some(dir) = candidate {
                push_dir(dir);
            }
        }
    }

    let sys_wa = if let Some(pf) = std::env::var_os("ProgramFiles") {
        PathBuf::from(pf).join("WindowsApps")
    } else {
        PathBuf::from(r"C:\Program Files\WindowsApps")
    };
    push_dir(sys_wa);

    prefixes.sort();
    prefixes
}

pub(crate) fn extract_registered_package_family_from_path_with_roots(
    exe_path: &str,
    root_prefixes: &[String],
) -> Option<String> {
    let norm = normalize_exe_key(exe_path);
    for prefix in root_prefixes {
        if let Some(rest) = norm.strip_prefix(prefix) {
            if let Some((folder, tail)) = rest.split_once('\\') {
                if !folder.is_empty() && !tail.is_empty() {
                    if let Some(pfn) = extract_package_family_from_folder_name(folder) {
                        return Some(pfn);
                    }
                }
            }
        }
    }
    None
}

fn query_process_exe_and_family(pid: u32, wa_roots: &[String]) -> Option<(String, Option<String>)> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut stack_buf = [0u16; 1024];
        let mut size = stack_buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, stack_buf.as_mut_ptr(), &mut size);
        let result = if ok != 0 && size > 0 {
            Some(strip_verbatim_prefix(&String::from_utf16_lossy(
                &stack_buf[..size as usize],
            )))
        } else if GetLastError() == ERROR_INSUFFICIENT_BUFFER {
            let mut heap_buf = vec![0u16; 32768];
            let mut heap_size = heap_buf.len() as u32;
            let ok2 =
                QueryFullProcessImageNameW(handle, 0, heap_buf.as_mut_ptr(), &mut heap_size);
            if ok2 != 0 && heap_size > 0 {
                Some(strip_verbatim_prefix(&String::from_utf16_lossy(
                    &heap_buf[..heap_size as usize],
                )))
            } else {
                None
            }
        } else {
            None
        };
        let pfn = query_process_package_family_name(handle);
        CloseHandle(handle);
        result.map(|exe_path| {
            let resolved_pfn = pfn.or_else(|| {
                extract_registered_package_family_from_path_with_roots(&exe_path, wa_roots)
            });
            (exe_path, resolved_pfn)
        })
    }
}

const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_WOW64_INFORMATION: u32 = 26;
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const MAX_CMDLINE_QUERY_BYTES: usize = 65_536;
const MAX_CWD_QUERY_BYTES: usize = 65_536;
const MAX_PICKER_INSTANCES_PER_EXE: usize = 32;
const MAX_CMDLINE_PREVIEW_CHARS: usize = 512;

#[repr(C)]
#[allow(non_snake_case)]
struct ProcessBasicInformation {
    ExitStatus: i32,
    PebBaseAddress: *mut c_void,
    AffinityMask: usize,
    BasePriority: i32,
    UniqueProcessId: usize,
    InheritedFromUniqueProcessId: usize,
}

#[repr(C)]
#[allow(non_snake_case)]
struct UnicodeString {
    Length: u16,
    MaximumLength: u16,
    Buffer: *mut u16,
}

#[repr(C)]
#[allow(non_snake_case)]
struct UnicodeString32 {
    Length: u16,
    MaximumLength: u16,
    Buffer: u32,
}

#[repr(C)]
#[allow(non_snake_case)]
struct UnicodeString64 {
    Length: u16,
    MaximumLength: u16,
    _pad: u32,
    Buffer: u64,
}

type FnNtQueryInformationProcess = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

type FnReadProcessMemory = unsafe extern "system" fn(
    h_process: HANDLE,
    lp_base_address: *const c_void,
    lp_buffer: *mut c_void,
    n_size: usize,
    lp_number_of_bytes_read: *mut usize,
) -> i32;

fn get_nt_query_info_process() -> Option<FnNtQueryInformationProcess> {
    static FN_PTR: std::sync::OnceLock<Option<FnNtQueryInformationProcess>> =
        std::sync::OnceLock::new();
    *FN_PTR.get_or_init(|| unsafe {
        let mut h = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        if h.is_null() {
            h = LoadLibraryA(b"ntdll.dll\0".as_ptr());
        }
        if h.is_null() {
            return None;
        }
        let name = CString::new("NtQueryInformationProcess").ok()?;
        let p = GetProcAddress(h, name.as_ptr() as *const u8)?;
        Some(std::mem::transmute_copy(&p))
    })
}

fn get_read_process_memory_fn() -> Option<FnReadProcessMemory> {
    static FN_PTR: std::sync::OnceLock<Option<FnReadProcessMemory>> = std::sync::OnceLock::new();
    *FN_PTR.get_or_init(|| unsafe {
        let mut h = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
        if h.is_null() {
            h = LoadLibraryA(b"kernel32.dll\0".as_ptr());
        }
        if h.is_null() {
            return None;
        }
        let name = CString::new("ReadProcessMemory").ok()?;
        let p = GetProcAddress(h, name.as_ptr() as *const u8)?;
        Some(std::mem::transmute_copy(&p))
    })
}

unsafe fn rpm_read_exact(
    rpm: FnReadProcessMemory,
    handle: HANDLE,
    addr: usize,
    out: &mut [u8],
) -> bool {
    if addr == 0 || out.is_empty() {
        return false;
    }
    let mut read: usize = 0;
    rpm(
        handle,
        addr as *const c_void,
        out.as_mut_ptr() as *mut c_void,
        out.len(),
        &mut read,
    ) != 0
        && read == out.len()
}

unsafe fn read_utf16_from_process(
    rpm: FnReadProcessMemory,
    handle: HANDLE,
    buffer_addr: usize,
    byte_len: usize,
) -> Option<String> {
    if buffer_addr == 0 || byte_len == 0 || byte_len % 2 != 0 || byte_len > MAX_CWD_QUERY_BYTES {
        return None;
    }
    let mut raw = vec![0u8; byte_len];
    if !rpm_read_exact(rpm, handle, buffer_addr, &mut raw) {
        return None;
    }
    let mut u16s = Vec::with_capacity(byte_len / 2);
    for chunk in raw.chunks_exact(2) {
        u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let s = String::from_utf16_lossy(&u16s)
        .trim_end_matches('\0')
        .trim()
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn query_process_cmdline(handle: HANDLE) -> Option<String> {
    let nt_query = get_nt_query_info_process()?;
    let mut needed: u32 = 0;
    let status = unsafe {
        nt_query(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if status != STATUS_INFO_LENGTH_MISMATCH
        && status != STATUS_BUFFER_TOO_SMALL
        && status != STATUS_BUFFER_OVERFLOW
    {
        return None;
    }
    let buf_size = (needed as usize).max(std::mem::size_of::<UnicodeString>() + 64);
    if buf_size > MAX_CMDLINE_QUERY_BYTES {
        return None;
    }
    let mut aligned = vec![0u64; buf_size.div_ceil(8)];
    let mut ret_len: u32 = 0;
    let status2 = unsafe {
        nt_query(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            aligned.as_mut_ptr() as *mut c_void,
            (aligned.len() * 8) as u32,
            &mut ret_len,
        )
    };
    if status2 < 0 {
        return None;
    }
    let base_addr = aligned.as_ptr() as usize;
    let total_bytes = (aligned.len() * 8).min(ret_len as usize);
    if total_bytes < std::mem::size_of::<UnicodeString>() {
        return None;
    }
    let us = unsafe { &*(aligned.as_ptr() as *const UnicodeString) };
    let byte_len = us.Length as usize;
    if byte_len == 0 || byte_len % 2 != 0 || us.Buffer.is_null() {
        return None;
    }
    let data_addr = us.Buffer as usize;
    let end_addr = data_addr.checked_add(byte_len)?;
    let buf_end = base_addr.checked_add(total_bytes)?;
    if data_addr < base_addr || end_addr > buf_end {
        return None;
    }
    let mut chars_u16 = vec![0u16; byte_len / 2];
    unsafe {
        std::ptr::copy_nonoverlapping(
            data_addr as *const u8,
            chars_u16.as_mut_ptr() as *mut u8,
            byte_len,
        );
    }
    let s = String::from_utf16_lossy(&chars_u16)
        .trim_end_matches('\0')
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn query_process_cwd(pid: u32) -> Option<String> {
    if pid <= 4 {
        return None;
    }
    let nt_query = get_nt_query_info_process()?;
    let rpm = get_read_process_memory_fn()?;
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let result = (|| -> Option<String> {
            let mut wow64_peb: usize = 0;
            let mut ret_len: u32 = 0;
            let wow_status = nt_query(
                handle,
                PROCESS_WOW64_INFORMATION,
                &mut wow64_peb as *mut _ as *mut c_void,
                std::mem::size_of::<usize>() as u32,
                &mut ret_len,
            );
            if wow_status >= 0 && wow64_peb != 0 {
                let mut params32_bytes = [0u8; 4];
                if !rpm_read_exact(rpm, handle, wow64_peb.checked_add(0x10)?, &mut params32_bytes) {
                    return None;
                }
                let params32 = u32::from_le_bytes(params32_bytes) as usize;
                if params32 == 0 {
                    return None;
                }
                let mut us32: UnicodeString32 = std::mem::zeroed();
                let us32_slice = std::slice::from_raw_parts_mut(
                    &mut us32 as *mut _ as *mut u8,
                    std::mem::size_of::<UnicodeString32>(),
                );
                if !rpm_read_exact(rpm, handle, params32.checked_add(0x24)?, us32_slice) {
                    return None;
                }
                return read_utf16_from_process(
                    rpm,
                    handle,
                    us32.Buffer as usize,
                    us32.Length as usize,
                );
            }

            let mut pbi: ProcessBasicInformation = std::mem::zeroed();
            let pbi_status = nt_query(
                handle,
                0,
                &mut pbi as *mut _ as *mut c_void,
                std::mem::size_of::<ProcessBasicInformation>() as u32,
                &mut ret_len,
            );
            if pbi_status < 0 || pbi.PebBaseAddress.is_null() {
                return None;
            }
            let peb_addr = pbi.PebBaseAddress as usize;
            #[cfg(target_pointer_width = "64")]
            {
                let mut params_bytes = [0u8; 8];
                if !rpm_read_exact(rpm, handle, peb_addr.checked_add(0x20)?, &mut params_bytes) {
                    return None;
                }
                let params = u64::from_le_bytes(params_bytes) as usize;
                if params == 0 {
                    return None;
                }
                let mut us64: UnicodeString64 = std::mem::zeroed();
                let us64_slice = std::slice::from_raw_parts_mut(
                    &mut us64 as *mut _ as *mut u8,
                    std::mem::size_of::<UnicodeString64>(),
                );
                if !rpm_read_exact(rpm, handle, params.checked_add(0x38)?, us64_slice) {
                    return None;
                }
                read_utf16_from_process(rpm, handle, us64.Buffer as usize, us64.Length as usize)
            }
            #[cfg(target_pointer_width = "32")]
            {
                let mut params32_bytes = [0u8; 4];
                if !rpm_read_exact(rpm, handle, peb_addr.checked_add(0x10)?, &mut params32_bytes) {
                    return None;
                }
                let params32 = u32::from_le_bytes(params32_bytes) as usize;
                if params32 == 0 {
                    return None;
                }
                let mut us32: UnicodeString32 = std::mem::zeroed();
                let us32_slice = std::slice::from_raw_parts_mut(
                    &mut us32 as *mut _ as *mut u8,
                    std::mem::size_of::<UnicodeString32>(),
                );
                if !rpm_read_exact(rpm, handle, params32.checked_add(0x24)?, us32_slice) {
                    return None;
                }
                read_utf16_from_process(rpm, handle, us32.Buffer as usize, us32.Length as usize)
            }
        })();
        CloseHandle(handle);
        result
    }
}

fn query_process_instance_preview(pid: u32) -> RunningProcessInstance {
    let cmd_opt = unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            let res = query_process_cmdline(handle);
            CloseHandle(handle);
            res
        }
    };
    let cmdline_preview = cmd_opt
        .map(|raw| redact_cmdline_secrets(&raw))
        .map(|s| {
            let mut chars = s.chars();
            let head: String = chars.by_ref().take(MAX_CMDLINE_PREVIEW_CHARS).collect();
            if chars.next().is_some() {
                format!("{head}…")
            } else {
                head
            }
        });
    let cwd = query_process_cwd(pid);
    RunningProcessInstance {
        pid,
        cmdline_preview,
        cwd,
    }
}

pub fn list_running_processes_local() -> Vec<RunningProcessInfo> {
    list_running_processes_local_with_instances(false)
}

pub fn list_running_processes_local_with_instances(
    include_instances: bool,
) -> Vec<RunningProcessInfo> {
    let wa_roots = collect_registered_windowsapps_root_prefixes();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Vec::new();
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut by_exe: HashMap<String, RunningProcessInfo> = HashMap::new();

    unsafe {
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                if pid > 4 {
                    if let Some((exe_path, pfn)) = query_process_exe_and_family(pid, &wa_roots) {
                        if !exe_path.is_empty()
                            && is_absolute_win_path(&exe_path)
                            && !has_parent_traversal(&exe_path)
                        {
                            let key = normalize_exe_key(&exe_path);
                            let name = Path::new(&exe_path)
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("")
                                .to_string();
                            if !name.is_empty() {
                                by_exe
                                    .entry(key)
                                    .and_modify(|info| {
                                        info.pids.push(pid);
                                        if info.package_family_name.is_none() {
                                            info.package_family_name = pfn.clone();
                                        }
                                    })
                                    .or_insert_with(|| RunningProcessInfo {
                                        pid,
                                        pids: vec![pid],
                                        name,
                                        exe_path,
                                        instance_count: 1,
                                        package_family_name: pfn,
                                        instances: Vec::new(),
                                    });
                            }
                        }
                    }
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }

    let mut items: Vec<RunningProcessInfo> = by_exe
        .into_values()
        .filter(|info| !is_protected_exe(&info.exe_path))
        .map(|mut info| {
            info.pids.sort_unstable();
            info.pids.dedup();
            info.pid = info.pids[0];
            info.instance_count = info.pids.len();
            if include_instances && (is_shared_runtime_exe_name(&info.name) || info.pids.len() > 1)
            {
                info.instances = info
                    .pids
                    .iter()
                    .take(MAX_PICKER_INSTANCES_PER_EXE)
                    .map(|&pid| query_process_instance_preview(pid))
                    .collect();
            }
            info
        })
        .collect();
    items.sort_by(|a, b| {
        let a_sys = is_windows_system_path(&a.exe_path);
        let b_sys = is_windows_system_path(&b.exe_path);
        a_sys
            .cmp(&b_sys)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| {
                a.exe_path
                    .to_ascii_lowercase()
                    .cmp(&b.exe_path.to_ascii_lowercase())
            })
    });
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_list_running_processes_deduplicates_and_excludes_protected_exes() {
        let items = list_running_processes_local();
        let mut seen = std::collections::HashSet::new();
        for item in &items {
            assert!(is_absolute_win_path(&item.exe_path));
            assert!(!has_parent_traversal(&item.exe_path));
            assert!(!is_protected_exe(&item.exe_path));
            assert!(!item.pids.is_empty());
            assert_eq!(item.pids.len(), item.instance_count);
            assert_eq!(item.pids[0], item.pid);
            assert!(seen.insert(normalize_exe_key(&item.exe_path)));
        }
    }

    #[test]
    fn local_picker_rejects_unregistered_windowsapps_package_family_fallback() {
        let roots = vec![
            r"c:\program files\windowsapps\".to_string(),
            r"d:\wpsystem\s-1-5-21-1\windowsapps\".to_string(),
        ];
        assert_eq!(
            extract_registered_package_family_from_path_with_roots(
                r"C:\Program Files\WindowsApps\Claude_1.2.3.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
                &roots
            )
            .as_deref(),
            Some("claude_pzs8sxrjxfjjc")
        );
        assert_eq!(
            extract_registered_package_family_from_path_with_roots(
                r"E:\WindowsApps\Claude_1.2.3.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
                &roots
            ),
            None
        );
    }
}
