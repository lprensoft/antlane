use antlane_common::{
    extract_package_family_from_folder_name, is_run_session_id, is_shared_runtime_exe_name,
    is_valid_package_family_name, redact_cmdline_secrets, AppConfig, AppRule, DefaultAppPolicy,
    LineageInheritanceSource, MatchMode, ProcessLineageNode, ProcessLineageSnapshot,
    ProcessLineageTree, ProcessLineageTreeKind, ProcessRuntimeFilter, RuleAction,
    RunningProcessInfo, RunningProcessInstance,
};
#[cfg(test)]
use antlane_common::extract_package_family_from_windowsapps_path;
use dashmap::{DashMap, DashSet};
use std::collections::HashMap;
use std::ffi::{c_void, CString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{debug, error, warn};
use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER,
    ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FILETIME,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JobObjectBasicAccountingInformation,
    JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress, LoadLibraryA};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows_sys::Win32::Security::{
    GetLengthSid, GetTokenInformation, IsValidSid, TokenUser, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
    PROCESS_TERMINATE,
};

const STILL_ACTIVE: u32 = 259;
const APPMODEL_ERROR_NO_PACKAGE: u32 = 15700;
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

type FnReadProcessMemory = unsafe extern "system" fn(
    h_process: HANDLE,
    lp_base_address: *const c_void,
    lp_buffer: *mut c_void,
    n_size: usize,
    lp_number_of_bytes_read: *mut usize,
) -> i32;

fn get_read_process_memory_fn() -> Option<FnReadProcessMemory> {
    static FN_PTR: std::sync::OnceLock<Option<FnReadProcessMemory>> = std::sync::OnceLock::new();
    *FN_PTR.get_or_init(|| get_kernel32_proc("ReadProcessMemory"))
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

/// Queries a process's command line via `NtQueryInformationProcess(ProcessCommandLineInformation = 60)`
/// using only `PROCESS_QUERY_LIMITED_INFORMATION` (works across x64 and WOW64 without `ReadProcessMemory`).
pub fn query_process_cmdline(handle: HANDLE) -> Option<String> {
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
    // Use 8-byte aligned backing buffer for UNICODE_STRING header + UTF-16 payload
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

/// Queries a process's current working directory from its PEB
/// (`ProcessParameters->CurrentDirectory.DosPath`), supporting both native x64 and WOW64 x86 PEBs.
/// Returns `None` safely if access is denied or reading fails.
pub fn query_process_cwd(pid: u32, expected_ct: u64) -> Option<String> {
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
        if expected_ct != 0 {
            let ct = query_process_creation_time(handle);
            if ct != 0 && ct != expected_ct {
                CloseHandle(handle);
                return None;
            }
        }
        let result = query_process_cwd_from_handle(handle, nt_query, rpm);
        CloseHandle(handle);
        result
    }
}

unsafe fn query_process_cwd_from_handle(
    handle: HANDLE,
    nt_query: FnNtQueryInformationProcess,
    rpm: FnReadProcessMemory,
) -> Option<String> {
    // Check WOW64 (32-bit process on 64-bit Windows) first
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
        return read_utf16_from_process(rpm, handle, us32.Buffer as usize, us32.Length as usize);
    }

    // Native PEB path
    let mut pbi: ProcessBasicInformation = std::mem::zeroed();
    let pbi_status = nt_query(
        handle,
        0, // ProcessBasicInformation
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
}

/// Lazily queries a process's command line and current working directory,
/// validating creation time when `expected_ct != 0` to guard against PID reuse.
pub fn query_process_runtime_info(pid: u32, expected_ct: u64) -> (Option<String>, Option<String>) {
    if pid <= 4 {
        return (None, None);
    }
    let cmdline = unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            let ct_ok = if expected_ct != 0 {
                let ct = query_process_creation_time(handle);
                ct == 0 || ct == expected_ct
            } else {
                true
            };
            let res = if ct_ok {
                query_process_cmdline(handle)
            } else {
                None
            };
            CloseHandle(handle);
            res
        }
    };
    let cwd = query_process_cwd(pid, expected_ct);
    (cmdline, cwd)
}

fn truncate_preview(s: String, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}…")
    } else {
        collected
    }
}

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

type FnNtQueryInformationProcess = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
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

type FnGetPackageFamilyName = unsafe extern "system" fn(
    h_process: HANDLE,
    package_family_name_length: *mut u32,
    package_family_name: *mut u16,
) -> i32;

type FnGetPackagesByPackageFamily = unsafe extern "system" fn(
    package_family_name: *const u16,
    count: *mut u32,
    package_full_names: *mut *mut u16,
    buffer_length: *mut u32,
    buffer: *mut u16,
) -> i32;

type FnGetPackagePathByFullName = unsafe extern "system" fn(
    package_full_name: *const u16,
    path_length: *mut u32,
    path: *mut u16,
) -> i32;

fn get_kernel32_proc<T: Copy>(name: &str) -> Option<T> {
    unsafe {
        let mut h = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
        if h.is_null() {
            h = LoadLibraryA(b"kernel32.dll\0".as_ptr());
        }
        if h.is_null() {
            return None;
        }
        let cname = CString::new(name).ok()?;
        let p = GetProcAddress(h, cname.as_ptr() as *const u8)?;
        Some(std::mem::transmute_copy(&p))
    }
}

fn get_package_family_name_fn() -> Option<FnGetPackageFamilyName> {
    static FN_PTR: std::sync::OnceLock<Option<FnGetPackageFamilyName>> =
        std::sync::OnceLock::new();
    *FN_PTR.get_or_init(|| get_kernel32_proc("GetPackageFamilyName"))
}

fn get_packages_by_family_fn() -> Option<FnGetPackagesByPackageFamily> {
    static FN_PTR: std::sync::OnceLock<Option<FnGetPackagesByPackageFamily>> =
        std::sync::OnceLock::new();
    *FN_PTR.get_or_init(|| get_kernel32_proc("GetPackagesByPackageFamily"))
}

fn get_package_path_by_full_name_fn() -> Option<FnGetPackagePathByFullName> {
    static FN_PTR: std::sync::OnceLock<Option<FnGetPackagePathByFullName>> =
        std::sync::OnceLock::new();
    *FN_PTR.get_or_init(|| get_kernel32_proc("GetPackagePathByFullName"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PackageFamilyQuery {
    Packaged(String),
    ConfirmedUnpackaged,
    Unknown,
}

fn query_process_package_family_name_status(handle: HANDLE) -> PackageFamilyQuery {
    let Some(f) = get_package_family_name_fn() else {
        return PackageFamilyQuery::Unknown;
    };
    let mut buf = [0u16; 128];
    let mut len = buf.len() as u32;
    let rc = unsafe { f(handle, &mut len, buf.as_mut_ptr()) } as u32;
    if rc == ERROR_SUCCESS && len > 1 {
        let s = String::from_utf16_lossy(&buf[..(len as usize - 1)])
            .trim_end_matches('\0')
            .to_ascii_lowercase();
        if !s.is_empty() {
            return PackageFamilyQuery::Packaged(s);
        }
        return PackageFamilyQuery::Unknown;
    }
    if rc == APPMODEL_ERROR_NO_PACKAGE {
        return PackageFamilyQuery::ConfirmedUnpackaged;
    }
    PackageFamilyQuery::Unknown
}

pub fn query_process_package_family_name(handle: HANDLE) -> Option<String> {
    match query_process_package_family_name_status(handle) {
        PackageFamilyQuery::Packaged(s) => Some(s),
        PackageFamilyQuery::ConfirmedUnpackaged | PackageFamilyQuery::Unknown => None,
    }
}

fn read_reg_sz_value(hkey: HKEY, name: &str) -> Option<String> {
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

fn collect_windowsapps_roots() -> Vec<PathBuf> {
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
    let mut wa_roots = Vec::new();
    let mut root_seen = std::collections::HashSet::new();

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
                if dir.is_dir() && root_seen.insert(crate::wfp::normalize_win_path(&dir)) {
                    wa_roots.push(dir);
                }
            }
        }
    }

    let sys_wa = if let Some(pf) = std::env::var_os("ProgramFiles") {
        PathBuf::from(pf).join("WindowsApps")
    } else {
        PathBuf::from(r"C:\Program Files\WindowsApps")
    };
    if sys_wa.is_dir() && root_seen.insert(crate::wfp::normalize_win_path(&sys_wa)) {
        wa_roots.push(sys_wa);
    }

    wa_roots
}

static REGISTERED_WINDOWSAPPS_ROOTS_EPOCH: AtomicU64 = AtomicU64::new(0);

pub(crate) fn registered_windowsapps_roots_epoch() -> u64 {
    REGISTERED_WINDOWSAPPS_ROOTS_EPOCH.load(Ordering::Acquire)
}

#[cfg(test)]
static REGISTERED_WINDOWSAPPS_ROOTS_EPOCH_TEST_LOCK: std::sync::RwLock<()> =
    std::sync::RwLock::new(());

#[cfg(test)]
pub(crate) fn lock_registered_windowsapps_roots_epoch_read(
) -> std::sync::RwLockReadGuard<'static, ()> {
    REGISTERED_WINDOWSAPPS_ROOTS_EPOCH_TEST_LOCK
        .read()
        .unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub(crate) fn lock_registered_windowsapps_roots_epoch_write(
) -> std::sync::RwLockWriteGuard<'static, ()> {
    REGISTERED_WINDOWSAPPS_ROOTS_EPOCH_TEST_LOCK
        .write()
        .unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub(crate) fn bump_registered_windowsapps_roots_epoch_for_test(
    _guard: &std::sync::RwLockWriteGuard<'_, ()>,
) {
    REGISTERED_WINDOWSAPPS_ROOTS_EPOCH.fetch_add(1, Ordering::AcqRel);
}

fn refresh_windowsapps_root_cache_with<F>(
    cache: &Mutex<Option<(Instant, Vec<String>)>>,
    epoch: &AtomicU64,
    ttl: Duration,
    now: Instant,
    fetch_roots: F,
) -> (Vec<String>, u64)
where
    F: FnOnce() -> Vec<PathBuf>,
{
    if let Ok(guard) = cache.lock() {
        if let Some((ref ts, ref cached)) = *guard {
            if now.saturating_duration_since(*ts) < ttl {
                return (cached.clone(), epoch.load(Ordering::Acquire));
            }
        }
    }

    let mut prefixes: Vec<String> = fetch_roots()
        .into_iter()
        .filter_map(|root| {
            let mut p = crate::wfp::normalize_win_path(&root);
            while p.ends_with('\\') {
                p.pop();
            }
            if p.is_empty() {
                None
            } else {
                p.push('\\');
                Some(p)
            }
        })
        .collect();
    prefixes.sort();
    prefixes.dedup();

    if let Ok(mut guard) = cache.lock() {
        if let Some((_, ref prev)) = *guard {
            if *prev != prefixes {
                epoch.fetch_add(1, Ordering::AcqRel);
            }
        }
        *guard = Some((now, prefixes.clone()));
    }
    (prefixes, epoch.load(Ordering::Acquire))
}

fn get_registered_windowsapps_root_prefixes() -> Vec<String> {
    static CACHE: std::sync::OnceLock<Mutex<Option<(Instant, Vec<String>)>>> =
        std::sync::OnceLock::new();
    const CACHE_TTL: Duration = Duration::from_secs(60);

    let cache = CACHE.get_or_init(|| Mutex::new(None));
    let (prefixes, _) = refresh_windowsapps_root_cache_with(
        cache,
        &REGISTERED_WINDOWSAPPS_ROOTS_EPOCH,
        CACHE_TTL,
        Instant::now(),
        collect_windowsapps_roots,
    );
    prefixes
}

pub(crate) fn refresh_registered_windowsapps_roots_if_expired() -> u64 {
    let _ = get_registered_windowsapps_root_prefixes();
    registered_windowsapps_roots_epoch()
}

pub(crate) fn extract_registered_package_family_from_path_with_roots(
    exe_path: &str,
    root_prefixes: &[String],
) -> Option<String> {
    let norm = crate::wfp::normalize_win_path(Path::new(exe_path));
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

pub(crate) fn extract_registered_package_family_from_path(exe_path: &str) -> Option<String> {
    let prefixes = get_registered_windowsapps_root_prefixes();
    extract_registered_package_family_from_path_with_roots(exe_path, &prefixes)
}

pub fn resolve_package_family_install_dirs(pfn: &str) -> Vec<PathBuf> {
    let norm_pfn = pfn.trim().to_ascii_lowercase();
    if !is_valid_package_family_name(&norm_pfn) {
        return Vec::new();
    }

    let mut dirs = Vec::new();
    let mut seen = std::collections::HashSet::new();

    if let (Some(get_pkgs), Some(get_path)) =
        (get_packages_by_family_fn(), get_package_path_by_full_name_fn())
    {
        let pfn_w: Vec<u16> = norm_pfn.encode_utf16().chain(std::iter::once(0)).collect();
        let mut count: u32 = 0;
        let mut buf_len: u32 = 0;
        let rc = unsafe {
            get_pkgs(
                pfn_w.as_ptr(),
                &mut count,
                std::ptr::null_mut(),
                &mut buf_len,
                std::ptr::null_mut(),
            )
        };
        if rc as u32 == ERROR_INSUFFICIENT_BUFFER && count > 0 && buf_len > 0 {
            let mut ptrs: Vec<*mut u16> = vec![std::ptr::null_mut(); count as usize];
            let mut buf: Vec<u16> = vec![0u16; buf_len as usize];
            let rc2 = unsafe {
                get_pkgs(
                    pfn_w.as_ptr(),
                    &mut count,
                    ptrs.as_mut_ptr(),
                    &mut buf_len,
                    buf.as_mut_ptr(),
                )
            };
            if rc2 as u32 == ERROR_SUCCESS {
                for &full_ptr in ptrs.iter().take(count as usize) {
                    if full_ptr.is_null() {
                        continue;
                    }
                    let mut path_len: u32 = 0;
                    let prc = unsafe { get_path(full_ptr, &mut path_len, std::ptr::null_mut()) };
                    if prc as u32 == ERROR_INSUFFICIENT_BUFFER && path_len > 1 {
                        let mut path_buf = vec![0u16; path_len as usize];
                        let prc2 = unsafe { get_path(full_ptr, &mut path_len, path_buf.as_mut_ptr()) };
                        if prc2 as u32 == ERROR_SUCCESS && path_len > 1 {
                            let s = String::from_utf16_lossy(&path_buf[..(path_len as usize - 1)])
                                .trim_end_matches('\0')
                                .to_string();
                            let pb = PathBuf::from(&s);
                            if pb.is_dir() && seen.insert(crate::wfp::normalize_win_path(&pb)) {
                                dirs.push(pb);
                            }
                        }
                    }
                }
            }
        }
    }

    // Fallback (essential when running under LocalSystem where GetPackagesByPackageFamily only sees provisioned/machine packages,
    // and also covers MSIX packages installed on secondary fixed volumes like D:\WindowsApps)
    let wa_roots = collect_windowsapps_roots();
    for wa_root in wa_roots {
        if let Ok(entries) = std::fs::read_dir(&wa_root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if extract_package_family_from_folder_name(&name_str).as_deref()
                    == Some(norm_pfn.as_str())
                {
                    let p = entry.path();
                    if p.is_dir() && seen.insert(crate::wfp::normalize_win_path(&p)) {
                        dirs.push(p);
                    }
                }
            }
        }
    }

    dirs
}

const MAX_JOBS_PER_RULE: usize = 16;

struct OwnedJobHandle(HANDLE);

unsafe impl Send for OwnedJobHandle {}
unsafe impl Sync for OwnedJobHandle {}

impl Drop for OwnedJobHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessRecord {
    pub pid: u32,
    pub creation_time: u64,
    pub parent_pid: u32,
    pub exe_path: String,
    pub exe_name: String,
    pub package_family_name: Option<String>,
    pub kernel_package_family: bool,
    pub cmdline: Option<String>,
    pub cwd: Option<String>,
    pub runtime_info_queried: bool,
    pub matched_rule_id: Option<Uuid>,
    pub matched_preset_id: Option<Uuid>,
    pub matched_rules_epoch: u64,
    pub strict_conflict_blocked: bool,
    pub root_process_name: Option<String>,
    pub evaluated_epoch: u64,
    pub evaluated_roots_epoch: u64,
    pub last_seen: Instant,
    pub exited: bool,
    pub exited_at_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ResolvedProcess {
    pub pid: u32,
    pub exe_path: String,
    pub exe_name: String,
    pub rule: AppRule,
    pub preset_id: Option<Uuid>,
    pub root_process_name: Option<String>,
    pub root_pid: Option<u32>,
    pub root_process_path: Option<String>,
    pub shim_name: Option<String>,
    pub inheritance_source: LineageInheritanceSource,
    pub creation_time: u64,
}

#[derive(Debug, Clone)]
pub struct LineageEventSample {
    pub timestamp_ms: u64,
    pub process_path: String,
    pub process_creation_time: Option<u64>,
    pub is_blocked: bool,
    pub domain_sni: Option<String>,
}

/// Returns current Unix epoch time in milliseconds.
pub(crate) fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Converts a Windows FILETIME (100ns ticks since 1601-01-01) to Unix epoch ms.
/// Returns `None` for zero or synthetic small test timestamps prior to 1970.
pub(crate) fn filetime_to_unix_ms(ft: u64) -> Option<u64> {
    const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;
    if ft <= WINDOWS_TO_UNIX_EPOCH_100NS {
        return None;
    }
    Some((ft - WINDOWS_TO_UNIX_EPOCH_100NS) / 10_000)
}

pub(crate) fn event_matches_process_record(ev: &LineageEventSample, rec: &ProcessRecord) -> bool {
    // 1. Exact (pid, creation_time) match when both sides have non-zero creation times.
    if let Some(ev_ct) = ev.process_creation_time.filter(|&ct| ct != 0) {
        if rec.creation_time != 0 {
            return ev_ct == rec.creation_time;
        }
    }
    // 2. Fallback path (legacy event lacking creation_time): path + exact start/exit bounds.
    if !ev.process_path.is_empty()
        && !rec.exe_path.is_empty()
        && !ev.process_path.eq_ignore_ascii_case(&rec.exe_path)
    {
        return false;
    }
    if ev.timestamp_ms > 0 {
        if let Some(proc_start_ms) = filetime_to_unix_ms(rec.creation_time) {
            if ev.timestamp_ms < proc_start_ms {
                return false;
            }
        }
        if rec.exited {
            if let Some(exit_ms) = rec.exited_at_ms {
                if ev.timestamp_ms > exit_ms {
                    return false;
                }
            }
        }
    }
    true
}

#[derive(Debug, Clone)]
struct ProcessLineageMeta {
    creation_time: u64,
    epoch: u64,
    root_pid: Option<u32>,
    root_process_path: Option<String>,
    inheritance_source: LineageInheritanceSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessBasicIdentity {
    pub exe_path: String,
    pub exe_name: String,
    pub is_windows_system_process: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WindowsSystemRoots {
    pub system_root_prefix: String,
    pub defender_platform_prefix: String,
    pub defender_program_files_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ActiveRunProtection {
    pub has_proxy: bool,
    pub has_strict: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StrictTerminationReport {
    pub terminated_count: usize,
    pub failed_session_ids: Vec<Uuid>,
}

impl StrictTerminationReport {
    pub fn all_terminated(&self) -> bool {
        self.failed_session_ids.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct EphemeralRunSession {
    pub session_id: Uuid,
    pub root_pid: u32,
    pub root_creation_time: u64,
    pub root_exe_path: String,
    pub root_exe_name: String,
    pub rule: AppRule,
    pub owner_client_pid: u32,
    pub owner_client_creation_time: u64,
    pub owner_sid: Vec<u8>,
    pub detached: bool,
    pub shim_name: Option<String>,
    pub created_at: Instant,
}

#[derive(Debug, Clone)]
struct ActiveRunSessionEntry {
    session: EphemeralRunSession,
    job_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BroadJobSuppressionKind {
    Owned { owner_pid: u32, owner_ct: u64 },
    Disqualified,
    UpgradedTo(Uuid),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BroadJobSuppression {
    kind: BroadJobSuppressionKind,
    filtered_rule_id: Option<Uuid>,
    filtered_base: (MatchMode, String),
    filtered_filter: Option<ProcessRuntimeFilter>,
    filtered_include_children: bool,
}

enum NearestBroadOwner {
    OwnedByBroad { owner_pid: u32, owner_ct: u64 },
    Superseded {
        p_idx: usize,
        p_entry: ActiveRuleEntry,
        ancestor_pid: u32,
        ancestor_ct: u64,
    },
    InheritedSuppression(BroadJobSuppression),
    None,
}

const MAX_SUPPRESSION_SCAN_PIDS: usize = 4096;

pub struct ProcessTreeTracker {
    records: DashMap<u32, ProcessRecord>,
    lineage_meta: DashMap<u32, ProcessLineageMeta>,
    system_process_cache: DashMap<u32, (u64, bool)>,
    tombstones: DashMap<(u32, u64), ProcessRecord>,
    tombstone_lineage_meta: DashMap<(u32, u64), ProcessLineageMeta>,
    rules: Mutex<RuleSnapshot>,
    run_sessions: Mutex<Vec<ActiveRunSessionEntry>>,
    active_run_proxy_count: AtomicUsize,
    active_run_strict_count: AtomicUsize,
    policy_epoch: AtomicU64,
    rules_epoch: AtomicU64,
    next_job_generation: AtomicU64,
    jobs: DashMap<Uuid, RuleJobGroup>,
    session_jobs: DashMap<Uuid, RuleJobGroup>,
    session_shim_names: DashMap<Uuid, String>,
    strict_session_guard_jobs: DashMap<Uuid, Arc<OwnedJobHandle>>,
    suppressed_broad_jobs: DashMap<(u32, u64, Uuid, u64), BroadJobSuppression>,
    block_ipv6_on_proxy: AtomicBool,
    has_package_family_rules: AtomicBool,
    has_runtime_filter_rules: AtomicBool,
    pfn_confirmed_unpackaged: DashMap<u32, u64>,
    root_attached_state: DashMap<u32, RootAttachMemo>,
    job_assign_assigned: DashSet<(u32, u64, Uuid, u64)>,
    job_assign_unassignable: DashSet<(u32, u64, Uuid)>,
    job_assign_cap_deferred: DashSet<(u32, u64, Uuid)>,
    job_assign_warned: DashSet<(u32, u64, Uuid)>,
    max_jobs_per_rule: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RootAttachMemo {
    creation_time: u64,
    rules_epoch: u64,
    roots_epoch: u64,
    package_family_name: Option<String>,
}

struct RuleSnapshot {
    epoch: u64,
    rules_epoch: u64,
    preset_id: Option<Uuid>,
    entries: Vec<ActiveRuleEntry>,
    compiled: Arc<CompiledRuleSet>,
}

#[derive(Debug, Clone)]
struct ActiveRuleEntry {
    rule: AppRule,
    job_generation: u64,
    normalized_pattern: String,
}

impl ActiveRuleEntry {
    fn new(rule: AppRule, job_generation: u64) -> Self {
        let normalized_pattern = AppConfig::normalize_pattern(rule.match_mode, &rule.pattern);
        Self {
            rule,
            job_generation,
            normalized_pattern,
        }
    }

    fn base_target(&self) -> (MatchMode, &str) {
        (self.rule.match_mode, self.normalized_pattern.as_str())
    }
}

fn to_ascii_lowercase_cow(s: &str) -> std::borrow::Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(s.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

struct CompiledRuleSet {
    entries: Vec<ActiveRuleEntry>,
    ordered_rule_ids: Vec<Uuid>,
    id_to_index: HashMap<Uuid, usize>,
    exe_path_index: HashMap<String, Vec<usize>>,
    process_name_index: HashMap<String, Vec<usize>>,
    package_family_index: HashMap<String, Vec<usize>>,
    dir_prefix_indices: Vec<usize>,
    filtered_sibling_groups: Vec<Vec<usize>>,
    unfiltered_to_filtered_group: Vec<Option<usize>>,
    has_runtime_filter_rules: bool,
}

impl CompiledRuleSet {
    fn empty() -> Self {
        Self {
            entries: Vec::new(),
            ordered_rule_ids: Vec::new(),
            id_to_index: HashMap::new(),
            exe_path_index: HashMap::new(),
            process_name_index: HashMap::new(),
            package_family_index: HashMap::new(),
            dir_prefix_indices: Vec::new(),
            filtered_sibling_groups: Vec::new(),
            unfiltered_to_filtered_group: Vec::new(),
            has_runtime_filter_rules: false,
        }
    }

    fn compile(entries: Vec<ActiveRuleEntry>) -> Self {
        let len = entries.len();
        let mut ordered_rule_ids = Vec::with_capacity(len);
        let mut id_to_index = HashMap::with_capacity(len);
        let mut exe_path_index: HashMap<String, Vec<usize>> = HashMap::new();
        let mut process_name_index: HashMap<String, Vec<usize>> = HashMap::new();
        let mut package_family_index: HashMap<String, Vec<usize>> = HashMap::new();
        let mut dir_prefix_indices: Vec<usize> = Vec::new();
        let match_mode_key = |mode: MatchMode| -> u8 {
            match mode {
                MatchMode::ExecutablePath => 0,
                MatchMode::DirectoryPrefix => 1,
                MatchMode::ProcessName => 2,
                MatchMode::PackageFamily => 3,
            }
        };
        let mut filtered_sibling_groups: Vec<Vec<usize>> = Vec::new();
        let mut filtered_group_by_base: HashMap<(u8, String), usize> = HashMap::new();
        let mut has_runtime_filter_rules = false;

        for (idx, entry) in entries.iter().enumerate() {
            ordered_rule_ids.push(entry.rule.id);
            id_to_index.insert(entry.rule.id, idx);
            if !entry.rule.enabled || entry.normalized_pattern.is_empty() {
                continue;
            }
            if entry.rule.has_process_filter() {
                has_runtime_filter_rules = true;
                let key = (
                    match_mode_key(entry.rule.match_mode),
                    entry.normalized_pattern.clone(),
                );
                let group_id = *filtered_group_by_base.entry(key).or_insert_with(|| {
                    let id = filtered_sibling_groups.len();
                    filtered_sibling_groups.push(Vec::new());
                    id
                });
                filtered_sibling_groups[group_id].push(idx);
            }
            match entry.rule.match_mode {
                MatchMode::ExecutablePath => exe_path_index
                    .entry(entry.normalized_pattern.clone())
                    .or_default()
                    .push(idx),
                MatchMode::DirectoryPrefix => dir_prefix_indices.push(idx),
                MatchMode::ProcessName => process_name_index
                    .entry(entry.normalized_pattern.clone())
                    .or_default()
                    .push(idx),
                MatchMode::PackageFamily => package_family_index
                    .entry(entry.normalized_pattern.clone())
                    .or_default()
                    .push(idx),
            }
        }

        let mut unfiltered_to_filtered_group = vec![None; len];
        if !filtered_group_by_base.is_empty() {
            for (idx, entry) in entries.iter().enumerate() {
                if !entry.rule.enabled
                    || entry.normalized_pattern.is_empty()
                    || entry.rule.has_process_filter()
                {
                    continue;
                }
                if let Some(&group_id) = filtered_group_by_base.get(&(
                    match_mode_key(entry.rule.match_mode),
                    entry.normalized_pattern.clone(),
                )) {
                    if filtered_sibling_groups[group_id]
                        .last()
                        .is_some_and(|&last_idx| last_idx > idx)
                    {
                        unfiltered_to_filtered_group[idx] = Some(group_id);
                    }
                }
            }
        }

        Self {
            entries,
            ordered_rule_ids,
            id_to_index,
            exe_path_index,
            process_name_index,
            package_family_index,
            dir_prefix_indices,
            filtered_sibling_groups,
            unfiltered_to_filtered_group,
            has_runtime_filter_rules,
        }
    }

    fn filtered_siblings_after(&self, idx: usize) -> &[usize] {
        let Some(group_id) = self
            .unfiltered_to_filtered_group
            .get(idx)
            .copied()
            .flatten()
        else {
            return &[];
        };
        let group = &self.filtered_sibling_groups[group_id];
        let pos = group.partition_point(|&j| j <= idx);
        &group[pos..]
    }

    fn get_by_id(&self, id: Uuid) -> Option<(usize, &ActiveRuleEntry)> {
        let &idx = self.id_to_index.get(&id)?;
        Some((idx, &self.entries[idx]))
    }

    fn get_entry_by_id(&self, id: Uuid) -> Option<&ActiveRuleEntry> {
        self.get_by_id(id).map(|(_, entry)| entry)
    }

    fn find_direct_match_no_runtime(
        &self,
        exe_path: &str,
        exe_name: &str,
        package_family_name: Option<&str>,
    ) -> Option<(usize, &ActiveRuleEntry)> {
        let norm_path = to_ascii_lowercase_cow(exe_path);
        let norm_name = to_ascii_lowercase_cow(exe_name);
        let norm_pfn = package_family_name.map(|p| to_ascii_lowercase_cow(p.trim()));
        let mut best_idx: Option<usize> = None;

        let consider = |best: &mut Option<usize>, indices: &[usize], entries: &[ActiveRuleEntry]| {
            for &idx in indices {
                if best.is_some_and(|b| idx >= b) {
                    break;
                }
                if !entries[idx].rule.has_process_filter() {
                    *best = Some(idx);
                    break;
                }
            }
        };

        if let Some(indices) = self.exe_path_index.get(norm_path.as_ref()) {
            consider(&mut best_idx, indices, &self.entries);
        }
        if let Some(indices) = self.process_name_index.get(norm_name.as_ref()) {
            consider(&mut best_idx, indices, &self.entries);
        }
        if let Some(ref pfn) = norm_pfn {
            if let Some(indices) = self.package_family_index.get(pfn.as_ref()) {
                consider(&mut best_idx, indices, &self.entries);
            }
        }
        for &idx in &self.dir_prefix_indices {
            if best_idx.is_some_and(|b| idx >= b) {
                break;
            }
            let entry = &self.entries[idx];
            if !entry.rule.has_process_filter()
                && norm_path.starts_with(entry.normalized_pattern.as_str())
            {
                best_idx = Some(idx);
                break;
            }
        }

        best_idx.map(|idx| (idx, &self.entries[idx]))
    }

    fn find_direct_match_with_runtime<F>(
        &self,
        rec: &mut ProcessRecord,
        mut query_runtime: F,
    ) -> Option<(usize, &ActiveRuleEntry)>
    where
        F: FnMut(u32, u64) -> (Option<String>, Option<String>),
    {
        let norm_path = to_ascii_lowercase_cow(&rec.exe_path);
        let norm_name = to_ascii_lowercase_cow(&rec.exe_name);
        let norm_pfn = rec
            .package_family_name
            .as_deref()
            .map(|p| to_ascii_lowercase_cow(p.trim()));

        let mut candidates: Vec<usize> = Vec::new();
        if let Some(indices) = self.exe_path_index.get(norm_path.as_ref()) {
            candidates.extend_from_slice(indices);
        }
        if let Some(indices) = self.process_name_index.get(norm_name.as_ref()) {
            candidates.extend_from_slice(indices);
        }
        if let Some(ref pfn) = norm_pfn {
            if let Some(indices) = self.package_family_index.get(pfn.as_ref()) {
                candidates.extend_from_slice(indices);
            }
        }
        for &idx in &self.dir_prefix_indices {
            if norm_path.starts_with(self.entries[idx].normalized_pattern.as_str()) {
                candidates.push(idx);
            }
        }
        if candidates.is_empty() {
            return None;
        }
        if candidates.len() > 1 {
            candidates.sort_unstable();
        }

        let mut ensure_runtime = |target_rec: &mut ProcessRecord| {
            if !target_rec.runtime_info_queried {
                let (cmdline, cwd) = query_runtime(target_rec.pid, target_rec.creation_time);
                target_rec.cmdline = cmdline;
                target_rec.cwd = cwd;
                target_rec.runtime_info_queried = true;
            }
        };

        for idx in candidates {
            let entry = &self.entries[idx];
            if let Some(ref filter) = entry.rule.process_filter {
                if !filter.is_empty() {
                    ensure_runtime(rec);
                    if filter.matches(rec.cmdline.as_deref(), rec.cwd.as_deref()) {
                        return Some((idx, entry));
                    }
                    continue;
                }
            }
            for &j in self.filtered_siblings_after(idx) {
                let cand = &self.entries[j];
                if let Some(ref cand_filter) = cand.rule.process_filter {
                    if !cand_filter.is_empty() {
                        ensure_runtime(rec);
                        if cand_filter.matches(rec.cmdline.as_deref(), rec.cwd.as_deref()) {
                            return Some((j, cand));
                        }
                    }
                }
            }
            return Some((idx, entry));
        }
        None
    }
}

struct RuleJobGroup {
    generation: u64,
    jobs: Vec<Arc<OwnedJobHandle>>,
}

#[derive(Debug, PartialEq, Eq)]
enum JobRegisterOutcome {
    Stored,
    CapReached,
    RuleChanged,
}

impl Default for ProcessTreeTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTreeTracker {
    pub fn new() -> Self {
        let tracker = Self {
            records: DashMap::new(),
            lineage_meta: DashMap::new(),
            system_process_cache: DashMap::new(),
            tombstones: DashMap::new(),
            tombstone_lineage_meta: DashMap::new(),
            rules: Mutex::new(RuleSnapshot {
                epoch: 1,
                rules_epoch: 1,
                preset_id: None,
                entries: Vec::new(),
                compiled: Arc::new(CompiledRuleSet::empty()),
            }),
            run_sessions: Mutex::new(Vec::new()),
            active_run_proxy_count: AtomicUsize::new(0),
            active_run_strict_count: AtomicUsize::new(0),
            policy_epoch: AtomicU64::new(1),
            rules_epoch: AtomicU64::new(1),
            next_job_generation: AtomicU64::new(1),
            jobs: DashMap::new(),
            session_jobs: DashMap::new(),
            session_shim_names: DashMap::new(),
            strict_session_guard_jobs: DashMap::new(),
            suppressed_broad_jobs: DashMap::new(),
            block_ipv6_on_proxy: AtomicBool::new(true),
            has_package_family_rules: AtomicBool::new(false),
            has_runtime_filter_rules: AtomicBool::new(false),
            pfn_confirmed_unpackaged: DashMap::new(),
            root_attached_state: DashMap::new(),
            job_assign_assigned: DashSet::new(),
            job_assign_unassignable: DashSet::new(),
            job_assign_cap_deferred: DashSet::new(),
            job_assign_warned: DashSet::new(),
            max_jobs_per_rule: MAX_JOBS_PER_RULE,
        };
        tracker.refresh_snapshot();
        tracker
    }

    pub fn update_rules(&self, rules: &[AppRule]) {
        self.update_rules_inner(rules, None);
    }

    /// Replaces the compiled persistent rule snapshot AND atomically binds it to `preset_id`
    /// under the same `self.rules` mutex and `policy_epoch`.
    pub fn update_rules_with_preset(&self, rules: &[AppRule], preset_id: Option<Uuid>) {
        self.update_rules_inner(rules, Some(preset_id));
    }

    fn update_rules_inner(&self, rules: &[AppRule], new_preset_id: Option<Option<Uuid>>) {
        let enabled_rules: Vec<AppRule> = rules.iter().filter(|r| r.enabled).cloned().collect();
        let (keep_job_ids, compiled_rules): (std::collections::HashSet<Uuid>, Arc<CompiledRuleSet>) = {
            let mut rules_guard = self.rules.lock().unwrap();
            let old_targets: HashMap<Uuid, (MatchMode, &str, Option<ProcessRuntimeFilter>)> =
                rules_guard
                    .entries
                    .iter()
                    .map(|entry| {
                        (
                            entry.rule.id,
                            (
                                entry.rule.match_mode,
                                entry.normalized_pattern.as_str(),
                                entry.rule.process_filter.clone(),
                            ),
                        )
                    })
                    .collect();
            let keep_job_ids: std::collections::HashSet<Uuid> = enabled_rules
                .iter()
                .filter(|r| {
                    if !r.include_children {
                        return false;
                    }
                    let base = rule_base_target(r);
                    // Preserve each rule's existing RuleJobGroup whenever its OWN target and
                    // `process_filter` are unchanged. In particular, unfiltered broad rules MUST
                    // keep their Job handles across same-base-target filtered sibling changes so
                    // surviving children of already-exited parents never lose protection.
                    // Filtered rules whose own `process_filter` changed still drop their stale Job.
                    old_targets.get(&r.id)
                        == Some(&(base.0, base.1.as_str(), r.process_filter.clone()))
                })
                .map(|r| r.id)
                .collect();

            self.jobs.retain(|id, _| keep_job_ids.contains(id));

            let mut next_entries = Vec::with_capacity(enabled_rules.len());
            for rule in enabled_rules {
                let job_generation = if rule.include_children {
                    if let Some(existing) = self.jobs.get(&rule.id) {
                        existing.generation
                    } else if let Some(job) = create_nested_job() {
                        let generation = self.next_job_generation.fetch_add(1, Ordering::AcqRel);
                        self.jobs.insert(
                            rule.id,
                            RuleJobGroup {
                                generation,
                                jobs: vec![Arc::new(job)],
                            },
                        );
                        generation
                    } else {
                        0
                    }
                } else {
                    0
                };
                next_entries.push(ActiveRuleEntry::new(rule, job_generation));
            }

            // Preserve exact original user rule order so Job-inheritance precedence
            // (e.g., Rule 1 Block overriding Rule 2 Proxy+include_children job) is never inverted.
            // Same-base-target specificity for `process_filter` rules is handled during direct matching.
            let has_pfn_rules = next_entries
                .iter()
                .any(|e| e.rule.match_mode == MatchMode::PackageFamily);
            self.has_package_family_rules
                .store(has_pfn_rules, Ordering::Release);
            let compiled = Arc::new(CompiledRuleSet::compile(next_entries.clone()));
            self.has_runtime_filter_rules
                .store(compiled.has_runtime_filter_rules, Ordering::Release);
            rules_guard.entries = next_entries;
            rules_guard.compiled = Arc::clone(&compiled);
            if let Some(pid_opt) = new_preset_id {
                rules_guard.preset_id = pid_opt;
            }
            rules_guard.rules_epoch = self
                .rules_epoch
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            rules_guard.epoch = self
                .policy_epoch
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            (keep_job_ids, compiled)
        };
        let active_entries = &compiled_rules.entries;

        // Clear cached rule decisions so new rules apply immediately.
        // Run refresh_snapshot() BEFORE clearing tombstones or reaping exited
        // suppression entries so newly exited parents enter tombstones (preserving
        // their (pid, ct) + parent_pid) and newly spawned live children enter records
        // in time for `scan_kept_jobs_for_superseding_rules` to propagate suppressions.
        for mut rec in self.records.iter_mut() {
            rec.matched_rule_id = None;
            rec.matched_preset_id = None;
            rec.matched_rules_epoch = 0;
            rec.strict_conflict_blocked = false;
            rec.root_process_name = None;
            rec.evaluated_epoch = 0;
        }
        self.root_attached_state.clear();
        self.job_assign_assigned
            .retain(|(_, _, rule_id, _)| keep_job_ids.contains(rule_id) || is_run_session_id(*rule_id));
        self.job_assign_unassignable
            .retain(|(_, _, rule_id)| keep_job_ids.contains(rule_id) || is_run_session_id(*rule_id));
        self.job_assign_cap_deferred
            .retain(|(_, _, rule_id)| keep_job_ids.contains(rule_id) || is_run_session_id(*rule_id));
        self.job_assign_warned
            .retain(|(_, _, rule_id)| keep_job_ids.contains(rule_id) || is_run_session_id(*rule_id));
        // Capture pre-existing tombstone keys so we clear old tombstones AFTER
        // `scan_kept_jobs_for_superseding_rules` finishes while preserving newly
        // retired processes from this `refresh_snapshot()` call (matching the
        // pre-existing `tombstones.clear(); refresh_snapshot();` lifecycle).
        let prev_tombstone_keys: std::collections::HashSet<(u32, u64)> =
            self.tombstones.iter().map(|kv| *kv.key()).collect();
        self.refresh_snapshot();

        // Prune persisted broad-job suppressions for rule/job validity ONLY at this stage,
        // keeping valid exited-parent entries intact until the eager member scan finishes.
        let entry_by_id: HashMap<Uuid, &ActiveRuleEntry> = active_entries
            .iter()
            .map(|e| (e.rule.id, e))
            .collect();
        self.suppressed_broad_jobs.retain(|(_, _, broad_id, broad_gen), sup| {
            self.jobs
                .get(broad_id)
                .is_some_and(|g| g.generation == *broad_gen)
                && match sup.kind {
                    BroadJobSuppressionKind::Owned { .. } => entry_by_id
                        .get(broad_id)
                        .is_some_and(|e| e.rule.enabled && e.rule.include_children),
                    BroadJobSuppressionKind::Disqualified
                    | BroadJobSuppressionKind::UpgradedTo(_) => sup
                        .filtered_rule_id
                        .and_then(|fid| entry_by_id.get(&fid))
                        .is_some_and(|e| {
                            e.rule.enabled
                                && e.rule.match_mode == sup.filtered_base.0
                                && e.normalized_pattern == sup.filtered_base.1
                                && e.rule.process_filter == sup.filtered_filter
                                && e.rule.include_children == sup.filtered_include_children
                        }),
                }
        });

        self.scan_kept_jobs_for_superseding_rules(&active_entries, &keep_job_ids);

        // Only AFTER propagating exited-parent suppressions to live Job members do we
        // clear pre-existing tombstones and reap suppression records for non-live processes.
        if !prev_tombstone_keys.is_empty() {
            self.tombstones
                .retain(|k, _| !prev_tombstone_keys.contains(k));
        }
        self.suppressed_broad_jobs.retain(|(pid, ct, _, _), _| {
            self.records
                .get(pid)
                .is_some_and(|r| !r.exited && (r.creation_time == 0 || r.creation_time == *ct))
        });
        self.attach_matching_running_roots();
    }

    pub fn set_block_ipv6_on_proxy(&self, enabled: bool) {
        let _rules_guard = self.rules.lock().unwrap();
        let prev = self.block_ipv6_on_proxy.swap(enabled, Ordering::AcqRel);
        if prev != enabled {
            self.policy_epoch.fetch_add(1, Ordering::AcqRel);
        self.lineage_meta.clear();
            for mut rec in self.records.iter_mut() {
                rec.matched_rule_id = None;
                rec.strict_conflict_blocked = false;
                rec.root_process_name = None;
                rec.evaluated_epoch = 0;
            }
        }
    }

    pub fn block_ipv6_on_proxy(&self) -> bool {
        self.block_ipv6_on_proxy.load(Ordering::Acquire)
    }

    fn sync_run_protection_counts(&self, entries: &[ActiveRunSessionEntry]) {
        let mut proxy_cnt = 0usize;
        let mut strict_cnt = 0usize;
        for entry in entries {
            let rule = &entry.session.rule;
            if !rule.enabled {
                continue;
            }
            match rule.action {
                antlane_common::RuleAction::Block => {
                    strict_cnt += 1;
                }
                antlane_common::RuleAction::Proxy { .. } => {
                    proxy_cnt += 1;
                    if rule.kill_switch {
                        strict_cnt += 1;
                    }
                }
                antlane_common::RuleAction::Direct => {}
            }
        }
        self.active_run_proxy_count
            .store(proxy_cnt, Ordering::Release);
        self.active_run_strict_count
            .store(strict_cnt, Ordering::Release);
    }

    pub fn active_run_protection(&self) -> ActiveRunProtection {
        ActiveRunProtection {
            has_proxy: self.active_run_proxy_count.load(Ordering::Acquire) > 0,
            has_strict: self.active_run_strict_count.load(Ordering::Acquire) > 0,
        }
    }

    pub fn register_run_session(&self, session: EphemeralRunSession) {
        let session_id = session.session_id;
        let root_pid = session.root_pid;
        let root_creation_time = session.root_creation_time;
        let include_children = session.rule.include_children;
        let seeded_record = ProcessRecord {
            pid: root_pid,
            creation_time: root_creation_time,
            parent_pid: session.owner_client_pid,
            exe_path: session.root_exe_path.clone(),
            exe_name: session.root_exe_name.clone(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };

        let job_generation = if include_children {
            if let Some(job) = create_nested_job() {
                let generation = self.next_job_generation.fetch_add(1, Ordering::AcqRel);
                self.session_jobs.insert(
                    session_id,
                    RuleJobGroup {
                        generation,
                        jobs: vec![Arc::new(job)],
                    },
                );
                generation
            } else {
                0
            }
        } else {
            0
        };

        if include_children && job_generation != 0 {
            self.assign_pid_to_job_map(
                &self.session_jobs,
                root_pid,
                (root_creation_time != 0).then_some(root_creation_time),
                session_id,
                Some(job_generation),
            );
        }

        {
            if let Some(ref shim) = session.shim_name {
                self.session_shim_names.insert(session_id, shim.clone());
            }
            let mut guard = self.run_sessions.lock().unwrap();
            guard.push(ActiveRunSessionEntry {
                session,
                job_generation,
            });
            self.sync_run_protection_counts(&guard);
            self.policy_epoch.fetch_add(1, Ordering::AcqRel);
        self.lineage_meta.clear();
        }
        self.insert_record(seeded_record);
    }

    fn clear_session_job_tracking(&self, session_id: Uuid) {
        self.session_jobs.remove(&session_id);
        self.session_shim_names.remove(&session_id);
        self.strict_session_guard_jobs.remove(&session_id);
        self.job_assign_assigned
            .retain(|(_, _, id, _)| *id != session_id);
        self.job_assign_unassignable
            .retain(|(_, _, id)| *id != session_id);
        self.job_assign_cap_deferred
            .retain(|(_, _, id)| *id != session_id);
        self.job_assign_warned
            .retain(|(_, _, id)| *id != session_id);
    }

    pub fn attach_strict_run_session_guard_job(
        &self,
        session_id: Uuid,
        root_pid: u32,
        root_creation_time: u64,
        include_children: bool,
    ) -> Result<(), String> {
        if root_pid <= 4 {
            return Err("目标进程 PID 无效".to_string());
        }
        let job = create_strict_session_guard_job(include_children)?;
        unsafe {
            let proc_handle = OpenProcess(
                PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                root_pid,
            );
            if proc_handle.is_null() {
                let err = GetLastError();
                return Err(format!("OpenProcess 失败 (win32={err})"));
            }
            if root_creation_time != 0 {
                let actual_ct = query_process_creation_time(proc_handle);
                if actual_ct != root_creation_time {
                    CloseHandle(proc_handle);
                    return Err("目标进程创建时间校验失败（可能已退出或发生 PID 复用）".to_string());
                }
            }
            let ok = AssignProcessToJobObject(job.0, proc_handle);
            let err = if ok == 0 { GetLastError() } else { 0 };
            CloseHandle(proc_handle);
            if ok == 0 {
                return Err(format!("AssignProcessToJobObject 失败 (win32={err})"));
            }
        }
        self.strict_session_guard_jobs
            .insert(session_id, Arc::new(job));
        Ok(())
    }

    pub fn has_active_strict_run_sessions(&self) -> bool {
        self.active_run_strict_count.load(Ordering::Acquire) > 0
            || !self.strict_session_guard_jobs.is_empty()
            || self
                .run_sessions
                .lock()
                .unwrap()
                .iter()
                .any(|entry| entry.session.rule.kill_switch)
    }

    pub fn terminate_strict_run_sessions(&self) -> StrictTerminationReport {
        self.terminate_strict_run_sessions_with_timeout(Duration::from_millis(250))
    }

    pub fn terminate_strict_run_sessions_with_timeout(
        &self,
        max_wait: Duration,
    ) -> StrictTerminationReport {
        self.terminate_strict_run_sessions_with(
            |handle, code| unsafe { TerminateJobObject(handle, code) },
            job_active_process_count,
            initiate_terminate_untracked_strict_root,
            probe_process_exit_status,
            max_wait,
        )
    }

    fn terminate_strict_run_sessions_with<FTerm, FCount, FUntrackedInit, FUntrackedExit>(
        &self,
        terminate_fn: FTerm,
        active_count_fn: FCount,
        untracked_init_fn: FUntrackedInit,
        untracked_exit_fn: FUntrackedExit,
        max_wait: Duration,
    ) -> StrictTerminationReport
    where
        FTerm: Fn(HANDLE, u32) -> i32,
        FCount: Fn(&OwnedJobHandle) -> Option<u32>,
        FUntrackedInit: Fn(u32, u64) -> UntrackedTerminationInit,
        FUntrackedExit: Fn(u32, u64) -> ProcessExitStatus,
    {
        enum PendingStrictTarget {
            GuardJob {
                session_id: Uuid,
                job: Arc<OwnedJobHandle>,
            },
            UntrackedRoot {
                session_id: Uuid,
                root_pid: u32,
                root_ct: u64,
            },
        }

        impl PendingStrictTarget {
            fn session_id(&self) -> Uuid {
                match self {
                    Self::GuardJob { session_id, .. }
                    | Self::UntrackedRoot { session_id, .. } => *session_id,
                }
            }
        }

        // Phase 1: Snapshot active strict sessions & guard jobs WITHOUT removing protection yet.
        let mut strict_targets: Vec<(Uuid, u32, u64)> = {
            let guard = self.run_sessions.lock().unwrap();
            guard
                .iter()
                .filter(|entry| entry.session.rule.kill_switch)
                .map(|entry| {
                    (
                        entry.session.session_id,
                        entry.session.root_pid,
                        entry.session.root_creation_time,
                    )
                })
                .collect()
        };
        let mut seen_ids: std::collections::HashSet<Uuid> =
            strict_targets.iter().map(|(id, _, _)| *id).collect();
        for entry in self.strict_session_guard_jobs.iter() {
            if seen_ids.insert(*entry.key()) {
                strict_targets.push((*entry.key(), 0, 0));
            }
        }
        if strict_targets.is_empty() {
            return StrictTerminationReport::default();
        }

        // Phase 2a: Broadcast termination to EVERY target first before waiting so wait time stays
        // bounded by a single shared deadline across all active sessions.
        let mut confirmed_terminated_ids = std::collections::HashSet::new();
        let mut failed_session_ids = Vec::new();
        let mut pending: Vec<PendingStrictTarget> = Vec::new();
        for (session_id, root_pid, root_ct) in strict_targets {
            let job_opt = self
                .strict_session_guard_jobs
                .get(&session_id)
                .map(|entry| Arc::clone(entry.value()));
            if let Some(job) = job_opt {
                let ok = terminate_fn(job.0, 1);
                let term_err = if ok == 0 {
                    unsafe { GetLastError() }
                } else {
                    0
                };
                if ok == 0 {
                    if active_count_fn(&job) == Some(0) {
                        confirmed_terminated_ids.insert(session_id);
                    } else {
                        failed_session_ids.push(session_id);
                        warn!(
                            "TerminateJobObject failed for strict run guard job {} (win32={}); retaining protection",
                            session_id, term_err
                        );
                    }
                } else if active_count_fn(&job) == Some(0) {
                    confirmed_terminated_ids.insert(session_id);
                } else {
                    pending.push(PendingStrictTarget::GuardJob { session_id, job });
                }
            } else if root_pid > 4 {
                match untracked_init_fn(root_pid, root_ct) {
                    UntrackedTerminationInit::AlreadyExited => {
                        confirmed_terminated_ids.insert(session_id);
                    }
                    UntrackedTerminationInit::Terminating => {
                        if untracked_exit_fn(root_pid, root_ct)
                            == ProcessExitStatus::ConfirmedExited
                        {
                            confirmed_terminated_ids.insert(session_id);
                        } else {
                            pending.push(PendingStrictTarget::UntrackedRoot {
                                session_id,
                                root_pid,
                                root_ct,
                            });
                        }
                    }
                    UntrackedTerminationInit::Failed => {
                        failed_session_ids.push(session_id);
                        warn!(
                            "Retaining strict session {} protection because untracked root process {} failed to terminate",
                            session_id, root_pid
                        );
                    }
                }
            } else {
                failed_session_ids.push(session_id);
                warn!(
                    "Retaining strict session {} protection because no guard job or valid root PID was present",
                    session_id
                );
            }
        }

        // Phase 2b: Poll remaining pending sessions together under a single shared deadline.
        if !pending.is_empty() {
            let deadline = Instant::now() + max_wait;
            loop {
                let mut still_pending = Vec::with_capacity(pending.len());
                for item in pending {
                    let exited = match &item {
                        PendingStrictTarget::GuardJob { job, .. } => {
                            active_count_fn(job) == Some(0)
                        }
                        PendingStrictTarget::UntrackedRoot {
                            root_pid, root_ct, ..
                        } => {
                            untracked_exit_fn(*root_pid, *root_ct)
                                == ProcessExitStatus::ConfirmedExited
                        }
                    };
                    if exited {
                        confirmed_terminated_ids.insert(item.session_id());
                    } else {
                        still_pending.push(item);
                    }
                }
                pending = still_pending;
                if pending.is_empty() {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5).min(deadline.saturating_duration_since(now)));
            }

            for item in pending {
                let session_id = item.session_id();
                match item {
                    PendingStrictTarget::GuardJob { job, .. } => {
                        let rem = active_count_fn(&job);
                        warn!(
                            "Timed out waiting for strict run guard job {} processes to exit (remaining={:?}); retaining protection",
                            session_id, rem
                        );
                    }
                    PendingStrictTarget::UntrackedRoot { root_pid, .. } => {
                        warn!(
                            "Retaining strict session {} protection because process {} exit was not confirmed within {:?}",
                            session_id, root_pid, max_wait
                        );
                    }
                }
                failed_session_ids.push(session_id);
            }
        }

        if confirmed_terminated_ids.is_empty() {
            return StrictTerminationReport {
                terminated_count: 0,
                failed_session_ids,
            };
        }

        // Phase 3: Only after confirmed exit, remove sessions, update protection counts, and drop handles.
        {
            let mut guard = self.run_sessions.lock().unwrap();
            let prev_len = guard.len();
            guard.retain(|entry| !confirmed_terminated_ids.contains(&entry.session.session_id));
            if guard.len() != prev_len {
                self.sync_run_protection_counts(&guard);
                self.policy_epoch.fetch_add(1, Ordering::AcqRel);
        self.lineage_meta.clear();
            }
        }
        for session_id in &confirmed_terminated_ids {
            self.clear_session_job_tracking(*session_id);
        }
        StrictTerminationReport {
            terminated_count: confirmed_terminated_ids.len(),
            failed_session_ids,
        }
    }

    /// Last-resort cleanup during service shutdown after retry: captures guard-job PIDs, drops
    /// strict guard job handles so `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` closes kernel-side while
    /// active strict rules and WinDivert remain intact, waits across full process trees, and
    /// returns any session IDs that remained alive at timeout.
    pub fn force_drop_strict_guard_jobs_for_shutdown(&self) -> Vec<Uuid> {
        self.force_drop_strict_guard_jobs_for_shutdown_with_timeout(Duration::from_millis(500))
    }

    fn force_drop_strict_guard_jobs_for_shutdown_with_timeout(
        &self,
        max_wait: Duration,
    ) -> Vec<Uuid> {
        self.force_drop_strict_guard_jobs_for_shutdown_with(
            query_job_process_ids_with_creation_times,
            probe_process_exit_status,
            max_wait,
        )
    }

    fn force_drop_strict_guard_jobs_for_shutdown_with<FSnapshot, FProbe>(
        &self,
        snapshot_fn: FSnapshot,
        probe_fn: FProbe,
        max_wait: Duration,
    ) -> Vec<Uuid>
    where
        FSnapshot: Fn(&OwnedJobHandle) -> JobPidSnapshot,
        FProbe: Fn(u32, u64) -> ProcessExitStatus,
    {
        let strict_sessions: Vec<EphemeralRunSession> = {
            let guard = self.run_sessions.lock().unwrap();
            guard
                .iter()
                .filter(|entry| entry.session.rule.kill_switch)
                .map(|entry| entry.session.clone())
                .collect()
        };

        let guard_ids: Vec<Uuid> = self
            .strict_session_guard_jobs
            .iter()
            .map(|e| *e.key())
            .collect();

        // Snapshot all PIDs currently inside each guard job BEFORE dropping the handles, so we
        // can still verify exit of every descendant process after `KILL_ON_JOB_CLOSE` fires.
        // Incomplete or failed snapshots stay `JobPidSnapshot::Unconfirmed` so shutdown does not
        // falsely conclude the tree has exited.
        let mut guard_snapshots: Vec<(Uuid, JobPidSnapshot)> = Vec::with_capacity(guard_ids.len());
        let mut snapshotted_ids = std::collections::HashSet::with_capacity(guard_ids.len());
        for sid in &guard_ids {
            if snapshotted_ids.insert(*sid) {
                if let Some(job_entry) = self.strict_session_guard_jobs.get(sid) {
                    guard_snapshots.push((*sid, snapshot_fn(job_entry.value())));
                }
            }
        }
        for sess in &strict_sessions {
            if snapshotted_ids.insert(sess.session_id) {
                if let Some(job_entry) = self.strict_session_guard_jobs.get(&sess.session_id) {
                    guard_snapshots.push((sess.session_id, snapshot_fn(job_entry.value())));
                }
            }
        }

        // Drop guard job handles now (triggering `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) while
        // `run_sessions`, `session_jobs`, and WinDivert remain armed.
        for sid in &guard_ids {
            self.strict_session_guard_jobs.remove(sid);
        }
        for sess in &strict_sessions {
            self.strict_session_guard_jobs.remove(&sess.session_id);
        }

        let collect_unconfirmed_or_alive = || {
            let mut surviving = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for sess in &strict_sessions {
                if self.check_run_session_tree_exit_status_with(
                    sess,
                    &probe_fn,
                    &job_active_process_count,
                ) != ProcessExitStatus::ConfirmedExited
                    && seen.insert(sess.session_id)
                {
                    surviving.push(sess.session_id);
                }
            }
            for (sid, snapshot) in &guard_snapshots {
                let pending_or_alive = match snapshot {
                    JobPidSnapshot::Unconfirmed => true,
                    JobPidSnapshot::Complete(pids) => pids.iter().any(|(pid, ct)| {
                        probe_fn(*pid, *ct) != ProcessExitStatus::ConfirmedExited
                    }),
                };
                if pending_or_alive && seen.insert(*sid) {
                    surviving.push(*sid);
                }
            }
            surviving
        };

        let deadline = Instant::now() + max_wait;
        let mut surviving = collect_unconfirmed_or_alive();
        while !surviving.is_empty() {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10).min(deadline.saturating_duration_since(now)));
            surviving = collect_unconfirmed_or_alive();
        }

        if !surviving.is_empty() {
            error!(
                "Timed out after {:?} waiting for {} strict CLI process tree(s) to confirm exit after KILL_ON_JOB_CLOSE guard drop: {:?}",
                max_wait,
                surviving.len(),
                surviving
            );
        }

        {
            let mut guard = self.run_sessions.lock().unwrap();
            let prev_len = guard.len();
            guard.retain(|entry| !entry.session.rule.kill_switch);
            if guard.len() != prev_len {
                self.sync_run_protection_counts(&guard);
                self.policy_epoch.fetch_add(1, Ordering::AcqRel);
        self.lineage_meta.clear();
            }
        }
        for sid in &guard_ids {
            self.clear_session_job_tracking(*sid);
        }
        for sess in &strict_sessions {
            self.clear_session_job_tracking(sess.session_id);
        }

        surviving
    }

    fn check_run_session_tree_exit_status_with<FProbe, FJobCount>(
        &self,
        session: &EphemeralRunSession,
        probe_fn: &FProbe,
        job_count_fn: &FJobCount,
    ) -> ProcessExitStatus
    where
        FProbe: Fn(u32, u64) -> ProcessExitStatus,
        FJobCount: Fn(&OwnedJobHandle) -> Option<u32>,
    {
        let mut unconfirmed = false;
        match probe_fn(session.root_pid, session.root_creation_time) {
            ProcessExitStatus::Alive => return ProcessExitStatus::Alive,
            ProcessExitStatus::Unconfirmed => unconfirmed = true,
            ProcessExitStatus::ConfirmedExited => {}
        }
        // Always verify the strict guard job even when `include_children` is false so `--strict
        // --no-children` sessions retain protection if root query fails while guard job holds it.
        if let Some(job) = self.strict_session_guard_jobs.get(&session.session_id) {
            match job_count_fn(&job) {
                Some(n) if n > 0 => return ProcessExitStatus::Alive,
                Some(_) => {}
                None => unconfirmed = true,
            }
        }
        if !session.rule.include_children {
            return if unconfirmed {
                ProcessExitStatus::Unconfirmed
            } else {
                ProcessExitStatus::ConfirmedExited
            };
        }
        if let Some(grp) = self.session_jobs.get(&session.session_id) {
            for job in &grp.jobs {
                match job_count_fn(job) {
                    Some(n) if n > 0 => return ProcessExitStatus::Alive,
                    Some(_) => {}
                    None => unconfirmed = true,
                }
            }
        }
        let candidates: Vec<ProcessRecord> = self
            .records
            .iter()
            .filter(|rec| !rec.exited)
            .map(|rec| rec.value().clone())
            .collect();
        for rec in candidates {
            if rec.matched_rule_id == Some(session.session_id)
                || self.is_live_descendant_of_root(
                    &rec,
                    session.root_pid,
                    session.root_creation_time,
                )
            {
                match probe_fn(rec.pid, rec.creation_time) {
                    ProcessExitStatus::Alive => return ProcessExitStatus::Alive,
                    ProcessExitStatus::Unconfirmed => unconfirmed = true,
                    ProcessExitStatus::ConfirmedExited => {}
                }
            }
        }
        if unconfirmed {
            ProcessExitStatus::Unconfirmed
        } else {
            ProcessExitStatus::ConfirmedExited
        }
    }

    fn is_live_descendant_of_root(
        &self,
        rec: &ProcessRecord,
        root_pid: u32,
        root_ct: u64,
    ) -> bool {
        let mut cursor_pid = rec.parent_pid;
        let mut child_ct = rec.creation_time;
        let mut visited = Vec::with_capacity(16);
        visited.push(rec.pid);

        for _ in 0..16 {
            if cursor_pid <= 4 || visited.contains(&cursor_pid) {
                break;
            }
            if cursor_pid == root_pid {
                if root_ct != 0 && child_ct != 0 && child_ct < root_ct {
                    return false;
                }
                if let Some(live_rec) = self.records.get(&root_pid) {
                    if live_rec.creation_time != 0
                        && root_ct != 0
                        && live_rec.creation_time != root_ct
                        && (child_ct == 0 || child_ct >= live_rec.creation_time)
                    {
                        return false;
                    }
                }
                return true;
            }
            visited.push(cursor_pid);
            let Some(parent_rec) = self.lookup_process_for_parent(cursor_pid, child_ct) else {
                break;
            };
            child_ct = parent_rec.creation_time;
            cursor_pid = parent_rec.parent_pid;
        }
        false
    }

    pub fn unregister_run_session(
        &self,
        session_id: Uuid,
        caller_pid: u32,
        caller_creation_time: u64,
        caller_elevated: bool,
    ) -> Result<Option<EphemeralRunSession>, String> {
        self.unregister_run_session_with(
            session_id,
            caller_pid,
            caller_creation_time,
            caller_elevated,
            probe_process_exit_status,
            job_active_process_count,
        )
    }

    fn unregister_run_session_with<FProbe, FJobCount>(
        &self,
        session_id: Uuid,
        caller_pid: u32,
        caller_creation_time: u64,
        caller_elevated: bool,
        probe_fn: FProbe,
        job_count_fn: FJobCount,
    ) -> Result<Option<EphemeralRunSession>, String>
    where
        FProbe: Fn(u32, u64) -> ProcessExitStatus,
        FJobCount: Fn(&OwnedJobHandle) -> Option<u32>,
    {
        let session = {
            let guard = self.run_sessions.lock().unwrap();
            let Some(entry) = guard
                .iter()
                .find(|e| e.session.session_id == session_id)
                .map(|e| &e.session)
            else {
                return Ok(None);
            };
            if !caller_elevated
                && (entry.owner_client_pid != caller_pid
                    || entry.owner_client_creation_time != caller_creation_time)
            {
                return Err("无权注销其他进程创建的运行会话".to_string());
            }
            entry.clone()
        };

        if session.rule.include_children {
            self.refresh_snapshot();
        }
        if self.check_run_session_tree_exit_status_with(&session, &probe_fn, &job_count_fn)
            != ProcessExitStatus::ConfirmedExited
        {
            debug!(
                "Retaining run session {} after unregister request because root or surviving child processes could not be confirmed exited",
                session_id
            );
            return Ok(None);
        }

        let removed = {
            let mut guard = self.run_sessions.lock().unwrap();
            let Some(pos) = guard.iter().position(|e| e.session.session_id == session_id) else {
                return Ok(None);
            };
            let removed = guard.remove(pos).session;
            self.sync_run_protection_counts(&guard);
            self.policy_epoch.fetch_add(1, Ordering::AcqRel);
        self.lineage_meta.clear();
            removed
        };
        self.clear_session_job_tracking(session_id);
        Ok(Some(removed))
    }

    pub fn remove_run_session_internal(&self, session_id: Uuid) -> Option<EphemeralRunSession> {
        let removed = {
            let mut guard = self.run_sessions.lock().unwrap();
            let pos = guard
                .iter()
                .position(|e| e.session.session_id == session_id)?;
            let removed = guard.remove(pos).session;
            self.sync_run_protection_counts(&guard);
            self.policy_epoch.fetch_add(1, Ordering::AcqRel);
        self.lineage_meta.clear();
            removed
        };
        self.clear_session_job_tracking(session_id);
        Some(removed)
    }

    pub fn prune_exited_run_sessions(&self) -> Vec<EphemeralRunSession> {
        self.prune_exited_run_sessions_with(probe_process_exit_status, job_active_process_count)
    }

    fn prune_exited_run_sessions_with<FProbe, FJobCount>(
        &self,
        probe_fn: FProbe,
        job_count_fn: FJobCount,
    ) -> Vec<EphemeralRunSession>
    where
        FProbe: Fn(u32, u64) -> ProcessExitStatus,
        FJobCount: Fn(&OwnedJobHandle) -> Option<u32>,
    {
        let candidates: Vec<EphemeralRunSession> = {
            let guard = self.run_sessions.lock().unwrap();
            guard.iter().map(|e| e.session.clone()).collect()
        };
        if candidates.is_empty() {
            return Vec::new();
        }

        let mut expired_ids = std::collections::HashSet::new();
        for session in candidates {
            if self.check_run_session_tree_exit_status_with(&session, &probe_fn, &job_count_fn)
                == ProcessExitStatus::ConfirmedExited
            {
                expired_ids.insert(session.session_id);
            }
        }

        if expired_ids.is_empty() {
            return Vec::new();
        }

        let mut removed = Vec::new();
        {
            let mut guard = self.run_sessions.lock().unwrap();
            let mut idx = 0;
            while idx < guard.len() {
                if expired_ids.contains(&guard[idx].session.session_id) {
                    removed.push(guard.remove(idx).session);
                } else {
                    idx += 1;
                }
            }
            if !removed.is_empty() {
                self.sync_run_protection_counts(&guard);
                self.policy_epoch.fetch_add(1, Ordering::AcqRel);
        self.lineage_meta.clear();
            }
        }
        for s in &removed {
            self.clear_session_job_tracking(s.session_id);
        }
        removed
    }

    pub fn active_run_session_rules(&self) -> Vec<AppRule> {
        self.run_sessions
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.session.rule.clone())
            .collect()
    }

    pub fn active_run_session_counts(&self, owner_sid: &[u8]) -> (usize, usize) {
        let guard = self.run_sessions.lock().unwrap();
        let total = guard.len();
        let per_user = guard
            .iter()
            .filter(|e| e.session.owner_sid.as_slice() == owner_sid)
            .count();
        (total, per_user)
    }

    fn insert_record(&self, rec: ProcessRecord) {
        let is_sys = is_windows_system_process_path(&rec.exe_path, &rec.exe_name);
        self.system_process_cache
            .insert(rec.pid, (rec.creation_time, is_sys));
        let invalidate_attach = self.records.get(&rec.pid).map_or(true, |prev| {
            prev.creation_time != rec.creation_time
                || prev.exe_path != rec.exe_path
                || prev.exe_name != rec.exe_name
                || prev.package_family_name != rec.package_family_name
        });
        if invalidate_attach {
            self.root_attached_state.remove(&rec.pid);
        }
        self.records.insert(rec.pid, rec);
    }

    fn cached_or_compute_system_flag(&self, rec: &ProcessRecord) -> bool {
        if let Some(cached) = self.system_process_cache.get(&rec.pid) {
            if cached.0 == rec.creation_time {
                return cached.1;
            }
        }
        let is_sys = is_windows_system_process_path(&rec.exe_path, &rec.exe_name);
        self.system_process_cache
            .insert(rec.pid, (rec.creation_time, is_sys));
        is_sys
    }

    /// Returns whether `pid` is an exempt Windows system/core process using cached `ProcessRecord`
    /// metadata when available (zero extra disk/API calls on the packet hot path).
    pub fn is_windows_system_process(&self, pid: u32) -> bool {
        if pid <= 4 || pid == std::process::id() {
            return true;
        }
        if let Some(rec) = self.records.get(&pid) {
            return self.cached_or_compute_system_flag(&rec);
        }
        let Some(live) = query_live_process(pid) else {
            // Unreadable / PPL process where a valid executable path cannot be resolved -> exempt.
            return true;
        };
        let is_sys = is_windows_system_process_path(&live.exe_path, &live.exe_name);
        self.insert_record(live);
        is_sys
    }

    /// Returns cached `(exe_path, exe_name, is_windows_system_process)` for `pid` without extra
    /// disk or Win32 API calls when already tracked in `ProcessTreeTracker`.
    pub fn get_cached_process_identity(&self, pid: u32) -> ProcessBasicIdentity {
        if pid <= 4 || pid == std::process::id() {
            let exe_path = current_self_exe_norm()
                .filter(|_| pid == std::process::id())
                .unwrap_or("")
                .to_string();
            let exe_name = if pid == std::process::id() {
                exe_path
                    .rsplit('\\')
                    .next()
                    .unwrap_or("system")
                    .to_string()
            } else {
                "system".to_string()
            };
            return ProcessBasicIdentity {
                exe_path,
                exe_name,
                is_windows_system_process: true,
            };
        }
        if let Some(rec) = self.records.get(&pid) {
            let is_sys = self.cached_or_compute_system_flag(&rec);
            return ProcessBasicIdentity {
                exe_path: rec.exe_path.clone(),
                exe_name: rec.exe_name.clone(),
                is_windows_system_process: is_sys,
            };
        }
        let Some(live) = query_live_process(pid) else {
            return ProcessBasicIdentity {
                exe_path: String::new(),
                exe_name: "system".to_string(),
                is_windows_system_process: true,
            };
        };
        let is_sys = is_windows_system_process_path(&live.exe_path, &live.exe_name);
        let identity = ProcessBasicIdentity {
            exe_path: live.exe_path.clone(),
            exe_name: live.exe_name.clone(),
            is_windows_system_process: is_sys,
        };
        self.insert_record(live);
        identity
    }

    #[cfg(test)]
    pub(crate) fn seed_process_for_test(&self, rec: ProcessRecord) {
        self.insert_record(rec);
    }

    pub(crate) fn get_cached_exe_name(&self, pid: u32) -> Option<String> {
        self.records.get(&pid).map(|r| r.exe_name.clone())
    }

    pub fn get_cached_exe_info(&self, pid: u32) -> Option<(String, String, Option<String>)> {
        self.records.get(&pid).map(|r| {
            let kernel_pfn = if r.kernel_package_family {
                r.package_family_name.clone()
            } else {
                None
            };
            (r.exe_path.clone(), r.exe_name.clone(), kernel_pfn)
        })
    }

    pub fn tracked_count(&self) -> usize {
        self.records.len()
    }

    /// Zero-syscall, lock-free cached lineage lookup for connection event enrichment.
    pub fn lookup_cached_lineage_for_event(
        &self,
        pid: u32,
    ) -> (
        Option<Uuid>,
        Option<Uuid>,
        Option<u32>,
        Option<String>,
        Option<String>,
        Option<LineageInheritanceSource>,
    ) {
        self.lookup_cached_lineage_for_event_with_ct(pid, 0)
    }

    pub fn lookup_cached_lineage_for_event_with_ct(
        &self,
        pid: u32,
        expected_ct: u64,
    ) -> (
        Option<Uuid>,
        Option<Uuid>,
        Option<u32>,
        Option<String>,
        Option<String>,
        Option<LineageInheritanceSource>,
    ) {
        if pid <= 4 {
            return (None, None, None, None, None, None);
        }
        let current_epoch = self.policy_epoch.load(Ordering::Acquire);
        let Some(rec) = self.records.get(&pid) else {
            return (None, None, None, None, None, None);
        };
        if rec.exited || rec.evaluated_epoch != current_epoch {
            return (None, None, None, None, None, None);
        }
        if expected_ct != 0 && rec.creation_time != 0 && rec.creation_time != expected_ct {
            return (None, None, None, None, None, None);
        }
        let Some(rule_id) = rec.matched_rule_id else {
            return (None, None, None, None, None, None);
        };
        let rec_ct = rec.creation_time;
        let rec_preset_id = rec.matched_preset_id;
        let rec_rules_epoch = rec.matched_rules_epoch;
        drop(rec);

        let is_session = is_run_session_id(rule_id);
        let preset_id = if is_session {
            None
        } else {
            let current_rules_epoch = self.rules_epoch.load(Ordering::Acquire);
            if rec_rules_epoch == current_rules_epoch {
                rec_preset_id
            } else {
                return (None, None, None, None, None, None);
            }
        };
        let shim_name = is_session
            .then(|| self.session_shim_names.get(&rule_id).map(|s| s.clone()))
            .flatten();
        let (root_pid, root_path, source) = self
            .lineage_meta
            .get(&pid)
            .filter(|m| {
                m.epoch == current_epoch
                    && (rec_ct == 0 || m.creation_time == 0 || m.creation_time == rec_ct)
            })
            .map(|m| {
                (
                    m.root_pid,
                    m.root_process_path.clone(),
                    Some(m.inheritance_source),
                )
            })
            .unwrap_or((None, None, None));
        (
            Some(rule_id),
            preset_id,
            root_pid,
            root_path,
            shim_name,
            source,
        )
    }

    pub fn active_job_count(&self) -> usize {
        let persistent: usize = self.jobs.iter().map(|entry| entry.value().jobs.len()).sum();
        let ephemeral: usize = self
            .session_jobs
            .iter()
            .map(|entry| entry.value().jobs.len())
            .sum();
        persistent + ephemeral
    }

    pub fn build_lineage_snapshot(
        &self,
        active_conns_by_pid: &HashMap<u32, usize>,
        recent_blocked_by_pid: &HashMap<u32, usize>,
        recent_domains_by_pid: &HashMap<u32, Vec<String>>,
        default_policy: DefaultAppPolicy,
        default_target: Option<String>,
        generated_at_ms: u64,
    ) -> ProcessLineageSnapshot {
        self.build_lineage_snapshot_with_events(
            active_conns_by_pid,
            recent_blocked_by_pid,
            recent_domains_by_pid,
            &HashMap::new(),
            default_policy,
            default_target,
            generated_at_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_lineage_snapshot_with_events(
        &self,
        active_conns_by_pid: &HashMap<u32, usize>,
        recent_blocked_by_pid: &HashMap<u32, usize>,
        recent_domains_by_pid: &HashMap<u32, Vec<String>>,
        event_samples_by_pid: &HashMap<u32, Vec<LineageEventSample>>,
        default_policy: DefaultAppPolicy,
        default_target: Option<String>,
        generated_at_ms: u64,
    ) -> ProcessLineageSnapshot {
        const MAX_LINEAGE_TREES: usize = 128;
        const MAX_LINEAGE_NODES: usize = 512;
        const MAX_DOMAINS_PER_NODE: usize = 5;
        const MAX_WALK_DEPTH: usize = 16;

        // Snapshot policies and release mutexes immediately — never hold locks across queries.
        let (epoch, rules_snap) = {
            let g = self.rules.lock().unwrap();
            (self.policy_epoch.load(Ordering::Acquire), g.entries.clone())
        };
        let sessions_snap = {
            let g = self.run_sessions.lock().unwrap();
            g.clone()
        };

        let rule_by_id: HashMap<Uuid, AppRule> = rules_snap
            .into_iter()
            .map(|e| (e.rule.id, e.rule))
            .collect();
        let session_by_id: HashMap<Uuid, EphemeralRunSession> = sessions_snap
            .into_iter()
            .map(|e| (e.session.session_id, e.session))
            .collect();

        // Snapshot live records, lineage metadata, and tombstones lock-free from DashMaps.
        let live_records: HashMap<u32, ProcessRecord> = self
            .records
            .iter()
            .filter(|kv| *kv.key() > 4 && !kv.value().exited)
            .map(|kv| (*kv.key(), kv.value().clone()))
            .collect();
        let live_meta: HashMap<u32, ProcessLineageMeta> = self
            .lineage_meta
            .iter()
            .map(|kv| (*kv.key(), kv.value().clone()))
            .collect();
        let tombstones: HashMap<(u32, u64), ProcessRecord> = self
            .tombstones
            .iter()
            .map(|kv| (*kv.key(), kv.value().clone()))
            .collect();
        let tomb_meta: HashMap<(u32, u64), ProcessLineageMeta> = self
            .tombstone_lineage_meta
            .iter()
            .map(|kv| (*kv.key(), kv.value().clone()))
            .collect();

        // Index tombstones by PID for fast parent lookup.
        let mut tombstones_by_pid: HashMap<u32, Vec<(u32, u64)>> = HashMap::new();
        for key in tombstones.keys() {
            tombstones_by_pid.entry(key.0).or_default().push(*key);
        }
        let find_best_tombstone = |ppid: u32, child_ct: u64| -> Option<(u32, u64)> {
            let list = tombstones_by_pid.get(&ppid)?;
            list.iter()
                .copied()
                .filter(|(_, ct)| child_ct == 0 || *ct <= child_ct)
                .max_by_key(|(_, ct)| *ct)
        };

        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        enum NodeKey {
            Live(u32),
            Tomb(u32, u64),
        }

        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        enum TreeKey {
            AppRule(Uuid),
            ShimSession(Uuid),
            CliRunSession(Uuid),
            DefaultPolicy,
            ActiveUnmatched,
        }

        let mut groups: HashMap<TreeKey, Vec<NodeKey>> = HashMap::new();
        let mut assigned_live: std::collections::HashSet<u32> = std::collections::HashSet::new();

        // 1. Group live processes matched to persistent AppRules or active run sessions.
        for (&pid, rec) in &live_records {
            if let Some(rid) = rec.matched_rule_id {
                if let Some(sess) = session_by_id.get(&rid) {
                    let key = if sess.shim_name.is_some() {
                        TreeKey::ShimSession(rid)
                    } else {
                        TreeKey::CliRunSession(rid)
                    };
                    groups.entry(key).or_default().push(NodeKey::Live(pid));
                    assigned_live.insert(pid);
                    continue;
                }
                if rule_by_id.contains_key(&rid) {
                    groups
                        .entry(TreeKey::AppRule(rid))
                        .or_default()
                        .push(NodeKey::Live(pid));
                    assigned_live.insert(pid);
                    continue;
                }
            }
        }

        // 2. Ensure active run session roots appear even if they have not emitted packets yet.
        for (&sid, sess) in &session_by_id {
            let key = if sess.shim_name.is_some() {
                TreeKey::ShimSession(sid)
            } else {
                TreeKey::CliRunSession(sid)
            };
            if let Some(rec) = live_records.get(&sess.root_pid) {
                if (sess.root_creation_time == 0 || rec.creation_time == sess.root_creation_time)
                    && !assigned_live.contains(&sess.root_pid)
                {
                    groups
                        .entry(key)
                        .or_default()
                        .push(NodeKey::Live(sess.root_pid));
                    assigned_live.insert(sess.root_pid);
                }
            }
        }

        // 3. Group active unmatched / default-policy live processes.
        let mut active_pids: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for (&pid, &count) in active_conns_by_pid {
            if count > 0 {
                active_pids.insert(pid);
            }
        }
        for (&pid, &count) in recent_blocked_by_pid {
            if count > 0 {
                active_pids.insert(pid);
            }
        }
        for (&pid, samples) in event_samples_by_pid {
            if samples.iter().any(|s| s.is_blocked) {
                if let Some(rec) = live_records.get(&pid) {
                    if samples.iter().any(|s| s.is_blocked && event_matches_process_record(s, rec)) {
                        active_pids.insert(pid);
                    }
                }
            }
        }
        for &pid in &active_pids {
            if pid <= 4 || assigned_live.contains(&pid) {
                continue;
            }
            if live_records.contains_key(&pid) {
                let key = if default_policy == DefaultAppPolicy::Direct {
                    TreeKey::ActiveUnmatched
                } else {
                    TreeKey::DefaultPolicy
                };
                groups.entry(key).or_default().push(NodeKey::Live(pid));
                assigned_live.insert(pid);
            }
        }

        let action_label = |action: &RuleAction| -> String {
            match action {
                RuleAction::Proxy { .. } => "proxy".to_string(),
                RuleAction::Direct => "direct".to_string(),
                RuleAction::Block => "block".to_string(),
            }
        };
        let default_action_label = match default_policy {
            DefaultAppPolicy::Direct => "direct",
            DefaultAppPolicy::Proxy { .. } => "proxy",
            DefaultAppPolicy::Block => "block",
        };

        let mut trees: Vec<ProcessLineageTree> = Vec::with_capacity(groups.len());

        for (tree_key, initial_members) in groups {
            let (
                tree_id,
                kind,
                label,
                tree_rule_id,
                tree_shim_name,
                effective_action,
                effective_target,
                kill_switch,
                match_id,
                session_root,
            ) = match tree_key {
                TreeKey::AppRule(rid) => {
                    let rule = &rule_by_id[&rid];
                    (
                        format!("rule:{rid}"),
                        ProcessLineageTreeKind::AppRule,
                        rule.name.clone(),
                        Some(rid),
                        None,
                        action_label(&rule.action),
                        rule.mihomo_target.clone(),
                        rule.kill_switch,
                        Some(rid),
                        None,
                    )
                }
                TreeKey::ShimSession(sid) => {
                    let sess = &session_by_id[&sid];
                    let shim = sess.shim_name.clone();
                    let label = shim
                        .clone()
                        .unwrap_or_else(|| sess.root_exe_name.clone());
                    (
                        format!("shim:{sid}"),
                        ProcessLineageTreeKind::ShimSession,
                        label,
                        Some(sid),
                        shim,
                        action_label(&sess.rule.action),
                        sess.rule.mihomo_target.clone(),
                        sess.rule.kill_switch,
                        Some(sid),
                        Some((sess.root_pid, sess.root_creation_time)),
                    )
                }
                TreeKey::CliRunSession(sid) => {
                    let sess = &session_by_id[&sid];
                    (
                        format!("cli:{sid}"),
                        ProcessLineageTreeKind::CliRunSession,
                        sess.rule.name.clone(),
                        Some(sid),
                        None,
                        action_label(&sess.rule.action),
                        sess.rule.mihomo_target.clone(),
                        sess.rule.kill_switch,
                        Some(sid),
                        Some((sess.root_pid, sess.root_creation_time)),
                    )
                }
                TreeKey::DefaultPolicy => (
                    "default_policy".to_string(),
                    ProcessLineageTreeKind::DefaultPolicy,
                    "Default Policy".to_string(),
                    None,
                    None,
                    default_action_label.to_string(),
                    default_target.clone(),
                    false,
                    None,
                    None,
                ),
                TreeKey::ActiveUnmatched => (
                    "active_unmatched".to_string(),
                    ProcessLineageTreeKind::ActiveUnmatched,
                    "Active Unmatched".to_string(),
                    None,
                    None,
                    "unmatched".to_string(),
                    None,
                    false,
                    None,
                    None,
                ),
            };

            let mut node_set: std::collections::BTreeSet<NodeKey> =
                initial_members.iter().copied().collect();
            let mut parent_of: HashMap<NodeKey, NodeKey> = HashMap::new();

            let lookup_record = |nk: NodeKey| -> Option<&ProcessRecord> {
                match nk {
                    NodeKey::Live(p) => live_records.get(&p),
                    NodeKey::Tomb(p, ct) => tombstones.get(&(p, ct)),
                }
            };

            let belongs_to_tree = |nk: NodeKey| -> bool {
                let Some(rec) = lookup_record(nk) else {
                    return false;
                };
                if let Some(mid) = match_id {
                    if rec.matched_rule_id == Some(mid) {
                        return true;
                    }
                }
                if let Some((rp, rct)) = session_root {
                    if rec.pid == rp && (rct == 0 || rec.creation_time == rct) {
                        return true;
                    }
                }
                false
            };

            // Wire parent-child relationships and pull in tombstone bridge ancestors.
            for &member in &initial_members {
                let Some(start_rec) = lookup_record(member) else {
                    continue;
                };
                let mut child_key = member;
                let mut cursor_ppid = start_rec.parent_pid;
                let mut child_ct = start_rec.creation_time;
                let mut bridge_chain: Vec<(NodeKey, NodeKey)> = Vec::new();
                let mut visited_pids: std::collections::HashSet<u32> =
                    std::collections::HashSet::new();
                visited_pids.insert(start_rec.pid);

                for _ in 0..MAX_WALK_DEPTH {
                    if cursor_ppid <= 4 || !visited_pids.insert(cursor_ppid) {
                        break;
                    }
                    let parent_key = if let Some(live_p) = live_records.get(&cursor_ppid) {
                        if live_p.creation_time == 0
                            || child_ct == 0
                            || live_p.creation_time <= child_ct
                        {
                            Some(NodeKey::Live(cursor_ppid))
                        } else {
                            find_best_tombstone(cursor_ppid, child_ct)
                                .map(|(p, ct)| NodeKey::Tomb(p, ct))
                        }
                    } else {
                        find_best_tombstone(cursor_ppid, child_ct)
                            .map(|(p, ct)| NodeKey::Tomb(p, ct))
                    };
                    let Some(pk) = parent_key else {
                        break;
                    };
                    if node_set.contains(&pk) {
                        bridge_chain.push((child_key, pk));
                        for (c, p) in bridge_chain.drain(..) {
                            node_set.insert(p);
                            parent_of.entry(c).or_insert(p);
                        }
                        break;
                    }
                    let Some(p_rec) = lookup_record(pk) else {
                        break;
                    };
                    bridge_chain.push((child_key, pk));
                    if belongs_to_tree(pk) {
                        // Commit the bridge path including any intermediate tombstones.
                        for (c, p) in bridge_chain.drain(..) {
                            node_set.insert(p);
                            parent_of.entry(c).or_insert(p);
                        }
                        // Keep walking from this newly added ancestor to catch higher roots.
                        child_key = pk;
                        child_ct = p_rec.creation_time;
                        cursor_ppid = p_rec.parent_pid;
                        continue;
                    }
                    child_key = pk;
                    child_ct = p_rec.creation_time;
                    cursor_ppid = p_rec.parent_pid;
                }
            }

            let mut children_map: HashMap<NodeKey, Vec<NodeKey>> = HashMap::new();
            let mut roots_keys: Vec<NodeKey> = Vec::new();
            for &nk in &node_set {
                if let Some(&pk) = parent_of.get(&nk) {
                    if pk != nk && node_set.contains(&pk) {
                        children_map.entry(pk).or_default().push(nk);
                        continue;
                    }
                }
                roots_keys.push(nk);
            }

            // Recursive builder with cycle guard.
            let mut built_visited: std::collections::HashSet<NodeKey> =
                std::collections::HashSet::new();
            fn build_subtree<G>(
                nk: NodeKey,
                children_map: &HashMap<NodeKey, Vec<NodeKey>>,
                visited: &mut std::collections::HashSet<NodeKey>,
                make_leaf: &G,
            ) -> Option<ProcessLineageNode>
            where
                G: Fn(NodeKey, Vec<ProcessLineageNode>) -> Option<ProcessLineageNode>,
            {
                if !visited.insert(nk) {
                    return None;
                }
                let mut child_nodes = Vec::new();
                if let Some(children) = children_map.get(&nk) {
                    for &ck in children {
                        if let Some(child) = build_subtree(ck, children_map, visited, make_leaf) {
                            child_nodes.push(child);
                        }
                    }
                }
                child_nodes.sort_by(|a, b| {
                    b.active_connections
                        .cmp(&a.active_connections)
                        .then_with(|| b.recent_blocked.cmp(&a.recent_blocked))
                        .then_with(|| a.pid.cmp(&b.pid))
                });
                make_leaf(nk, child_nodes)
            }

            let make_leaf = |nk: NodeKey, child_nodes: Vec<ProcessLineageNode>| {
                let rec = lookup_record(nk)?;
                let alive = matches!(nk, NodeKey::Live(_));
                let meta = match nk {
                    NodeKey::Live(p) => live_meta.get(&p).filter(|m| {
                        m.epoch == epoch
                            && (m.creation_time == 0 || m.creation_time == rec.creation_time)
                    }),
                    NodeKey::Tomb(p, ct) => tomb_meta.get(&(p, ct)),
                };
                let parent_is_tomb = parent_of
                    .get(&nk)
                    .is_some_and(|pk| matches!(pk, NodeKey::Tomb(_, _)));
                let inheritance_source = if let Some(m) = meta {
                    m.inheritance_source
                } else {
                    match tree_key {
                        TreeKey::ShimSession(_) => LineageInheritanceSource::ShimSession,
                        TreeKey::CliRunSession(_) => {
                            if parent_is_tomb {
                                LineageInheritanceSource::TombstoneBridge
                            } else {
                                LineageInheritanceSource::CliRunSession
                            }
                        }
                        TreeKey::DefaultPolicy => LineageInheritanceSource::DefaultPolicy,
                        TreeKey::ActiveUnmatched => LineageInheritanceSource::Unmatched,
                        TreeKey::AppRule(_) => {
                            if parent_is_tomb {
                                LineageInheritanceSource::TombstoneBridge
                            } else if rec.root_process_name.is_some() {
                                LineageInheritanceSource::ParentChain
                            } else {
                                LineageInheritanceSource::DirectMatch
                            }
                        }
                    }
                };
                let cmdline_redacted = rec
                    .cmdline
                    .as_deref()
                    .map(redact_cmdline_secrets)
                    .filter(|s| !s.is_empty());
                let active_connections = if alive {
                    active_conns_by_pid.get(&rec.pid).copied().unwrap_or(0)
                } else {
                    0
                };
                let (recent_blocked, recent_domains) =
                    if let Some(samples) = event_samples_by_pid.get(&rec.pid) {
                        let mut blocked_cnt = 0usize;
                        let mut doms: Vec<String> = Vec::new();
                        for s in samples {
                            if !event_matches_process_record(s, rec) {
                                continue;
                            }
                            if s.is_blocked {
                                blocked_cnt += 1;
                            }
                            if let Some(ref d) = s.domain_sni {
                                let trimmed = d.trim();
                                if !trimmed.is_empty()
                                    && doms.len() < MAX_DOMAINS_PER_NODE
                                    && !doms.iter().any(|x| x.eq_ignore_ascii_case(trimmed))
                                {
                                    doms.push(trimmed.to_string());
                                }
                            }
                        }
                        (blocked_cnt, doms)
                    } else {
                        (
                            recent_blocked_by_pid.get(&rec.pid).copied().unwrap_or(0),
                            recent_domains_by_pid
                                .get(&rec.pid)
                                .map(|list| list.iter().take(MAX_DOMAINS_PER_NODE).cloned().collect())
                                .unwrap_or_default(),
                        )
                    };

                let (node_action, node_target, node_kill_switch) = if rec.strict_conflict_blocked {
                    ("block".to_string(), None, true)
                } else {
                    (
                        effective_action.clone(),
                        effective_target.clone(),
                        kill_switch,
                    )
                };

                Some(ProcessLineageNode {
                    pid: rec.pid,
                    ppid: rec.parent_pid,
                    name: rec.exe_name.clone(),
                    exe_path: rec.exe_path.clone(),
                    alive,
                    cmdline_redacted,
                    cwd: rec.cwd.clone(),
                    inheritance_source,
                    effective_rule_id: tree_rule_id,
                    effective_rule_name: if matches!(
                        kind,
                        ProcessLineageTreeKind::AppRule
                            | ProcessLineageTreeKind::CliRunSession
                            | ProcessLineageTreeKind::ShimSession
                    ) {
                        Some(label.clone())
                    } else {
                        None
                    },
                    effective_action: node_action,
                    effective_target: node_target,
                    shim_name: tree_shim_name.clone(),
                    kill_switch: node_kill_switch,
                    active_connections,
                    recent_blocked,
                    recent_domains,
                    children: child_nodes,
                })
            };

            let mut roots: Vec<ProcessLineageNode> = roots_keys
                .into_iter()
                .filter_map(|rk| build_subtree(rk, &children_map, &mut built_visited, &make_leaf))
                .collect();
            roots.sort_by(|a, b| {
                b.active_connections
                    .cmp(&a.active_connections)
                    .then_with(|| b.recent_blocked.cmp(&a.recent_blocked))
                    .then_with(|| a.pid.cmp(&b.pid))
            });

            fn sum_stats(nodes: &[ProcessLineageNode]) -> (usize, usize, usize) {
                let mut live = 0usize;
                let mut conns = 0usize;
                let mut blocked = 0usize;
                for n in nodes {
                    if n.alive {
                        live += 1;
                    }
                    conns += n.active_connections;
                    blocked += n.recent_blocked;
                    let (cl, cc, cb) = sum_stats(&n.children);
                    live += cl;
                    conns += cc;
                    blocked += cb;
                }
                (live, conns, blocked)
            }
            let (total_live_processes, total_active_connections, total_recent_blocked) =
                sum_stats(&roots);

            trees.push(ProcessLineageTree {
                id: tree_id,
                kind,
                label,
                rule_id: tree_rule_id,
                shim_name: tree_shim_name,
                effective_action,
                effective_target,
                kill_switch,
                total_live_processes,
                total_active_connections,
                total_recent_blocked,
                roots,
            });
        }

        let kind_rank = |k: ProcessLineageTreeKind| -> u8 {
            match k {
                ProcessLineageTreeKind::AppRule => 0,
                ProcessLineageTreeKind::ShimSession => 1,
                ProcessLineageTreeKind::CliRunSession => 2,
                ProcessLineageTreeKind::DefaultPolicy => 3,
                ProcessLineageTreeKind::ActiveUnmatched => 4,
            }
        };
        trees.sort_by(|a, b| {
            kind_rank(a.kind)
                .cmp(&kind_rank(b.kind))
                .then_with(|| b.total_active_connections.cmp(&a.total_active_connections))
                .then_with(|| b.total_recent_blocked.cmp(&a.total_recent_blocked))
                .then_with(|| b.total_live_processes.cmp(&a.total_live_processes))
                .then_with(|| a.label.cmp(&b.label))
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut truncated = false;
        if trees.len() > MAX_LINEAGE_TREES {
            trees.truncate(MAX_LINEAGE_TREES);
            truncated = true;
        }

        fn trim_node(
            mut node: ProcessLineageNode,
            budget: &mut usize,
            truncated: &mut bool,
        ) -> Option<ProcessLineageNode> {
            if *budget == 0 {
                *truncated = true;
                return None;
            }
            *budget -= 1;
            let mut kept_children = Vec::new();
            for child in node.children {
                if let Some(c) = trim_node(child, budget, truncated) {
                    kept_children.push(c);
                } else {
                    *truncated = true;
                }
            }
            node.children = kept_children;
            Some(node)
        }

        let mut remaining_nodes = MAX_LINEAGE_NODES;
        let mut final_trees = Vec::with_capacity(trees.len());
        for mut tree in trees {
            if remaining_nodes == 0 {
                truncated = true;
                break;
            }
            let mut kept_roots = Vec::new();
            let mut tree_trimmed = false;
            for root in tree.roots {
                if let Some(r) = trim_node(root, &mut remaining_nodes, &mut tree_trimmed) {
                    kept_roots.push(r);
                } else {
                    tree_trimmed = true;
                }
            }
            if tree_trimmed {
                truncated = true;
                fn recount(nodes: &[ProcessLineageNode]) -> (usize, usize, usize) {
                    let mut live = 0;
                    let mut conns = 0;
                    let mut blocked = 0;
                    for n in nodes {
                        if n.alive {
                            live += 1;
                        }
                        conns += n.active_connections;
                        blocked += n.recent_blocked;
                        let (cl, cc, cb) = recount(&n.children);
                        live += cl;
                        conns += cc;
                        blocked += cb;
                    }
                    (live, conns, blocked)
                }
                let (live, conns, blocked) = recount(&kept_roots);
                tree.total_live_processes = live;
                tree.total_active_connections = conns;
                tree.total_recent_blocked = blocked;
            }
            tree.roots = kept_roots;
            if !tree.roots.is_empty() {
                final_trees.push(tree);
            }
        }

        ProcessLineageSnapshot {
            generated_at_ms,
            trees: final_trees,
            truncated,
        }
    }

    pub fn refresh_snapshot(&self) {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return;
        }

        let mut seen = std::collections::HashMap::<u32, (u32, String)>::new();
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        unsafe {
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let pid = entry.th32ProcessID;
                    let ppid = entry.th32ParentProcessID;
                    let end = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&entry.szExeFile[..end])
                        .to_ascii_lowercase();
                    if pid > 4 {
                        seen.insert(pid, (ppid, exe_name));
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }

        if seen.is_empty() {
            return;
        }

        let now = Instant::now();

        // Retire dead processes into tombstone cache
        let dead_pids: Vec<u32> = self
            .records
            .iter()
            .filter(|kv| !seen.contains_key(kv.key()))
            .map(|kv| *kv.key())
            .collect();
        for pid in dead_pids {
            self.system_process_cache.remove(&pid);
            self.pfn_confirmed_unpackaged.remove(&pid);
            self.root_attached_state.remove(&pid);
            let meta = self.lineage_meta.remove(&pid).map(|(_, m)| m);
            if let Some((_, mut rec)) = self.records.remove(&pid) {
                rec.exited = true;
                rec.exited_at_ms = Some(current_unix_ms());
                rec.last_seen = now;
                if rec.creation_time != 0 {
                    if let Some(m) = meta {
                        self.tombstone_lineage_meta
                            .insert((rec.pid, rec.creation_time), m);
                    }
                    self.tombstones.insert((rec.pid, rec.creation_time), rec);
                }
            }
        }
        let retain_live_job_cache = |(p, ct, _): &(u32, u64, Uuid)| {
            seen.contains_key(p)
                && (*ct == 0
                    || self
                        .records
                        .get(p)
                        .map(|r| r.creation_time == 0 || r.creation_time == *ct)
                        .unwrap_or(true))
        };
        if !self.job_assign_assigned.is_empty() {
            self.job_assign_assigned.retain(|(p, ct, _, _)| {
                seen.contains_key(p)
                    && (*ct == 0
                        || self
                            .records
                            .get(p)
                            .map(|r| r.creation_time == 0 || r.creation_time == *ct)
                            .unwrap_or(true))
            });
        }
        if !self.job_assign_unassignable.is_empty() {
            self.job_assign_unassignable.retain(retain_live_job_cache);
        }
        if !self.job_assign_cap_deferred.is_empty() {
            self.job_assign_cap_deferred.retain(retain_live_job_cache);
        }
        if !self.job_assign_warned.is_empty() {
            self.job_assign_warned.retain(retain_live_job_cache);
        }

        // Prune empty extra jobs allocated for separate nested hierarchies (and single empty jobs
        // when another PID was previously deferred due to max_jobs_per_rule saturation).
        self.prune_empty_extra_jobs(&self.jobs);
        self.prune_empty_extra_jobs(&self.session_jobs);

        // Before pruning tombstones older than 600s, propagate any ownership/suppression
        // entries attached to expiring tombstones onto live Job members.
        // Fast path: zero lock / zero Job scan when no expiring tombstone has entries.
        let expiring_rule_ids: std::collections::HashSet<Uuid> = {
            let mut rule_ids = std::collections::HashSet::new();
            if !self.suppressed_broad_jobs.is_empty() && !self.tombstones.is_empty() {
                let expiring_keys: std::collections::HashSet<(u32, u64)> = self
                    .tombstones
                    .iter()
                    .filter(|kv| now.duration_since(kv.value().last_seen) >= Duration::from_secs(600))
                    .map(|kv| *kv.key())
                    .collect();
                if !expiring_keys.is_empty() {
                    for kv in self.suppressed_broad_jobs.iter() {
                        let (pid, ct, rule_id, _) = *kv.key();
                        if expiring_keys.contains(&(pid, ct)) {
                            rule_ids.insert(rule_id);
                        }
                    }
                }
            }
            rule_ids
        };
        if !expiring_rule_ids.is_empty() {
            // Brief Arc clone only; never hold `self.rules` across process/Job queries.
            let compiled = Arc::clone(&self.rules.lock().unwrap().compiled);
            self.scan_kept_jobs_for_superseding_rules(&compiled.entries, &expiring_rule_ids);
        }

        // Prune tombstones older than 10 minutes
        self.tombstones
            .retain(|_, v| now.duration_since(v.last_seen) < Duration::from_secs(600));
        self.tombstone_lineage_meta
            .retain(|k, _| self.tombstones.contains_key(k));
        // Reap suppression entries whose process is neither live nor within the active tombstone TTL.
        self.suppressed_broad_jobs.retain(|(pid, ct, _, _), _| {
            (seen.contains_key(pid)
                && self
                    .records
                    .get(pid)
                    .is_some_and(|r| r.creation_time == 0 || r.creation_time == *ct))
                || self.tombstones.contains_key(&(*pid, *ct))
        });

        // Insert or update active processes
        let roots_epoch = registered_windowsapps_roots_epoch();
        for (pid, (ppid, name_from_snap)) in seen {
            if let Some(mut existing) = self.records.get_mut(&pid) {
                existing.last_seen = now;
                if existing.parent_pid == 0 {
                    existing.parent_pid = ppid;
                }
                if !existing.kernel_package_family && existing.evaluated_roots_epoch != roots_epoch {
                    existing.package_family_name =
                        extract_registered_package_family_from_path(&existing.exe_path);
                }
                continue;
            }
            if let Some((mut info, confirmed_unpackaged)) = query_live_process_with_pfn_status(pid) {
                if info.parent_pid == 0 {
                    info.parent_pid = ppid;
                }
                if info.exe_name.is_empty() {
                    info.exe_name = name_from_snap;
                }
                if confirmed_unpackaged {
                    self.pfn_confirmed_unpackaged
                        .insert(info.pid, info.creation_time);
                }
                self.insert_record(info);
            }
        }
    }

    fn prune_empty_extra_jobs(&self, job_map: &DashMap<Uuid, RuleJobGroup>) {
        if job_map.is_empty() {
            return;
        }
        let cap_deferred_rules: std::collections::HashSet<Uuid> = self
            .job_assign_cap_deferred
            .iter()
            .map(|entry| entry.2)
            .collect();
        let mut freed_rules: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
        for mut entry in job_map.iter_mut() {
            let rule_id = *entry.key();
            if entry.jobs.len() > 1 || cap_deferred_rules.contains(&rule_id) {
                let before = entry.jobs.len();
                entry
                    .jobs
                    .retain(|job| job_active_process_count(job) != Some(0));
                if entry.jobs.len() < before || entry.jobs.len() < self.max_jobs_per_rule {
                    freed_rules.insert(rule_id);
                }
                if entry.jobs.is_empty() {
                    if let Some(fresh) = create_nested_job() {
                        entry.jobs.push(Arc::new(fresh));
                    }
                }
            }
        }
        if !freed_rules.is_empty() {
            self.job_assign_cap_deferred
                .retain(|(_, _, rule_id)| !freed_rules.contains(rule_id));
        }
    }

    fn is_job_owner_still_alive(owner_pid: u32, owner_ct: u64) -> bool {
        if owner_pid <= 4 || owner_ct == 0 {
            return false;
        }
        if probe_process_exit_status(owner_pid, owner_ct) == ProcessExitStatus::ConfirmedExited {
            return false;
        }
        match query_live_process(owner_pid) {
            Some(live) => live.creation_time == owner_ct,
            None => false,
        }
    }

    fn make_owned_job_entry(
        entry: &ActiveRuleEntry,
        owner_pid: u32,
        owner_ct: u64,
    ) -> BroadJobSuppression {
        BroadJobSuppression {
            kind: BroadJobSuppressionKind::Owned {
                owner_pid,
                owner_ct,
            },
            filtered_rule_id: None,
            filtered_base: rule_base_target(&entry.rule),
            filtered_filter: entry.rule.process_filter.clone(),
            filtered_include_children: entry.rule.include_children,
        }
    }

    fn make_broad_job_suppression(p_entry: &ActiveRuleEntry) -> BroadJobSuppression {
        let kind = if p_entry.rule.include_children {
            BroadJobSuppressionKind::UpgradedTo(p_entry.rule.id)
        } else {
            BroadJobSuppressionKind::Disqualified
        };
        BroadJobSuppression {
            kind,
            filtered_rule_id: Some(p_entry.rule.id),
            filtered_base: rule_base_target(&p_entry.rule),
            filtered_filter: p_entry.rule.process_filter.clone(),
            filtered_include_children: p_entry.rule.include_children,
        }
    }

    fn is_broad_job_suppression_still_valid(
        &self,
        sup: &BroadJobSuppression,
        broad_id: Uuid,
        broad_gen: u64,
        compiled: &CompiledRuleSet,
    ) -> bool {
        if !self
            .jobs
            .get(&broad_id)
            .is_some_and(|g| g.generation == broad_gen)
        {
            return false;
        }
        match sup.kind {
            BroadJobSuppressionKind::Owned { .. } => compiled
                .get_entry_by_id(broad_id)
                .is_some_and(|e| e.rule.enabled && e.rule.include_children),
            BroadJobSuppressionKind::Disqualified | BroadJobSuppressionKind::UpgradedTo(_) => sup
                .filtered_rule_id
                .and_then(|fid| compiled.get_entry_by_id(fid))
                .is_some_and(|e| {
                    e.rule.enabled
                        && e.base_target() == (sup.filtered_base.0, sup.filtered_base.1.as_str())
                        && e.rule.process_filter == sup.filtered_filter
                        && e.rule.include_children == sup.filtered_include_children
                }),
        }
    }

    fn rule_has_potential_superseding_rule(
        rules: &[ActiveRuleEntry],
        cand_idx: usize,
        cand: &AppRule,
    ) -> bool {
        let cand_base = rule_base_target(cand);
        rules.iter().enumerate().any(|(other_idx, other)| {
            other_idx != cand_idx
                && other.rule.enabled
                && (other_idx < cand_idx
                    || (!cand.has_process_filter()
                        && other.rule.has_process_filter()
                        && other.base_target() == (cand_base.0, cand_base.1.as_str())))
        })
    }

    fn rule_matches_record_with_runtime<F>(
        rule: &AppRule,
        rec: &mut ProcessRecord,
        query_runtime: &mut F,
    ) -> bool
    where
        F: FnMut(u32, u64) -> (Option<String>, Option<String>),
    {
        if !rule.enabled {
            return false;
        }
        let norm_path = rec.exe_path.to_ascii_lowercase();
        let norm_name = rec.exe_name.to_ascii_lowercase();
        let norm_pfn = rec
            .package_family_name
            .as_deref()
            .map(|p| p.trim().to_ascii_lowercase());
        if !rule_matches_process_base(rule, &norm_path, &norm_name, norm_pfn.as_deref()) {
            return false;
        }
        if let Some(ref filter) = rule.process_filter {
            if !filter.is_empty() {
                if !rec.runtime_info_queried {
                    let (cmdline, cwd) = query_runtime(rec.pid, rec.creation_time);
                    rec.cmdline = cmdline;
                    rec.cwd = cwd;
                    rec.runtime_info_queried = true;
                }
                return filter.matches(rec.cmdline.as_deref(), rec.cwd.as_deref());
            }
        }
        true
    }

    fn evaluate_live_job_owner<F>(
        &self,
        owner_pid: u32,
        owner_ct: u64,
        cand_entry: &ActiveRuleEntry,
        rules: &[ActiveRuleEntry],
        query_runtime: &mut F,
    ) -> Option<NearestBroadOwner>
    where
        F: FnMut(u32, u64) -> (Option<String>, Option<String>),
    {
        if owner_pid <= 4
            || owner_ct == 0
            || probe_process_exit_status(owner_pid, owner_ct) == ProcessExitStatus::ConfirmedExited
        {
            return None;
        }
        let mut owner_rec = if let Some(cached) = self.records.get(&owner_pid) {
            if !cached.exited && cached.creation_time == owner_ct {
                cached.clone()
            } else if let Some(live) = query_live_process(owner_pid) {
                if live.creation_time == owner_ct {
                    live
                } else {
                    return None;
                }
            } else {
                return None;
            }
        } else if let Some(live) = query_live_process(owner_pid) {
            if live.creation_time == owner_ct {
                live
            } else {
                return None;
            }
        } else {
            return None;
        };

        let owner_was_queried = owner_rec.runtime_info_queried;
        let matches_cand =
            Self::rule_matches_record_with_runtime(&cand_entry.rule, &mut owner_rec, query_runtime);
        if !matches_cand {
            if !owner_was_queried && owner_rec.runtime_info_queried {
                if let Some(mut cached_owner) = self.records.get_mut(&owner_pid) {
                    if cached_owner.creation_time == owner_ct {
                        cached_owner.cmdline = owner_rec.cmdline.clone();
                        cached_owner.cwd = owner_rec.cwd.clone();
                        cached_owner.runtime_info_queried = true;
                    }
                }
            }
            return None;
        }
        let owner_direct = find_direct_rule_index_and_entry_with_runtime(
            rules,
            &mut owner_rec,
            &mut *query_runtime,
        );
        if !owner_was_queried && owner_rec.runtime_info_queried {
            if let Some(mut cached_owner) = self.records.get_mut(&owner_pid) {
                if cached_owner.creation_time == owner_ct {
                    cached_owner.cmdline = owner_rec.cmdline.clone();
                    cached_owner.cwd = owner_rec.cwd.clone();
                    cached_owner.runtime_info_queried = true;
                }
            }
        }
        if let Some((p_idx, p_entry)) = owner_direct {
            if p_entry.rule.id == cand_entry.rule.id {
                return Some(NearestBroadOwner::OwnedByBroad {
                    owner_pid,
                    owner_ct,
                });
            }
            return Some(NearestBroadOwner::Superseded {
                p_idx,
                p_entry,
                ancestor_pid: owner_pid,
                ancestor_ct: owner_ct,
            });
        }
        Some(NearestBroadOwner::OwnedByBroad {
            owner_pid,
            owner_ct,
        })
    }

    fn resolve_nearest_job_owner<F>(
        &self,
        pid: u32,
        start_parent_pid: u32,
        start_child_creation: u64,
        cand_entry: &ActiveRuleEntry,
        rules: &[ActiveRuleEntry],
        query_runtime: &mut F,
    ) -> NearestBroadOwner
    where
        F: FnMut(u32, u64) -> (Option<String>, Option<String>),
    {
        let cand_rule_id = cand_entry.rule.id;
        let cand_job_gen = cand_entry.job_generation;
        let mut anc_pid = start_parent_pid;
        let mut anc_child_creation = start_child_creation;
        let mut visited = Vec::with_capacity(16);
        visited.push(pid);
        for _ in 0..16 {
            if anc_pid <= 4 || visited.contains(&anc_pid) {
                break;
            }
            visited.push(anc_pid);
            let Some(mut parent_rec) =
                self.lookup_process_for_parent(anc_pid, anc_child_creation)
            else {
                break;
            };
            // Check persisted ownership/suppression on this ancestor FIRST.
            // - For EXITED ancestors (tombstones): honor Owned, Disqualified, AND UpgradedTo.
            // - For LIVE ancestors: NEVER short-circuit on Owned (always evaluate fresh against
            //   the current rule set so newly added superseding rules overwrite stale Owned).
            if parent_rec.creation_time != 0 {
                if let Some(sup) = self.suppressed_broad_jobs.get(&(
                    parent_rec.pid,
                    parent_rec.creation_time,
                    cand_rule_id,
                    cand_job_gen,
                )) {
                    let sup_val = sup.value().clone();
                    drop(sup);
                    if let BroadJobSuppressionKind::Owned {
                        owner_pid,
                        owner_ct,
                    } = sup_val.kind
                    {
                        if !Self::is_job_owner_still_alive(owner_pid, owner_ct) {
                            return NearestBroadOwner::OwnedByBroad {
                                owner_pid,
                                owner_ct,
                            };
                        }
                        if owner_pid != parent_rec.pid {
                            if let Some(outcome) = self.evaluate_live_job_owner(
                                owner_pid,
                                owner_ct,
                                cand_entry,
                                rules,
                                query_runtime,
                            ) {
                                return outcome;
                            }
                        }
                    } else {
                        return NearestBroadOwner::InheritedSuppression(sup_val);
                    }
                }
            }
            if !parent_rec.exited {
                let parent_was_queried = parent_rec.runtime_info_queried;
                let matches_cand = Self::rule_matches_record_with_runtime(
                    &cand_entry.rule,
                    &mut parent_rec,
                    query_runtime,
                );
                if matches_cand {
                    let parent_direct = find_direct_rule_index_and_entry_with_runtime(
                        rules,
                        &mut parent_rec,
                        &mut *query_runtime,
                    );
                    if !parent_was_queried && parent_rec.runtime_info_queried {
                        if let Some(mut cached_parent) = self.records.get_mut(&parent_rec.pid) {
                            if cached_parent.creation_time == parent_rec.creation_time {
                                cached_parent.cmdline = parent_rec.cmdline.clone();
                                cached_parent.cwd = parent_rec.cwd.clone();
                                cached_parent.runtime_info_queried = true;
                            }
                        }
                    }
                    // STOP at the FIRST (nearest) live ancestor matching `cand_entry`.
                    if let Some((p_idx, p_entry)) = parent_direct {
                        if p_entry.rule.id == cand_rule_id {
                            return NearestBroadOwner::OwnedByBroad {
                                owner_pid: parent_rec.pid,
                                owner_ct: parent_rec.creation_time,
                            };
                        }
                        return NearestBroadOwner::Superseded {
                            p_idx,
                            p_entry,
                            ancestor_pid: parent_rec.pid,
                            ancestor_ct: parent_rec.creation_time,
                        };
                    }
                    return NearestBroadOwner::OwnedByBroad {
                        owner_pid: parent_rec.pid,
                        owner_ct: parent_rec.creation_time,
                    };
                }
                if !parent_was_queried && parent_rec.runtime_info_queried {
                    if let Some(mut cached_parent) = self.records.get_mut(&parent_rec.pid) {
                        if cached_parent.creation_time == parent_rec.creation_time {
                            cached_parent.cmdline = parent_rec.cmdline.clone();
                            cached_parent.cwd = parent_rec.cwd.clone();
                            cached_parent.runtime_info_queried = true;
                        }
                    }
                }
            }
            anc_child_creation = parent_rec.creation_time;
            anc_pid = parent_rec.parent_pid;
        }
        NearestBroadOwner::None
    }

    fn scan_kept_jobs_for_superseding_rules(
        &self,
        active_entries: &[ActiveRuleEntry],
        keep_job_ids: &std::collections::HashSet<Uuid>,
    ) {
        if keep_job_ids.is_empty() || active_entries.is_empty() {
            return;
        }
        let mut query_rt = query_process_runtime_info;
        for (cand_idx, cand_entry) in active_entries.iter().enumerate() {
            if !cand_entry.rule.enabled
                || !cand_entry.rule.include_children
                || !keep_job_ids.contains(&cand_entry.rule.id)
                || !Self::rule_has_potential_superseding_rule(
                    active_entries,
                    cand_idx,
                    &cand_entry.rule,
                )
            {
                continue;
            }
            let job_handles: Vec<Arc<OwnedJobHandle>> = self
                .jobs
                .get(&cand_entry.rule.id)
                .map(|g| g.jobs.clone())
                .unwrap_or_default();
            if job_handles.is_empty() {
                continue;
            }
            let mut members: Vec<(u32, u64)> = Vec::new();
            let mut seen_members = std::collections::HashSet::new();
            for jh in &job_handles {
                let Some(pids) = query_job_member_pids_bounded(jh, MAX_SUPPRESSION_SCAN_PIDS)
                else {
                    continue;
                };
                for (mpid, mct) in pids {
                    if mct != 0 && seen_members.insert((mpid, mct)) {
                        members.push((mpid, mct));
                    }
                }
            }
            let cand_id = cand_entry.rule.id;
            let cand_gen = cand_entry.job_generation;
            for (mpid, mct) in members {
                // Skip Windows zombie (exited, handle-held) processes so we never evaluate
                // them as live or overwrite their `Owned` record with empty `exe_name`.
                if probe_process_exit_status(mpid, mct) == ProcessExitStatus::ConfirmedExited {
                    continue;
                }
                let mut member_rec = if let Some(cached) = self.records.get(&mpid) {
                    if cached.creation_time == mct {
                        cached.clone()
                    } else if let Some(live) = query_live_process(mpid) {
                        if live.creation_time == mct {
                            live
                        } else {
                            continue;
                        }
                    } else {
                        continue;
                    }
                } else if let Some(live) = query_live_process(mpid) {
                    if live.creation_time == mct {
                        live
                    } else {
                        continue;
                    }
                } else {
                    continue;
                };

                let was_queried = member_rec.runtime_info_queried;
                let matches_cand = Self::rule_matches_record_with_runtime(
                    &cand_entry.rule,
                    &mut member_rec,
                    &mut query_rt,
                );
                if matches_cand {
                    let member_direct = find_direct_rule_index_and_entry_with_runtime(
                        active_entries,
                        &mut member_rec,
                        &mut query_rt,
                    );
                    if !was_queried && member_rec.runtime_info_queried {
                        if let Some(mut cached) = self.records.get_mut(&mpid) {
                            if cached.creation_time == mct {
                                cached.cmdline = member_rec.cmdline.clone();
                                cached.cwd = member_rec.cwd.clone();
                                cached.runtime_info_queried = true;
                            }
                        }
                    }
                    if let Some((_, m_entry)) = member_direct {
                        if m_entry.rule.id == cand_id {
                            if m_entry.rule.include_children {
                                self.suppressed_broad_jobs.insert(
                                    (mpid, mct, cand_id, cand_gen),
                                    Self::make_owned_job_entry(&m_entry, mpid, mct),
                                );
                            } else {
                                self.suppressed_broad_jobs
                                    .remove(&(mpid, mct, cand_id, cand_gen));
                            }
                        } else {
                            let sup = Self::make_broad_job_suppression(&m_entry);
                            self.suppressed_broad_jobs
                                .insert((mpid, mct, cand_id, cand_gen), sup);
                            if m_entry.rule.include_children {
                                self.assign_pid_to_rule_job_inner(
                                    mpid,
                                    Some(mct),
                                    m_entry.rule.id,
                                    Some(m_entry.job_generation),
                                );
                                self.suppressed_broad_jobs.insert(
                                    (mpid, mct, m_entry.rule.id, m_entry.job_generation),
                                    Self::make_owned_job_entry(&m_entry, mpid, mct),
                                );
                            }
                        }
                    }
                    continue;
                }
                if !was_queried && member_rec.runtime_info_queried {
                    if let Some(mut cached) = self.records.get_mut(&mpid) {
                        if cached.creation_time == mct {
                            cached.cmdline = member_rec.cmdline.clone();
                            cached.cwd = member_rec.cwd.clone();
                            cached.runtime_info_queried = true;
                        }
                    }
                }

                // If this live member already carries a finalized `Owned` record whose actual
                // owner has exited (even if held open as a zombie HANDLE), keep it intact across
                // consecutive reloads so `resolve_nearest_job_owner` never walks past the zombie
                // to a live filtered grandparent. When the owner IS still alive, re-evaluate fresh.
                let mut prior_live_owner: Option<(u32, u64)> = None;
                if let Some(sup_ref) = self
                    .suppressed_broad_jobs
                    .get(&(mpid, mct, cand_id, cand_gen))
                {
                    if let BroadJobSuppressionKind::Owned {
                        owner_pid,
                        owner_ct,
                    } = sup_ref.value().kind
                    {
                        drop(sup_ref);
                        if !Self::is_job_owner_still_alive(owner_pid, owner_ct) {
                            continue;
                        }
                        if owner_pid != mpid {
                            prior_live_owner = Some((owner_pid, owner_ct));
                        }
                    }
                }

                let mut owner_outcome = self.resolve_nearest_job_owner(
                    mpid,
                    member_rec.parent_pid,
                    mct,
                    cand_entry,
                    active_entries,
                    &mut query_rt,
                );
                if matches!(owner_outcome, NearestBroadOwner::None) {
                    if let Some((owner_pid, owner_ct)) = prior_live_owner {
                        if let Some(eval) = self.evaluate_live_job_owner(
                            owner_pid,
                            owner_ct,
                            cand_entry,
                            active_entries,
                            &mut query_rt,
                        ) {
                            owner_outcome = eval;
                        }
                    }
                }

                match owner_outcome {
                    NearestBroadOwner::OwnedByBroad {
                        owner_pid,
                        owner_ct,
                    } => {
                        self.suppressed_broad_jobs.insert(
                            (mpid, mct, cand_id, cand_gen),
                            Self::make_owned_job_entry(cand_entry, owner_pid, owner_ct),
                        );
                    }
                    NearestBroadOwner::Superseded {
                        p_entry,
                        ancestor_pid,
                        ancestor_ct,
                        ..
                    } => {
                        let sup = Self::make_broad_job_suppression(&p_entry);
                        if ancestor_ct != 0 {
                            self.suppressed_broad_jobs.insert(
                                (ancestor_pid, ancestor_ct, cand_id, cand_gen),
                                sup.clone(),
                            );
                        }
                        self.suppressed_broad_jobs
                            .insert((mpid, mct, cand_id, cand_gen), sup);
                        if p_entry.rule.include_children {
                            self.assign_pid_to_rule_job_inner(
                                ancestor_pid,
                                (ancestor_ct != 0).then_some(ancestor_ct),
                                p_entry.rule.id,
                                Some(p_entry.job_generation),
                            );
                            self.assign_pid_to_rule_job_inner(
                                mpid,
                                Some(mct),
                                p_entry.rule.id,
                                Some(p_entry.job_generation),
                            );
                            if ancestor_ct != 0 {
                                self.suppressed_broad_jobs.insert(
                                    (
                                        ancestor_pid,
                                        ancestor_ct,
                                        p_entry.rule.id,
                                        p_entry.job_generation,
                                    ),
                                    Self::make_owned_job_entry(&p_entry, ancestor_pid, ancestor_ct),
                                );
                            }
                            self.suppressed_broad_jobs.insert(
                                (mpid, mct, p_entry.rule.id, p_entry.job_generation),
                                Self::make_owned_job_entry(&p_entry, ancestor_pid, ancestor_ct),
                            );
                        }
                    }
                    NearestBroadOwner::InheritedSuppression(sup) => {
                        let upgrade_entry = match sup.kind {
                            BroadJobSuppressionKind::UpgradedTo(filt_id) => active_entries
                                .iter()
                                .find(|e| e.rule.id == filt_id && e.rule.include_children),
                            BroadJobSuppressionKind::Owned { .. }
                            | BroadJobSuppressionKind::Disqualified => None,
                        };
                        self.suppressed_broad_jobs
                            .insert((mpid, mct, cand_id, cand_gen), sup);
                        if let Some(filt_entry) = upgrade_entry {
                            self.assign_pid_to_rule_job_inner(
                                mpid,
                                Some(mct),
                                filt_entry.rule.id,
                                Some(filt_entry.job_generation),
                            );
                            self.suppressed_broad_jobs.insert(
                                (mpid, mct, filt_entry.rule.id, filt_entry.job_generation),
                                Self::make_owned_job_entry(filt_entry, mpid, mct),
                            );
                        }
                    }
                    NearestBroadOwner::None => {}
                }
            }
        }
    }

    pub fn attach_matching_running_roots(&self) {
        self.attach_matching_running_roots_with_runtime_query(query_process_runtime_info);
    }

    fn attach_matching_running_roots_with_runtime_query<F>(&self, mut query_runtime: F) -> usize
    where
        F: FnMut(u32, u64) -> (Option<String>, Option<String>),
    {
        let (rules_epoch, compiled) = {
            let guard = self.rules.lock().unwrap();
            (guard.epoch, Arc::clone(&guard.compiled))
        };
        if compiled.entries.is_empty() {
            return 0;
        }
        let roots_epoch = registered_windowsapps_roots_epoch();
        let has_rt_rules = compiled.has_runtime_filter_rules;
        let records_to_eval: Vec<ProcessRecord> = self
            .records
            .iter()
            .filter_map(|r| {
                let rec = r.value();
                if rec.exited {
                    return None;
                }
                if rec.creation_time != 0 {
                    if let Some(memo) = self.root_attached_state.get(&rec.pid) {
                        if memo.creation_time == rec.creation_time
                            && memo.rules_epoch == rules_epoch
                            && memo.roots_epoch == roots_epoch
                            && memo.package_family_name == rec.package_family_name
                        {
                            return None;
                        }
                    }
                }
                Some(rec.clone())
            })
            .collect();
        let evaluated_count = records_to_eval.len();

        for mut rec in records_to_eval {
            let pid = rec.pid;
            let ct = rec.creation_time;
            let pfn = rec.package_family_name.clone();
            let was_queried = rec.runtime_info_queried;
            let matched = if has_rt_rules {
                compiled
                    .find_direct_match_with_runtime(&mut rec, &mut query_runtime)
                    .map(|(_, e)| e)
            } else {
                compiled
                    .find_direct_match_no_runtime(
                        &rec.exe_path,
                        &rec.exe_name,
                        rec.package_family_name.as_deref(),
                    )
                    .map(|(_, e)| e)
            };
            if !was_queried && rec.runtime_info_queried {
                if let Some(mut existing) = self.records.get_mut(&pid) {
                    if existing.creation_time == ct {
                        existing.cmdline = rec.cmdline.clone();
                        existing.cwd = rec.cwd.clone();
                        existing.runtime_info_queried = true;
                    }
                }
            }
            let mut memoize = true;
            if let Some(entry) = matched {
                if entry.rule.include_children {
                    let assigned = self.assign_pid_to_rule_job_inner(
                        pid,
                        (ct != 0).then_some(ct),
                        entry.rule.id,
                        Some(entry.job_generation),
                    );
                    if ct != 0 {
                        self.suppressed_broad_jobs.insert(
                            (pid, ct, entry.rule.id, entry.job_generation),
                            Self::make_owned_job_entry(entry, pid, ct),
                        );
                        if !assigned
                            && !self.job_assign_unassignable.contains(&(pid, ct, entry.rule.id))
                        {
                            memoize = false;
                        }
                    }
                }
            }
            if memoize && ct != 0 {
                self.root_attached_state.insert(
                    pid,
                    RootAttachMemo {
                        creation_time: ct,
                        rules_epoch,
                        roots_epoch,
                        package_family_name: pfn,
                    },
                );
            }
        }
        evaluated_count
    }

    /// Resolve a PID synchronously at `connect()` / `bind()` time.
    /// Guarantees zero-race matching by checking:
    /// 1) Cached `(PID, CreationTime)`
    /// 2) Kernel Nested Job Object membership (`IsProcessInJob`)
    /// 3) Direct path/name rule match
    /// 4) Ancestor chain walk with `parent.creation_time <= child.creation_time` validation + tombstone cache
    pub fn needs_package_family_recheck(&self, pid: u32) -> bool {
        if !self.has_package_family_rules.load(Ordering::Acquire) {
            return false;
        }
        let Some(rec) = self.records.get(&pid) else {
            return true;
        };
        if rec.package_family_name.is_some() || rec.kernel_package_family {
            return false;
        }
        if rec.creation_time != 0
            && self
                .pfn_confirmed_unpackaged
                .get(&pid)
                .is_some_and(|ct| *ct == rec.creation_time)
        {
            return false;
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn mark_confirmed_unpackaged_for_test(&self, pid: u32, creation_time: u64) {
        self.pfn_confirmed_unpackaged.insert(pid, creation_time);
    }

    pub fn resolve_pid(&self, pid: u32) -> Option<ResolvedProcess> {
        self.resolve_pid_with_identity_query(pid, query_live_process_ct_and_pfn, |target_pid| {
            let (rec, confirmed_unpackaged) = query_live_process_with_pfn_status(target_pid)?;
            if confirmed_unpackaged {
                self.pfn_confirmed_unpackaged
                    .insert(rec.pid, rec.creation_time);
            }
            Some(rec)
        })
    }

    fn lookup_lineage_meta(
        &self,
        pid: u32,
        expected_ct: u64,
        expected_epoch: u64,
        fallback_source: LineageInheritanceSource,
    ) -> (Option<u32>, Option<String>, LineageInheritanceSource) {
        if let Some(meta) = self.lineage_meta.get(&pid) {
            if (expected_ct == 0 || meta.creation_time == expected_ct)
                && meta.epoch == expected_epoch
            {
                return (
                    meta.root_pid,
                    meta.root_process_path.clone(),
                    meta.inheritance_source,
                );
            }
        }
        (None, None, fallback_source)
    }

    pub(crate) fn lookup_cached_rule_for_record(
        &self,
        pid: u32,
        creation_time: u64,
        exe_path: String,
        exe_name: String,
        root_process_name: Option<String>,
        matched_rule_id: Option<Uuid>,
        strict_conflict_blocked: bool,
        expected_epoch: u64,
        expected_roots_epoch: u64,
    ) -> Option<Option<ResolvedProcess>> {
        match matched_rule_id {
            None => {
                if self.policy_epoch.load(Ordering::Acquire) == expected_epoch
                    && registered_windowsapps_roots_epoch() == expected_roots_epoch
                {
                    Some(None)
                } else {
                    None
                }
            }
            Some(rule_id) => {
                if is_run_session_id(rule_id) {
                    let sessions_guard = self.run_sessions.lock().unwrap();
                    if self.policy_epoch.load(Ordering::Acquire) != expected_epoch
                        || registered_windowsapps_roots_epoch() != expected_roots_epoch
                    {
                        return None;
                    }
                    let s_entry = sessions_guard
                        .iter()
                        .find(|entry| entry.session.session_id == rule_id)?;
                    let fallback = if s_entry.session.shim_name.is_some() {
                        LineageInheritanceSource::ShimSession
                    } else {
                        LineageInheritanceSource::CliRunSession
                    };
                    let (root_pid, root_process_path, inheritance_source) =
                        self.lookup_lineage_meta(pid, creation_time, expected_epoch, fallback);
                    let root_pid = root_pid.or_else(|| {
                        (pid != s_entry.session.root_pid).then_some(s_entry.session.root_pid)
                    });
                    let root_process_path = root_process_path.or_else(|| {
                        (pid != s_entry.session.root_pid)
                            .then(|| s_entry.session.root_exe_path.clone())
                    });
                    Some(Some(ResolvedProcess {
                        pid,
                        exe_path,
                        exe_name,
                        rule: s_entry.session.rule.clone(),
                        preset_id: None,
                        root_process_name,
                        root_pid,
                        root_process_path,
                        shim_name: s_entry.session.shim_name.clone(),
                        inheritance_source,
                        creation_time,
                    }))
                } else {
                    let rules_guard = self.rules.lock().unwrap();
                    if self.policy_epoch.load(Ordering::Acquire) != expected_epoch
                        || registered_windowsapps_roots_epoch() != expected_roots_epoch
                    {
                        return None;
                    }
                    let (_, entry) = rules_guard.compiled.get_by_id(rule_id)?;
                    let effective_rule = if strict_conflict_blocked {
                        synthesize_strict_conflict_block_rule(&entry.rule)
                    } else {
                        entry.rule.clone()
                    };
                    let fallback = if root_process_name.is_some() {
                        LineageInheritanceSource::ParentChain
                    } else {
                        LineageInheritanceSource::DirectMatch
                    };
                    let (root_pid, root_process_path, inheritance_source) =
                        self.lookup_lineage_meta(pid, creation_time, expected_epoch, fallback);
                    Some(Some(ResolvedProcess {
                        pid,
                        exe_path,
                        exe_name,
                        rule: effective_rule,
                        preset_id: rules_guard.preset_id,
                        root_process_name,
                        root_pid,
                        root_process_path,
                        shim_name: None,
                        inheritance_source,
                        creation_time,
                    }))
                }
            }
        }
    }

    pub(crate) fn resolve_pid_with_identity_query<FId, FLive>(
        &self,
        pid: u32,
        query_identity: FId,
        query_live: FLive,
    ) -> Option<ResolvedProcess>
    where
        FId: FnOnce(u32, bool) -> Option<(u64, PackageFamilyQuery)>,
        FLive: FnOnce(u32) -> Option<ProcessRecord>,
    {
        if pid <= 4 {
            return None;
        }
        let epoch = self.policy_epoch.load(Ordering::Acquire);
        let roots_epoch = registered_windowsapps_roots_epoch();
        let has_pfn_rules = self.has_package_family_rules.load(Ordering::Acquire);
        let cached_hit = self.records.get(&pid).and_then(|cached| {
            if cached.creation_time != 0
                && !cached.exited
                && cached.evaluated_epoch == epoch
                && cached.evaluated_roots_epoch == roots_epoch
            {
                let needs_pfn_recheck = has_pfn_rules
                    && cached.package_family_name.is_none()
                    && !cached.kernel_package_family
                    && !self
                        .pfn_confirmed_unpackaged
                        .get(&pid)
                        .is_some_and(|ct| *ct == cached.creation_time);
                let (exe_path, exe_name, root_process_name) = if cached.matched_rule_id.is_some() {
                    (
                        cached.exe_path.clone(),
                        cached.exe_name.clone(),
                        cached.root_process_name.clone(),
                    )
                } else {
                    (String::new(), String::new(), None)
                };
                Some((
                    cached.creation_time,
                    cached.matched_rule_id,
                    cached.strict_conflict_blocked,
                    needs_pfn_recheck,
                    exe_path,
                    exe_name,
                    root_process_name,
                ))
            } else {
                None
            }
        });

        if let Some((
            cached_ct,
            matched_rule_id,
            strict_conflict_blocked,
            needs_pfn_recheck,
            exe_path,
            exe_name,
            root_process_name,
        )) = cached_hit
        {
            match query_identity(pid, needs_pfn_recheck) {
                None => return None,
                Some((live_ct, pfn_status))
                    if live_ct == cached_ct
                        && (!needs_pfn_recheck
                            || !matches!(pfn_status, PackageFamilyQuery::Packaged(_))) =>
                {
                    if needs_pfn_recheck && pfn_status == PackageFamilyQuery::ConfirmedUnpackaged {
                        self.pfn_confirmed_unpackaged.insert(pid, live_ct);
                    }
                    if let Some(res) = self.lookup_cached_rule_for_record(
                        pid,
                        live_ct,
                        exe_path,
                        exe_name,
                        root_process_name,
                        matched_rule_id,
                        strict_conflict_blocked,
                        epoch,
                        roots_epoch,
                    ) {
                        return res;
                    }
                }
                Some(_) => {}
            }
        }

        let live = query_live(pid)?;
        self.resolve_record(live)
    }

    pub(crate) fn resolve_record(&self, live: ProcessRecord) -> Option<ResolvedProcess> {
        self.resolve_record_with_runtime_query(live, query_process_runtime_info)
    }

    pub(crate) fn resolve_record_with_runtime_query<F>(
        &self,
        mut live: ProcessRecord,
        mut query_runtime: F,
    ) -> Option<ResolvedProcess>
    where
        F: FnMut(u32, u64) -> (Option<String>, Option<String>),
    {
        let pid = live.pid;
        if pid <= 4 {
            return None;
        }

        // Preserve previously cached runtime cmdline/cwd for the same (pid, creation_time)
        // so rule reloads do not re-read target PEBs.
        if !live.runtime_info_queried && self.has_runtime_filter_rules.load(Ordering::Acquire) {
            if let Some(cached) = self.records.get(&pid) {
                if cached.creation_time == live.creation_time && cached.runtime_info_queried {
                    live.cmdline = cached.cmdline.clone();
                    live.cwd = cached.cwd.clone();
                    live.runtime_info_queried = true;
                }
            }
        }

        // Fast cache check before locking rules/run_sessions or allocating lookup maps
        {
            let epoch = self.policy_epoch.load(Ordering::Acquire);
            let roots_epoch = registered_windowsapps_roots_epoch();
            let cached_hit = self.records.get(&pid).and_then(|cached| {
                if cached.creation_time == live.creation_time
                    && cached.evaluated_epoch == epoch
                    && cached.evaluated_roots_epoch == roots_epoch
                    && cached.package_family_name == live.package_family_name
                {
                    let (exe_path, exe_name, root_process_name) =
                        if cached.matched_rule_id.is_some() {
                            (
                                cached.exe_path.clone(),
                                cached.exe_name.clone(),
                                cached.root_process_name.clone(),
                            )
                        } else {
                            (String::new(), String::new(), None)
                        };
                    Some((
                        cached.matched_rule_id,
                        cached.strict_conflict_blocked,
                        exe_path,
                        exe_name,
                        root_process_name,
                    ))
                } else {
                    None
                }
            });
            if let Some((
                matched_rule_id,
                strict_conflict_blocked,
                exe_path,
                exe_name,
                root_process_name,
            )) = cached_hit
            {
                if let Some(res) = self.lookup_cached_rule_for_record(
                    pid,
                    live.creation_time,
                    exe_path,
                    exe_name,
                    root_process_name,
                    matched_rule_id,
                    strict_conflict_blocked,
                    epoch,
                    roots_epoch,
                ) {
                    return res;
                }
            }
        }

        let (epoch, rules_preset_id, rules_epoch, compiled, sessions) = {
            let rules_guard = self.rules.lock().unwrap();
            let sessions_guard = self.run_sessions.lock().unwrap();
            let epoch = self.policy_epoch.load(Ordering::Acquire);
            (
                epoch,
                rules_guard.preset_id,
                rules_guard.rules_epoch,
                Arc::clone(&rules_guard.compiled),
                sessions_guard.clone(),
            )
        };
        let rules = &compiled.entries;
        let roots_epoch = registered_windowsapps_roots_epoch();
        if rules.is_empty() && sessions.is_empty() {
            let mut unmatched = live;
            unmatched.strict_conflict_blocked = false;
            unmatched.evaluated_epoch = epoch;
            unmatched.evaluated_roots_epoch = roots_epoch;
            self.lineage_meta.remove(&pid);
            self.insert_record(unmatched);
            return None;
        }
        let rule_index_map = &compiled.id_to_index;
        let ordered_rule_ids = &compiled.ordered_rule_ids;
        let session_map: HashMap<Uuid, &ActiveRunSessionEntry> = sessions
            .iter()
            .map(|entry| (entry.session.session_id, entry))
            .collect();
        let creation_time = live.creation_time;

        // Re-check cache after taking the snapshot in case a concurrent resolver populated it
        if let Some(cached) = self.records.get(&pid) {
            if cached.creation_time == creation_time
                && cached.evaluated_epoch == epoch
                && cached.evaluated_roots_epoch == roots_epoch
                && cached.package_family_name == live.package_family_name
            {
                if let Some(rule_id) = cached.matched_rule_id {
                    if let Some(entry) = compiled.get_entry_by_id(rule_id) {
                        let effective_rule = if cached.strict_conflict_blocked {
                            synthesize_strict_conflict_block_rule(&entry.rule)
                        } else {
                            entry.rule.clone()
                        };
                        let fallback = if cached.root_process_name.is_some() {
                            LineageInheritanceSource::ParentChain
                        } else {
                            LineageInheritanceSource::DirectMatch
                        };
                        let (root_pid, root_process_path, inheritance_source) =
                            self.lookup_lineage_meta(pid, creation_time, epoch, fallback);
                        return Some(ResolvedProcess {
                            pid,
                            exe_path: cached.exe_path.clone(),
                            exe_name: cached.exe_name.clone(),
                            rule: effective_rule,
                            preset_id: rules_preset_id,
                            root_process_name: cached.root_process_name.clone(),
                            root_pid,
                            root_process_path,
                            shim_name: None,
                            inheritance_source,
                            creation_time,
                        });
                    }
                    if let Some(s_entry) = session_map.get(&rule_id) {
                        let fallback = if s_entry.session.shim_name.is_some() {
                            LineageInheritanceSource::ShimSession
                        } else {
                            LineageInheritanceSource::CliRunSession
                        };
                        let (root_pid, root_process_path, inheritance_source) =
                            self.lookup_lineage_meta(pid, creation_time, epoch, fallback);
                        let root_pid = root_pid.or_else(|| {
                            (pid != s_entry.session.root_pid).then_some(s_entry.session.root_pid)
                        });
                        let root_process_path = root_process_path.or_else(|| {
                            (pid != s_entry.session.root_pid)
                                .then(|| s_entry.session.root_exe_path.clone())
                        });
                        return Some(ResolvedProcess {
                            pid,
                            exe_path: cached.exe_path.clone(),
                            exe_name: cached.exe_name.clone(),
                            rule: s_entry.session.rule.clone(),
                            preset_id: None,
                            root_process_name: cached.root_process_name.clone(),
                            root_pid,
                            root_process_path,
                            shim_name: s_entry.session.shim_name.clone(),
                            inheritance_source,
                            creation_time,
                        });
                    }
                } else {
                    return None;
                }
            }
        }

        if !rules.is_empty() {
            let direct_match = compiled
                .find_direct_match_with_runtime(&mut live, &mut query_runtime)
                .map(|(idx, entry)| (idx, entry.clone()));

            // 2. Kernel Job Object check (~1us): only consider jobs belonging to rules strictly higher
            // priority than any direct match on this executable, so a lower-priority inherited job
            // can never shadow a higher-priority direct Block/Proxy rule.
            //
            // Same-base-target hot-update/cold-start parity:
            // - When `direct_match` is a filtered rule, skip earlier unfiltered broad rules sharing
            //   the exact same normalized base target.
            // - When a Job matches an unfiltered broad rule `R_broad` and ANY enabled filtered
            //   sibling shares `rule_base_target(&R_broad)` (regardless of `include_children` or
            //   whether `direct_match` is present), check:
            //   (a) if `pid` is already in a matching same-base-target filtered sibling's Job,
            //       prefer it over `R_broad` (respecting `direct_match` index);
            //   (b) otherwise walk live ancestors (depth <= 16, CT-guarded, skipping exited) for a
            //       direct match on a same-base-target filtered sibling `p_entry`:
            //       - no live match -> `R_broad` stays valid (surviving children stay protected);
            //       - live match with `include_children == true` -> `R_broad` is superseded;
            //         upgrade to `p_entry` (keeping any earlier different-target Job at < p_idx)
            //         if `p_idx` beats `direct_match`, else disqualify `R_broad` and keep scanning;
            //       - live match with `include_children == false` -> disqualify `R_broad` and keep
            //         scanning remaining Jobs (falling through to step 3/4).
            let direct_idx_opt = direct_match.as_ref().map(|(idx, _)| *idx);
            let higher_job_slice = match direct_idx_opt {
                Some(direct_idx) => &ordered_rule_ids[..direct_idx],
                None => &ordered_rule_ids[..],
            };
            let filtered_direct_base = direct_match
                .as_ref()
                .filter(|(_, entry)| entry.rule.has_process_filter())
                .map(|(_, entry)| entry.base_target());

            let mut best_job_winner: Option<(usize, ActiveRuleEntry, bool)> = None;
            let mut cursor = 0usize;
            while cursor < higher_job_slice.len() {
                let scan_limit = best_job_winner
                    .as_ref()
                    .map_or(higher_job_slice.len(), |(b_idx, _, _)| {
                        (*b_idx).min(higher_job_slice.len())
                    });
                if cursor >= scan_limit {
                    break;
                }
                let slice_ids: Vec<Uuid> = higher_job_slice[cursor..scan_limit]
                    .iter()
                    .copied()
                    .filter(|rule_id| {
                        let Some(entry) = compiled.get_entry_by_id(*rule_id) else {
                            return false;
                        };
                        if let Some(base) = filtered_direct_base {
                            if !entry.rule.has_process_filter() && entry.base_target() == base {
                                return false;
                            }
                        }
                        true
                    })
                    .collect();
                if slice_ids.is_empty() {
                    break;
                }
                let Some(cand_rule_id) =
                    self.find_job_in_map_for_pid(&self.jobs, pid, &slice_ids)
                else {
                    break;
                };
                let Some((cand_idx, cand_entry)) = compiled.get_by_id(cand_rule_id) else {
                    break;
                };
                cursor = cand_idx + 1;

                if !Self::rule_has_potential_superseding_rule(rules, cand_idx, &cand_entry.rule) {
                    best_job_winner = Some((cand_idx, cand_entry.clone(), false));
                    break;
                }
                let broad_base = cand_entry.base_target();

                // Check persisted ownership/suppression for (pid, creation_time, cand_id, cand_gen)
                // FIRST so parent exit or rule reloads never lose ownership or re-activate a superseded Job.
                if creation_time != 0 {
                    if let Some(sup_ref) = self.suppressed_broad_jobs.get(&(
                        pid,
                        creation_time,
                        cand_entry.rule.id,
                        cand_entry.job_generation,
                    )) {
                        let sup = sup_ref.value().clone();
                        drop(sup_ref);
                        if self.is_broad_job_suppression_still_valid(
                            &sup,
                            cand_entry.rule.id,
                            cand_entry.job_generation,
                            &compiled,
                        ) {
                            match sup.kind {
                                BroadJobSuppressionKind::Owned { .. } => {
                                    best_job_winner = Some((cand_idx, cand_entry.clone(), false));
                                    break;
                                }
                                BroadJobSuppressionKind::Disqualified => {
                                    continue;
                                }
                                BroadJobSuppressionKind::UpgradedTo(filt_id) => {
                                    if let Some((f_idx, f_entry)) = compiled.get_by_id(filt_id) {
                                        let beats_direct =
                                            direct_idx_opt.map_or(true, |d_idx| f_idx < d_idx);
                                        if beats_direct
                                            && best_job_winner
                                                .as_ref()
                                                .map_or(true, |(b_idx, _, _)| f_idx < *b_idx)
                                        {
                                            best_job_winner =
                                                Some((f_idx, f_entry.clone(), false));
                                        }
                                    }
                                    continue;
                                }
                            }
                        } else {
                            self.suppressed_broad_jobs.remove(&(
                                pid,
                                creation_time,
                                cand_entry.rule.id,
                                cand_entry.job_generation,
                            ));
                        }
                    }
                }

                // Walk nearest live/tombstoned ancestor matching `cand_entry` FIRST
                // (stops at FIRST matching ancestor so a middle parent owning `cand_entry`
                // blocks grandparent bleed). Only fall back to `sibling_job_ids` when no
                // ancestor resolved `cand_entry`, and even then disqualify `cand_entry`
                // rather than bypassing suppression/superseding checks on the sibling.
                match self.resolve_nearest_job_owner(
                    pid,
                    live.parent_pid,
                    live.creation_time,
                    cand_entry,
                    rules,
                    &mut query_runtime,
                ) {
                    NearestBroadOwner::OwnedByBroad {
                        owner_pid,
                        owner_ct,
                    } => {
                        if creation_time != 0 {
                            self.suppressed_broad_jobs.insert(
                                (pid, creation_time, cand_entry.rule.id, cand_entry.job_generation),
                                Self::make_owned_job_entry(cand_entry, owner_pid, owner_ct),
                            );
                        }
                        best_job_winner = Some((cand_idx, cand_entry.clone(), false));
                        break;
                    }
                    NearestBroadOwner::None => {
                        let sibling_job_ids: Vec<Uuid> = if cand_entry.rule.has_process_filter() {
                            Vec::new()
                        } else {
                            ordered_rule_ids[cand_idx + 1..]
                                .iter()
                                .copied()
                                .filter(|id| {
                                    let Some(e) = compiled.get_entry_by_id(*id) else {
                                        return false;
                                    };
                                    if !e.rule.include_children
                                        || !e.rule.has_process_filter()
                                        || e.base_target() != broad_base
                                    {
                                        return false;
                                    }
                                    if creation_time != 0 {
                                        if let Some(sup) = self.suppressed_broad_jobs.get(&(
                                            pid,
                                            creation_time,
                                            e.rule.id,
                                            e.job_generation,
                                        )) {
                                            if self.is_broad_job_suppression_still_valid(
                                                sup.value(),
                                                e.rule.id,
                                                e.job_generation,
                                                &compiled,
                                            ) && matches!(
                                                sup.value().kind,
                                                BroadJobSuppressionKind::Disqualified
                                            ) {
                                                return false;
                                            }
                                        }
                                    }
                                    true
                                })
                                .collect()
                        };
                        if !sibling_job_ids.is_empty()
                            && self
                                .find_job_in_map_for_pid(&self.jobs, pid, &sibling_job_ids)
                                .is_some()
                        {
                            // Disqualify `cand_entry` so the loop advances to the sibling
                            // and validates it through suppression + nearest-owner + priority.
                            continue;
                        }
                        best_job_winner = Some((cand_idx, cand_entry.clone(), false));
                        break;
                    }
                    NearestBroadOwner::InheritedSuppression(sup) => {
                        if !self.is_broad_job_suppression_still_valid(
                            &sup,
                            cand_entry.rule.id,
                            cand_entry.job_generation,
                            &compiled,
                        ) {
                            best_job_winner = Some((cand_idx, cand_entry.clone(), false));
                            break;
                        }
                        if creation_time != 0 {
                            self.suppressed_broad_jobs.insert(
                                (pid, creation_time, cand_entry.rule.id, cand_entry.job_generation),
                                sup.clone(),
                            );
                        }
                        match sup.kind {
                            BroadJobSuppressionKind::Owned { .. } => {
                                best_job_winner = Some((cand_idx, cand_entry.clone(), false));
                                break;
                            }
                            BroadJobSuppressionKind::Disqualified => continue,
                            BroadJobSuppressionKind::UpgradedTo(filt_id) => {
                                if let Some((f_idx, f_entry)) = compiled.get_by_id(filt_id) {
                                    let beats_direct =
                                        direct_idx_opt.map_or(true, |d_idx| f_idx < d_idx);
                                    if beats_direct
                                        && best_job_winner
                                            .as_ref()
                                            .map_or(true, |(b_idx, _, _)| f_idx < *b_idx)
                                    {
                                        best_job_winner = Some((f_idx, f_entry.clone(), true));
                                    }
                                }
                                continue;
                            }
                        }
                    }
                    NearestBroadOwner::Superseded {
                        p_idx,
                        p_entry,
                        ancestor_pid,
                        ancestor_ct,
                    } => {
                        let sup = Self::make_broad_job_suppression(&p_entry);
                        if ancestor_ct != 0 {
                            self.suppressed_broad_jobs.insert(
                                (
                                    ancestor_pid,
                                    ancestor_ct,
                                    cand_entry.rule.id,
                                    cand_entry.job_generation,
                                ),
                                sup.clone(),
                            );
                        }
                        if creation_time != 0 {
                            self.suppressed_broad_jobs.insert(
                                (pid, creation_time, cand_entry.rule.id, cand_entry.job_generation),
                                sup,
                            );
                        }
                        if p_entry.rule.include_children {
                            self.assign_pid_to_rule_job_inner(
                                ancestor_pid,
                                (ancestor_ct != 0).then_some(ancestor_ct),
                                p_entry.rule.id,
                                Some(p_entry.job_generation),
                            );
                            let beats_direct = direct_idx_opt.map_or(true, |d_idx| p_idx < d_idx);
                            if beats_direct
                                && best_job_winner
                                    .as_ref()
                                    .map_or(true, |(b_idx, _, _)| p_idx < *b_idx)
                            {
                                best_job_winner = Some((p_idx, p_entry, true));
                            }
                        }
                        continue;
                    }
                }
            }

            if let Some((_, effective_entry, assign_child_job)) = best_job_winner {
                if assign_child_job && effective_entry.rule.include_children {
                    self.assign_pid_to_rule_job_inner(
                        pid,
                        (creation_time != 0).then_some(creation_time),
                        effective_entry.rule.id,
                        Some(effective_entry.job_generation),
                    );
                }
                let (root_pid, root_path, found_root_name, crossed_tombstone) =
                    self.find_root_info_for_pid(&live);
                let root_name =
                    found_root_name.or_else(|| Some(effective_entry.rule.name.clone()));
                let src = if crossed_tombstone {
                    LineageInheritanceSource::TombstoneBridge
                } else {
                    LineageInheritanceSource::NestedJobObject
                };
                return Some(self.finalize_persistent_rule_match(
                    live,
                    effective_entry.rule,
                    root_name,
                    root_pid,
                    root_path,
                    src,
                    &sessions,
                    &session_map,
                    rules_preset_id,
                    rules_epoch,
                    epoch,
                    roots_epoch,
                ));
            }

            // 3. Direct rule match on this executable itself
            if let Some((_, entry)) = direct_match {
                if entry.rule.include_children {
                    self.assign_pid_to_rule_job_inner(
                        pid,
                        (creation_time != 0).then_some(creation_time),
                        entry.rule.id,
                        Some(entry.job_generation),
                    );
                    if creation_time != 0 {
                        self.suppressed_broad_jobs.insert(
                            (pid, creation_time, entry.rule.id, entry.job_generation),
                            Self::make_owned_job_entry(&entry, pid, creation_time),
                        );
                    }
                }
                return Some(self.finalize_persistent_rule_match(
                    live,
                    entry.rule,
                    None,
                    None,
                    None,
                    LineageInheritanceSource::DirectMatch,
                    &sessions,
                    &session_map,
                    rules_preset_id,
                    rules_epoch,
                    epoch,
                    roots_epoch,
                ));
            }

            // 4. Ancestor chain walk (handles race where child launched before snapshot)
            let mut cursor_pid = live.parent_pid;
            let mut child_creation = live.creation_time;
            let mut visited = Vec::with_capacity(16);
            visited.push(pid);
            let mut crossed_tombstone = false;

            for _ in 0..16 {
                if cursor_pid <= 4 || visited.contains(&cursor_pid) {
                    break;
                }
                visited.push(cursor_pid);

                let parent = self.lookup_process_for_parent(cursor_pid, child_creation);
                let Some(mut parent_rec) = parent else {
                    break;
                };
                if parent_rec.exited {
                    crossed_tombstone = true;
                }

                let parent_was_queried = parent_rec.runtime_info_queried;
                let parent_direct_raw = if parent_rec.exited {
                    compiled
                        .find_direct_match_with_runtime(&mut parent_rec, |_, _| (None, None))
                        .map(|(idx, entry)| (idx, entry.clone()))
                } else {
                    compiled
                        .find_direct_match_with_runtime(&mut parent_rec, &mut query_runtime)
                        .map(|(idx, entry)| (idx, entry.clone()))
                };
                if !parent_was_queried && parent_rec.runtime_info_queried && !parent_rec.exited {
                    if let Some(mut cached_parent) = self.records.get_mut(&parent_rec.pid) {
                        if cached_parent.creation_time == parent_rec.creation_time {
                            cached_parent.cmdline = parent_rec.cmdline.clone();
                            cached_parent.cwd = parent_rec.cwd.clone();
                            cached_parent.runtime_info_queried = true;
                        }
                    }
                }
                let parent_superseded_broad_base = parent_direct_raw
                    .as_ref()
                    .filter(|(_, e)| e.rule.has_process_filter() && !e.rule.include_children)
                    .map(|(_, e)| e.base_target());
                let parent_direct = parent_direct_raw
                    .as_ref()
                    .filter(|(_, e)| e.rule.include_children)
                    .cloned();
                let parent_job_slice: Vec<Uuid> = {
                    let base_slice = match &parent_direct_raw {
                        Some((parent_direct_idx, _)) => &ordered_rule_ids[..*parent_direct_idx],
                        None => &ordered_rule_ids[..],
                    };
                    if parent_rec.creation_time == 0 {
                        base_slice.to_vec()
                    } else {
                        base_slice
                            .iter()
                            .copied()
                            .filter(|id| {
                                let Some(entry) = compiled.get_entry_by_id(*id) else {
                                    return false;
                                };
                                match self.suppressed_broad_jobs.get(&(
                                    parent_rec.pid,
                                    parent_rec.creation_time,
                                    entry.rule.id,
                                    entry.job_generation,
                                )) {
                                    Some(sup) => {
                                        matches!(
                                            sup.value().kind,
                                            BroadJobSuppressionKind::Owned { .. }
                                        ) || !self.is_broad_job_suppression_still_valid(
                                                sup.value(),
                                                entry.rule.id,
                                                entry.job_generation,
                                                &compiled,
                                            )
                                    }
                                    None => true,
                                }
                            })
                            .collect()
                    }
                };
                let parent_job_ref = parent_direct
                    .as_ref()
                    .or(parent_direct_raw.as_ref());

                // Inherit parent's cached or job match only when strictly higher priority than
                // parent_direct_raw and not superseded by a filtered sibling or suppression entry.
                let parent_inherited_rule_id = parent_rec
                    .matched_rule_id
                    .filter(|id| {
                        parent_rec.evaluated_epoch == epoch
                            && compiled.get_entry_by_id(*id).is_some_and(|e| {
                                e.rule.include_children
                                    && match parent_superseded_broad_base {
                                        Some(base) => {
                                            e.rule.has_process_filter()
                                                || e.base_target() != base
                                        }
                                        None => true,
                                    }
                                    && (parent_rec.creation_time == 0
                                        || match self.suppressed_broad_jobs.get(&(
                                            parent_rec.pid,
                                            parent_rec.creation_time,
                                            e.rule.id,
                                            e.job_generation,
                                        )) {
                                            Some(sup) => {
                                                matches!(
                                                    sup.value().kind,
                                                    BroadJobSuppressionKind::Owned { .. }
                                                ) || !self.is_broad_job_suppression_still_valid(
                                                        sup.value(),
                                                        e.rule.id,
                                                        e.job_generation,
                                                        &compiled,
                                                    )
                                            }
                                            None => true,
                                        })
                            })
                            && match &parent_direct_raw {
                                Some((p_idx, _)) => rule_index_map
                                    .get(id)
                                    .is_some_and(|cached_idx| cached_idx < p_idx),
                                None => true,
                            }
                    })
                    .or_else(|| {
                        (!parent_rec.exited && !parent_job_slice.is_empty())
                            .then(|| {
                                self.find_rule_job_for_pid_respecting_filter(
                                    parent_rec.pid,
                                    &parent_job_slice,
                                    &compiled,
                                    parent_job_ref,
                                )
                            })
                            .flatten()
                    });

                if let Some(rule_id) = parent_inherited_rule_id {
                    if let Some(entry) =
                        compiled.get_entry_by_id(rule_id).filter(|e| e.rule.include_children)
                    {
                        let parent_meta = self.lineage_meta.get(&parent_rec.pid).or_else(|| None);
                        let (p_root_pid, p_root_path) = if let Some(m) = parent_meta {
                            (m.root_pid, m.root_process_path.clone())
                        } else if parent_rec.creation_time != 0 {
                            self.tombstone_lineage_meta
                                .get(&(parent_rec.pid, parent_rec.creation_time))
                                .map(|m| (m.root_pid, m.root_process_path.clone()))
                                .unwrap_or((None, None))
                        } else {
                            (None, None)
                        };
                        let root_name = parent_rec
                            .root_process_name
                            .clone()
                            .or_else(|| Some(parent_rec.exe_name.clone()));
                        let root_pid = p_root_pid.or(Some(parent_rec.pid));
                        let root_path = p_root_path.or_else(|| Some(parent_rec.exe_path.clone()));
                        let src = if crossed_tombstone {
                            LineageInheritanceSource::TombstoneBridge
                        } else {
                            LineageInheritanceSource::ParentChain
                        };
                        self.assign_pid_to_rule_job_inner(
                            pid,
                            (creation_time != 0).then_some(creation_time),
                            entry.rule.id,
                            Some(entry.job_generation),
                        );
                        return Some(self.finalize_persistent_rule_match(
                            live,
                            entry.rule.clone(),
                            root_name,
                            root_pid,
                            root_path,
                            src,
                            &sessions,
                            &session_map,
                            rules_preset_id,
                            rules_epoch,
                            epoch,
                            roots_epoch,
                        ));
                    }
                }

                if let Some((_, entry)) = parent_direct {
                    let root_name = Some(parent_rec.exe_name.clone());
                    let root_pid = Some(parent_rec.pid);
                    let root_path = Some(parent_rec.exe_path.clone());
                    let src = if crossed_tombstone {
                        LineageInheritanceSource::TombstoneBridge
                    } else {
                        LineageInheritanceSource::ParentChain
                    };
                    let expected_gen = Some(entry.job_generation);
                    if !parent_rec.exited {
                        self.assign_pid_to_rule_job_inner(
                            parent_rec.pid,
                            (parent_rec.creation_time != 0).then_some(parent_rec.creation_time),
                            entry.rule.id,
                            expected_gen,
                        );
                        let _ = self.finalize_persistent_rule_match(
                            parent_rec.clone(),
                            entry.rule.clone(),
                            None,
                            None,
                            None,
                            LineageInheritanceSource::DirectMatch,
                            &sessions,
                            &session_map,
                            rules_preset_id,
                            rules_epoch,
                            epoch,
                            roots_epoch,
                        );
                    }
                    self.assign_pid_to_rule_job_inner(
                        pid,
                        (creation_time != 0).then_some(creation_time),
                        entry.rule.id,
                        expected_gen,
                    );
                    return Some(self.finalize_persistent_rule_match(
                        live,
                        entry.rule,
                        root_name,
                        root_pid,
                        root_path,
                        src,
                        &sessions,
                        &session_map,
                        rules_preset_id,
                        rules_epoch,
                        epoch,
                        roots_epoch,
                    ));
                }

                child_creation = parent_rec.creation_time;
                cursor_pid = parent_rec.parent_pid;
            }
        }

        // 5. Ephemeral `antlane run` sessions (strictly lower precedence than persistent AppRules)
        if !sessions.is_empty() {
            if let Some(resolved) = self.resolve_run_session_for_record(
                &live,
                &sessions,
                &session_map,
                epoch,
                roots_epoch,
            ) {
                return Some(resolved);
            }
        }

        // Memoize negative match at current epoch so unmanaged processes resolve in O(1)
        let mut unmatched = live;
        unmatched.strict_conflict_blocked = false;
        unmatched.evaluated_epoch = epoch;
        unmatched.evaluated_roots_epoch = roots_epoch;
        self.lineage_meta.remove(&pid);
        self.insert_record(unmatched);
        None
    }

    fn resolve_run_session_for_record(
        &self,
        live: &ProcessRecord,
        sessions: &[ActiveRunSessionEntry],
        session_map: &HashMap<Uuid, &ActiveRunSessionEntry>,
        epoch: u64,
        roots_epoch: u64,
    ) -> Option<ResolvedProcess> {
        let pid = live.pid;
        let creation_time = live.creation_time;

        if creation_time != 0 {
            if let Some(s_entry) = sessions.iter().rev().find(|entry| {
                entry.session.root_pid == pid && entry.session.root_creation_time == creation_time
            }) {
                if s_entry.session.rule.include_children {
                    self.assign_pid_to_job_map(
                        &self.session_jobs,
                        pid,
                        Some(creation_time),
                        s_entry.session.session_id,
                        Some(s_entry.job_generation),
                    );
                }
                let session_src = if s_entry.session.shim_name.is_some() {
                    LineageInheritanceSource::ShimSession
                } else {
                    LineageInheritanceSource::CliRunSession
                };
                self.save_matched_record_with_lineage(
                    live.clone(),
                    s_entry.session.session_id,
                    None,
                    0,
                    None,
                    None,
                    None,
                    session_src,
                    false,
                    epoch,
                    roots_epoch,
                );
                return Some(ResolvedProcess {
                    pid,
                    exe_path: live.exe_path.clone(),
                    exe_name: live.exe_name.clone(),
                    rule: s_entry.session.rule.clone(),
                    preset_id: None,
                    root_process_name: None,
                    root_pid: None,
                    root_process_path: None,
                    shim_name: s_entry.session.shim_name.clone(),
                    inheritance_source: session_src,
                    creation_time,
                });
            }
        }

        let ordered_child_session_ids: Vec<Uuid> = sessions
            .iter()
            .rev()
            .filter(|entry| entry.session.rule.include_children)
            .map(|entry| entry.session.session_id)
            .collect();
        if ordered_child_session_ids.is_empty() {
            return None;
        }

        if let Some(session_id) = self
            .find_strict_guard_job_for_pid(pid, &ordered_child_session_ids)
            .or_else(|| {
                self.find_job_in_map_for_pid(&self.session_jobs, pid, &ordered_child_session_ids)
            })
        {
            if let Some(s_entry) = session_map.get(&session_id) {
                let root_name = Some(s_entry.session.root_exe_name.clone());
                let root_pid = Some(s_entry.session.root_pid);
                let root_path = Some(s_entry.session.root_exe_path.clone());
                let session_src = if s_entry.session.shim_name.is_some() {
                    LineageInheritanceSource::ShimSession
                } else {
                    LineageInheritanceSource::CliRunSession
                };
                self.save_matched_record_with_lineage(
                    live.clone(),
                    session_id,
                    None,
                    0,
                    root_name.clone(),
                    root_pid,
                    root_path.clone(),
                    session_src,
                    false,
                    epoch,
                    roots_epoch,
                );
                return Some(ResolvedProcess {
                    pid,
                    exe_path: live.exe_path.clone(),
                    exe_name: live.exe_name.clone(),
                    rule: s_entry.session.rule.clone(),
                    preset_id: None,
                    root_process_name: root_name,
                    root_pid,
                    root_process_path: root_path,
                    shim_name: s_entry.session.shim_name.clone(),
                    inheritance_source: session_src,
                    creation_time,
                });
            }
        }

        let mut cursor_pid = live.parent_pid;
        let mut child_creation = creation_time;
        let mut visited = Vec::with_capacity(16);
        visited.push(pid);
        let mut crossed_tombstone = false;

        for _ in 0..16 {
            if cursor_pid <= 4 || visited.contains(&cursor_pid) {
                break;
            }
            visited.push(cursor_pid);

            let Some(parent_rec) = self.lookup_process_for_parent(cursor_pid, child_creation) else {
                break;
            };
            if parent_rec.exited {
                crossed_tombstone = true;
            }

            let matched_session = parent_rec
                .matched_rule_id
                .filter(|_| parent_rec.evaluated_epoch == epoch)
                .and_then(|id| session_map.get(&id).copied())
                .filter(|entry| entry.session.rule.include_children)
                .or_else(|| {
                    (!parent_rec.exited)
                        .then(|| {
                            self.find_strict_guard_job_for_pid(
                                parent_rec.pid,
                                &ordered_child_session_ids,
                            )
                            .or_else(|| {
                                self.find_job_in_map_for_pid(
                                    &self.session_jobs,
                                    parent_rec.pid,
                                    &ordered_child_session_ids,
                                )
                            })
                        })
                        .flatten()
                        .and_then(|id| session_map.get(&id).copied())
                })
                .or_else(|| {
                    (parent_rec.creation_time != 0)
                        .then(|| {
                            sessions.iter().rev().find(|entry| {
                                entry.session.rule.include_children
                                    && entry.session.root_pid == parent_rec.pid
                                    && entry.session.root_creation_time == parent_rec.creation_time
                            })
                        })
                        .flatten()
                });

            if let Some(s_entry) = matched_session {
                let expected_gen = Some(s_entry.job_generation);
                if !parent_rec.exited {
                    self.assign_pid_to_job_map(
                        &self.session_jobs,
                        parent_rec.pid,
                        (parent_rec.creation_time != 0).then_some(parent_rec.creation_time),
                        s_entry.session.session_id,
                        expected_gen,
                    );
                    if parent_rec.matched_rule_id != Some(s_entry.session.session_id)
                        || parent_rec.evaluated_epoch != epoch
                    {
                        let is_root = parent_rec.pid == s_entry.session.root_pid
                            && parent_rec.creation_time == s_entry.session.root_creation_time;
                        let parent_root = if is_root {
                            None
                        } else {
                            Some(s_entry.session.root_exe_name.clone())
                        };
                        let parent_root_pid = (!is_root).then_some(s_entry.session.root_pid);
                        let parent_root_path =
                            (!is_root).then(|| s_entry.session.root_exe_path.clone());
                        let parent_src = if s_entry.session.shim_name.is_some() {
                            LineageInheritanceSource::ShimSession
                        } else {
                            LineageInheritanceSource::CliRunSession
                        };
                        self.save_matched_record_with_lineage(
                            parent_rec.clone(),
                            s_entry.session.session_id,
                            None,
                            0,
                            parent_root,
                            parent_root_pid,
                            parent_root_path,
                            parent_src,
                            false,
                            epoch,
                            roots_epoch,
                        );
                    }
                }
                self.assign_pid_to_job_map(
                    &self.session_jobs,
                    pid,
                    (creation_time != 0).then_some(creation_time),
                    s_entry.session.session_id,
                    expected_gen,
                );
                let root_name = Some(s_entry.session.root_exe_name.clone());
                let root_pid = Some(s_entry.session.root_pid);
                let root_path = Some(s_entry.session.root_exe_path.clone());
                let src = if s_entry.session.shim_name.is_some() {
                    LineageInheritanceSource::ShimSession
                } else if crossed_tombstone {
                    LineageInheritanceSource::TombstoneBridge
                } else {
                    LineageInheritanceSource::CliRunSession
                };
                self.save_matched_record_with_lineage(
                    live.clone(),
                    s_entry.session.session_id,
                    None,
                    0,
                    root_name.clone(),
                    root_pid,
                    root_path.clone(),
                    src,
                    false,
                    epoch,
                    roots_epoch,
                );
                return Some(ResolvedProcess {
                    pid,
                    exe_path: live.exe_path.clone(),
                    exe_name: live.exe_name.clone(),
                    rule: s_entry.session.rule.clone(),
                    preset_id: None,
                    root_process_name: root_name,
                    root_pid,
                    root_process_path: root_path,
                    shim_name: s_entry.session.shim_name.clone(),
                    inheritance_source: src,
                    creation_time,
                });
            }

            child_creation = parent_rec.creation_time;
            cursor_pid = parent_rec.parent_pid;
        }

        None
    }

    #[allow(clippy::too_many_arguments)]
    fn save_matched_record_with_lineage(
        &self,
        mut rec: ProcessRecord,
        rule_id: Uuid,
        matched_preset_id: Option<Uuid>,
        matched_rules_epoch: u64,
        root_process_name: Option<String>,
        root_pid: Option<u32>,
        root_process_path: Option<String>,
        inheritance_source: LineageInheritanceSource,
        strict_conflict_blocked: bool,
        epoch: u64,
        roots_epoch: u64,
    ) {
        let pid = rec.pid;
        let creation_time = rec.creation_time;
        rec.matched_rule_id = Some(rule_id);
        rec.matched_preset_id = matched_preset_id;
        rec.matched_rules_epoch = matched_rules_epoch;
        rec.root_process_name = root_process_name;
        rec.strict_conflict_blocked = strict_conflict_blocked;
        rec.evaluated_epoch = epoch;
        rec.evaluated_roots_epoch = roots_epoch;
        rec.last_seen = Instant::now();
        self.lineage_meta.insert(
            pid,
            ProcessLineageMeta {
                creation_time,
                epoch,
                root_pid,
                root_process_path,
                inheritance_source,
            },
        );
        self.insert_record(rec);
    }

    fn lookup_process_for_parent(&self, ppid: u32, child_creation: u64) -> Option<ProcessRecord> {
        // Prefer live process query if PID still exists and started before child (require valid creation_time)
        let live_parent_gone = match query_live_process(ppid) {
            Some(mut live) => {
                if live.creation_time != 0
                    && (child_creation == 0 || live.creation_time <= child_creation)
                {
                    if probe_process_exit_status(ppid, live.creation_time)
                        == ProcessExitStatus::ConfirmedExited
                    {
                        if let Some(tomb) = self.tombstones.get(&(ppid, live.creation_time)) {
                            let mut rec = tomb.clone();
                            rec.exited = true;
                            return Some(rec);
                        }
                        if let Some(cached) = self.records.get(&ppid) {
                            if cached.creation_time == live.creation_time {
                                let mut rec = cached.clone();
                                rec.exited = true;
                                return Some(rec);
                            }
                        }
                        live.exited = true;
                        return Some(live);
                    }
                    if let Some(cached) = self.records.get(&ppid) {
                        if cached.creation_time == live.creation_time && cached.runtime_info_queried {
                            live.cmdline = cached.cmdline.clone();
                            live.cwd = cached.cwd.clone();
                            live.runtime_info_queried = true;
                        }
                    }
                    return Some(live);
                }
                live.creation_time != 0
            }
            None => true,
        };
        // Check active cache
        if let Some(cached) = self.records.get(&ppid) {
            if cached.creation_time == 0
                || child_creation == 0
                || cached.creation_time <= child_creation
            {
                let mut rec = cached.clone();
                if live_parent_gone {
                    rec.exited = true;
                }
                return Some(rec);
            }
        }
        // Check tombstone cache for exited intermediate parent (pick most recent <= child_creation)
        let mut best: Option<ProcessRecord> = None;
        for entry in self.tombstones.iter() {
            let rec = entry.value();
            if rec.pid == ppid && (child_creation == 0 || rec.creation_time <= child_creation) {
                match &best {
                    None => best = Some(rec.clone()),
                    Some(prev) if rec.creation_time > prev.creation_time => {
                        best = Some(rec.clone())
                    }
                    _ => {}
                }
            }
        }
        best
    }

    fn find_root_info_for_pid(
        &self,
        rec: &ProcessRecord,
    ) -> (Option<u32>, Option<String>, Option<String>, bool) {
        let mut cursor = rec.parent_pid;
        let mut child_ct = rec.creation_time;
        let mut crossed_tombstone = false;
        for _ in 0..8 {
            if cursor <= 4 {
                break;
            }
            if let Some(p) = self.lookup_process_for_parent(cursor, child_ct) {
                if p.exited {
                    crossed_tombstone = true;
                }
                if let Some(root) = p.root_process_name {
                    let meta = self.lineage_meta.get(&p.pid).map(|m| (m.root_pid, m.root_process_path.clone()));
                    let (rpid, rpath) = meta.unwrap_or_else(|| {
                        if p.creation_time != 0 {
                            self.tombstone_lineage_meta
                                .get(&(p.pid, p.creation_time))
                                .map(|m| (m.root_pid, m.root_process_path.clone()))
                                .unwrap_or((Some(p.pid), Some(p.exe_path.clone())))
                        } else {
                            (Some(p.pid), Some(p.exe_path.clone()))
                        }
                    });
                    return (rpid, rpath, Some(root), crossed_tombstone);
                }
                if p.matched_rule_id.is_some() {
                    return (
                        Some(p.pid),
                        Some(p.exe_path),
                        Some(p.exe_name),
                        crossed_tombstone,
                    );
                }
                child_ct = p.creation_time;
                cursor = p.parent_pid;
            } else {
                break;
            }
        }
        (None, None, None, crossed_tombstone)
    }

    fn is_job_tracked_for_generation(
        job_map: &DashMap<Uuid, RuleJobGroup>,
        rule_id: Uuid,
        expected_generation: u64,
        job: &Arc<OwnedJobHandle>,
    ) -> Option<bool> {
        let entry = job_map.get(&rule_id)?;
        if entry.generation != expected_generation {
            return None;
        }
        Some(entry.jobs.iter().any(|j| Arc::ptr_eq(j, job)))
    }

    fn try_register_rule_job(
        &self,
        job_map: &DashMap<Uuid, RuleJobGroup>,
        rule_id: Uuid,
        expected_generation: u64,
        job: Arc<OwnedJobHandle>,
    ) -> JobRegisterOutcome {
        let mut pruned_any = false;
        let outcome = {
            let Some(mut entry) = job_map.get_mut(&rule_id) else {
                return JobRegisterOutcome::RuleChanged;
            };
            if entry.generation != expected_generation {
                return JobRegisterOutcome::RuleChanged;
            }
            if entry.jobs.iter().any(|j| Arc::ptr_eq(j, &job)) {
                return JobRegisterOutcome::Stored;
            }
            if entry.jobs.len() >= self.max_jobs_per_rule {
                let before = entry.jobs.len();
                entry
                    .jobs
                    .retain(|existing| job_active_process_count(existing) != Some(0));
                pruned_any = entry.jobs.len() < before;
            }
            if entry.jobs.len() < self.max_jobs_per_rule {
                entry.jobs.push(job);
                JobRegisterOutcome::Stored
            } else {
                JobRegisterOutcome::CapReached
            }
        };
        if pruned_any {
            self.job_assign_cap_deferred
                .retain(|(_, _, deferred_rule_id)| *deferred_rule_id != rule_id);
        }
        outcome
    }

    pub fn assign_pid_to_rule_job(&self, pid: u32, rule_id: Uuid) -> bool {
        self.assign_pid_to_rule_job_inner(pid, None, rule_id, None)
    }

    fn assign_pid_to_rule_job_inner(
        &self,
        pid: u32,
        expected_creation_time: Option<u64>,
        rule_id: Uuid,
        expected_generation: Option<u64>,
    ) -> bool {
        self.assign_pid_to_job_map(
            &self.jobs,
            pid,
            expected_creation_time,
            rule_id,
            expected_generation,
        )
    }

    fn assign_pid_to_job_map(
        &self,
        job_map: &DashMap<Uuid, RuleJobGroup>,
        pid: u32,
        expected_creation_time: Option<u64>,
        rule_id: Uuid,
        expected_generation: Option<u64>,
    ) -> bool {
        if let Some(ct) = expected_creation_time {
            if ct != 0
                && (self.job_assign_unassignable.contains(&(pid, ct, rule_id))
                    || self.job_assign_cap_deferred.contains(&(pid, ct, rule_id)))
            {
                return false;
            }
        }

        let (generation, existing_jobs) = match job_map.get(&rule_id) {
            Some(entry) => {
                if let Some(expected) = expected_generation {
                    if entry.generation != expected {
                        return false;
                    }
                }
                if let Some(ct) = expected_creation_time {
                    if ct != 0
                        && self
                            .job_assign_assigned
                            .contains(&(pid, ct, rule_id, entry.generation))
                    {
                        return true;
                    }
                }
                (entry.generation, entry.jobs.clone())
            }
            None => return false,
        };

        unsafe {
            let proc_handle = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA | PROCESS_TERMINATE,
                0,
                pid,
            );
            if proc_handle.is_null() {
                return false;
            }

            let creation_time = query_process_creation_time(proc_handle);
            if let Some(expected_ct) = expected_creation_time {
                if expected_ct != 0 && (creation_time == 0 || creation_time != expected_ct) {
                    CloseHandle(proc_handle);
                    return false;
                }
            }
            if creation_time != 0
                && (self
                    .job_assign_unassignable
                    .contains(&(pid, creation_time, rule_id))
                    || self
                        .job_assign_cap_deferred
                        .contains(&(pid, creation_time, rule_id)))
            {
                CloseHandle(proc_handle);
                return false;
            }

            for job in &existing_jobs {
                let mut in_job: i32 = 0;
                if IsProcessInJob(proc_handle, job.0, &mut in_job) != 0 && in_job != 0 {
                    match Self::is_job_tracked_for_generation(job_map, rule_id, generation, job) {
                        Some(true) => {
                            if creation_time != 0 {
                                self.job_assign_assigned
                                    .insert((pid, creation_time, rule_id, generation));
                            }
                            CloseHandle(proc_handle);
                            return true;
                        }
                        Some(false) => continue,
                        None => {
                            CloseHandle(proc_handle);
                            return false;
                        }
                    }
                }
            }

            let mut last_err = 0u32;
            let mut hit_cap = false;
            for job in &existing_jobs {
                if AssignProcessToJobObject(job.0, proc_handle) != 0 {
                    match Self::is_job_tracked_for_generation(job_map, rule_id, generation, job) {
                        Some(true) => {
                            if creation_time != 0 {
                                self.job_assign_assigned
                                    .insert((pid, creation_time, rule_id, generation));
                            }
                            CloseHandle(proc_handle);
                            debug!("Assigned pid {} to nested JobObject for rule {}", pid, rule_id);
                            return true;
                        }
                        Some(false) => {
                            match self.try_register_rule_job(
                                job_map,
                                rule_id,
                                generation,
                                Arc::clone(job),
                            ) {
                                JobRegisterOutcome::Stored => {
                                    if creation_time != 0 {
                                        self.job_assign_assigned
                                            .insert((pid, creation_time, rule_id, generation));
                                    }
                                    CloseHandle(proc_handle);
                                    debug!(
                                        "Assigned pid {} to nested JobObject for rule {}",
                                        pid, rule_id
                                    );
                                    return true;
                                }
                                JobRegisterOutcome::RuleChanged => {
                                    CloseHandle(proc_handle);
                                    return false;
                                }
                                JobRegisterOutcome::CapReached => {
                                    hit_cap = true;
                                    last_err = ERROR_ACCESS_DENIED;
                                    break;
                                }
                            }
                        }
                        None => {
                            CloseHandle(proc_handle);
                            return false;
                        }
                    }
                }
                last_err = GetLastError();
            }

            let mut tried_fresh_job = false;
            if !hit_cap && (existing_jobs.is_empty() || last_err == ERROR_ACCESS_DENIED) {
                let mut current_len = existing_jobs.len();
                if current_len >= self.max_jobs_per_rule {
                    let mut pruned_any = false;
                    let mut rule_still_valid = false;
                    if let Some(mut entry) = job_map.get_mut(&rule_id) {
                        if entry.generation == generation {
                            rule_still_valid = true;
                            let before = entry.jobs.len();
                            entry
                                .jobs
                                .retain(|job| job_active_process_count(job) != Some(0));
                            pruned_any = entry.jobs.len() < before;
                            current_len = entry.jobs.len();
                        }
                    }
                    if !rule_still_valid {
                        CloseHandle(proc_handle);
                        return false;
                    }
                    if pruned_any {
                        self.job_assign_cap_deferred
                            .retain(|(_, _, deferred_rule_id)| *deferred_rule_id != rule_id);
                    }
                }

                if current_len < self.max_jobs_per_rule {
                    let Some(new_job) = create_nested_job() else {
                        CloseHandle(proc_handle);
                        return false;
                    };
                    tried_fresh_job = true;
                    if AssignProcessToJobObject(new_job.0, proc_handle) != 0 {
                        match self.try_register_rule_job(
                            job_map,
                            rule_id,
                            generation,
                            Arc::new(new_job),
                        ) {
                            JobRegisterOutcome::Stored => {
                                if creation_time != 0 {
                                    self.job_assign_assigned
                                        .insert((pid, creation_time, rule_id, generation));
                                }
                                CloseHandle(proc_handle);
                                debug!(
                                    "Assigned pid {} to additional nested JobObject for rule {}",
                                    pid, rule_id
                                );
                                return true;
                            }
                            JobRegisterOutcome::RuleChanged => {
                                CloseHandle(proc_handle);
                                return false;
                            }
                            JobRegisterOutcome::CapReached => {
                                hit_cap = true;
                                last_err = ERROR_ACCESS_DENIED;
                            }
                        }
                    } else {
                        last_err = GetLastError();
                    }
                } else {
                    hit_cap = true;
                }
            }

            let mut exit_code: u32 = STILL_ACTIVE;
            let already_exited =
                GetExitCodeProcess(proc_handle, &mut exit_code) != 0 && exit_code != STILL_ACTIVE;
            CloseHandle(proc_handle);
            if already_exited {
                return false;
            }

            if last_err == ERROR_ACCESS_DENIED {
                if creation_time != 0 {
                    if hit_cap {
                        self.job_assign_cap_deferred
                            .insert((pid, creation_time, rule_id));
                    } else if tried_fresh_job {
                        self.job_assign_unassignable
                            .insert((pid, creation_time, rule_id));
                    }
                }
                if self.job_assign_warned.insert((pid, creation_time, rule_id)) {
                    debug!(
                        "AssignProcessToJobObject denied for pid {} (rule {}): win32 error {}; falling back to direct/ancestor/tombstone matching",
                        pid, rule_id, last_err
                    );
                }
            } else if last_err != 0 && self.job_assign_warned.insert((pid, creation_time, rule_id)) {
                warn!(
                    "AssignProcessToJobObject failed for pid {} (rule {}): win32 error {}",
                    pid, rule_id, last_err
                );
            }
            false
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    fn finalize_persistent_rule_match(
        &self,
        live: ProcessRecord,
        persistent_rule: AppRule,
        root_process_name: Option<String>,
        root_pid: Option<u32>,
        root_process_path: Option<String>,
        inheritance_source: LineageInheritanceSource,
        sessions: &[ActiveRunSessionEntry],
        session_map: &HashMap<Uuid, &ActiveRunSessionEntry>,
        matched_preset_id: Option<Uuid>,
        matched_rules_epoch: u64,
        epoch: u64,
        roots_epoch: u64,
    ) -> ResolvedProcess {
        let pid = live.pid;
        let creation_time = live.creation_time;
        let exe_path = live.exe_path.clone();
        let exe_name = live.exe_name.clone();
        let persistent_rule_id = persistent_rule.id;

        let (effective_rule, strict_conflict_blocked) =
            if self.active_run_strict_count.load(Ordering::Acquire) > 0 {
                if let Some(strict_session) = self
                    .find_matching_strict_run_session_for_record(&live, sessions, session_map, epoch)
                {
                    let block_ipv6 = self.block_ipv6_on_proxy.load(Ordering::Acquire);
                    if !is_persistent_rule_compatible_with_strict_policy(
                        &persistent_rule,
                        strict_session.rule.bypass_tailscale,
                        strict_session.rule.bypass_lan_direct,
                        block_ipv6,
                    ) {
                        (
                            synthesize_strict_conflict_block_rule(&persistent_rule),
                            true,
                        )
                    } else {
                        (persistent_rule, false)
                    }
                } else {
                    (persistent_rule, false)
                }
            } else {
                (persistent_rule, false)
            };

        // Store `strict_conflict_blocked`, `matched_preset_id`, and `matched_rules_epoch`
        // atomically on the same `ProcessRecord` entry as `matched_rule_id`.
        self.save_matched_record_with_lineage(
            live,
            persistent_rule_id,
            matched_preset_id,
            matched_rules_epoch,
            root_process_name.clone(),
            root_pid,
            root_process_path.clone(),
            inheritance_source,
            strict_conflict_blocked,
            epoch,
            roots_epoch,
        );

        ResolvedProcess {
            pid,
            exe_path,
            exe_name,
            rule: effective_rule,
            preset_id: matched_preset_id,
            root_process_name,
            root_pid,
            root_process_path,
            shim_name: None,
            inheritance_source,
            creation_time,
        }
    }

    fn find_matching_strict_run_session_for_record(
        &self,
        live: &ProcessRecord,
        sessions: &[ActiveRunSessionEntry],
        session_map: &HashMap<Uuid, &ActiveRunSessionEntry>,
        epoch: u64,
    ) -> Option<EphemeralRunSession> {
        if sessions.is_empty() {
            return None;
        }
        let pid = live.pid;
        let creation_time = live.creation_time;

        if creation_time != 0 {
            if let Some(s_entry) = sessions.iter().rev().find(|entry| {
                entry.session.rule.kill_switch
                    && entry.session.root_pid == pid
                    && entry.session.root_creation_time == creation_time
            }) {
                return Some(s_entry.session.clone());
            }
        }

        let ordered_strict_child_ids: Vec<Uuid> = sessions
            .iter()
            .rev()
            .filter(|entry| entry.session.rule.kill_switch && entry.session.rule.include_children)
            .map(|entry| entry.session.session_id)
            .collect();
        if ordered_strict_child_ids.is_empty() {
            return None;
        }

        if let Some(session_id) = self
            .find_strict_guard_job_for_pid(pid, &ordered_strict_child_ids)
            .or_else(|| {
                self.find_job_in_map_for_pid(&self.session_jobs, pid, &ordered_strict_child_ids)
            })
        {
            if let Some(s_entry) = session_map.get(&session_id) {
                return Some(s_entry.session.clone());
            }
        }

        let mut cursor_pid = live.parent_pid;
        let mut child_creation = creation_time;
        let mut visited = Vec::with_capacity(16);
        visited.push(pid);

        for _ in 0..16 {
            if cursor_pid <= 4 || visited.contains(&cursor_pid) {
                break;
            }
            visited.push(cursor_pid);

            let Some(parent_rec) = self.lookup_process_for_parent(cursor_pid, child_creation) else {
                break;
            };

            let matched = parent_rec
                .matched_rule_id
                .filter(|_| parent_rec.evaluated_epoch == epoch)
                .and_then(|id| session_map.get(&id).copied())
                .filter(|entry| {
                    entry.session.rule.kill_switch && entry.session.rule.include_children
                })
                .or_else(|| {
                    (!parent_rec.exited)
                        .then(|| {
                            self.find_strict_guard_job_for_pid(
                                parent_rec.pid,
                                &ordered_strict_child_ids,
                            )
                            .or_else(|| {
                                self.find_job_in_map_for_pid(
                                    &self.session_jobs,
                                    parent_rec.pid,
                                    &ordered_strict_child_ids,
                                )
                            })
                        })
                        .flatten()
                        .and_then(|id| session_map.get(&id).copied())
                })
                .or_else(|| {
                    (parent_rec.creation_time != 0)
                        .then(|| {
                            sessions.iter().rev().find(|entry| {
                                entry.session.rule.kill_switch
                                    && entry.session.rule.include_children
                                    && entry.session.root_pid == parent_rec.pid
                                    && entry.session.root_creation_time == parent_rec.creation_time
                            })
                        })
                        .flatten()
                });

            if let Some(s_entry) = matched {
                return Some(s_entry.session.clone());
            }

            child_creation = parent_rec.creation_time;
            cursor_pid = parent_rec.parent_pid;
        }

        None
    }

    fn find_strict_guard_job_for_pid(
        &self,
        pid: u32,
        ordered_session_ids: &[Uuid],
    ) -> Option<Uuid> {
        if self.strict_session_guard_jobs.is_empty() || ordered_session_ids.is_empty() {
            return None;
        }
        unsafe {
            let proc_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if proc_handle.is_null() {
                return None;
            }
            let mut matched = None;
            for session_id in ordered_session_ids {
                if let Some(job) = self.strict_session_guard_jobs.get(session_id) {
                    let mut in_job: i32 = 0;
                    if IsProcessInJob(proc_handle, job.value().0, &mut in_job) != 0 && in_job != 0 {
                        matched = Some(*session_id);
                        break;
                    }
                }
            }
            CloseHandle(proc_handle);
            matched
        }
    }

    pub fn find_job_for_pid(&self, pid: u32) -> Option<Uuid> {
        let ordered_rule_ids: Vec<Uuid> = {
            let guard = self.rules.lock().unwrap();
            guard.entries.iter().map(|entry| entry.rule.id).collect()
        };
        self.find_job_for_pid_in_order(pid, &ordered_rule_ids)
    }

    fn find_job_for_pid_in_order(&self, pid: u32, ordered_rule_ids: &[Uuid]) -> Option<Uuid> {
        self.find_job_in_map_for_pid(&self.jobs, pid, ordered_rule_ids)
    }

    fn find_rule_job_for_pid_respecting_filter(
        &self,
        pid: u32,
        ordered_rule_ids: &[Uuid],
        compiled: &CompiledRuleSet,
        direct_match: Option<&(usize, ActiveRuleEntry)>,
    ) -> Option<Uuid> {
        if self.jobs.is_empty() || ordered_rule_ids.is_empty() {
            return None;
        }
        let filtered_direct_base = direct_match
            .filter(|(_, entry)| entry.rule.has_process_filter())
            .map(|(_, entry)| entry.base_target());

        let candidates: Vec<Uuid> = match filtered_direct_base {
            Some(base) => ordered_rule_ids
                .iter()
                .copied()
                .filter(|rule_id| {
                    let Some(entry) = compiled.get_entry_by_id(*rule_id) else {
                        return false;
                    };
                    if !entry.rule.has_process_filter() && entry.base_target() == base {
                        return false;
                    }
                    true
                })
                .collect(),
            None => ordered_rule_ids.to_vec(),
        };
        if candidates.is_empty() {
            return None;
        }

        let matched_id = self.find_job_in_map_for_pid(&self.jobs, pid, &candidates)?;
        let Some(matched_entry) = compiled.get_entry_by_id(matched_id) else {
            return Some(matched_id);
        };
        if matched_entry.rule.has_process_filter() {
            return Some(matched_id);
        }
        // If an unfiltered broad Job matched, prefer a later filtered sibling Job sharing the
        // exact same normalized base target when the PID belongs to it too.
        let matched_base = matched_entry.base_target();
        let Some(pos) = candidates.iter().position(|id| *id == matched_id) else {
            return Some(matched_id);
        };
        let filtered_siblings: Vec<Uuid> = candidates[pos + 1..]
            .iter()
            .copied()
            .filter(|id| {
                compiled.get_entry_by_id(*id).is_some_and(|e| {
                    e.rule.has_process_filter() && e.base_target() == matched_base
                })
            })
            .collect();
        if let Some(specific_id) =
            self.find_job_in_map_for_pid(&self.jobs, pid, &filtered_siblings)
        {
            return Some(specific_id);
        }
        Some(matched_id)
    }

    fn find_job_in_map_for_pid(
        &self,
        job_map: &DashMap<Uuid, RuleJobGroup>,
        pid: u32,
        ordered_rule_ids: &[Uuid],
    ) -> Option<Uuid> {
        if job_map.is_empty() || ordered_rule_ids.is_empty() {
            return None;
        }
        unsafe {
            let proc_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if proc_handle.is_null() {
                return None;
            }
            let mut matched = None;
            'outer: for rule_id in ordered_rule_ids {
                if let Some(entry) = job_map.get(rule_id) {
                    for job in entry.value().jobs.iter() {
                        let mut in_job: i32 = 0;
                        if IsProcessInJob(proc_handle, job.0, &mut in_job) != 0 && in_job != 0 {
                            matched = Some(*rule_id);
                            break 'outer;
                        }
                    }
                }
            }
            CloseHandle(proc_handle);
            matched
        }
    }

    #[cfg(test)]
    pub fn insert_tombstone_for_test(&self, rec: ProcessRecord) {
        self.tombstones.insert((rec.pid, rec.creation_time), rec);
    }
}

fn job_active_process_count(job: &OwnedJobHandle) -> Option<u32> {
    unsafe {
        let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = std::mem::zeroed();
        let mut ret_len: u32 = 0;
        let ok = QueryInformationJobObject(
            job.0,
            JobObjectBasicAccountingInformation,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            &mut ret_len,
        );
        if ok != 0 {
            Some(info.ActiveProcesses)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessExitStatus {
    ConfirmedExited,
    Alive,
    Unconfirmed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JobPidSnapshot {
    Complete(Vec<(u32, u64)>),
    Unconfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobPidProbeResult {
    Exited,
    Track { pid: u32, creation_time: u64 },
}

fn probe_live_pid_for_job_snapshot(pid: u32) -> JobPidProbeResult {
    if pid <= 4 {
        return JobPidProbeResult::Track {
            pid,
            creation_time: 0,
        };
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return if GetLastError() == ERROR_INVALID_PARAMETER {
                JobPidProbeResult::Exited
            } else {
                JobPidProbeResult::Track {
                    pid,
                    creation_time: 0,
                }
            };
        }
        let mut exit_code: u32 = 0;
        let exit_ok = GetExitCodeProcess(handle, &mut exit_code);
        if exit_ok != 0 && exit_code != STILL_ACTIVE {
            CloseHandle(handle);
            return JobPidProbeResult::Exited;
        }
        let ct = if exit_ok != 0 {
            query_process_creation_time(handle)
        } else {
            0
        };
        CloseHandle(handle);
        JobPidProbeResult::Track {
            pid,
            creation_time: ct,
        }
    }
}

fn query_job_member_pids_bounded(job: &OwnedJobHandle, max_pids: usize) -> Option<Vec<(u32, u64)>> {
    let header_words = (std::mem::size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()
        + std::mem::size_of::<usize>()
        - 1)
        / std::mem::size_of::<usize>();
    let mut cap_pids = 64usize;
    while cap_pids <= max_pids {
        let word_len = header_words + cap_pids;
        let mut buf = vec![0usize; word_len];
        let buf_bytes = (buf.len() * std::mem::size_of::<usize>()) as u32;
        let mut ret_len: u32 = 0;
        let ok = unsafe {
            QueryInformationJobObject(
                job.0,
                JobObjectBasicProcessIdList,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes,
                &mut ret_len,
            )
        };
        let header = unsafe { &*(buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()) };
        let assigned = header.NumberOfAssignedProcesses as usize;
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_MORE_DATA && cap_pids < max_pids {
                cap_pids = (assigned.max(cap_pids * 2) + 16).min(max_pids);
                continue;
            }
            return None;
        }
        let in_list = header.NumberOfProcessIdsInList as usize;
        if in_list < assigned && cap_pids < max_pids {
            cap_pids = (assigned.max(cap_pids * 2) + 16).min(max_pids);
            continue;
        }
        let available_slots = word_len.saturating_sub(header_words.saturating_sub(1));
        if in_list > available_slots {
            return None;
        }
        let list_ptr = std::ptr::addr_of!(header.ProcessIdList).cast::<usize>();
        let mut out = Vec::with_capacity(in_list);
        for idx in 0..in_list {
            let pid = unsafe { *list_ptr.add(idx) } as u32;
            if pid <= 4 {
                continue;
            }
            if let JobPidProbeResult::Track { pid, creation_time } =
                probe_live_pid_for_job_snapshot(pid)
            {
                out.push((pid, creation_time));
            }
        }
        return Some(out);
    }
    None
}

fn query_job_process_ids_with_creation_times(job: &OwnedJobHandle) -> JobPidSnapshot {
    query_job_pid_snapshot_with(
        job,
        |j, buf| {
            let buf_bytes = (buf.len() * std::mem::size_of::<usize>()) as u32;
            let mut ret_len: u32 = 0;
            let ok = unsafe {
                QueryInformationJobObject(
                    j.0,
                    JobObjectBasicProcessIdList,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf_bytes,
                    &mut ret_len,
                )
            };
            let err = if ok == 0 {
                unsafe { GetLastError() }
            } else {
                0
            };
            (ok, err)
        },
        probe_live_pid_for_job_snapshot,
    )
}

fn query_job_pid_snapshot_with<FQuery, FProbePid>(
    job: &OwnedJobHandle,
    query_fn: FQuery,
    probe_pid_info_fn: FProbePid,
) -> JobPidSnapshot
where
    FQuery: Fn(&OwnedJobHandle, &mut [usize]) -> (i32, u32),
    FProbePid: Fn(u32) -> JobPidProbeResult,
{
    let header_words = (std::mem::size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()
        + std::mem::size_of::<usize>()
        - 1)
        / std::mem::size_of::<usize>();
    let mut cap_pids = 64usize;
    for _ in 0..4 {
        let word_len = header_words + cap_pids;
        let mut buf = vec![0usize; word_len];
        let (ok, err) = query_fn(job, &mut buf);
        let header = unsafe { &*(buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()) };
        let assigned = header.NumberOfAssignedProcesses as usize;
        if ok == 0 {
            if err == ERROR_MORE_DATA {
                cap_pids = assigned.max(cap_pids * 2) + 16;
                continue;
            }
            return JobPidSnapshot::Unconfirmed;
        }
        let in_list = header.NumberOfProcessIdsInList as usize;
        // Microsoft docs require checking `NumberOfProcessIdsInList < NumberOfAssignedProcesses`
        // to detect an incomplete snapshot when new processes raced or buffer size fell short.
        if in_list < assigned {
            cap_pids = assigned.max(cap_pids * 2) + 16;
            continue;
        }
        let available_slots = word_len.saturating_sub(header_words.saturating_sub(1));
        if in_list > available_slots {
            return JobPidSnapshot::Unconfirmed;
        }
        let list_ptr = std::ptr::addr_of!(header.ProcessIdList).cast::<usize>();
        let mut out = Vec::with_capacity(in_list);
        for idx in 0..in_list {
            let pid = unsafe { *list_ptr.add(idx) } as u32;
            if pid <= 4 {
                return JobPidSnapshot::Unconfirmed;
            }
            if let JobPidProbeResult::Track { pid, creation_time } = probe_pid_info_fn(pid) {
                out.push((pid, creation_time));
            }
        }
        return JobPidSnapshot::Complete(out);
    }
    JobPidSnapshot::Unconfirmed
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UntrackedTerminationInit {
    AlreadyExited,
    Terminating,
    Failed,
}

fn initiate_terminate_untracked_strict_root(root_pid: u32, root_ct: u64) -> UntrackedTerminationInit {
    match probe_process_exit_status(root_pid, root_ct) {
        ProcessExitStatus::ConfirmedExited => return UntrackedTerminationInit::AlreadyExited,
        ProcessExitStatus::Unconfirmed => return UntrackedTerminationInit::Failed,
        ProcessExitStatus::Alive => {}
    }
    unsafe {
        let proc_handle = OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            root_pid,
        );
        if proc_handle.is_null() || proc_handle == INVALID_HANDLE_VALUE {
            return if probe_process_exit_status(root_pid, root_ct)
                == ProcessExitStatus::ConfirmedExited
            {
                UntrackedTerminationInit::AlreadyExited
            } else {
                UntrackedTerminationInit::Failed
            };
        }
        if root_ct != 0 {
            let actual_ct = query_process_creation_time(proc_handle);
            if actual_ct == 0 {
                CloseHandle(proc_handle);
                return UntrackedTerminationInit::Failed;
            }
            if actual_ct != root_ct {
                CloseHandle(proc_handle);
                return UntrackedTerminationInit::AlreadyExited;
            }
        }
        let ok = windows_sys::Win32::System::Threading::TerminateProcess(proc_handle, 1);
        CloseHandle(proc_handle);
        if ok == 0 {
            return if probe_process_exit_status(root_pid, root_ct)
                == ProcessExitStatus::ConfirmedExited
            {
                UntrackedTerminationInit::AlreadyExited
            } else {
                UntrackedTerminationInit::Failed
            };
        }
    }
    UntrackedTerminationInit::Terminating
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictPersistentRuleIncompatibility {
    TargetScopedRule,
    DirectAction,
    ProxyWithoutKillSwitch,
    Ipv6BlockDisabled,
    ExtraDirectBypass,
    DirectMihomoTarget,
    SplitLaneDirectOrAuto,
    SplitLaneDirectOrEmptyProxyTarget,
    ExitGuardFailoverDirectOrEmptyTarget,
}

pub fn strict_persistent_rule_incompatibility(
    persistent_rule: &AppRule,
    strict_bypass_tailscale: bool,
    strict_bypass_lan_direct: bool,
    block_ipv6_on_proxy: bool,
) -> Option<StrictPersistentRuleIncompatibility> {
    if persistent_rule.has_target_scope() {
        return Some(StrictPersistentRuleIncompatibility::TargetScopedRule);
    }
    match persistent_rule.action {
        antlane_common::RuleAction::Block => None,
        antlane_common::RuleAction::Direct => {
            Some(StrictPersistentRuleIncompatibility::DirectAction)
        }
        antlane_common::RuleAction::Proxy { .. } => {
            if !persistent_rule.kill_switch {
                return Some(StrictPersistentRuleIncompatibility::ProxyWithoutKillSwitch);
            }
            if !block_ipv6_on_proxy {
                return Some(StrictPersistentRuleIncompatibility::Ipv6BlockDisabled);
            }
            if (persistent_rule.bypass_tailscale && !strict_bypass_tailscale)
                || (persistent_rule.bypass_lan_direct && !strict_bypass_lan_direct)
            {
                return Some(StrictPersistentRuleIncompatibility::ExtraDirectBypass);
            }
            if persistent_rule
                .mihomo_target
                .as_deref()
                .map(str::trim)
                .is_some_and(|t| {
                    t.eq_ignore_ascii_case("DIRECT")
                        || t.eq_ignore_ascii_case("PASS")
                        || t.eq_ignore_ascii_case("COMPATIBLE")
                })
            {
                return Some(StrictPersistentRuleIncompatibility::DirectMihomoTarget);
            }
            for lane in persistent_rule.split_lanes.iter().filter(|l| l.enabled) {
                match &lane.target {
                    antlane_common::SplitLaneTarget::Block => {}
                    antlane_common::SplitLaneTarget::Direct
                    | antlane_common::SplitLaneTarget::BuiltinAuto => {
                        return Some(StrictPersistentRuleIncompatibility::SplitLaneDirectOrAuto);
                    }
                    antlane_common::SplitLaneTarget::Proxy { mihomo_target } => {
                        let target = mihomo_target.trim();
                        if target.is_empty()
                            || target.eq_ignore_ascii_case("DIRECT")
                            || target.eq_ignore_ascii_case("PASS")
                            || target.eq_ignore_ascii_case("COMPATIBLE")
                        {
                            return Some(
                                StrictPersistentRuleIncompatibility::SplitLaneDirectOrEmptyProxyTarget,
                            );
                        }
                    }
                }
            }
            if let Some(ref eg) = persistent_rule.exit_guard {
                if eg.enabled {
                    if let antlane_common::ExitGuardAction::Failover {
                        ref fallback_target,
                        ..
                    } = eg.action
                    {
                        let target = fallback_target.trim();
                        if target.is_empty()
                            || target.eq_ignore_ascii_case("DIRECT")
                            || target.eq_ignore_ascii_case("PASS")
                            || target.eq_ignore_ascii_case("COMPATIBLE")
                        {
                            return Some(
                                StrictPersistentRuleIncompatibility::ExitGuardFailoverDirectOrEmptyTarget,
                            );
                        }
                    }
                }
            }
            None
        }
    }
}

pub fn is_persistent_rule_compatible_with_strict_policy(
    persistent_rule: &AppRule,
    strict_bypass_tailscale: bool,
    strict_bypass_lan_direct: bool,
    block_ipv6_on_proxy: bool,
) -> bool {
    strict_persistent_rule_incompatibility(
        persistent_rule,
        strict_bypass_tailscale,
        strict_bypass_lan_direct,
        block_ipv6_on_proxy,
    )
    .is_none()
}

fn synthesize_strict_conflict_block_rule(persistent_rule: &AppRule) -> AppRule {
    let mut blocked = persistent_rule.clone();
    blocked.name = format!("{} [strict conflict]", persistent_rule.name);
    blocked.action = antlane_common::RuleAction::Block;
    blocked.kill_switch = true;
    blocked.target_scope = None;
    blocked.split_lanes.clear();
    blocked.exit_guard = None;
    blocked
}

fn create_nested_job() -> Option<OwnedJobHandle> {
    unsafe {
        let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if handle.is_null() {
            warn!("CreateJobObjectW failed");
            return None;
        }
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        let ok = SetInformationJobObject(
            handle,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            warn!("SetInformationJobObject(BREAKAWAY_OK) failed");
        }
        Some(OwnedJobHandle(handle))
    }
}

fn create_strict_session_guard_job(include_children: bool) -> Result<OwnedJobHandle, String> {
    unsafe {
        let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if handle.is_null() {
            let err = GetLastError();
            return Err(format!("CreateJobObjectW 失败 (win32={err})"));
        }
        let job = OwnedJobHandle(handle);
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags = if include_children {
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        } else {
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK
        };
        let ok = SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            let err = GetLastError();
            return Err(format!(
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) 失败 (win32={err})"
            ));
        }
        Ok(job)
    }
}

fn rule_base_target(rule: &AppRule) -> (MatchMode, String) {
    (
        rule.match_mode,
        AppConfig::normalize_pattern(rule.match_mode, &rule.pattern),
    )
}

fn rule_matches_process_base(
    rule: &AppRule,
    norm_path: &str,
    norm_name: &str,
    norm_pfn: Option<&str>,
) -> bool {
    if !rule.enabled {
        return false;
    }
    let pattern = AppConfig::normalize_pattern(rule.match_mode, &rule.pattern);
    if pattern.is_empty() {
        return false;
    }
    match rule.match_mode {
        MatchMode::ExecutablePath => norm_path == pattern,
        MatchMode::DirectoryPrefix => norm_path.starts_with(&pattern),
        MatchMode::ProcessName => norm_name == pattern,
        MatchMode::PackageFamily => norm_pfn == Some(pattern.as_str()),
    }
}

fn rule_matches_process(
    rule: &AppRule,
    norm_path: &str,
    norm_name: &str,
    norm_pfn: Option<&str>,
) -> bool {
    if !rule_matches_process_base(rule, norm_path, norm_name, norm_pfn) {
        return false;
    }
    if rule.has_process_filter() {
        return false;
    }
    true
}

fn find_direct_rule_slice_with_runtime<'a, R, F>(
    items: &'a [R],
    rule_of: impl Fn(&'a R) -> &'a AppRule,
    rec: &mut ProcessRecord,
    mut query_runtime: F,
) -> Option<(usize, &'a R)>
where
    F: FnMut(u32, u64) -> (Option<String>, Option<String>),
{
    let norm_path = rec.exe_path.to_ascii_lowercase();
    let norm_name = rec.exe_name.to_ascii_lowercase();
    let norm_pfn = rec
        .package_family_name
        .as_deref()
        .map(|p| p.trim().to_ascii_lowercase());
    let mut ensure_runtime = |target_rec: &mut ProcessRecord| {
        if !target_rec.runtime_info_queried {
            let (cmdline, cwd) = query_runtime(target_rec.pid, target_rec.creation_time);
            target_rec.cmdline = cmdline;
            target_rec.cwd = cwd;
            target_rec.runtime_info_queried = true;
        }
    };

    for (idx, item) in items.iter().enumerate() {
        let rule = rule_of(item);
        if !rule_matches_process_base(rule, &norm_path, &norm_name, norm_pfn.as_deref()) {
            continue;
        }
        if let Some(ref filter) = rule.process_filter {
            if !filter.is_empty() {
                ensure_runtime(rec);
                if filter.matches(rec.cmdline.as_deref(), rec.cwd.as_deref()) {
                    return Some((idx, item));
                }
                continue;
            }
        }
        // Unfiltered rule matched at `idx`: check whether any subsequent rule with
        // `process_filter` shares the exact same normalized base target and also matches.
        let base_target = (
            rule.match_mode,
            AppConfig::normalize_pattern(rule.match_mode, &rule.pattern),
        );
        for (j, cand_item) in items.iter().enumerate().skip(idx + 1) {
            let cand = rule_of(cand_item);
            if !cand.enabled || !cand.has_process_filter() {
                continue;
            }
            if cand.match_mode != base_target.0
                || AppConfig::normalize_pattern(cand.match_mode, &cand.pattern) != base_target.1
            {
                continue;
            }
            if let Some(ref cand_filter) = cand.process_filter {
                if !cand_filter.is_empty() {
                    ensure_runtime(rec);
                    if cand_filter.matches(rec.cmdline.as_deref(), rec.cwd.as_deref()) {
                        return Some((j, cand_item));
                    }
                }
            }
        }
        return Some((idx, item));
    }
    None
}

fn find_direct_rule_index_and_entry_with_runtime<F>(
    entries: &[ActiveRuleEntry],
    rec: &mut ProcessRecord,
    query_runtime: F,
) -> Option<(usize, ActiveRuleEntry)>
where
    F: FnMut(u32, u64) -> (Option<String>, Option<String>),
{
    find_direct_rule_slice_with_runtime(entries, |e| &e.rule, rec, query_runtime)
        .map(|(idx, entry)| (idx, entry.clone()))
}

pub fn find_direct_rule_for_record_with_runtime<F>(
    rules: &[AppRule],
    rec: &mut ProcessRecord,
    query_runtime: F,
) -> Option<AppRule>
where
    F: FnMut(u32, u64) -> (Option<String>, Option<String>),
{
    find_direct_rule_slice_with_runtime(rules, |r| r, rec, query_runtime)
        .map(|(_, rule)| rule.clone())
}

pub fn find_direct_rule_for_record(rules: &[AppRule], rec: &mut ProcessRecord) -> Option<AppRule> {
    find_direct_rule_for_record_with_runtime(rules, rec, query_process_runtime_info)
}

pub fn find_direct_rule(
    rules: &[AppRule],
    exe_path: &str,
    exe_name: &str,
    package_family_name: Option<&str>,
) -> Option<AppRule> {
    let norm_path = exe_path.to_ascii_lowercase();
    let norm_name = exe_name.to_ascii_lowercase();
    let norm_pfn = package_family_name.map(|p| p.trim().to_ascii_lowercase());
    rules
        .iter()
        .find(|rule| rule_matches_process(rule, &norm_path, &norm_name, norm_pfn.as_deref()))
        .cloned()
}

fn query_process_creation_time(handle: HANDLE) -> u64 {
    unsafe {
        let mut create_ft: FILETIME = std::mem::zeroed();
        let mut exit_ft: FILETIME = std::mem::zeroed();
        let mut kernel_ft: FILETIME = std::mem::zeroed();
        let mut user_ft: FILETIME = std::mem::zeroed();
        if GetProcessTimes(
            handle,
            &mut create_ft,
            &mut exit_ft,
            &mut kernel_ft,
            &mut user_ft,
        ) != 0
        {
            ((create_ft.dwHighDateTime as u64) << 32) | (create_ft.dwLowDateTime as u64)
        } else {
            0
        }
    }
}

/// Queries the user SID bytes from a process token for same-user authorization checks.
pub fn query_process_user_sid(pid: u32) -> Option<Vec<u8>> {
    if pid <= 4 {
        return None;
    }
    unsafe {
        let proc_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if proc_handle.is_null() || proc_handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let ok_token = OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token);
        CloseHandle(proc_handle);
        if ok_token == 0 || token.is_null() || token == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut needed: u32 = 0;
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok_info = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        );
        CloseHandle(token);
        if ok_info == 0 || (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return None;
        }
        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
        if token_user.User.Sid.is_null() || IsValidSid(token_user.User.Sid) == 0 {
            return None;
        }
        let sid_len = GetLengthSid(token_user.User.Sid) as usize;
        if sid_len == 0 || sid_len > buf.len() {
            return None;
        }
        Some(std::slice::from_raw_parts(token_user.User.Sid as *const u8, sid_len).to_vec())
    }
}

/// Distinguishes confirmed exit (`ERROR_INVALID_PARAMETER`, non-`STILL_ACTIVE`, or PID reuse)
/// from live processes or unconfirmable query failures (`OpenProcess` denial, zero creation time).
fn probe_process_exit_status(pid: u32, expected_creation_time: u64) -> ProcessExitStatus {
    if pid <= 4 {
        return ProcessExitStatus::Unconfirmed;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return if GetLastError() == ERROR_INVALID_PARAMETER {
                ProcessExitStatus::ConfirmedExited
            } else {
                ProcessExitStatus::Unconfirmed
            };
        }
        let mut exit_code: u32 = 0;
        let exit_ok = GetExitCodeProcess(handle, &mut exit_code);
        if exit_ok == 0 {
            CloseHandle(handle);
            return ProcessExitStatus::Unconfirmed;
        }
        if exit_code != STILL_ACTIVE {
            CloseHandle(handle);
            return ProcessExitStatus::ConfirmedExited;
        }
        if expected_creation_time == 0 {
            CloseHandle(handle);
            return ProcessExitStatus::Unconfirmed;
        }
        let ct = query_process_creation_time(handle);
        CloseHandle(handle);
        if ct == 0 {
            ProcessExitStatus::Unconfirmed
        } else if ct == expected_creation_time {
            ProcessExitStatus::Alive
        } else {
            ProcessExitStatus::ConfirmedExited
        }
    }
}

/// Returns whether `pid` is currently alive and still matches `expected_creation_time`.
pub fn is_process_alive_with_creation_time(pid: u32, expected_creation_time: u64) -> bool {
    probe_process_exit_status(pid, expected_creation_time) == ProcessExitStatus::Alive
}

fn query_live_process_ct_and_pfn(
    pid: u32,
    check_pfn: bool,
) -> Option<(u64, PackageFamilyQuery)> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let ct = query_process_creation_time(handle);
        let pfn = if check_pfn {
            query_process_package_family_name_status(handle)
        } else {
            PackageFamilyQuery::Unknown
        };
        CloseHandle(handle);
        Some((ct, pfn))
    }
}

fn query_live_process_with_pfn_status(pid: u32) -> Option<(ProcessRecord, bool)> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }

        // Creation time
        let creation_time = query_process_creation_time(handle);

        // Full image path
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let exe_path = if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) != 0 {
            String::from_utf16_lossy(&buf[..size as usize]).to_ascii_lowercase()
        } else {
            String::new()
        };

        // Parent PID via NtQueryInformationProcess
        let mut parent_pid = 0u32;
        if let Some(nt_query) = get_nt_query_info_process() {
            let mut pbi: ProcessBasicInformation = std::mem::zeroed();
            let mut ret_len = 0u32;
            let status = nt_query(
                handle,
                0, // ProcessBasicInformation
                &mut pbi as *mut _ as *mut c_void,
                std::mem::size_of::<ProcessBasicInformation>() as u32,
                &mut ret_len,
            );
            if status >= 0 {
                parent_pid = pbi.InheritedFromUniqueProcessId as u32;
            }
        }

        let pfn_status = query_process_package_family_name_status(handle);

        CloseHandle(handle);

        if exe_path.is_empty() && creation_time == 0 {
            return None;
        }
        let confirmed_unpackaged =
            creation_time != 0 && pfn_status == PackageFamilyQuery::ConfirmedUnpackaged;
        let pfn_from_handle = match pfn_status {
            PackageFamilyQuery::Packaged(s) => Some(s),
            PackageFamilyQuery::ConfirmedUnpackaged | PackageFamilyQuery::Unknown => None,
        };
        let kernel_package_family = pfn_from_handle.is_some();
        let package_family_name =
            pfn_from_handle.or_else(|| extract_registered_package_family_from_path(&exe_path));
        let exe_name = Path::new(&exe_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        Some((
            ProcessRecord {
                pid,
                creation_time,
                parent_pid,
                exe_path,
                exe_name,
                package_family_name,
                kernel_package_family,
                cmdline: None,
                cwd: None,
                runtime_info_queried: false,
                matched_rule_id: None,
                root_process_name: None,
                evaluated_epoch: 0,
                evaluated_roots_epoch: 0,
                last_seen: Instant::now(),
                strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
                exited: false,
            exited_at_ms: None,
            },
            confirmed_unpackaged,
        ))
    }
}

pub fn query_live_process(pid: u32) -> Option<ProcessRecord> {
    query_live_process_with_pfn_status(pid).map(|(rec, _)| rec)
}

fn normalize_dir_prefix(path: &Path) -> Option<String> {
    let mut norm = crate::wfp::normalize_win_path(path);
    while norm.ends_with('\\') {
        norm.pop();
    }
    if norm.is_empty() {
        None
    } else {
        norm.push('\\');
        Some(norm)
    }
}

pub(crate) fn build_windows_system_roots(
    system_root: &Path,
    program_data: &Path,
    program_files_dirs: &[PathBuf],
) -> WindowsSystemRoots {
    let system_root_prefix =
        normalize_dir_prefix(system_root).unwrap_or_else(|| "c:\\windows\\".to_string());
    let defender_platform_prefix =
        normalize_dir_prefix(&program_data.join("Microsoft").join("Windows Defender").join("Platform"))
            .unwrap_or_else(|| {
                "c:\\programdata\\microsoft\\windows defender\\platform\\".to_string()
            });
    let mut defender_program_files_prefixes = Vec::new();
    for pf in program_files_dirs {
        if let Some(prefix) = normalize_dir_prefix(&pf.join("Windows Defender")) {
            if !defender_program_files_prefixes.contains(&prefix) {
                defender_program_files_prefixes.push(prefix);
            }
        }
    }
    if defender_program_files_prefixes.is_empty() {
        defender_program_files_prefixes.push("c:\\program files\\windows defender\\".to_string());
    }
    WindowsSystemRoots {
        system_root_prefix,
        defender_platform_prefix,
        defender_program_files_prefixes,
    }
}

fn query_system_windows_directory() -> PathBuf {
    let mut buf = [0u16; 512];
    let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len > 0 && (len as usize) < buf.len() {
        let s = String::from_utf16_lossy(&buf[..len as usize])
            .trim_end_matches('\0')
            .trim()
            .to_string();
        if !s.is_empty() {
            return PathBuf::from(s);
        }
    } else if len as usize >= buf.len() {
        let mut heap_buf = vec![0u16; len as usize + 1];
        let len2 =
            unsafe { GetSystemWindowsDirectoryW(heap_buf.as_mut_ptr(), heap_buf.len() as u32) };
        if len2 > 0 && (len2 as usize) < heap_buf.len() {
            let s = String::from_utf16_lossy(&heap_buf[..len2 as usize])
                .trim_end_matches('\0')
                .trim()
                .to_string();
            if !s.is_empty() {
                return PathBuf::from(s);
            }
        }
    }
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

fn windows_system_roots() -> &'static WindowsSystemRoots {
    static ROOTS: std::sync::OnceLock<WindowsSystemRoots> = std::sync::OnceLock::new();
    ROOTS.get_or_init(|| {
        let sys_root = query_system_windows_directory();
        let sys_drive = sys_root
            .to_str()
            .and_then(|s| s.split_once(':').map(|(d, _)| format!("{d}:")))
            .unwrap_or_else(|| "C:".to_string());
        let program_data = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| PathBuf::from(format!("{sys_drive}\\ProgramData")));
        let mut pf_dirs = Vec::new();
        if let Some(pf) = std::env::var_os("ProgramFiles").filter(|s| !s.is_empty()) {
            pf_dirs.push(PathBuf::from(pf));
        }
        if let Some(pf64) = std::env::var_os("ProgramW6432").filter(|s| !s.is_empty()) {
            pf_dirs.push(PathBuf::from(pf64));
        }
        if pf_dirs.is_empty() {
            pf_dirs.push(PathBuf::from(format!("{sys_drive}\\Program Files")));
        }
        build_windows_system_roots(&sys_root, &program_data, &pf_dirs)
    })
}

fn current_self_exe_norm() -> Option<&'static str> {
    static SELF_EXE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    SELF_EXE
        .get_or_init(|| {
            std::env::current_exe()
                .ok()
                .map(|p| crate::wfp::normalize_win_path(&p))
                .filter(|s| !s.is_empty())
        })
        .as_deref()
}

pub(crate) fn is_windows_system_process_with_roots(
    exe_path: &str,
    exe_name: &str,
    self_exe_norm: Option<&str>,
    roots: &WindowsSystemRoots,
) -> bool {
    if exe_path.trim().is_empty() {
        // Unreadable / PPL process where a valid executable path cannot be resolved -> exempt.
        return true;
    }
    let norm = crate::wfp::normalize_win_path(Path::new(exe_path));
    if norm.is_empty() || !crate::wfp::is_absolute_win_path(Path::new(&norm)) {
        return true;
    }
    let effective_name = if !exe_name.trim().is_empty() {
        exe_name.trim().to_ascii_lowercase()
    } else {
        norm.rsplit('\\').next().unwrap_or("").to_string()
    };
    if matches!(
        effective_name.as_str(),
        "antlane.exe" | "antlane-service.exe"
    ) {
        return true;
    }
    if self_exe_norm.is_some_and(|self_norm| self_norm == norm) {
        return true;
    }
    if norm.starts_with(&roots.system_root_prefix) {
        return true;
    }
    if norm.starts_with(&roots.defender_platform_prefix) {
        return true;
    }
    if roots
        .defender_program_files_prefixes
        .iter()
        .any(|prefix| norm.starts_with(prefix))
    {
        return true;
    }
    false
}

pub fn is_windows_system_process_path(exe_path: &str, exe_name: &str) -> bool {
    is_windows_system_process_with_roots(
        exe_path,
        exe_name,
        current_self_exe_norm(),
        windows_system_roots(),
    )
}

fn is_windows_system_exe(path: &str) -> bool {
    is_windows_system_process_path(path, "")
}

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

fn query_full_image_name(handle: HANDLE) -> Option<String> {
    let mut stack_buf = [0u16; 1024];
    let mut size = stack_buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, stack_buf.as_mut_ptr(), &mut size) };
    if ok != 0 && size > 0 {
        let raw = String::from_utf16_lossy(&stack_buf[..size as usize]);
        return Some(strip_verbatim_prefix(&raw));
    }
    if unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER {
        let mut heap_buf = vec![0u16; 32768];
        let mut heap_size = heap_buf.len() as u32;
        let ok2 =
            unsafe { QueryFullProcessImageNameW(handle, 0, heap_buf.as_mut_ptr(), &mut heap_size) };
        if ok2 != 0 && heap_size > 0 {
            let raw = String::from_utf16_lossy(&heap_buf[..heap_size as usize]);
            return Some(strip_verbatim_prefix(&raw));
        }
    }
    None
}

/// Lightweight executable filename lookup for dashboard display.
/// Reads only the image name and immediately discards the directory path;
/// does not query creation time, parent PID, command line, CWD, or package family.
pub(crate) fn query_live_process_exe_name(pid: u32) -> Option<String> {
    if pid <= 4 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let full_path = query_full_image_name(handle);
        CloseHandle(handle);
        let full_path = full_path?;
        let file = Path::new(&full_path).file_name()?.to_str()?;
        (!file.is_empty()).then(|| file.to_owned())
    }
}

pub fn list_running_processes() -> Vec<RunningProcessInfo> {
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
                    let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                        let image_opt = query_full_image_name(handle);
                        let pfn_opt = query_process_package_family_name(handle);
                        CloseHandle(handle);

                        if let Some(exe_path) = image_opt {
                            let path_obj = Path::new(&exe_path);
                            if !exe_path.is_empty()
                                && crate::wfp::is_absolute_win_path(path_obj)
                                && !crate::wfp::has_parent_traversal(path_obj)
                            {
                                let key = crate::wfp::normalize_win_path(path_obj);
                                let name = path_obj
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("")
                                    .to_string();
                                if !name.is_empty() {
                                    let pfn = pfn_opt.or_else(|| {
                                        extract_registered_package_family_from_path(&exe_path)
                                    });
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
        .filter(|info| !crate::wfp::is_protected_executable(Path::new(&info.exe_path)))
        .map(|mut info| {
            info.pids.sort_unstable();
            info.pids.dedup();
            info.pid = info.pids[0];
            info.instance_count = info.pids.len();
            if is_shared_runtime_exe_name(&info.name) || info.pids.len() > 1 {
                info.instances = info
                    .pids
                    .iter()
                    .take(MAX_PICKER_INSTANCES_PER_EXE)
                    .map(|&pid| {
                        let (cmd_opt, cwd_opt) = query_process_runtime_info(pid, 0);
                        let cmdline_preview = cmd_opt
                            .map(|c| redact_cmdline_secrets(&c))
                            .map(|c| truncate_preview(c, MAX_CMDLINE_PREVIEW_CHARS));
                        RunningProcessInstance {
                            pid,
                            cmdline_preview,
                            cwd: cwd_opt,
                        }
                    })
                    .collect();
            }
            info
        })
        .collect();
    items.sort_by(|a, b| {
        let a_sys = is_windows_system_exe(&a.exe_path);
        let b_sys = is_windows_system_exe(&b.exe_path);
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
pub(crate) mod test_support {
    use std::io::Write;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;
    use uuid::Uuid;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    pub(crate) struct IsolatedTestExe {
        dir: PathBuf,
        path: PathBuf,
        child: Child,
    }

    impl IsolatedTestExe {
        fn copy_isolated_comspec(dir: &Path, label: &str) -> PathBuf {
            let comspec = std::env::var_os("COMSPEC")
                .map(PathBuf::from)
                .filter(|p| p.is_file())
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
            let path = dir.join(format!(
                "antlane_test_{label}_{}_{}.exe",
                std::process::id(),
                Uuid::new_v4().simple()
            ));
            std::fs::copy(&comspec, &path).expect("copy COMSPEC to isolated temp exe");
            path
        }

        pub(crate) fn spawn_idle(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "antlane_test_{label}_{}_{}",
                std::process::id(),
                Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&dir).expect("create isolated temp dir");
            let path = Self::copy_isolated_comspec(&dir, label);
            let child = Command::new(&path)
                .current_dir(&dir)
                .arg("/d")
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn isolated test exe child");
            Self { dir, path, child }
        }

        pub(crate) fn launch_idle_child(&mut self, child_label: &str) -> String {
            let child_path = Self::copy_isolated_comspec(&self.dir, child_label);
            let file_name = child_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let line = format!(".\\{file_name} /d\r\n");
            let stdin = self
                .child
                .stdin
                .as_mut()
                .expect("spawn_idle provides piped stdin");
            stdin
                .write_all(line.as_bytes())
                .expect("write child launch command to idle test exe");
            stdin.flush().expect("flush child launch command");
            file_name
        }

        pub(crate) fn spawn_idle_with_marker(label: &str, marker: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "antlane_test_{label}_{}_{}",
                std::process::id(),
                Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&dir).expect("create isolated temp dir");
            let path = Self::copy_isolated_comspec(&dir, label);
            let child = Command::new(&path)
                .current_dir(&dir)
                .args(["/d", "/k", &format!("rem {marker}")])
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn isolated test exe child with marker");
            Self { dir, path, child }
        }

        pub(crate) fn launch_detached_sleeping_child_and_exit(
            &mut self,
            child_label: &str,
        ) -> (String, u32) {
            let child_path = Self::copy_isolated_comspec(&self.dir, child_label);
            let file_name = child_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let line = format!(
                "start \"\" /b .\\{file_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 15\"\r\nexit\r\n"
            );
            let stdin = self
                .child
                .stdin
                .as_mut()
                .expect("spawn_idle provides piped stdin");
            stdin
                .write_all(line.as_bytes())
                .expect("write detached child launch command");
            stdin.flush().expect("flush detached child launch command");
            drop(self.child.stdin.take());
            let _ = self.child.wait();

            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut found_pid = None;
            while std::time::Instant::now() < deadline {
                if let Some(pid) = find_pid_by_exe_name_for_test(&file_name) {
                    found_pid = Some(pid);
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
            (
                file_name,
                found_pid.expect("detached isolated child must be alive after parent exit"),
            )
        }

        pub(crate) fn send_stdin_line(&mut self, line: &str) {
            let stdin = self
                .child
                .stdin
                .as_mut()
                .expect("spawn_idle provides piped stdin");
            stdin
                .write_all(line.as_bytes())
                .expect("write command line to isolated test exe");
            stdin.flush().expect("flush command line");
        }

        pub(crate) fn pid(&self) -> u32 {
            self.child.id()
        }

        pub(crate) fn normalized_path(&self) -> String {
            crate::wfp::normalize_win_path(&self.path)
        }

        pub(crate) fn file_name(&self) -> String {
            self.path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase()
        }
    }

    fn find_pid_by_exe_name_for_test(target_exe_name: &str) -> Option<u32> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        let target = target_exe_name.to_ascii_lowercase();
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return None;
        }
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = None;
        unsafe {
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let end = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let name = String::from_utf16_lossy(&entry.szExeFile[..end])
                        .to_ascii_lowercase();
                    if name == target {
                        found = Some(entry.th32ProcessID);
                        break;
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        found
    }

    impl Drop for IsolatedTestExe {
        fn drop(&mut self) {
            drop(self.child.stdin.take());
            let _ = self.child.kill();
            let _ = self.child.wait();
            for _ in 0..20 {
                if std::fs::remove_dir_all(&self.dir).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antlane_common::RuleAction;

    #[test]
    fn nested_job_object_and_parent_chain_resolution() {
        // Spawn an isolated per-test executable chain so parallel tests never contend on cmd.exe
        let mut root = test_support::IsolatedTestExe::spawn_idle("nested_job");
        let root_pid = root.pid();
        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "TestCmd".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: root.normalized_path(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let tracker = ProcessTreeTracker::new();
        let preset_id = Uuid::new_v4();
        tracker.update_rules_with_preset(&[rule], Some(preset_id));
        assert!(tracker.assign_pid_to_rule_job(root_pid, rule_id));

        let child_name = root.launch_idle_child("nested_job_child");

        // Wait briefly for child cmd.exe to spawn while both remain alive on piped stdin.
        let mut child_pid = None;
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(50));
            tracker.refresh_snapshot();
            for rec in tracker.records.iter() {
                if rec.parent_pid == root_pid && rec.exe_name == child_name {
                    child_pid = Some(rec.pid);
                    break;
                }
            }
            if child_pid.is_some() {
                break;
            }
        }

        let cpid = child_pid.expect("expected idle child process under nested job");
        // Child spawned inside nested JobObject must resolve to TestCmd rule!
        let resolved = tracker.resolve_pid(cpid).expect("resolve child pid");
        assert_eq!(resolved.rule.id, rule_id);
    }

    #[test]
    fn tombstone_resolves_orphaned_grandchild() {
        let tracker = ProcessTreeTracker::new();
        let rule_id = Uuid::new_v4();
        let fake_proxy = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "Cursor".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "cursor.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: fake_proxy,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let preset_id = Uuid::new_v4();
        tracker.update_rules_with_preset(&[rule], Some(preset_id));

        // Simulate exited intermediate cmd.exe (PID 999990) whose parent was cursor.exe (PID 999991)
        tracker.insert_tombstone_for_test(ProcessRecord {
            pid: 999990,
            creation_time: 100,
            parent_pid: 999991,
            exe_path: "c:\\windows\\system32\\cmd.exe".into(),
            exe_name: "cmd.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: true,
            exited_at_ms: Some(current_unix_ms()),
        });
        tracker.insert_tombstone_for_test(ProcessRecord {
            pid: 999991,
            creation_time: 50,
            parent_pid: 4,
            exe_path: "c:\\users\\test\\appdata\\local\\programs\\cursor\\cursor.exe".into(),
            exe_name: "cursor.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: true,
            exited_at_ms: Some(current_unix_ms()),
        });

        let orphaned_child = ProcessRecord {
            pid: 999992,
            creation_time: 200,
            parent_pid: 999990,
            exe_path: "c:\\windows\\system32\\curl.exe".into(),
            exe_name: "curl.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };

        let resolved = tracker.resolve_record(orphaned_child);
        assert!(resolved.is_some());
        let resolved = resolved.unwrap();
        assert_eq!(resolved.rule.id, rule_id);
        assert_eq!(resolved.root_process_name.as_deref(), Some("cursor.exe"));
    }

    #[test]
    fn negative_match_memoized_and_invalidated_by_update_rules() {
        let tracker = ProcessTreeTracker::new();
        let initial_rule = AppRule {
            id: Uuid::new_v4(),
            name: "Other".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "other.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        tracker.update_rules(std::slice::from_ref(&initial_rule));

        let rec = ProcessRecord {
            pid: 888801,
            creation_time: 777,
            parent_pid: 4,
            exe_path: "c:\\tools\\curl.exe".into(),
            exe_name: "curl.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        assert!(tracker.resolve_record(rec.clone()).is_none());

        // Same (pid, creation_time) at same epoch hits O(1) negative cache even if dummy input changed
        let mut spoofed = rec.clone();
        spoofed.exe_name = "other.exe".into();
        assert!(tracker.resolve_record(spoofed).is_none());

        // Updating rules increments epoch and clears negative cache
        let curl_rule_id = Uuid::new_v4();
        let curl_rule = AppRule {
            id: curl_rule_id,
            name: "Curl".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "curl.exe".into(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        tracker.update_rules(&[initial_rule, curl_rule]);

        let resolved = tracker
            .resolve_record(rec)
            .expect("rule update must invalidate negative cache");
        assert_eq!(resolved.rule.id, curl_rule_id);
    }

    #[test]
    fn list_running_processes_returns_unique_absolute_paths_without_protected_exes() {
        let items = list_running_processes();
        let mut seen = std::collections::HashSet::new();
        for item in &items {
            let p = Path::new(&item.exe_path);
            assert!(crate::wfp::is_absolute_win_path(p));
            assert!(!crate::wfp::has_parent_traversal(p));
            assert!(!crate::wfp::is_protected_executable(p));
            assert!(!item.pids.is_empty());
            assert_eq!(item.pids.len(), item.instance_count);
            assert_eq!(item.pids[0], item.pid);
            assert!(seen.insert(crate::wfp::normalize_win_path(p)));
        }
    }

    #[test]
    fn changing_rule_target_rebuilds_job_and_detaches_old_process() {
        let child = test_support::IsolatedTestExe::spawn_idle("retarget_job");
        let pid = child.pid();
        let rule_id = Uuid::new_v4();
        let proxy_id = Uuid::new_v4();
        let initial_rule = AppRule {
            id: rule_id,
            name: "RuleA".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: child.normalized_path(),
            include_children: true,
            kill_switch: false,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Proxy { proxy_id },
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(std::slice::from_ref(&initial_rule));
        assert_eq!(tracker.find_job_for_pid(pid), Some(rule_id));
        assert!(tracker.resolve_pid(pid).is_some());

        // Non-target edit (name) preserves job membership
        let mut renamed_rule = initial_rule.clone();
        renamed_rule.name = "RuleARenamed".into();
        tracker.update_rules(&[renamed_rule]);
        assert_eq!(tracker.find_job_for_pid(pid), Some(rule_id));

        // Target edit (pattern changed to another exe) rebuilds job so old isolated helper is no longer matched
        let mut retargeted_rule = initial_rule;
        retargeted_rule.pattern = r"c:\nonexistent\other-app.exe".into();
        tracker.update_rules(&[retargeted_rule]);
        assert_eq!(tracker.find_job_for_pid(pid), None);
        assert!(tracker.resolve_pid(pid).is_none());
    }

    #[test]
    fn package_family_extraction_validation_and_rule_matching() {
        let pfn = extract_package_family_from_windowsapps_path(
            r"C:\Program Files\WindowsApps\Claude_1.1.799.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
        );
        assert_eq!(pfn.as_deref(), Some("claude_pzs8sxrjxfjjc"));
        assert!(is_valid_package_family_name("claude_pzs8sxrjxfjjc"));
        assert!(!is_valid_package_family_name("claude"));
        assert!(!is_valid_package_family_name(r"c:\windows\claude_pzs8sxrjxfjjc"));

        let tracker = ProcessTreeTracker::new();
        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "Claude".into(),
            enabled: true,
            match_mode: MatchMode::PackageFamily,
            pattern: "Claude_pzs8sxrjxfjjc".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let preset_id = Uuid::new_v4();
        tracker.update_rules_with_preset(&[rule], Some(preset_id));

        // Even after MSIX upgrades to a brand-new version directory, the same PackageFamilyName matches
        let upgraded_rec = ProcessRecord {
            pid: 777001,
            creation_time: 555,
            parent_pid: 4,
            exe_path: r"c:\program files\windowsapps\claude_2.0.100.0_x64__pzs8sxrjxfjjc\app\claude.exe".into(),
            exe_name: "claude.exe".into(),
            package_family_name: Some("claude_pzs8sxrjxfjjc".into()),
            kernel_package_family: true,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        let resolved = tracker.resolve_record(upgraded_rec).expect("match upgraded MSIX");
        assert_eq!(resolved.rule.id, rule_id);
    }

    #[test]
    fn resolve_record_caches_unmanaged_exe_info_when_rules_empty() {
        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[]);
        let rec = ProcessRecord {
            pid: 888001,
            creation_time: 777,
            parent_pid: 4,
            exe_path: r"c:\windows\system32\svchost.exe".into(),
            exe_name: "svchost.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        assert!(tracker.resolve_record(rec).is_none());
        assert_eq!(
            tracker.get_cached_exe_info(888001),
            Some((
                r"c:\windows\system32\svchost.exe".to_string(),
                "svchost.exe".to_string(),
                None
            ))
        );
    }

    #[test]
    fn resolve_pid_fast_cache_hits_and_invalidates_on_pid_reuse_and_epoch_changes() {
        let roots_epoch_guard = lock_registered_windowsapps_roots_epoch_write();
        let tracker = ProcessTreeTracker::new();
        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "Matched Test".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "fastpath-matched.exe".into(),
            include_children: false,
            kill_switch: false,
            action: antlane_common::RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let preset_id = Uuid::new_v4();
        tracker.update_rules_with_preset(&[rule], Some(preset_id));
        let epoch = tracker.policy_epoch.load(Ordering::Acquire);
        let roots_epoch = registered_windowsapps_roots_epoch();

        // 1. Seed matched record with valid creation_time and current epochs -> fast cache hit
        let matched_pid = 888_101;
        tracker.seed_process_for_test(ProcessRecord {
            pid: matched_pid,
            creation_time: 123_456,
            parent_pid: 4,
            exe_path: r"c:\tools\fastpath-matched.exe".into(),
            exe_name: "fastpath-matched.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: Some(rule_id),
            root_process_name: Some("parent.exe".into()),
            evaluated_epoch: epoch,
            evaluated_roots_epoch: roots_epoch,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        });
        let hit = tracker
            .resolve_pid_with_identity_query(
                matched_pid,
                |_, check_pfn| {
                    assert!(!check_pfn);
                    Some((123_456, PackageFamilyQuery::Unknown))
                },
                |_| panic!("slow path must not run on cache hit"),
            )
            .expect("matched fast-path cache hit");
        assert_eq!(hit.rule.id, rule_id);
        assert_eq!(hit.preset_id, Some(preset_id));
        assert_eq!(hit.creation_time, 123_456);
        assert_eq!(hit.exe_name, "fastpath-matched.exe");
        assert_eq!(hit.root_process_name.as_deref(), Some("parent.exe"));

        // 2. Dead/inaccessible process returns None immediately on fast path
        assert!(tracker
            .resolve_pid_with_identity_query(matched_pid, |_, _| None, |_| {
                panic!("slow path must not run when process exited")
            })
            .is_none());

        // 3. Seed unmatched record -> fast cache returns None without falling through
        let unmatched_pid = 888_102;
        tracker.seed_process_for_test(ProcessRecord {
            pid: unmatched_pid,
            creation_time: 654_321,
            parent_pid: 4,
            exe_path: r"c:\tools\unmatched.exe".into(),
            exe_name: "unmatched.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: epoch,
            evaluated_roots_epoch: roots_epoch,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        });
        let mut queried = false;
        assert!(tracker
            .resolve_pid_with_identity_query(
                unmatched_pid,
                |_, check_pfn| {
                    assert!(!check_pfn);
                    queried = true;
                    Some((654_321, PackageFamilyQuery::Unknown))
                },
                |_| panic!("slow path must not run on unmatched cache hit"),
            )
            .is_none());
        assert!(queried);

        // 4. creation_time == 0 must NOT hit the fast-path cache blindly
        let zero_ct_pid = 888_103;
        tracker.seed_process_for_test(ProcessRecord {
            pid: zero_ct_pid,
            creation_time: 0,
            parent_pid: 4,
            exe_path: r"c:\tools\zero-ct.exe".into(),
            exe_name: "zero-ct.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: Some(rule_id),
            root_process_name: None,
            evaluated_epoch: epoch,
            evaluated_roots_epoch: roots_epoch,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        });
        let mut zero_ct_queried = false;
        assert!(tracker
            .resolve_pid_with_identity_query(
                zero_ct_pid,
                |_, _| {
                    zero_ct_queried = true;
                    Some((0, PackageFamilyQuery::Unknown))
                },
                |_| None,
            )
            .is_none());
        assert!(
            !zero_ct_queried,
            "creation_time == 0 must skip fast ct-only cache check"
        );

        // 5. PID reuse (live creation_time mismatch) bypasses fast cache
        let mut reuse_queried = false;
        let mut reuse_slow_called = false;
        assert!(tracker
            .resolve_pid_with_identity_query(
                matched_pid,
                |_, _| {
                    reuse_queried = true;
                    Some((999_999, PackageFamilyQuery::Unknown))
                },
                |_| {
                    reuse_slow_called = true;
                    None
                },
            )
            .is_none());
        assert!(reuse_queried);
        assert!(reuse_slow_called);

        // 6. policy_epoch bump (update_rules) invalidates fast cache
        tracker.update_rules(&[AppRule {
            id: rule_id,
            name: "Matched Test Updated".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "fastpath-matched.exe".into(),
            include_children: false,
            kill_switch: false,
            action: antlane_common::RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        }]);
        let mut after_epoch_queried = false;
        assert!(tracker
            .resolve_pid_with_identity_query(
                matched_pid,
                |_, _| {
                    after_epoch_queried = true;
                    Some((123_456, PackageFamilyQuery::Unknown))
                },
                |_| None,
            )
            .is_none());
        assert!(
            !after_epoch_queried,
            "policy_epoch change must invalidate fast cache before calling ct query"
        );

        // 7. roots_epoch bump invalidates fast cache
        let epoch2 = tracker.policy_epoch.load(Ordering::Acquire);
        let roots_epoch2 = registered_windowsapps_roots_epoch();
        tracker.seed_process_for_test(ProcessRecord {
            pid: matched_pid,
            creation_time: 123_456,
            parent_pid: 4,
            exe_path: r"c:\tools\fastpath-matched.exe".into(),
            exe_name: "fastpath-matched.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: Some(rule_id),
            root_process_name: None,
            evaluated_epoch: epoch2,
            evaluated_roots_epoch: roots_epoch2,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        });
        bump_registered_windowsapps_roots_epoch_for_test(&roots_epoch_guard);
        let mut after_roots_queried = false;
        assert!(tracker
            .resolve_pid_with_identity_query(
                matched_pid,
                |_, _| {
                    after_roots_queried = true;
                    Some((123_456, PackageFamilyQuery::Unknown))
                },
                |_| None,
            )
            .is_none());
        assert!(
            !after_roots_queried,
            "roots_epoch change must invalidate fast cache before calling ct query"
        );
    }

    #[test]
    fn resolve_pid_fast_cache_re_evaluates_when_package_family_appears() {
        let _roots_epoch_guard = lock_registered_windowsapps_roots_epoch_read();
        let tracker = ProcessTreeTracker::new();
        let rule_id = Uuid::new_v4();
        tracker.update_rules(&[AppRule {
            id: rule_id,
            name: "Claude MSIX".into(),
            enabled: true,
            match_mode: MatchMode::PackageFamily,
            pattern: "claude_pzs8sxrjxfjjc".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        }]);

        let pid = 888_201;
        let base_rec = ProcessRecord {
            pid,
            creation_time: 777_888,
            parent_pid: 4,
            exe_path: r"c:\custom\claude.exe".into(),
            exe_name: "claude.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        assert!(tracker.resolve_record(base_rec.clone()).is_none());
        assert!(tracker.needs_package_family_recheck(pid));

        // While kernel PFN query is Unknown, check_pfn is requested and fast cache stays unmatched.
        let mut saw_check_pfn = false;
        assert!(tracker
            .resolve_pid_with_identity_query(
                pid,
                |_, check_pfn| {
                    saw_check_pfn = check_pfn;
                    Some((777_888, PackageFamilyQuery::Unknown))
                },
                |_| panic!("slow path must not run while PFN remains Unknown"),
            )
            .is_none());
        assert!(
            saw_check_pfn,
            "PackageFamily rule must request PFN re-check when cached PFN is unconfirmed"
        );
        assert!(tracker.needs_package_family_recheck(pid));

        // Once kernel PFN appears (without changing creation_time or roots_epoch), fast cache
        // MUST fall through to resolve_record and match the PackageFamily rule.
        let mut updated = base_rec;
        updated.package_family_name = Some("claude_pzs8sxrjxfjjc".into());
        updated.kernel_package_family = true;
        let mut slow_called = false;
        let resolved = tracker
            .resolve_pid_with_identity_query(
                pid,
                |_, check_pfn| {
                    assert!(check_pfn);
                    Some((
                        777_888,
                        PackageFamilyQuery::Packaged("claude_pzs8sxrjxfjjc".into()),
                    ))
                },
                |_| {
                    slow_called = true;
                    Some(updated)
                },
            )
            .expect("must fall through and match PackageFamily rule when PFN appears");
        assert!(slow_called);
        assert_eq!(resolved.rule.id, rule_id);
        assert!(!tracker.needs_package_family_recheck(pid));

        // ConfirmedUnpackaged (APPMODEL_ERROR_NO_PACKAGE) permanently clears needs_package_family_recheck
        // for the same (pid, creation_time) so normal desktop apps can cache direct UDP bypasses.
        let desktop_pid = 888_202;
        let desktop_rec = ProcessRecord {
            pid: desktop_pid,
            creation_time: 111_222,
            parent_pid: 4,
            exe_path: r"c:\tools\tailscaled.exe".into(),
            exe_name: "tailscaled.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        assert!(tracker.resolve_record(desktop_rec).is_none());
        assert!(tracker.needs_package_family_recheck(desktop_pid));
        assert!(tracker
            .resolve_pid_with_identity_query(
                desktop_pid,
                |_, check_pfn| {
                    assert!(check_pfn);
                    Some((111_222, PackageFamilyQuery::ConfirmedUnpackaged))
                },
                |_| panic!("slow path must not run on ConfirmedUnpackaged"),
            )
            .is_none());
        assert!(!tracker.needs_package_family_recheck(desktop_pid));
        assert!(tracker
            .resolve_pid_with_identity_query(
                desktop_pid,
                |_, check_pfn| {
                    assert!(!check_pfn, "ConfirmedUnpackaged process must skip PFN recheck");
                    Some((111_222, PackageFamilyQuery::Unknown))
                },
                |_| panic!("slow path must not run after ConfirmedUnpackaged"),
            )
            .is_none());
    }

    #[test]
    fn resolve_pid_fast_cache_re_evaluates_lower_priority_direct_when_higher_priority_package_family_block_appears() {
        let _roots_epoch_guard = lock_registered_windowsapps_roots_epoch_read();
        let tracker = ProcessTreeTracker::new();
        let block_rule_id = Uuid::new_v4();
        let direct_rule_id = Uuid::new_v4();
        tracker.update_rules(&[
            AppRule {
                id: block_rule_id,
                name: "PackageFamily Block".into(),
                enabled: true,
                match_mode: MatchMode::PackageFamily,
                pattern: "claude_pzs8sxrjxfjjc".into(),
                include_children: true,
                kill_switch: false,
                action: RuleAction::Block,
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
                target_scope: None,
            },
            AppRule {
                id: direct_rule_id,
                name: "ProcessName Direct".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "claude.exe".into(),
                include_children: false,
                kill_switch: false,
                action: RuleAction::Direct,
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
                target_scope: None,
            },
        ]);

        let pid = 888_205;
        let base_rec = ProcessRecord {
            pid,
            creation_time: 999_111,
            parent_pid: 4,
            exe_path: r"c:\custom\claude.exe".into(),
            exe_name: "claude.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };

        let first = tracker
            .resolve_record(base_rec.clone())
            .expect("must match lower-priority Direct rule while PFN is None");
        assert_eq!(first.rule.id, direct_rule_id);
        assert!(tracker.needs_package_family_recheck(pid));

        let mut saw_check_pfn = false;
        let second = tracker
            .resolve_pid_with_identity_query(
                pid,
                |_, check_pfn| {
                    saw_check_pfn = check_pfn;
                    Some((999_111, PackageFamilyQuery::Unknown))
                },
                |_| panic!("slow path must not run while PFN remains Unknown"),
            )
            .expect("keeps lower-priority Direct while PFN remains Unknown");
        assert!(saw_check_pfn);
        assert_eq!(second.rule.id, direct_rule_id);
        assert!(tracker.needs_package_family_recheck(pid));

        let mut updated = base_rec;
        updated.package_family_name = Some("claude_pzs8sxrjxfjjc".into());
        updated.kernel_package_family = true;
        let mut slow_called = false;
        let third = tracker
            .resolve_pid_with_identity_query(
                pid,
                |_, check_pfn| {
                    assert!(check_pfn);
                    Some((
                        999_111,
                        PackageFamilyQuery::Packaged("claude_pzs8sxrjxfjjc".into()),
                    ))
                },
                |_| {
                    slow_called = true;
                    Some(updated)
                },
            )
            .expect("must re-evaluate and match higher-priority PackageFamily Block");
        assert!(slow_called);
        assert_eq!(third.rule.id, block_rule_id);
        assert!(!tracker.needs_package_family_recheck(pid));
    }

    #[test]
    fn windowsapps_roots_query_registered_volumes_without_panic() {
        let roots = collect_windowsapps_roots();
        for root in &roots {
            assert!(root.is_dir());
        }
    }

    #[test]
    fn registered_windowsapps_fallback_ignores_unregistered_drive_dirs() {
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
                r"D:\WpSystem\S-1-5-21-1\WindowsApps\Claude_1.2.3.0_x64__pzs8sxrjxfjjc\Claude.exe",
                &roots
            )
            .as_deref(),
            Some("claude_pzs8sxrjxfjjc")
        );
        // Unregistered data-drive WindowsApps folder must not spoof an MSIX package identity
        assert_eq!(
            extract_registered_package_family_from_path_with_roots(
                r"E:\WindowsApps\Claude_1.2.3.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
                &roots
            ),
            None
        );
        // Nested WindowsApps directory inside another folder must also be ignored
        assert_eq!(
            extract_registered_package_family_from_path_with_roots(
                r"C:\Program Files\WindowsApps\Vendor\WindowsApps\Claude_1.2.3.0_x64__pzs8sxrjxfjjc\Claude.exe",
                &roots
            ),
            None
        );
    }

    #[test]
    fn running_process_cache_re_evaluates_when_package_family_appears_after_root_refresh() {
        let tracker = ProcessTreeTracker::new();
        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "Claude".into(),
            enabled: true,
            match_mode: MatchMode::PackageFamily,
            pattern: "claude_pzs8sxrjxfjjc".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let preset_id = Uuid::new_v4();
        tracker.update_rules_with_preset(&[rule], Some(preset_id));

        // 1. Before Appx volume refresh, path fallback yields package_family_name = None -> negative-cached.
        let mut live = ProcessRecord {
            pid: 777101,
            creation_time: 999,
            parent_pid: 4,
            exe_path: r"d:\wpsystem\s-1-5-21-1\windowsapps\claude_1.2.3.0_x64__pzs8sxrjxfjjc\app\claude.exe".into(),
            exe_name: "claude.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        assert!(tracker.resolve_record(live.clone()).is_none());

        // 2. Without restarting the process (same pid/creation_time) and without editing rules
        //    (same rules_epoch), package_family_name becomes known after volume cache refresh -> must match!
        live.package_family_name = Some("claude_pzs8sxrjxfjjc".into());
        let resolved = tracker
            .resolve_record(live)
            .expect("cached negative match must invalidate when package_family_name changes");
        assert_eq!(resolved.rule.id, rule_id);
    }

    #[test]
    fn windowsapps_root_cache_refreshes_on_ttl_expiry_and_bumps_epoch_on_change() {
        let cache = Mutex::new(None);
        let epoch = AtomicU64::new(0);
        let ttl = Duration::from_secs(60);
        let t0 = Instant::now();

        let (p0, e0) = refresh_windowsapps_root_cache_with(&cache, &epoch, ttl, t0, || {
            vec![PathBuf::from(r"C:\Program Files\WindowsApps")]
        });
        assert_eq!(e0, 0);
        assert_eq!(p0, vec![r"c:\program files\windowsapps\".to_string()]);

        // Before TTL expires, cache returns without calling fetch_roots or bumping epoch.
        let mut called_early = false;
        let (p1, e1) = refresh_windowsapps_root_cache_with(
            &cache,
            &epoch,
            ttl,
            t0 + Duration::from_secs(30),
            || {
                called_early = true;
                vec![]
            },
        );
        assert!(!called_early);
        assert_eq!(e1, 0);
        assert_eq!(p1, p0);

        // Once TTL expires and a new volume appears, epoch advances.
        let (p2, e2) = refresh_windowsapps_root_cache_with(
            &cache,
            &epoch,
            ttl,
            t0 + Duration::from_secs(61),
            || {
                vec![
                    PathBuf::from(r"C:\Program Files\WindowsApps"),
                    PathBuf::from(r"D:\WpSystem\WindowsApps"),
                ]
            },
        );
        assert_eq!(e2, 1);
        assert_eq!(p2.len(), 2);

        // After next TTL with identical volumes, epoch stays unchanged.
        let (_, e3) = refresh_windowsapps_root_cache_with(
            &cache,
            &epoch,
            ttl,
            t0 + Duration::from_secs(125),
            || {
                vec![
                    PathBuf::from(r"D:\WpSystem\WindowsApps"),
                    PathBuf::from(r"C:\Program Files\WindowsApps"),
                ]
            },
        );
        assert_eq!(e3, 1);
    }

    fn assign_to_external_job(pid: u32, kill_on_close: bool) -> OwnedJobHandle {
        use windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            assert!(!job.is_null(), "CreateJobObjectW failed");

            if kill_on_close {
                let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                assert_ne!(
                    SetInformationJobObject(
                        job,
                        JobObjectExtendedLimitInformation,
                        &limits as *const _ as *const c_void,
                        std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    ),
                    0,
                    "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed"
                );
            }

            let proc_handle = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA | PROCESS_TERMINATE,
                0,
                pid,
            );
            assert!(!proc_handle.is_null(), "OpenProcess failed for pid {pid}");
            let ok = AssignProcessToJobObject(job, proc_handle) != 0;
            let err = if ok { 0 } else { GetLastError() };
            CloseHandle(proc_handle);
            assert!(ok, "AssignProcessToJobObject(external) failed: win32 error {err}");

            OwnedJobHandle(job)
        }
    }

    #[test]
    fn rule_allocates_additional_nested_job_for_separate_parent_job_hierarchy() {
        let proc_a = test_support::IsolatedTestExe::spawn_idle("multi_job_a");
        let proc_b = test_support::IsolatedTestExe::spawn_idle("multi_job_b");
        let pid_a = proc_a.pid();
        let pid_b = proc_b.pid();

        let ext_job_a = assign_to_external_job(pid_a, true);
        let _ext_job_b = assign_to_external_job(pid_b, true);

        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "MultiHierarchy".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: proc_a.file_name(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let tracker = ProcessTreeTracker::new();
        let preset_id = Uuid::new_v4();
        tracker.update_rules_with_preset(&[rule], Some(preset_id));

        assert!(tracker.assign_pid_to_rule_job(pid_a, rule_id));
        assert!(tracker.assign_pid_to_rule_job(pid_b, rule_id));
        assert_eq!(tracker.find_job_for_pid(pid_a), Some(rule_id));
        assert_eq!(tracker.find_job_for_pid(pid_b), Some(rule_id));
        assert!(tracker.active_job_count() >= 2);

        drop(ext_job_a);
        drop(proc_a);
        for _ in 0..20 {
            tracker.refresh_snapshot();
            if tracker.active_job_count() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        assert_eq!(tracker.active_job_count(), 1);
        assert_eq!(tracker.find_job_for_pid(pid_b), Some(rule_id));
    }

    #[test]
    fn cap_deferred_process_retries_after_job_capacity_recovers() {
        let proc_a = test_support::IsolatedTestExe::spawn_idle("cap_defer_a");
        let pid_a = proc_a.pid();
        let ext_job_a = assign_to_external_job(pid_a, true);

        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "CappedJobRule".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: proc_a.normalized_path(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let mut tracker = ProcessTreeTracker::new();
        tracker.max_jobs_per_rule = 1;
        tracker.update_rules(std::slice::from_ref(&rule));
        assert_eq!(tracker.find_job_for_pid(pid_a), Some(rule_id));
        assert_eq!(tracker.active_job_count(), 1);

        let proc_b = test_support::IsolatedTestExe::spawn_idle("cap_defer_b");
        let pid_b = proc_b.pid();
        let _ext_job_b = assign_to_external_job(pid_b, true);

        assert!(!tracker.assign_pid_to_rule_job(pid_b, rule_id));
        assert_eq!(tracker.active_job_count(), 1);
        assert!(
            !tracker
                .job_assign_unassignable
                .iter()
                .any(|entry| entry.0 == pid_b && entry.2 == rule_id),
            "cap exhaustion must not mark pid {pid_b} permanently unassignable"
        );
        assert!(
            tracker
                .job_assign_cap_deferred
                .iter()
                .any(|entry| entry.0 == pid_b && entry.2 == rule_id),
            "expected pid {pid_b} and rule {rule_id} to be recorded in job_assign_cap_deferred"
        );
        assert!(
            tracker
                .job_assign_warned
                .iter()
                .any(|entry| entry.0 == pid_b && entry.2 == rule_id),
            "expected pid {pid_b} and rule {rule_id} to be recorded in job_assign_warned"
        );

        let unrelated_rule = AppRule {
            id: Uuid::new_v4(),
            name: "Unrelated".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "unrelated-nonexistent.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        tracker.update_rules(&[rule.clone(), unrelated_rule.clone()]);
        assert!(
            tracker
                .job_assign_cap_deferred
                .iter()
                .any(|entry| entry.0 == pid_b && entry.2 == rule_id),
            "unrelated rule update must preserve cap-deferred cache entry"
        );
        assert!(
            tracker
                .job_assign_warned
                .iter()
                .any(|entry| entry.0 == pid_b && entry.2 == rule_id),
            "unrelated rule update must preserve job_assign_warned entry"
        );

        // Once proc_a exits and refresh_snapshot reclaims its empty job, cap-deferred entries
        // for rule_id must be cleared so proc_b can succeed on retry.
        drop(ext_job_a);
        drop(proc_a);
        for _ in 0..20 {
            tracker.refresh_snapshot();
            if !tracker
                .job_assign_cap_deferred
                .iter()
                .any(|entry| entry.2 == rule_id)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            !tracker
                .job_assign_cap_deferred
                .iter()
                .any(|entry| entry.2 == rule_id),
            "capacity recovery must clear job_assign_cap_deferred for rule {rule_id}"
        );
        assert!(tracker.assign_pid_to_rule_job(pid_b, rule_id));
        assert_eq!(tracker.find_job_for_pid(pid_b), Some(rule_id));

        // Retargeting a rule must also clear cap-deferred and warned entries for that rule.
        tracker
            .job_assign_cap_deferred
            .insert((pid_b, 12345, rule_id));
        tracker.job_assign_warned.insert((pid_b, 12345, rule_id));
        let mut retargeted_rule = rule;
        retargeted_rule.pattern = r"c:\nonexistent\other-sandboxed.exe".into();
        tracker.update_rules(&[retargeted_rule, unrelated_rule]);
        assert!(
            !tracker
                .job_assign_cap_deferred
                .iter()
                .any(|entry| entry.2 == rule_id),
            "retargeting rule must clear its cap-deferred cache entry"
        );
        assert!(
            !tracker
                .job_assign_warned
                .iter()
                .any(|entry| entry.2 == rule_id),
            "retargeting rule must clear its job_assign_warned entry"
        );
    }

    #[test]
    fn stale_cached_creation_time_does_not_block_recycled_pid_job_assignment() {
        let proc_new = test_support::IsolatedTestExe::spawn_idle("pid_reuse");
        let pid = proc_new.pid();
        let live = query_live_process(pid).expect("query live process");
        assert_ne!(live.creation_time, 0);
        let stale_ct = live.creation_time.saturating_sub(100);

        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "PidReuse".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: proc_new.normalized_path(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let reset_job_so_pid_is_unassigned = |tracker: &ProcessTreeTracker| {
            let mut group = tracker.jobs.get_mut(&rule_id).expect("rule job group");
            group.jobs = vec![Arc::new(create_nested_job().expect("fresh nested job"))];
            drop(group);
            tracker.job_assign_assigned.clear();
            assert_eq!(tracker.find_job_for_pid(pid), None);
        };

        // 1. Direct assign_pid_to_rule_job must verify live creation_time, ignoring stale records.
        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(std::slice::from_ref(&rule));
        reset_job_so_pid_is_unassigned(&tracker);
        let mut stale_rec = live.clone();
        stale_rec.creation_time = stale_ct;
        tracker.records.insert(pid, stale_rec.clone());
        tracker.job_assign_unassignable.insert((pid, stale_ct, rule_id));

        assert!(tracker.assign_pid_to_rule_job(pid, rule_id));
        assert_eq!(tracker.find_job_for_pid(pid), Some(rule_id));

        // 2. resolve_record with fresh live.creation_time must not short-circuit via Step 2
        //    and must not be blocked by stale records in Step 3.
        let tracker2 = ProcessTreeTracker::new();
        tracker2.update_rules(std::slice::from_ref(&rule));
        reset_job_so_pid_is_unassigned(&tracker2);
        tracker2.records.insert(pid, stale_rec);
        tracker2
            .job_assign_unassignable
            .insert((pid, stale_ct, rule_id));

        let resolved = tracker2
            .resolve_record(live)
            .expect("resolve_record must match recycled pid");
        assert_eq!(resolved.rule.id, rule_id);
        assert_eq!(tracker2.find_job_for_pid(pid), Some(rule_id));
    }

    #[test]
    fn empty_job_recycled_on_demand_at_cap() {
        let proc_a = test_support::IsolatedTestExe::spawn_idle("cap_recycle_a");
        let pid_a = proc_a.pid();
        let ext_job_a = assign_to_external_job(pid_a, true);

        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "CapRecycle".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: proc_a.normalized_path(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let mut tracker = ProcessTreeTracker::new();
        tracker.max_jobs_per_rule = 1;
        tracker.update_rules(std::slice::from_ref(&rule));
        assert_eq!(tracker.find_job_for_pid(pid_a), Some(rule_id));
        assert_eq!(tracker.active_job_count(), 1);

        drop(ext_job_a);
        drop(proc_a);
        for _ in 0..20 {
            let active = tracker
                .jobs
                .get(&rule_id)
                .and_then(|v| v.jobs.first().and_then(|j| job_active_process_count(j)));
            if active == Some(0) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        let proc_b = test_support::IsolatedTestExe::spawn_idle("cap_recycle_b");
        let pid_b = proc_b.pid();
        let _ext_job_b = assign_to_external_job(pid_b, true);

        // Without calling refresh_snapshot, assign_pid_to_rule_job must prune the empty job
        // on demand when at max_jobs_per_rule and assign proc_b into a fresh nested job.
        assert!(tracker.assign_pid_to_rule_job(pid_b, rule_id));
        assert_eq!(tracker.active_job_count(), 1);
        assert_eq!(tracker.find_job_for_pid(pid_b), Some(rule_id));
    }

    #[test]
    fn retargeting_rule_bumps_generation_and_rejects_stale_job_registration() {
        let tracker = ProcessTreeTracker::new();
        let rule_id = Uuid::new_v4();
        let initial_rule = AppRule {
            id: rule_id,
            name: "RuleA".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"c:\nonexistent\app-a.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        tracker.update_rules(std::slice::from_ref(&initial_rule));
        let gen1 = tracker.jobs.get(&rule_id).expect("initial job group").generation;

        let mut renamed_rule = initial_rule.clone();
        renamed_rule.name = "RuleARenamed".into();
        tracker.update_rules(&[renamed_rule]);
        let gen2 = tracker.jobs.get(&rule_id).expect("renamed job group").generation;
        assert_eq!(gen2, gen1);

        let mut retargeted_rule = initial_rule;
        retargeted_rule.pattern = r"c:\nonexistent\app-b.exe".into();
        tracker.update_rules(&[retargeted_rule]);
        let gen3 = tracker
            .jobs
            .get(&rule_id)
            .expect("retargeted job group")
            .generation;
        assert!(gen3 > gen1);

        let stale_job = Arc::new(create_nested_job().expect("stale job"));
        assert_eq!(
            tracker.try_register_rule_job(&tracker.jobs, rule_id, gen1, Arc::clone(&stale_job)),
            JobRegisterOutcome::RuleChanged
        );
        let group = tracker.jobs.get(&rule_id).expect("retargeted job group");
        assert_eq!(group.jobs.len(), 1);
        assert!(!group.jobs.iter().any(|j| Arc::ptr_eq(j, &stale_job)));
    }

    #[test]
    fn stale_rule_snapshot_generation_is_rejected_before_job_assignment() {
        let proc_old = test_support::IsolatedTestExe::spawn_idle("stale_rule_gen");
        let pid = proc_old.pid();
        let rule_id = Uuid::new_v4();
        let old_rule = AppRule {
            id: rule_id,
            name: "OldTarget".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: proc_old.normalized_path(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(std::slice::from_ref(&old_rule));
        let old_gen = {
            let guard = tracker.rules.lock().unwrap();
            guard
                .entries
                .iter()
                .find(|entry| entry.rule.id == rule_id)
                .expect("old rule snapshot")
                .job_generation
        };
        assert_ne!(old_gen, 0);

        let mut new_rule = old_rule;
        new_rule.pattern = r"c:\nonexistent\app-new.exe".into();
        tracker.update_rules(&[new_rule]);
        assert_eq!(tracker.find_job_for_pid(pid), None);

        // Using the generation captured with the old rule snapshot (or 0 when initial job
        // creation failed) must NOT attach proc_old to the retargeted rule's new job group.
        assert!(!tracker.assign_pid_to_rule_job_inner(pid, None, rule_id, Some(old_gen)));
        assert!(!tracker.assign_pid_to_rule_job_inner(pid, None, rule_id, Some(0)));
        assert_eq!(tracker.find_job_for_pid(pid), None);
    }

    #[test]
    fn refresh_snapshot_clears_stale_cap_deferred_when_rule_already_has_free_capacity() {
        let proc_a = test_support::IsolatedTestExe::spawn_idle("spare_cap_holder");
        let pid_a = proc_a.pid();
        let _ext_job_a = assign_to_external_job(pid_a, true);

        let proc_x = test_support::IsolatedTestExe::spawn_idle("stale_cap_deferred");
        let pid_x = proc_x.pid();
        let live_x = query_live_process(pid_x).expect("query live process");
        assert_ne!(live_x.creation_time, 0);

        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "SpareCapacity".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: proc_a.normalized_path(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let mut tracker = ProcessTreeTracker::new();
        tracker.max_jobs_per_rule = 2;
        let preset_id = Uuid::new_v4();
        tracker.update_rules_with_preset(&[rule], Some(preset_id));
        assert_eq!(tracker.find_job_for_pid(pid_a), Some(rule_id));
        assert_eq!(tracker.active_job_count(), 1);

        // Simulate a late cap-deferred insertion after concurrent prune already opened a slot.
        // Note: the sole job is actively occupied by proc_a (cannot be pruned as empty).
        tracker
            .job_assign_cap_deferred
            .insert((pid_x, live_x.creation_time, rule_id));

        tracker.refresh_snapshot();
        assert_eq!(tracker.active_job_count(), 1);
        assert_eq!(tracker.find_job_for_pid(pid_a), Some(rule_id));
        assert!(
            !tracker
                .job_assign_cap_deferred
                .iter()
                .any(|entry| entry.0 == pid_x && entry.2 == rule_id),
            "refresh_snapshot must clear stale cap-deferred entry when rule already has free capacity"
        );
    }

    #[test]
    fn stale_epoch_parent_tombstone_match_is_not_inherited_after_retarget() {
        let tracker = ProcessTreeTracker::new();
        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "NewTarget".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"c:\apps\new-app.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let preset_id = Uuid::new_v4();
        tracker.update_rules_with_preset(&[rule], Some(preset_id));
        let current_epoch = tracker.rules.lock().unwrap().epoch;

        // Stale tombstone parent written with an older epoch and old exe path must NOT be inherited.
        tracker.insert_tombstone_for_test(ProcessRecord {
            pid: 999881,
            creation_time: 100,
            parent_pid: 4,
            exe_path: r"c:\apps\old-app.exe".into(),
            exe_name: "old-app.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: Some(rule_id),
            root_process_name: None,
            evaluated_epoch: current_epoch - 1,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: true,
            exited_at_ms: Some(current_unix_ms()),
        });

        let child = ProcessRecord {
            pid: 999882,
            creation_time: 200,
            parent_pid: 999881,
            exe_path: r"c:\windows\system32\curl.exe".into(),
            exe_name: "curl.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        assert!(tracker.resolve_record(child.clone()).is_none());

        // Same-epoch intermediate parent tombstone OR an ancestor directly matching current rules
        // must still be inherited properly.
        tracker.insert_tombstone_for_test(ProcessRecord {
            pid: 999883,
            creation_time: 110,
            parent_pid: 4,
            exe_path: r"c:\windows\system32\cmd.exe".into(),
            exe_name: "cmd.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: Some(rule_id),
            root_process_name: Some("new-app.exe".into()),
            evaluated_epoch: current_epoch,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: true,
            exited_at_ms: Some(current_unix_ms()),
        });
        let mut child_current = child.clone();
        child_current.pid = 999884;
        child_current.parent_pid = 999883;
        let resolved_current = tracker
            .resolve_record(child_current)
            .expect("same-epoch parent tombstone match must be inherited");
        assert_eq!(resolved_current.rule.id, rule_id);
        assert_eq!(
            resolved_current.root_process_name.as_deref(),
            Some("new-app.exe")
        );

        tracker.insert_tombstone_for_test(ProcessRecord {
            pid: 999885,
            creation_time: 120,
            parent_pid: 4,
            exe_path: r"c:\apps\new-app.exe".into(),
            exe_name: "new-app.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: current_epoch - 1,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: true,
            exited_at_ms: Some(current_unix_ms()),
        });
        let mut child_direct_parent = child;
        child_direct_parent.pid = 999886;
        child_direct_parent.parent_pid = 999885;
        let resolved_direct = tracker
            .resolve_record(child_direct_parent)
            .expect("ancestor directly matching current rule must still resolve");
        assert_eq!(resolved_direct.rule.id, rule_id);
        assert_eq!(
            resolved_direct.root_process_name.as_deref(),
            Some("new-app.exe")
        );
    }

    #[test]
    fn exited_tombstone_parent_does_not_attach_reused_live_pid_to_job_or_overwrite_record() {
        let reused_live = test_support::IsolatedTestExe::spawn_idle("tombstone_reused_pid");
        let reused_pid = reused_live.pid();
        let live_reused = query_live_process(reused_pid).expect("query reused live process");
        assert!(live_reused.creation_time > 200);

        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "ParentApp".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"c:\apps\parent-app.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let tracker = ProcessTreeTracker::new();
        let preset_id = Uuid::new_v4();
        tracker.update_rules_with_preset(&[rule], Some(preset_id));
        tracker.refresh_snapshot();
        assert_eq!(tracker.find_job_for_pid(reused_pid), None);

        // Insert an older exited tombstone sharing the same PID as the unrelated live process.
        tracker.insert_tombstone_for_test(ProcessRecord {
            pid: reused_pid,
            creation_time: live_reused.creation_time - 200,
            parent_pid: 4,
            exe_path: r"c:\apps\parent-app.exe".into(),
            exe_name: "parent-app.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: true,
            exited_at_ms: Some(current_unix_ms()),
        });

        let child = ProcessRecord {
            pid: 999890,
            creation_time: live_reused.creation_time - 100,
            parent_pid: reused_pid,
            exe_path: r"c:\windows\system32\curl.exe".into(),
            exe_name: "curl.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };

        let resolved = tracker
            .resolve_record(child)
            .expect("child of tombstone parent must still resolve");
        assert_eq!(resolved.rule.id, rule_id);
        assert_eq!(
            resolved.root_process_name.as_deref(),
            Some("parent-app.exe")
        );

        // The unrelated live process reusing reused_pid must NOT be attached to rule_id's Job
        // and its live ProcessRecord must NOT be overwritten by the exited tombstone.
        assert_eq!(tracker.find_job_for_pid(reused_pid), None);
        let live_entry = tracker
            .records
            .get(&reused_pid)
            .expect("live process record must remain");
        assert_eq!(live_entry.creation_time, live_reused.creation_time);
        assert!(!live_entry.exited);
    }

    #[test]
    fn reused_pid_with_stale_active_cache_parent_does_not_attach_live_pid_or_overwrite_record() {
        let reused_live =
            test_support::IsolatedTestExe::spawn_idle("active_cache_reused_pid");
        let reused_pid = reused_live.pid();
        let live_reused = query_live_process(reused_pid).expect("query reused live process");
        assert!(live_reused.creation_time > 200);

        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "ParentApp".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"c:\apps\parent-app.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let tracker = ProcessTreeTracker::new();
        let preset_id = Uuid::new_v4();
        tracker.update_rules_with_preset(&[rule], Some(preset_id));
        assert_eq!(tracker.find_job_for_pid(reused_pid), None);

        // Simulate the window before refresh_snapshot retires the exited parent:
        // records still holds the older parent with exited == false, while reused_pid now
        // belongs to the newer unrelated live process.
        tracker.records.insert(
            reused_pid,
            ProcessRecord {
                pid: reused_pid,
                creation_time: live_reused.creation_time - 200,
                parent_pid: 4,
                exe_path: r"c:\apps\parent-app.exe".into(),
                exe_name: "parent-app.exe".into(),
                package_family_name: None,
                kernel_package_family: false,
                cmdline: None,
                cwd: None,
                runtime_info_queried: false,
                matched_rule_id: None,
                root_process_name: None,
                evaluated_epoch: 0,
                evaluated_roots_epoch: 0,
                last_seen: Instant::now(),
                strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
                exited: false,
            exited_at_ms: None,
            },
        );

        let child = ProcessRecord {
            pid: 999891,
            creation_time: live_reused.creation_time - 100,
            parent_pid: reused_pid,
            exe_path: r"c:\windows\system32\curl.exe".into(),
            exe_name: "curl.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };

        let resolved = tracker
            .resolve_record(child)
            .expect("child of stale active-cache parent must still resolve");
        assert_eq!(resolved.rule.id, rule_id);
        assert_eq!(
            resolved.root_process_name.as_deref(),
            Some("parent-app.exe")
        );

        assert_eq!(tracker.find_job_for_pid(reused_pid), None);
        let cached_entry = tracker
            .records
            .get(&reused_pid)
            .expect("cached parent record must remain untouched");
        assert_eq!(cached_entry.matched_rule_id, None);
        drop(cached_entry);

        // A subsequent periodic snapshot + root attachment scan must still refuse to attach
        // the unrelated live process whose creation_time does not match the stale cached record.
        tracker.refresh_snapshot();
        tracker.attach_matching_running_roots();
        assert_eq!(tracker.find_job_for_pid(reused_pid), None);
    }

    #[test]
    fn overlapping_rule_jobs_prefer_highest_priority_rule_order() {
        let child = test_support::IsolatedTestExe::spawn_idle("overlap_job_order");
        let pid = child.pid();
        let exe_path = child.normalized_path();
        let dir_prefix = Path::new(&exe_path)
            .parent()
            .expect("parent dir")
            .to_string_lossy()
            .into_owned();

        let rule_exe = AppRule {
            id: Uuid::new_v4(),
            name: "ExeSpecific".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: exe_path,
            include_children: true,
            kill_switch: false,
            mihomo_target: Some("TargetA".into()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let rule_dir = AppRule {
            id: Uuid::new_v4(),
            name: "DirPrefix".into(),
            enabled: true,
            match_mode: MatchMode::DirectoryPrefix,
            pattern: dir_prefix,
            include_children: true,
            kill_switch: false,
            mihomo_target: Some("TargetB".into()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let tracker = ProcessTreeTracker::new();
        // Assign the process to BOTH rules' nested JobObjects.
        tracker.update_rules(&[rule_exe.clone(), rule_dir.clone()]);
        assert!(tracker.assign_pid_to_rule_job(pid, rule_exe.id));
        assert!(tracker.assign_pid_to_rule_job(pid, rule_dir.id));

        for _ in 0..8 {
            assert_eq!(tracker.find_job_for_pid(pid), Some(rule_exe.id));
            let resolved = tracker.resolve_pid(pid).expect("resolve overlapping pid");
            assert_eq!(resolved.rule.id, rule_exe.id);
        }

        // Flip rule precedence so DirPrefix comes first while both jobs still hold the PID.
        tracker.update_rules(&[rule_dir.clone(), rule_exe.clone()]);
        assert!(tracker.assign_pid_to_rule_job(pid, rule_exe.id));
        assert!(tracker.assign_pid_to_rule_job(pid, rule_dir.id));

        for _ in 0..8 {
            assert_eq!(tracker.find_job_for_pid(pid), Some(rule_dir.id));
            let resolved = tracker
                .resolve_pid(pid)
                .expect("resolve reordered overlapping pid");
            assert_eq!(resolved.rule.id, rule_dir.id);
        }
    }

    #[test]
    fn higher_priority_direct_block_rule_overrides_lower_priority_inherited_job() {
        let child = test_support::IsolatedTestExe::spawn_idle("direct_block_over_job");
        let pid = child.pid();
        let exe_path = child.normalized_path();
        let dir_prefix = Path::new(&exe_path)
            .parent()
            .expect("parent dir")
            .to_string_lossy()
            .into_owned();

        let block_rule = AppRule {
            id: Uuid::new_v4(),
            name: "BlockSpecificExe".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: exe_path,
            include_children: false,
            kill_switch: false,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Block,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let direct_dir_rule = AppRule {
            id: Uuid::new_v4(),
            name: "AllowDirWithJob".into(),
            enabled: true,
            match_mode: MatchMode::DirectoryPrefix,
            pattern: dir_prefix,
            include_children: true,
            kill_switch: false,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Direct,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[block_rule.clone(), direct_dir_rule.clone()]);
        assert!(tracker.assign_pid_to_rule_job(pid, direct_dir_rule.id));

        let resolved = tracker
            .resolve_pid(pid)
            .expect("direct block rule must win over lower-priority job");
        assert_eq!(resolved.rule.id, block_rule.id);
        assert!(matches!(resolved.rule.action, RuleAction::Block));
    }

    #[test]
    fn higher_priority_direct_proxy_rule_overrides_and_attaches_over_lower_priority_job() {
        let child = test_support::IsolatedTestExe::spawn_idle("direct_proxy_over_job");
        let pid = child.pid();
        let exe_path = child.normalized_path();
        let dir_prefix = Path::new(&exe_path)
            .parent()
            .expect("parent dir")
            .to_string_lossy()
            .into_owned();

        let high_proxy_rule = AppRule {
            id: Uuid::new_v4(),
            name: "HighPriorityProxy".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: exe_path,
            include_children: true,
            kill_switch: true,
            mihomo_target: Some("StrictTarget".into()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let low_direct_rule = AppRule {
            id: Uuid::new_v4(),
            name: "LowPriorityDirect".into(),
            enabled: true,
            match_mode: MatchMode::DirectoryPrefix,
            pattern: dir_prefix,
            include_children: true,
            kill_switch: false,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Direct,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[high_proxy_rule.clone(), low_direct_rule.clone()]);
        // Simulate process already sitting inside the lower-priority job without being attached to high_proxy_rule yet.
        assert!(tracker.assign_pid_to_rule_job(pid, low_direct_rule.id));

        let resolved = tracker
            .resolve_pid(pid)
            .expect("higher-priority direct proxy rule must win over lower-priority job");
        assert_eq!(resolved.rule.id, high_proxy_rule.id);
        assert_eq!(tracker.find_job_for_pid(pid), Some(high_proxy_rule.id));
    }

    #[test]
    fn higher_priority_inherited_job_still_wins_over_lower_priority_direct_rule() {
        let child = test_support::IsolatedTestExe::spawn_idle("high_job_over_low_direct");
        let pid = child.pid();
        let exe_path = child.normalized_path();

        let high_job_rule = AppRule {
            id: Uuid::new_v4(),
            name: "HighParentJob".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"c:\nonexistent\launcher.exe".into(),
            include_children: true,
            kill_switch: true,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let low_direct_rule = AppRule {
            id: Uuid::new_v4(),
            name: "LowDirectExe".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: exe_path,
            include_children: false,
            kill_switch: false,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            action: RuleAction::Direct,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[high_job_rule.clone(), low_direct_rule.clone()]);
        assert!(tracker.assign_pid_to_rule_job(pid, high_job_rule.id));

        let resolved = tracker
            .resolve_pid(pid)
            .expect("higher-priority inherited job must beat lower-priority direct rule");
        assert_eq!(resolved.rule.id, high_job_rule.id);
    }

    fn make_test_run_session(
        session_id: Uuid,
        root_pid: u32,
        root_creation_time: u64,
        root_exe_name: &str,
        include_children: bool,
        owner_client_pid: u32,
        owner_client_creation_time: u64,
    ) -> EphemeralRunSession {
        EphemeralRunSession {
            session_id,
            root_pid,
            root_creation_time,
            root_exe_path: format!(r"c:\tools\{root_exe_name}"),
            root_exe_name: root_exe_name.to_string(),
            rule: AppRule {
                id: session_id,
                name: format!("run: {root_exe_name}"),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: root_exe_name.to_string(),
                include_children,
                kill_switch: false,
                action: RuleAction::Proxy {
                    proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: Some("Japan".to_string()),
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
                target_scope: None,
            },
            owner_client_pid,
            owner_client_creation_time,
            owner_sid: vec![1, 2, 3, 4],
            detached: false,
            shim_name: None,
            created_at: Instant::now(),
        }
    }

    #[test]
    fn run_session_direct_match_rejects_pid_reuse_and_yields_to_persistent_rules() {
        let tracker = ProcessTreeTracker::new();
        let session_id = antlane_common::new_run_session_id();
        let root_pid = 880_100;
        let root_ct = 50_000;
        tracker.register_run_session(make_test_run_session(
            session_id,
            root_pid,
            root_ct,
            "curl.exe",
            true,
            770_100,
            40_000,
        ));

        let matching = ProcessRecord {
            pid: root_pid,
            creation_time: root_ct,
            parent_pid: 770_100,
            exe_path: r"c:\windows\system32\curl.exe".into(),
            exe_name: "curl.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        let resolved = tracker
            .resolve_record(matching.clone())
            .expect("matching (pid, creation_time) must resolve via run session");
        assert_eq!(resolved.rule.id, session_id);
        assert_eq!(resolved.root_process_name, None);

        // PID reuse with a different creation_time must NOT match the run session.
        let reused = ProcessRecord {
            creation_time: root_ct + 123,
            ..matching.clone()
        };
        assert!(tracker.resolve_record(reused).is_none());

        // Persistent rules (Block, Direct, Proxy) must ALWAYS override ephemeral run sessions.
        for action in [
            RuleAction::Block,
            RuleAction::Direct,
            RuleAction::Proxy {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
            },
        ] {
            let persistent_id = Uuid::new_v4();
            tracker.update_rules(&[AppRule {
                id: persistent_id,
                name: "PersistentCurl".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "curl.exe".into(),
                include_children: true,
                kill_switch: false,
                action: action.clone(),
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
                target_scope: None,
            }]);
            // update_rules must preserve active run sessions.
            assert_eq!(tracker.active_run_session_rules().len(), 1);
            let res = tracker
                .resolve_record(matching.clone())
                .expect("persistent rule must resolve");
            assert_eq!(res.rule.id, persistent_id);
        }

        // Removing persistent rules restores resolution to the preserved run session.
        tracker.update_rules(&[]);
        let restored = tracker
            .resolve_record(matching)
            .expect("preserved run session must apply once persistent rule is removed");
        assert_eq!(restored.rule.id, session_id);
    }

    #[test]
    fn run_session_child_inheritance_respects_include_children_and_tombstones() {
        let tracker = ProcessTreeTracker::new();
        let inherit_id = antlane_common::new_run_session_id();
        let no_inherit_id = antlane_common::new_run_session_id();

        let root_inherit_pid = 880_200;
        let root_inherit_ct = 10_000;
        tracker.register_run_session(make_test_run_session(
            inherit_id,
            root_inherit_pid,
            root_inherit_ct,
            "cmd.exe",
            true,
            770_200,
            5_000,
        ));
        // Exited intermediate launcher parent under the root session
        tracker.insert_tombstone_for_test(ProcessRecord {
            pid: 880_201,
            creation_time: 10_500,
            parent_pid: root_inherit_pid,
            exe_path: r"c:\tools\wrapper.exe".into(),
            exe_name: "wrapper.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: true,
            exited_at_ms: Some(current_unix_ms()),
        });
        tracker.insert_tombstone_for_test(ProcessRecord {
            pid: root_inherit_pid,
            creation_time: root_inherit_ct,
            parent_pid: 770_200,
            exe_path: r"c:\windows\system32\cmd.exe".into(),
            exe_name: "cmd.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: true,
            exited_at_ms: Some(current_unix_ms()),
        });

        let grandchild = ProcessRecord {
            pid: 880_202,
            creation_time: 11_000,
            parent_pid: 880_201,
            exe_path: r"c:\windows\system32\curl.exe".into(),
            exe_name: "curl.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        let resolved_grandchild = tracker
            .resolve_record(grandchild)
            .expect("grandchild must inherit run session through tombstone chain");
        assert_eq!(resolved_grandchild.rule.id, inherit_id);
        assert_eq!(
            resolved_grandchild.root_process_name.as_deref(),
            Some("cmd.exe")
        );

        // Session with include_children = false must NOT propagate to children.
        let root_no_child_pid = 880_300;
        let root_no_child_ct = 20_000;
        tracker.register_run_session(make_test_run_session(
            no_inherit_id,
            root_no_child_pid,
            root_no_child_ct,
            "launcher.exe",
            false,
            770_300,
            15_000,
        ));
        tracker.insert_tombstone_for_test(ProcessRecord {
            pid: root_no_child_pid,
            creation_time: root_no_child_ct,
            parent_pid: 770_300,
            exe_path: r"c:\tools\launcher.exe".into(),
            exe_name: "launcher.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: true,
            exited_at_ms: Some(current_unix_ms()),
        });
        let child_of_no_inherit = ProcessRecord {
            pid: 880_301,
            creation_time: 21_000,
            parent_pid: root_no_child_pid,
            exe_path: r"c:\windows\system32\curl.exe".into(),
            exe_name: "curl.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        assert!(tracker.resolve_record(child_of_no_inherit).is_none());
    }

    #[test]
    fn run_session_unregister_enforces_ownership_and_prune_tracks_live_root() {
        let tracker = ProcessTreeTracker::new();
        let owner_sid = query_process_user_sid(std::process::id()).expect("query current user sid");
        assert!(!owner_sid.is_empty());

        let child = test_support::IsolatedTestExe::spawn_idle("run_session_live");
        let child_pid = child.pid();
        let live = query_live_process(child_pid).expect("query live child");
        assert!(is_process_alive_with_creation_time(
            child_pid,
            live.creation_time
        ));

        let sid1 = antlane_common::new_run_session_id();
        let mut sess = make_test_run_session(
            sid1,
            child_pid,
            live.creation_time,
            &child.file_name(),
            true,
            11_111,
            22_222,
        );
        sess.owner_sid = owner_sid.clone();
        tracker.register_run_session(sess);

        assert_eq!(tracker.active_run_session_counts(&owner_sid), (1, 1));
        assert!(tracker.prune_exited_run_sessions().is_empty());

        // Non-elevated mismatched caller is rejected
        assert!(tracker
            .unregister_run_session(sid1, 99_999, 22_222, false)
            .is_err());
        assert!(tracker
            .unregister_run_session(sid1, 11_111, 33_333, false)
            .is_err());

        // Matching owner while root is still live retains the session instead of dropping protection early
        assert!(tracker
            .unregister_run_session(sid1, 11_111, 22_222, false)
            .expect("owner unregister returns Ok while live")
            .is_none());
        assert_eq!(tracker.active_run_session_counts(&owner_sid), (1, 1));

        // Once root and any headless conhost child exit, owner unregister removes the session cleanly
        drop(child);
        let mut removed = None;
        for _ in 0..80 {
            removed = tracker
                .unregister_run_session(sid1, 11_111, 22_222, false)
                .expect("owner unregister succeeds after exit");
            if removed.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let removed = removed.expect("session removed once exited");
        assert_eq!(removed.session_id, sid1);
        assert_eq!(tracker.active_run_session_counts(&owner_sid), (0, 0));

        // Dead root gets pruned automatically
        let dead_sid = antlane_common::new_run_session_id();
        tracker.register_run_session(make_test_run_session(
            dead_sid,
            999_777,
            12_345,
            "gone.exe",
            true,
            11_111,
            22_222,
        ));
        let pruned = tracker.prune_exited_run_sessions();
        assert_eq!(pruned.len(), 1);
        assert_eq!(pruned[0].session_id, dead_sid);
    }

    #[test]
    fn run_session_retained_after_root_exits_while_child_survives_and_reaped_on_child_exit() {
        let tracker = ProcessTreeTracker::new();
        let owner_sid = query_process_user_sid(std::process::id()).expect("query current user sid");
        let tmp_dir = std::env::temp_dir().join(format!("antlane_surviving_child_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let child_pid_file = tmp_dir.join("child.pid");
        let ping_exe = PathBuf::from(
            std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()),
        )
        .join("System32")
        .join("PING.EXE");
        let ping_out = tmp_dir.join("ping.out");

        let script = format!(
            "$p = Start-Process -FilePath '{}' -ArgumentList '-n','30','127.0.0.1' -NoNewWindow -RedirectStandardOutput '{}' -PassThru; Set-Content -LiteralPath '{}' -Value $p.Id -Encoding ASCII",
            ping_exe.to_string_lossy().replace('\'', "''"),
            ping_out.to_string_lossy().replace('\'', "''"),
            child_pid_file.to_string_lossy().replace('\'', "''"),
        );
        let mut launcher = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
            .spawn()
            .expect("spawn powershell launcher");
        let root_pid = launcher.id();
        let root_live = query_live_process(root_pid).expect("query launcher process");

        let sid = antlane_common::new_run_session_id();
        let mut sess = make_test_run_session(
            sid,
            root_pid,
            root_live.creation_time,
            &root_live.exe_name,
            true,
            55_555,
            66_666,
        );
        sess.root_exe_path = root_live.exe_path.clone();
        sess.rule.kill_switch = true;
        sess.owner_sid = owner_sid;
        tracker.register_run_session(sess);
        assert_eq!(
            tracker.active_run_protection(),
            ActiveRunProtection {
                has_proxy: true,
                has_strict: true,
            }
        );

        let status = launcher.wait().expect("wait launcher exit");
        assert!(status.success());

        let mut child_pid_opt = None;
        for _ in 0..80 {
            if let Ok(text) = std::fs::read_to_string(&child_pid_file) {
                if let Ok(parsed) = text.trim().parse::<u32>() {
                    if parsed > 4 {
                        child_pid_opt = Some(parsed);
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let child_pid = child_pid_opt.expect("child PID file written before launcher exited");
        let _child_live = query_live_process(child_pid).expect("surviving child must be live");

        // Launcher (root_pid) has exited, but child_pid is still running:
        // unregister and prune MUST retain the session and continue resolving child_pid.
        assert!(tracker
            .unregister_run_session(sid, 55_555, 66_666, false)
            .expect("unregister ok")
            .is_none());
        assert!(tracker.prune_exited_run_sessions().is_empty());
        assert_eq!(
            tracker.active_run_protection(),
            ActiveRunProtection {
                has_proxy: true,
                has_strict: true,
            }
        );
        let resolved_child = tracker
            .resolve_pid(child_pid)
            .expect("surviving child must still resolve to run session");
        assert_eq!(resolved_child.rule.id, sid);

        // Terminate surviving child and wait for OS exit
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, child_pid);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                windows_sys::Win32::System::Threading::TerminateProcess(h, 0);
                CloseHandle(h);
            }
        }
        let mut pruned = Vec::new();
        for _ in 0..80 {
            tracker.refresh_snapshot();
            pruned = tracker.prune_exited_run_sessions();
            if !pruned.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(pruned.len(), 1);
        assert_eq!(pruned[0].session_id, sid);
        assert_eq!(tracker.active_run_protection(), ActiveRunProtection::default());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn strict_run_session_guard_job_terminates_process_even_inside_outer_job() {
        let tracker = ProcessTreeTracker::new();
        let owner_sid = query_process_user_sid(std::process::id()).expect("query current user sid");
        let child = test_support::IsolatedTestExe::spawn_idle("strict_guard_outer_job");
        let pid = child.pid();
        let live = query_live_process(pid).expect("query live child");

        // Place child inside an outer non-kill job (simulating CLI ChildTreeWaitJob or terminal host job)
        let _outer_job = assign_to_external_job(pid, false);

        let sid = antlane_common::new_run_session_id();
        tracker
            .attach_strict_run_session_guard_job(sid, pid, live.creation_time, true)
            .expect("attach strict guard job inside outer job");
        let mut sess = make_test_run_session(
            sid,
            pid,
            live.creation_time,
            &child.file_name(),
            true,
            11_111,
            22_222,
        );
        sess.owner_sid = owner_sid;
        sess.rule.kill_switch = true;
        tracker.register_run_session(sess);

        assert!(is_process_alive_with_creation_time(pid, live.creation_time));
        let terminated = tracker.terminate_strict_run_sessions();
        assert!(terminated.all_terminated());
        assert_eq!(terminated.terminated_count, 1);
        assert_eq!(tracker.active_run_protection(), ActiveRunProtection::default());

        let mut exited = false;
        for _ in 0..80 {
            if !is_process_alive_with_creation_time(pid, live.creation_time) {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(exited, "guarded strict process must be terminated immediately");
    }

    #[test]
    fn strict_run_session_guard_job_drop_simulates_service_crash_and_no_children_works() {
        for include_children in [true, false] {
            let tracker = ProcessTreeTracker::new();
            let owner_sid =
                query_process_user_sid(std::process::id()).expect("query current user sid");
            let child = test_support::IsolatedTestExe::spawn_idle(if include_children {
                "strict_guard_drop_tree"
            } else {
                "strict_guard_drop_root"
            });
            let pid = child.pid();
            let live = query_live_process(pid).expect("query live child");
            let _outer_job = assign_to_external_job(pid, false);

            let sid = antlane_common::new_run_session_id();
            tracker
                .attach_strict_run_session_guard_job(
                    sid,
                    pid,
                    live.creation_time,
                    include_children,
                )
                .expect("attach strict guard job");
            let mut sess = make_test_run_session(
                sid,
                pid,
                live.creation_time,
                &child.file_name(),
                include_children,
                11_111,
                22_222,
            );
            sess.owner_sid = owner_sid;
            sess.rule.kill_switch = true;
            tracker.register_run_session(sess);
            assert!(is_process_alive_with_creation_time(pid, live.creation_time));

            // Dropping the tracker closes the service's guard job handle, simulating service crash
            drop(tracker);
            let mut exited = false;
            for _ in 0..80 {
                if !is_process_alive_with_creation_time(pid, live.creation_time) {
                    exited = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            assert!(
                exited,
                "dropping guard job (include_children={include_children}) must terminate strict root process"
            );
        }
    }

    #[test]
    fn strict_child_process_blocked_when_matching_persistent_direct_or_incompatible_rule() {
        let tracker = ProcessTreeTracker::new();
        tracker.set_block_ipv6_on_proxy(true);

        // Register persistent DIRECT rule for git.exe (does not match cmd.exe)
        let direct_git_rule = AppRule {
            id: Uuid::new_v4(),
            name: "DirectGit".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "git.exe".into(),
            include_children: true,
            kill_switch: false,
            action: antlane_common::RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        tracker.update_rules(&[direct_git_rule.clone()]);

        // Strict CLI run session rooted at cmd.exe (PID 600_000, no persistent rule on cmd.exe)
        let strict_sid = antlane_common::new_run_session_id();
        let mut strict_sess = make_test_run_session(
            strict_sid,
            600_000,
            100,
            "cmd.exe",
            true,
            599_000,
            50,
        );
        strict_sess.rule.kill_switch = true;
        tracker.register_run_session(strict_sess);

        // Unrelated git.exe outside strict session -> still resolves to Direct
        let unrelated_git = ProcessRecord {
            pid: 600_050,
            creation_time: 120,
            parent_pid: 4_000,
            exe_path: r"c:\program files\git\cmd\git.exe".into(),
            exe_name: "git.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        assert_eq!(
            tracker.resolve_record(unrelated_git).unwrap().rule.action,
            antlane_common::RuleAction::Direct
        );

        // git.exe spawned under strict cmd.exe -> MUST resolve to Block (both cold & cached fast path)
        let strict_git_child = ProcessRecord {
            pid: 600_001,
            creation_time: 150,
            parent_pid: 600_000,
            exe_path: r"c:\program files\git\cmd\git.exe".into(),
            exe_name: "git.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        let resolved_cold = tracker.resolve_record(strict_git_child.clone()).unwrap();
        assert_eq!(resolved_cold.rule.action, antlane_common::RuleAction::Block);
        let resolved_cached = tracker.resolve_record(strict_git_child.clone()).unwrap();
        assert_eq!(resolved_cached.rule.action, antlane_common::RuleAction::Block);

        // Non-strict CLI run session rooted at powershell.exe -> git.exe child keeps Direct
        let normal_sid = antlane_common::new_run_session_id();
        let mut normal_sess = make_test_run_session(
            normal_sid,
            700_000,
            100,
            "powershell.exe",
            true,
            699_000,
            50,
        );
        normal_sess.rule.kill_switch = false;
        tracker.register_run_session(normal_sess);
        let normal_git_child = ProcessRecord {
            pid: 700_001,
            creation_time: 150,
            parent_pid: 700_000,
            exe_path: r"c:\program files\git\cmd\git.exe".into(),
            exe_name: "git.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        assert_eq!(
            tracker.resolve_record(normal_git_child).unwrap().rule.action,
            antlane_common::RuleAction::Direct
        );

        // Live persistent rule change while strict session is active:
        // Adding a compatible Proxy+KillSwitch rule for cmd.exe allows Proxy when block_ipv6=true,
        // then flipping set_block_ipv6_on_proxy(false) immediately turns it into Block!
        let cmd_proxy_ks = AppRule {
            id: Uuid::new_v4(),
            name: "ProxyCmdKs".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "cmd.exe".into(),
            include_children: false,
            kill_switch: true,
            action: antlane_common::RuleAction::Proxy {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        tracker.update_rules(&[direct_git_rule, cmd_proxy_ks]);
        let strict_root_rec = ProcessRecord {
            pid: 600_000,
            creation_time: 100,
            parent_pid: 599_000,
            exe_path: r"c:\windows\system32\cmd.exe".into(),
            exe_name: "cmd.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        assert!(matches!(
            tracker.resolve_record(strict_root_rec.clone()).unwrap().rule.action,
            antlane_common::RuleAction::Proxy { .. }
        ));
        tracker.set_block_ipv6_on_proxy(false);
        assert_eq!(
            tracker.resolve_record(strict_root_rec).unwrap().rule.action,
            antlane_common::RuleAction::Block
        );
    }

    #[test]
    fn strict_child_resolving_first_caches_parent_with_strict_conflict_block() {
        let tracker = ProcessTreeTracker::new();
        let mut strict_root = test_support::IsolatedTestExe::spawn_idle("strict_root_cache");
        let root_pid = strict_root.pid();
        let root_live = query_live_process(root_pid).expect("query strict root process");

        let parent_file_name = strict_root.launch_idle_child("strict_parent_cache");
        let mut parent_pid_opt = None;
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(50));
            tracker.refresh_snapshot();
            for rec in tracker.records.iter() {
                if rec.parent_pid == root_pid && rec.exe_name == parent_file_name {
                    parent_pid_opt = Some(rec.pid);
                    break;
                }
            }
            if parent_pid_opt.is_some() {
                break;
            }
        }
        let parent_pid = parent_pid_opt.expect("strict root must spawn live idle parent child");
        let parent_live = query_live_process(parent_pid).expect("query live parent child");

        let direct_parent_rule = AppRule {
            id: Uuid::new_v4(),
            name: "DirectParentWithChildren".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: parent_file_name,
            include_children: true,
            kill_switch: false,
            action: antlane_common::RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        tracker.update_rules(&[direct_parent_rule]);

        let strict_sid = antlane_common::new_run_session_id();
        let mut strict_sess = make_test_run_session(
            strict_sid,
            root_pid,
            root_live.creation_time,
            &root_live.exe_name,
            true,
            root_live.parent_pid,
            1,
        );
        strict_sess.rule.kill_switch = true;
        tracker.register_run_session(strict_sess);

        let strict_git_grandchild = ProcessRecord {
            pid: 610_002,
            creation_time: parent_live.creation_time.saturating_add(1),
            parent_pid,
            exe_path: r"c:\program files\git\cmd\git.exe".into(),
            exe_name: "git.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };

        // Grandchild resolves first via branch 4 (`parent_direct`), which also populates
        // the live `parent_rec` in `self.records`.
        assert_eq!(
            tracker
                .resolve_record(strict_git_grandchild)
                .unwrap()
                .rule
                .action,
            antlane_common::RuleAction::Block
        );

        // Resolving `parent_live` immediately via fast cache hit MUST also return Block, not Direct.
        let cached_parent = tracker
            .records
            .get(&parent_pid)
            .expect("branch 4 must cache live parent record");
        assert!(cached_parent.strict_conflict_blocked);
        drop(cached_parent);
        assert_eq!(
            tracker.resolve_record(parent_live).unwrap().rule.action,
            antlane_common::RuleAction::Block
        );
    }

    #[test]
    fn strict_policy_compatibility_rejects_unsafe_split_lanes_and_blocks_runtime_match() {
        use antlane_common::{
            AppSplitLaneRule, SplitLaneCombineMode, SplitLaneMatchCriteria, SplitLaneTarget,
            BUILTIN_MIHOMO_PROXY_ID,
        };

        let make_lane = |enabled: bool, target: SplitLaneTarget| AppSplitLaneRule {
            id: Uuid::new_v4(),
            name: "Lane".into(),
            enabled,
            criteria: SplitLaneMatchCriteria {
                child_processes: vec!["git.exe".into()],
                domains: vec![],
                domain_presets: vec![],
                ip_targets: Vec::new(),
                ports: Vec::new(),
                combine_mode: SplitLaneCombineMode::Any,
            },
            target,
        };
        let base_rule = AppRule {
            id: Uuid::new_v4(),
            name: "CursorKS".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "cursor.exe".into(),
            include_children: true,
            kill_switch: true,
            action: antlane_common::RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some("PrimaryGroup".into()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: vec![],
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };

        // Enabled Direct / BuiltinAuto / DIRECT-or-empty Proxy split lanes are incompatible.
        let mut with_direct = base_rule.clone();
        with_direct.split_lanes = vec![make_lane(true, SplitLaneTarget::Direct)];
        assert_eq!(
            strict_persistent_rule_incompatibility(&with_direct, false, false, true),
            Some(StrictPersistentRuleIncompatibility::SplitLaneDirectOrAuto)
        );
        assert!(!is_persistent_rule_compatible_with_strict_policy(
            &with_direct,
            false,
            false,
            true
        ));

        let mut with_auto = base_rule.clone();
        with_auto.split_lanes = vec![make_lane(true, SplitLaneTarget::BuiltinAuto)];
        assert_eq!(
            strict_persistent_rule_incompatibility(&with_auto, false, false, true),
            Some(StrictPersistentRuleIncompatibility::SplitLaneDirectOrAuto)
        );

        let mut with_direct_proxy = base_rule.clone();
        with_direct_proxy.split_lanes = vec![make_lane(
            true,
            SplitLaneTarget::Proxy {
                mihomo_target: "DIRECT".into(),
            },
        )];
        assert_eq!(
            strict_persistent_rule_incompatibility(&with_direct_proxy, false, false, true),
            Some(StrictPersistentRuleIncompatibility::SplitLaneDirectOrEmptyProxyTarget)
        );

        let mut with_empty_proxy = base_rule.clone();
        with_empty_proxy.split_lanes = vec![make_lane(
            true,
            SplitLaneTarget::Proxy {
                mihomo_target: "   ".into(),
            },
        )];
        assert_eq!(
            strict_persistent_rule_incompatibility(&with_empty_proxy, false, false, true),
            Some(StrictPersistentRuleIncompatibility::SplitLaneDirectOrEmptyProxyTarget)
        );

        // Disabled unsafe split lanes and enabled non-direct Proxy split lanes remain compatible.
        let mut with_safe_and_disabled = base_rule.clone();
        with_safe_and_disabled.split_lanes = vec![
            make_lane(false, SplitLaneTarget::Direct),
            make_lane(false, SplitLaneTarget::BuiltinAuto),
            make_lane(
                true,
                SplitLaneTarget::Proxy {
                    mihomo_target: "BulkProxy".into(),
                },
            ),
        ];
        assert!(is_persistent_rule_compatible_with_strict_policy(
            &with_safe_and_disabled,
            false,
            false,
            true
        ));

        // Conditional (target_scope) rules allow unmatched traffic direct and are incompatible with --strict.
        let scope = antlane_common::FlowTargetCriteria {
            domains: vec!["+.example.com".into()],
            ..Default::default()
        };
        let mut cond_block = base_rule.clone();
        cond_block.action = RuleAction::Block;
        cond_block.kill_switch = false;
        cond_block.target_scope = Some(scope.clone());
        assert_eq!(
            strict_persistent_rule_incompatibility(&cond_block, false, false, true),
            Some(StrictPersistentRuleIncompatibility::TargetScopedRule)
        );
        assert!(!is_persistent_rule_compatible_with_strict_policy(
            &cond_block,
            false,
            false,
            true
        ));

        let mut cond_proxy = base_rule.clone();
        cond_proxy.action = RuleAction::Proxy {
            proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
        };
        cond_proxy.kill_switch = true;
        cond_proxy.target_scope = Some(scope);
        cond_proxy.split_lanes = vec![make_lane(true, SplitLaneTarget::Block)];
        cond_proxy.exit_guard = Some(antlane_common::RuleExitGuardConfig {
            enabled: true,
            ..Default::default()
        });
        assert_eq!(
            strict_persistent_rule_incompatibility(&cond_proxy, false, false, true),
            Some(StrictPersistentRuleIncompatibility::TargetScopedRule)
        );
        let synthesized = synthesize_strict_conflict_block_rule(&cond_proxy);
        assert_eq!(synthesized.action, RuleAction::Block);
        assert!(synthesized.kill_switch);
        assert!(synthesized.target_scope.is_none());
        assert!(synthesized.split_lanes.is_empty());
        assert!(synthesized.exit_guard.is_none());

        // Runtime strict session resolution converts an incompatible split-lane rule into Block.
        let tracker = ProcessTreeTracker::new();
        tracker.set_block_ipv6_on_proxy(true);
        tracker.update_rules(&[with_direct.clone()]);
        let strict_root_pid = 88401u32;
        let strict_sid = antlane_common::new_run_session_id();
        let mut sess = make_test_run_session(
            strict_sid,
            strict_root_pid,
            1000,
            "cmd.exe",
            true,
            99999,
            500,
        );
        sess.rule.kill_switch = true;
        tracker.register_run_session(sess);
        let child_rec = ProcessRecord {
            pid: 88402,
            parent_pid: strict_root_pid,
            creation_time: 1100,
            exe_path: r"c:\apps\cursor\cursor.exe".into(),
            exe_name: "cursor.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            exited: false,
            exited_at_ms: None,
        };
        let resolved = tracker.resolve_record(child_rec).expect("must resolve");
        assert_eq!(resolved.rule.action, antlane_common::RuleAction::Block);
    }

    #[test]
    fn terminate_strict_run_sessions_keeps_protection_when_termination_fails_and_verifies_order() {
        let tracker = ProcessTreeTracker::new();
        let owner_sid = query_process_user_sid(std::process::id()).expect("query current user sid");
        let child = test_support::IsolatedTestExe::spawn_idle("strict_terminate_order");
        let pid = child.pid();
        let live = query_live_process(pid).expect("query live child");
        let sid = antlane_common::new_run_session_id();
        tracker
            .attach_strict_run_session_guard_job(sid, pid, live.creation_time, true)
            .expect("attach strict guard job");
        let mut sess = make_test_run_session(
            sid,
            pid,
            live.creation_time,
            &child.file_name(),
            true,
            11_111,
            22_222,
        );
        sess.owner_sid = owner_sid;
        sess.rule.kill_switch = true;
        tracker.register_run_session(sess);

        // 1. Failing TerminateJobObject (returning 0 while process count > 0) keeps protection.
        let failed_report = tracker.terminate_strict_run_sessions_with(
            |_, _| 0,
            |_| Some(1),
            |_, _| UntrackedTerminationInit::Failed,
            |_, _| ProcessExitStatus::Alive,
            Duration::from_millis(10),
        );
        assert!(!failed_report.all_terminated());
        assert_eq!(failed_report.terminated_count, 0);
        assert_eq!(failed_report.failed_session_ids, vec![sid]);
        assert!(tracker.has_active_strict_run_sessions());
        assert!(tracker.active_run_protection().has_strict);

        // 2. Timed-out wait while active_count stays > 0 also fails and keeps protection.
        let timeout_report = tracker.terminate_strict_run_sessions_with(
            |_, _| 1,
            |_| Some(1),
            |_, _| UntrackedTerminationInit::Failed,
            |_, _| ProcessExitStatus::Alive,
            Duration::from_millis(15),
        );
        assert!(!timeout_report.all_terminated());
        assert_eq!(timeout_report.terminated_count, 0);
        assert_eq!(timeout_report.failed_session_ids, vec![sid]);
        assert!(tracker.has_active_strict_run_sessions());
        assert!(tracker.active_run_protection().has_strict);

        // 3. Real termination confirms exit BEFORE returning and clearing protection.
        let ok_report = tracker.terminate_strict_run_sessions();
        assert!(ok_report.all_terminated());
        assert_eq!(ok_report.terminated_count, 1);
        assert!(
            !is_process_alive_with_creation_time(pid, live.creation_time),
            "process must already be dead when terminate_strict_run_sessions returns"
        );
        assert_eq!(tracker.active_run_protection(), ActiveRunProtection::default());
        assert!(!tracker.has_active_strict_run_sessions());
    }

    #[test]
    fn terminate_strict_run_sessions_uses_global_deadline_across_many_sessions() {
        let tracker = ProcessTreeTracker::new();
        let owner_sid = query_process_user_sid(std::process::id()).expect("query current user sid");
        for idx in 0..16u32 {
            let sid = antlane_common::new_run_session_id();
            let job = create_strict_session_guard_job(true).expect("create dummy guard job");
            tracker.strict_session_guard_jobs.insert(sid, Arc::new(job));
            let mut sess = make_test_run_session(
                sid,
                720_000 + idx,
                100 + idx as u64,
                "cmd.exe",
                true,
                719_000,
                50,
            );
            sess.owner_sid = owner_sid.clone();
            sess.rule.kill_switch = true;
            tracker.register_run_session(sess);
        }

        let signaled = std::sync::atomic::AtomicUsize::new(0);
        let start = Instant::now();
        let report = tracker.terminate_strict_run_sessions_with(
            |_, _| {
                signaled.fetch_add(1, Ordering::SeqCst);
                1
            },
            |_| Some(1),
            |_, _| UntrackedTerminationInit::Failed,
            |_, _| ProcessExitStatus::Alive,
            Duration::from_millis(40),
        );
        let elapsed = start.elapsed();

        assert_eq!(signaled.load(Ordering::SeqCst), 16);
        assert_eq!(report.terminated_count, 0);
        assert_eq!(report.failed_session_ids.len(), 16);
        assert!(
            elapsed < Duration::from_millis(300),
            "expected shared global deadline across 16 sessions, took {:?}",
            elapsed
        );
        assert!(tracker.has_active_strict_run_sessions());
    }

    #[test]
    fn force_drop_strict_guard_jobs_for_shutdown_confirms_child_tree_and_reports_unconfirmed_timeout() {
        // 1. Live descendant in guard job whose root is already dead: KILL_ON_JOB_CLOSE must kill
        //    the descendant and wait until confirmed dead before returning empty surviving list.
        let tracker1 = ProcessTreeTracker::new();
        let owner_sid = query_process_user_sid(std::process::id()).expect("query current user sid");
        let child = test_support::IsolatedTestExe::spawn_idle("strict_shutdown_child");
        let child_pid = child.pid();
        let child_live = query_live_process(child_pid).expect("query live child");
        let sid1 = antlane_common::new_run_session_id();
        tracker1
            .attach_strict_run_session_guard_job(sid1, child_pid, child_live.creation_time, true)
            .expect("attach child to guard job");
        let mut sess1 = make_test_run_session(
            sid1,
            999_991,
            1,
            "cmd.exe",
            true,
            999_990,
            1,
        );
        sess1.owner_sid = owner_sid.clone();
        sess1.rule.kill_switch = true;
        tracker1.register_run_session(sess1);

        let surviving1 = tracker1.force_drop_strict_guard_jobs_for_shutdown();
        assert!(surviving1.is_empty());
        assert!(
            !is_process_alive_with_creation_time(child_pid, child_live.creation_time),
            "child inside dropped KILL_ON_JOB_CLOSE guard job must be dead on return"
        );
        assert!(!tracker1.has_active_strict_run_sessions());

        // 2. Untracked live process with no guard job: timeout reports surviving session ID.
        let tracker2 = ProcessTreeTracker::new();
        let untracked = test_support::IsolatedTestExe::spawn_idle("strict_shutdown_untracked");
        let untracked_pid = untracked.pid();
        let untracked_live = query_live_process(untracked_pid).expect("query untracked live");
        let sid2 = antlane_common::new_run_session_id();
        let mut sess2 = make_test_run_session(
            sid2,
            untracked_pid,
            untracked_live.creation_time,
            &untracked.file_name(),
            false,
            std::process::id(),
            1,
        );
        sess2.owner_sid = owner_sid;
        sess2.rule.kill_switch = true;
        tracker2.register_run_session(sess2);

        let surviving2 =
            tracker2.force_drop_strict_guard_jobs_for_shutdown_with_timeout(Duration::from_millis(25));
        assert_eq!(surviving2, vec![sid2]);
        assert!(!tracker2.has_active_strict_run_sessions());
    }

    #[test]
    fn probe_process_exit_status_distinguishes_alive_unconfirmed_and_confirmed_exited() {
        let cur_pid = std::process::id();
        let cur_live = query_live_process(cur_pid).expect("query self process");
        assert_eq!(
            probe_process_exit_status(cur_pid, cur_live.creation_time),
            ProcessExitStatus::Alive
        );
        // Zero expected_creation_time for a still-alive PID must stay Unconfirmed, not false exit.
        assert_eq!(
            probe_process_exit_status(cur_pid, 0),
            ProcessExitStatus::Unconfirmed
        );
        // Mismatched creation time proves PID reuse -> ConfirmedExited.
        assert_eq!(
            probe_process_exit_status(cur_pid, cur_live.creation_time.saturating_add(1)),
            ProcessExitStatus::ConfirmedExited
        );
        assert_eq!(probe_process_exit_status(0, 1), ProcessExitStatus::Unconfirmed);

        // Terminated process eventually yields ERROR_INVALID_PARAMETER / non-STILL_ACTIVE -> ConfirmedExited.
        let child = test_support::IsolatedTestExe::spawn_idle("probe_exit_status");
        let child_pid = child.pid();
        let child_live = query_live_process(child_pid).expect("query live child");
        drop(child);
        let mut confirmed = false;
        for _ in 0..40 {
            if probe_process_exit_status(child_pid, child_live.creation_time)
                == ProcessExitStatus::ConfirmedExited
            {
                confirmed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(confirmed, "exited child must yield ConfirmedExited");
    }

    #[test]
    fn query_job_pid_snapshot_treats_query_failure_and_truncated_list_as_unconfirmed() {
        let dummy_job = create_strict_session_guard_job(true).expect("create dummy job");

        // 1. Non-ERROR_MORE_DATA query failure -> Unconfirmed.
        let failed = query_job_pid_snapshot_with(
            &dummy_job,
            |_, _| (0, ERROR_ACCESS_DENIED),
            |pid| JobPidProbeResult::Track {
                pid,
                creation_time: 100,
            },
        );
        assert_eq!(failed, JobPidSnapshot::Unconfirmed);

        // 2. Partial list (`NumberOfProcessIdsInList < NumberOfAssignedProcesses`) -> retries then Unconfirmed.
        let truncated = query_job_pid_snapshot_with(
            &dummy_job,
            |_, buf| {
                let header = unsafe { &mut *(buf.as_mut_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()) };
                header.NumberOfAssignedProcesses = 2;
                header.NumberOfProcessIdsInList = 1;
                header.ProcessIdList[0] = 4321;
                (1, 0)
            },
            |pid| JobPidProbeResult::Track {
                pid,
                creation_time: 100,
            },
        );
        assert_eq!(truncated, JobPidSnapshot::Unconfirmed);

        // 3. ERROR_MORE_DATA followed by complete list -> Complete.
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let recovered = query_job_pid_snapshot_with(
            &dummy_job,
            |_, buf| {
                if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    let header =
                        unsafe { &mut *(buf.as_mut_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()) };
                    header.NumberOfAssignedProcesses = 2;
                    return (0, ERROR_MORE_DATA);
                }
                let header =
                    unsafe { &mut *(buf.as_mut_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()) };
                header.NumberOfAssignedProcesses = 2;
                header.NumberOfProcessIdsInList = 2;
                unsafe {
                    let list_ptr = std::ptr::addr_of_mut!(header.ProcessIdList).cast::<usize>();
                    *list_ptr.add(0) = 4321;
                    *list_ptr.add(1) = 4322;
                }
                (1, 0)
            },
            |pid| JobPidProbeResult::Track {
                pid,
                creation_time: 555,
            },
        );
        assert_eq!(
            recovered,
            JobPidSnapshot::Complete(vec![(4321, 555), (4322, 555)])
        );
    }

    #[test]
    fn force_drop_strict_guard_jobs_waits_and_reports_unconfirmed_snapshot_or_probe() {
        let owner_sid = query_process_user_sid(std::process::id()).expect("query current user sid");

        // (a) Snapshot fails (`Unconfirmed`) even with dead root -> waits until deadline & returns sid.
        let tracker1 = ProcessTreeTracker::new();
        let sid1 = antlane_common::new_run_session_id();
        let dummy1 = create_strict_session_guard_job(true).expect("create dummy job 1");
        tracker1.strict_session_guard_jobs.insert(sid1, Arc::new(dummy1));
        let mut sess1 = make_test_run_session(sid1, 999_991, 1, "cmd.exe", true, 999_990, 1);
        sess1.owner_sid = owner_sid.clone();
        sess1.rule.kill_switch = true;
        tracker1.register_run_session(sess1);

        let start1 = Instant::now();
        let surviving1 = tracker1.force_drop_strict_guard_jobs_for_shutdown_with(
            |_| JobPidSnapshot::Unconfirmed,
            probe_process_exit_status,
            Duration::from_millis(30),
        );
        assert_eq!(surviving1, vec![sid1]);
        assert!(start1.elapsed() >= Duration::from_millis(20));

        // (b) Snapshot has a tracked PID whose probe stays `Unconfirmed` -> waits & returns sid.
        let tracker2 = ProcessTreeTracker::new();
        let sid2 = antlane_common::new_run_session_id();
        let dummy2 = create_strict_session_guard_job(true).expect("create dummy job 2");
        tracker2.strict_session_guard_jobs.insert(sid2, Arc::new(dummy2));
        let mut sess2 = make_test_run_session(sid2, 999_992, 1, "cmd.exe", false, 999_990, 1);
        sess2.owner_sid = owner_sid;
        sess2.rule.kill_switch = true;
        tracker2.register_run_session(sess2);

        let start2 = Instant::now();
        let surviving2 = tracker2.force_drop_strict_guard_jobs_for_shutdown_with(
            |_| JobPidSnapshot::Complete(vec![(12_345, 0)]),
            |pid, _| {
                if pid == 12_345 {
                    ProcessExitStatus::Unconfirmed
                } else {
                    ProcessExitStatus::ConfirmedExited
                }
            },
            Duration::from_millis(30),
        );
        assert_eq!(surviving2, vec![sid2]);
        assert!(start2.elapsed() >= Duration::from_millis(20));
    }

    #[test]
    fn unregister_and_prune_retain_strict_session_when_exit_is_unconfirmed() {
        let tracker = ProcessTreeTracker::new();
        let owner_sid = query_process_user_sid(std::process::id()).expect("query current user sid");
        let child = test_support::IsolatedTestExe::spawn_idle("strict_cleanup_unconfirmed");
        let pid = child.pid();
        let live = query_live_process(pid).expect("query live child");
        let sid = antlane_common::new_run_session_id();
        tracker
            .attach_strict_run_session_guard_job(sid, pid, live.creation_time, false)
            .expect("attach strict no-children guard job");
        let mut sess = make_test_run_session(
            sid,
            pid,
            live.creation_time,
            &child.file_name(),
            false,
            11_111,
            22_222,
        );
        sess.owner_sid = owner_sid;
        sess.rule.kill_switch = true;
        tracker.register_run_session(sess);

        // 1. Root probe Unconfirmed (even with job count 0) must retain the session and guard job.
        assert!(tracker
            .unregister_run_session_with(
                sid,
                11_111,
                22_222,
                false,
                |_, _| ProcessExitStatus::Unconfirmed,
                |_| Some(0),
            )
            .unwrap()
            .is_none());
        assert!(tracker
            .prune_exited_run_sessions_with(|_, _| ProcessExitStatus::Unconfirmed, |_| Some(0))
            .is_empty());
        assert!(tracker.has_active_strict_run_sessions());
        assert!(is_process_alive_with_creation_time(pid, live.creation_time));

        // 2. Guard job count None or >0 (even if root probe says ConfirmedExited) must retain it.
        assert!(tracker
            .unregister_run_session_with(
                sid,
                11_111,
                22_222,
                false,
                |_, _| ProcessExitStatus::ConfirmedExited,
                |_| None,
            )
            .unwrap()
            .is_none());
        assert!(tracker
            .prune_exited_run_sessions_with(|_, _| ProcessExitStatus::ConfirmedExited, |_| None)
            .is_empty());
        assert!(tracker
            .prune_exited_run_sessions_with(|_, _| ProcessExitStatus::ConfirmedExited, |_| Some(1))
            .is_empty());
        assert!(tracker.has_active_strict_run_sessions());
        assert!(is_process_alive_with_creation_time(pid, live.creation_time));

        // 3. Once both root probe and guard job confirm exit, real cleanup prunes cleanly.
        drop(child);
        let mut pruned = Vec::new();
        for _ in 0..80 {
            pruned = tracker.prune_exited_run_sessions();
            if !pruned.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(pruned.len(), 1);
        assert_eq!(pruned[0].session_id, sid);
        assert!(!tracker.has_active_strict_run_sessions());
    }

    #[test]
    fn windows_system_process_exemption_and_non_system_boundaries() {
        let roots = build_windows_system_roots(
            Path::new(r"D:\WinOS"),
            Path::new(r"D:\ProgramData"),
            &[
                PathBuf::from(r"D:\Program Files"),
                PathBuf::from(r"D:\Program Files (x86)"),
            ],
        );

        // System root subdirectories & built-in components
        for sys_path in [
            r"D:\WinOS\System32\svchost.exe",
            r"\\?\D:\WinOS\System32\lsass.exe",
            r"d:/winos/syswow64/cmd.exe",
            r"D:\WinOS\WinSxS\amd64_foo\tiworker.exe",
            r"D:\WinOS\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchHost.exe",
            r"D:\WinOS\explorer.exe",
            r"D:\WinOS\System32\RuntimeBroker.exe",
            r"D:\WinOS\System32\Taskmgr.exe",
        ] {
            assert!(
                is_windows_system_process_with_roots(sys_path, "", None, &roots),
                "expected system path to be exempt: {sys_path}"
            );
        }

        // Windows Defender directories
        for defender_path in [
            r"D:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe",
            r"D:\Program Files\Windows Defender\MpCmdRun.exe",
        ] {
            assert!(
                is_windows_system_process_with_roots(defender_path, "", None, &roots),
                "expected Defender path to be exempt: {defender_path}"
            );
        }

        // Antlane own executables
        assert!(is_windows_system_process_with_roots(
            r"E:\Portable\antlane\antlane.exe",
            "antlane.exe",
            None,
            &roots
        ));
        assert!(is_windows_system_process_with_roots(
            r"D:\Program Files\Antlane\antlane-service.exe",
            "antlane-service.exe",
            None,
            &roots
        ));

        // Self exe path match
        assert!(is_windows_system_process_with_roots(
            r"E:\Custom\bin\helper.exe",
            "helper.exe",
            Some(r"e:\custom\bin\helper.exe"),
            &roots
        ));

        // Unreadable / PPL / empty or non-absolute paths -> exempt
        assert!(is_windows_system_process_with_roots("", "", None, &roots));
        assert!(is_windows_system_process_with_roots("   ", "", None, &roots));
        assert!(is_windows_system_process_with_roots("Registry", "Registry", None, &roots));

        // Non-system boundary: third-party apps, portable apps, WindowsApps (C:\ and multi-volume),
        // prefix spoofing, and path traversal escaping SystemRoot MUST remain controlled (NOT exempt).
        for controlled_path in [
            r"D:\Program Files\Mozilla Firefox\firefox.exe",
            r"D:\Program Files (x86)\Steam\steam.exe",
            r"C:\Users\alice\Desktop\portable-curl.exe",
            r"D:\Program Files\WindowsApps\Claude_1.1.799.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
            r"E:\WindowsApps\Microsoft.DesktopAppInstaller_1.24.0.0_x64__8wekyb3d8bbwe\winget.exe",
            r"E:\WpSystem\S-1-5-21-1\WindowsApps\App_1.0.0.0_x64__8wekyb3d8bbwe\app.exe",
            r"D:\WinOSFake\evil.exe",
            r"D:\WinOS\..\Users\alice\evil.exe",
            r"D:\ProgramData\Microsoft\Windows Defender\PlatformFake\evil.exe",
            r"D:\Program Files\Windows Defender Fake\evil.exe",
            r"C:\Windows\System32\svchost.exe", // different drive/root when SystemRoot is D:\WinOS
        ] {
            assert!(
                !is_windows_system_process_with_roots(controlled_path, "", None, &roots),
                "expected user/controlled path NOT to be exempt: {controlled_path}"
            );
        }

        // Dynamic system root resolution via GetSystemWindowsDirectoryW
        let resolved_sys_root = query_system_windows_directory();
        assert!(!resolved_sys_root.as_os_str().is_empty());
        let dynamic_svchost = resolved_sys_root.join("System32").join("svchost.exe");
        assert!(is_windows_system_process_path(
            &dynamic_svchost.to_string_lossy(),
            "svchost.exe"
        ));
    }

    #[test]
    fn process_tree_tracker_caches_system_process_status_and_respects_child_inheritance() {
        let tracker = ProcessTreeTracker::new();

        // PID <= 4 and self PID are always exempt
        assert!(tracker.is_windows_system_process(0));
        assert!(tracker.is_windows_system_process(4));
        assert!(tracker.is_windows_system_process(std::process::id()));

        // Unreadable / nonexistent PID -> exempt (PPL safety)
        assert!(tracker.is_windows_system_process(888_001));

        // Seed system process and non-system WindowsApps process into ProcessTreeTracker cache
        let sys_root = query_system_windows_directory();
        let cmd_path = sys_root.join("System32").join("cmd.exe");
        let sys_pid = 888_100;
        tracker.seed_process_for_test(ProcessRecord {
            pid: sys_pid,
            creation_time: 100,
            parent_pid: 4,
            exe_path: cmd_path.to_string_lossy().to_string(),
            exe_name: "cmd.exe".to_string(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        });
        assert!(tracker.is_windows_system_process(sys_pid));

        let wa_pid = 888_101;
        tracker.seed_process_for_test(ProcessRecord {
            pid: wa_pid,
            creation_time: 200,
            parent_pid: sys_pid, // spawned by system cmd.exe, no explicit rule inherited
            exe_path: r"C:\Program Files\WindowsApps\Claude_1.1.799.0_x64__pzs8sxrjxfjjc\app\Claude.exe".to_string(),
            exe_name: "claude.exe".to_string(),
            package_family_name: Some("claude_pzs8sxrjxfjjc".to_string()),
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        });
        // Without explicit rule inheritance, child uses its own path -> NOT exempt!
        assert!(!tracker.is_windows_system_process(wa_pid));
        let identity = tracker.get_cached_process_identity(wa_pid);
        assert!(!identity.is_windows_system_process);
        assert_eq!(identity.exe_name, "claude.exe");

        // When explicit AppRule (include_children: true) matches parent, child resolves explicit rule (Level 1)
        let rule_id = Uuid::new_v4();
        tracker.update_rules(&[AppRule {
            id: rule_id,
            name: "CmdProxy".to_string(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: cmd_path.to_string_lossy().to_string(),
            include_children: true,
            kill_switch: false,
            action: antlane_common::RuleAction::Proxy {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        }]);
        let child_resolved = tracker
            .resolve_record(ProcessRecord {
                pid: 888_102,
                creation_time: 250,
                parent_pid: sys_pid,
                exe_path: r"C:\Program Files\nodejs\node.exe".to_string(),
                exe_name: "node.exe".to_string(),
                package_family_name: None,
                kernel_package_family: false,
                cmdline: None,
                cwd: None,
                runtime_info_queried: false,
                matched_rule_id: None,
                strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
                root_process_name: None,
                evaluated_epoch: 0,
                evaluated_roots_epoch: 0,
                last_seen: Instant::now(),
                exited: false,
            exited_at_ms: None,
            })
            .expect("child of explicit AppRule with include_children must resolve");
        assert_eq!(child_resolved.rule.id, rule_id);
        assert!(!tracker.is_windows_system_process(888_102));
    }

    #[test]
    fn process_filter_precedence_and_lazy_runtime_query() {
        use antlane_common::ProcessFilterCombineMode;
        use std::sync::atomic::AtomicUsize;

        let tracker = ProcessTreeTracker::new();
        let broad_id = Uuid::new_v4();
        let filtered_id = Uuid::new_v4();
        let mk_rule = |id: Uuid, name: &str, filter: Option<ProcessRuntimeFilter>| AppRule {
            id,
            name: name.to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "node.exe".to_string(),
            include_children: false,
            kill_switch: true,
            action: antlane_common::RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: filter,
            target_scope: None,
        };

        // 1. When no rule has process_filter, query_runtime is NEVER invoked.
        tracker.update_rules(&[mk_rule(broad_id, "Node Broad", None)]);
        assert!(!tracker.has_runtime_filter_rules.load(Ordering::Acquire));
        let calls = AtomicUsize::new(0);
        let mk_rec = |pid: u32, ct: u64, exe_path: &str, exe_name: &str| ProcessRecord {
            pid,
            creation_time: ct,
            parent_pid: 4,
            exe_path: exe_path.to_string(),
            exe_name: exe_name.to_string(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        };
        let r0 = tracker
            .resolve_record_with_runtime_query(
                mk_rec(910_001, 100, r"c:\program files\nodejs\node.exe", "node.exe"),
                |_, _| {
                    calls.fetch_add(1, Ordering::Relaxed);
                    (Some("node.exe codex.js".into()), Some(r"C:\proj\".into()))
                },
            )
            .expect("broad rule matches");
        assert_eq!(r0.rule.id, broad_id);
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        // 2. Register broad rule FIRST and filtered rule SECOND.
        // Filtered rule must take precedence over broad rule for matching instances.
        let filter = ProcessRuntimeFilter {
            cmdline_patterns: vec!["codex".into()],
            cwd_prefixes: vec![r"C:\Work\AI\".into()],
            combine_mode: ProcessFilterCombineMode::All,
        };
        tracker.update_rules(&[
            mk_rule(broad_id, "Node Broad", None),
            mk_rule(filtered_id, "Node Codex", Some(filter)),
        ]);
        assert!(tracker.has_runtime_filter_rules.load(Ordering::Acquire));

        // Non-candidate exe (chrome.exe) must trigger zero runtime queries.
        let chrome_calls = AtomicUsize::new(0);
        assert!(tracker
            .resolve_record_with_runtime_query(
                mk_rec(910_002, 100, r"c:\apps\chrome.exe", "chrome.exe"),
                |_, _| {
                    chrome_calls.fetch_add(1, Ordering::Relaxed);
                    (None, None)
                },
            )
            .is_none());
        assert_eq!(chrome_calls.load(Ordering::Relaxed), 0);

        // Matching cmdline + CWD hits filtered_id even though broad_id was listed first.
        // Use the current process PID so `refresh_snapshot()` inside `update_rules()` keeps it live.
        let live_pid = std::process::id();
        let match_calls = AtomicUsize::new(0);
        let r1 = tracker
            .resolve_record_with_runtime_query(
                mk_rec(live_pid, 100, r"c:\program files\nodejs\node.exe", "node.exe"),
                |_, _| {
                    match_calls.fetch_add(1, Ordering::Relaxed);
                    (
                        Some(r#"node.exe C:\tools\codex\cli.js"#.into()),
                        Some(r"c:\work\ai\sub".into()),
                    )
                },
            )
            .expect("filtered rule matches");
        assert_eq!(r1.rule.id, filtered_id);
        assert_eq!(match_calls.load(Ordering::Relaxed), 1);

        // Non-matching cmdline falls through to broad_id.
        let r2 = tracker
            .resolve_record_with_runtime_query(
                mk_rec(910_004, 100, r"c:\program files\nodejs\node.exe", "node.exe"),
                |_, _| {
                    (
                        Some(r#"node.exe C:\tools\other.js"#.into()),
                        Some(r"c:\work\ai".into()),
                    )
                },
            )
            .expect("falls back to broad rule");
        assert_eq!(r2.rule.id, broad_id);

        // Cached runtime info survives rule reload for the same (pid, creation_time).
        tracker.update_rules(&[
            mk_rule(broad_id, "Node Broad", None),
            mk_rule(
                filtered_id,
                "Node Codex v2",
                Some(ProcessRuntimeFilter {
                    cmdline_patterns: vec!["codex".into()],
                    cwd_prefixes: vec![],
                    combine_mode: ProcessFilterCombineMode::All,
                }),
            ),
        ]);
        let r1_cached = tracker
            .resolve_record_with_runtime_query(
                mk_rec(live_pid, 100, r"c:\program files\nodejs\node.exe", "node.exe"),
                |_, _| panic!("should reuse cached cmdline/cwd"),
            )
            .expect("cached filtered rule matches");
        assert_eq!(r1_cached.rule.id, filtered_id);
    }

    #[test]
    fn higher_priority_block_overrides_lower_priority_filtered_job_inheritance() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction, BUILTIN_MIHOMO_PROXY_ID};

        let tracker = ProcessTreeTracker::new();
        let git_block_id = Uuid::new_v4();
        let node_codex_id = Uuid::new_v4();

        let git_block = AppRule {
            id: git_block_id,
            name: "Git Block".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "git.exe".into(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let node_codex = AppRule {
            id: node_codex_id,
            name: "Node Codex".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "node.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some("US".into()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["codex".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
            target_scope: None,
        };

        // Rule order MUST stay [git_block (idx 0), node_codex (idx 1)].
        tracker.update_rules(&[git_block.clone(), node_codex.clone()]);
        {
            let guard = tracker.rules.lock().unwrap();
            assert_eq!(guard.entries[0].rule.id, git_block_id);
            assert_eq!(guard.entries[1].rule.id, node_codex_id);
        }

        // Seed parent node.exe matching node_codex and assign current process PID to node_codex job
        // to simulate a child git.exe inheriting Rule 2's Job Object.
        let child_pid = std::process::id();
        let node_gen = tracker.jobs.get(&node_codex_id).map(|g| g.generation);
        tracker.assign_pid_to_rule_job_inner(child_pid, None, node_codex_id, node_gen);

        let git_rec = ProcessRecord {
            pid: child_pid,
            creation_time: 555_001,
            parent_pid: 4,
            exe_path: r"c:\program files\git\cmd\git.exe".into(),
            exe_name: "git.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        };
        let resolved = tracker
            .resolve_record_with_runtime_query(git_rec, |_, _| (None, None))
            .expect("git.exe must match Rule 1 Block despite inheriting Rule 2 Job");
        assert_eq!(resolved.rule.id, git_block_id);
        assert!(matches!(resolved.rule.action, RuleAction::Block));
    }

    #[test]
    fn find_direct_rule_for_record_matches_filtered_rules_consistently() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction, BUILTIN_MIHOMO_PROXY_ID};

        let broad_id = Uuid::new_v4();
        let filtered_id = Uuid::new_v4();
        let rules = vec![
            AppRule {
                id: broad_id,
                name: "Node Broad".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "node.exe".into(),
                include_children: false,
                kill_switch: false,
                action: RuleAction::Direct,
                mihomo_target: None,
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
                target_scope: None,
            },
            AppRule {
                id: filtered_id,
                name: "Node Codex Block".into(),
                enabled: true,
                match_mode: MatchMode::ProcessName,
                pattern: "node.exe".into(),
                include_children: true,
                kill_switch: true,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: Some("US".into()),
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: Some(ProcessRuntimeFilter {
                    cmdline_patterns: vec!["codex".into()],
                    cwd_prefixes: vec![r"C:\Work\".into()],
                    combine_mode: ProcessFilterCombineMode::All,
                }),
                target_scope: None,
            },
        ];

        let mut matching = ProcessRecord {
            pid: 920_001,
            creation_time: 100,
            parent_pid: 4,
            exe_path: r"c:\program files\nodejs\node.exe".into(),
            exe_name: "node.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        };
        let hit = find_direct_rule_for_record_with_runtime(&rules, &mut matching, |_, _| {
            (Some("node.exe codex".into()), Some(r"C:\Work\proj".into()))
        })
        .expect("filtered rule matches");
        assert_eq!(hit.id, filtered_id);

        let mut non_matching = ProcessRecord {
            pid: 920_002,
            creation_time: 100,
            parent_pid: 4,
            exe_path: r"c:\program files\nodejs\node.exe".into(),
            exe_name: "node.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        };
        let fallback =
            find_direct_rule_for_record_with_runtime(&rules, &mut non_matching, |_, _| {
                (Some("node.exe server.js".into()), Some(r"C:\Other".into()))
            })
            .expect("broad rule fallback");
        assert_eq!(fallback.id, broad_id);

        // Filtered-only rule must match on registration when cmdline/CWD matches and return None otherwise.
        let filtered_only = &rules[1..2];
        let mut reg_hit = ProcessRecord {
            pid: 920_003,
            creation_time: 100,
            parent_pid: 4,
            exe_path: r"c:\program files\nodejs\node.exe".into(),
            exe_name: "node.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        };
        assert_eq!(
            find_direct_rule_for_record_with_runtime(filtered_only, &mut reg_hit, |_, _| {
                (Some("node.exe codex".into()), Some(r"C:\Work\proj".into()))
            })
            .map(|r| r.id),
            Some(filtered_id)
        );
        let mut reg_miss = ProcessRecord {
            pid: 920_004,
            creation_time: 100,
            parent_pid: 4,
            exe_path: r"c:\program files\nodejs\node.exe".into(),
            exe_name: "node.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        };
        assert!(find_direct_rule_for_record_with_runtime(filtered_only, &mut reg_miss, |_, _| {
            (Some("node.exe other.js".into()), Some(r"C:\Other".into()))
        })
        .is_none());
    }

    #[test]
    fn real_job_hot_add_edit_delete_filtered_sibling_never_shadowed_by_broad_job() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};

        let tracker = ProcessTreeTracker::new();
        let broad_id = Uuid::new_v4();
        let filtered_id = Uuid::new_v4();
        let live_pid = std::process::id();

        let broad_rule = AppRule {
            id: broad_id,
            name: "Node Broad Direct".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "node.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let make_filtered = |pat: &str| AppRule {
            id: filtered_id,
            name: "Node Filtered Block".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "node.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: Some(ProcessRuntimeFilter {
                cmdline_patterns: vec![pat.into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
            target_scope: None,
        };
        let mk_node_rec = || ProcessRecord {
            pid: live_pid,
            creation_time: 777_100,
            parent_pid: 4,
            exe_path: r"c:\program files\nodejs\node.exe".into(),
            exe_name: "node.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: Some("node.exe codex.js".into()),
            cwd: None,
            runtime_info_queried: true,
            matched_rule_id: None,
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        };

        // Step 1: Load only broad Rule 1 and assign live PID to Rule 1's real Windows Job.
        tracker.update_rules(&[broad_rule.clone()]);
        let old_broad_gen = tracker
            .jobs
            .get(&broad_id)
            .expect("broad job created")
            .generation;
        let initial = tracker
            .resolve_record_with_runtime_query(mk_node_rec(), |_, _| {
                (Some("node.exe codex.js".into()), None)
            })
            .expect("matches broad rule initially");
        assert_eq!(initial.rule.id, broad_id);

        // Step 2 (Hot-add): add filtered Rule 2 targeting the same base ("node.exe").
        // Broad Rule 1's own target did not change, so its Job handle MUST be preserved
        // (protecting surviving children of already-exited parents).
        tracker.update_rules(&[broad_rule.clone(), make_filtered("codex")]);
        let new_broad_gen = tracker
            .jobs
            .get(&broad_id)
            .expect("broad job preserved")
            .generation;
        assert_eq!(
            old_broad_gen, new_broad_gen,
            "broad rule job must stay intact when same-base filtered sibling is added"
        );
        // Even though the PID is in Rule 1's preserved real Job, find_rule_job_for_pid_respecting_filter
        // skips same-base-target unfiltered Jobs when direct_match is a filtered rule, so Rule 2 wins!
        tracker.assign_pid_to_rule_job_inner(live_pid, None, broad_id, Some(new_broad_gen));
        let after_add = tracker
            .resolve_record_with_runtime_query(mk_node_rec(), |_, _| {
                (Some("node.exe codex.js".into()), None)
            })
            .expect("filtered rule must win on hot-add");
        assert_eq!(after_add.rule.id, filtered_id);
        assert!(matches!(after_add.rule.action, RuleAction::Block));

        // Step 3 (Hot-edit): edit Rule 2's filter so it no longer matches "codex".
        tracker.update_rules(&[broad_rule.clone(), make_filtered("other-script")]);
        let after_edit = tracker
            .resolve_record_with_runtime_query(mk_node_rec(), |_, _| {
                (Some("node.exe codex.js".into()), None)
            })
            .expect("must fall back to broad rule after edit");
        assert_eq!(after_edit.rule.id, broad_id);
        assert!(matches!(after_edit.rule.action, RuleAction::Direct));

        // Step 4 (Hot-delete): remove Rule 2 completely -> falls back to broad Rule 1.
        tracker.update_rules(&[broad_rule.clone()]);
        let after_delete = tracker
            .resolve_record_with_runtime_query(mk_node_rec(), |_, _| {
                (Some("node.exe codex.js".into()), None)
            })
            .expect("must fall back to broad rule after delete");
        assert_eq!(after_delete.rule.id, broad_id);
        assert!(matches!(after_delete.rule.action, RuleAction::Direct));

        // Step 5 (Inherited Job competition with NO direct match):
        // Child exe (e.g. curl.exe) in BOTH broad_id's Job (idx 0) and filtered_id's Job (idx 1)
        // must prefer filtered_id's Job because they share the same base target.
        tracker.update_rules(&[broad_rule, make_filtered("codex")]);
        let b_gen = tracker.jobs.get(&broad_id).unwrap().generation;
        let f_gen = tracker.jobs.get(&filtered_id).unwrap().generation;
        tracker.assign_pid_to_rule_job_inner(live_pid, None, broad_id, Some(b_gen));
        tracker.assign_pid_to_rule_job_inner(live_pid, None, filtered_id, Some(f_gen));
        let curl_child = ProcessRecord {
            pid: live_pid,
            creation_time: 777_200,
            parent_pid: 4,
            exe_path: r"c:\windows\system32\curl.exe".into(),
            exe_name: "curl.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        };
        let inherited = tracker
            .resolve_record_with_runtime_query(curl_child, |_, _| (None, None))
            .expect("inherited child must match a job");
        assert_eq!(inherited.rule.id, filtered_id);
    }

    #[test]
    fn surviving_child_keeps_broad_block_job_across_filtered_sibling_changes() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};

        struct KillPidOnDrop(u32);
        impl Drop for KillPidOnDrop {
            fn drop(&mut self) {
                unsafe {
                    let h = OpenProcess(PROCESS_TERMINATE, 0, self.0);
                    if !h.is_null() && h != INVALID_HANDLE_VALUE {
                        windows_sys::Win32::System::Threading::TerminateProcess(h, 0);
                        CloseHandle(h);
                    }
                }
            }
        }

        let mut parent = test_support::IsolatedTestExe::spawn_idle("surviving_broad");
        let parent_exe_name = parent.file_name();
        let parent_pid = parent.pid();

        let tracker = ProcessTreeTracker::new();
        let broad_id = Uuid::new_v4();
        let filtered_id = Uuid::new_v4();

        let broad_block = AppRule {
            id: broad_id,
            name: "Isolated Parent Broad Block".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: parent_exe_name.clone(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let make_filtered = |pat: &str| AppRule {
            id: filtered_id,
            name: "Isolated Parent Filtered Direct".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: parent_exe_name.clone(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: Some(ProcessRuntimeFilter {
                cmdline_patterns: vec![pat.into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
            target_scope: None,
        };

        tracker.update_rules(&[broad_block.clone()]);
        let broad_gen_initial = tracker
            .jobs
            .get(&broad_id)
            .expect("broad job created")
            .generation;
        tracker.assign_pid_to_rule_job_inner(parent_pid, None, broad_id, Some(broad_gen_initial));

        // Parent launches uniquely-named isolated child inside broad_id's real Job and exits.
        let (child_name, child_pid) = parent.launch_detached_sleeping_child_and_exit("surv_child");
        let _child_guard = KillPidOnDrop(child_pid);
        let child_live = query_live_process(child_pid).expect("isolated child must still be alive");
        assert_eq!(child_live.exe_name, child_name);

        let before = tracker
            .resolve_record_with_runtime_query(child_live.clone(), |_, _| (None, None))
            .expect("surviving child must match broad block rule initially");
        assert_eq!(before.rule.id, broad_id);
        assert!(matches!(before.rule.action, RuleAction::Block));

        // Hot-add unrelated same-base-target filtered rule: broad Job MUST stay intact!
        tracker.update_rules(&[broad_block.clone(), make_filtered("unrelated-codex-tag")]);
        assert_eq!(
            tracker.jobs.get(&broad_id).expect("broad job kept").generation,
            broad_gen_initial
        );
        let after_add = tracker
            .resolve_record_with_runtime_query(child_live.clone(), |_, _| (None, None))
            .expect("surviving child MUST still match broad block rule after hot-add");
        assert_eq!(after_add.rule.id, broad_id);
        assert!(matches!(after_add.rule.action, RuleAction::Block));

        // Hot-edit the filtered sibling: surviving child MUST still match broad Block rule!
        tracker.update_rules(&[broad_block.clone(), make_filtered("another-unrelated-tag")]);
        assert_eq!(
            tracker.jobs.get(&broad_id).expect("broad job kept").generation,
            broad_gen_initial
        );
        let after_edit = tracker
            .resolve_record_with_runtime_query(child_live.clone(), |_, _| (None, None))
            .expect("surviving child MUST still match broad block rule after hot-edit");
        assert_eq!(after_edit.rule.id, broad_id);

        // Hot-delete the filtered sibling: surviving child MUST still match broad Block rule!
        tracker.update_rules(&[broad_block]);
        assert_eq!(
            tracker.jobs.get(&broad_id).expect("broad job kept").generation,
            broad_gen_initial
        );
        let after_delete = tracker
            .resolve_record_with_runtime_query(child_live, |_, _| (None, None))
            .expect("surviving child MUST still match broad block rule after hot-delete");
        assert_eq!(after_delete.rule.id, broad_id);
    }

    #[test]
    fn live_parent_race_upgrades_child_from_broad_job_to_matching_filtered_sibling() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};

        let marker = format!("antlane-race-{}", Uuid::new_v4().simple());
        let mut parent = test_support::IsolatedTestExe::spawn_idle_with_marker("race_parent", &marker);
        let parent_exe_name = parent.file_name();
        let parent_pid = parent.pid();

        let tracker = ProcessTreeTracker::new();
        let broad_id = Uuid::new_v4();
        let filtered_id = Uuid::new_v4();

        let broad_rule = AppRule {
            id: broad_id,
            name: "Isolated Parent Broad Direct".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: parent_exe_name.clone(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let filtered_rule = AppRule {
            id: filtered_id,
            name: "Isolated Parent Filtered Block".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: parent_exe_name,
            include_children: true,
            kill_switch: true,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: Some(ProcessRuntimeFilter {
                cmdline_patterns: vec![marker],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
            target_scope: None,
        };

        tracker.update_rules(&[broad_rule.clone()]);
        let broad_gen = tracker.jobs.get(&broad_id).unwrap().generation;
        tracker.assign_pid_to_rule_job_inner(parent_pid, None, broad_id, Some(broad_gen));

        let child_name = parent.launch_idle_child("race_child");
        let child_pid = wait_for_child_pid_of_parent(parent_pid, &child_name);

        // Hot-add filtered rule while parent and child are both alive.
        tracker.update_rules(&[broad_rule, filtered_rule]);
        let child_live = query_live_process(child_pid).expect("isolated child alive");
        let resolved = tracker
            .resolve_record(child_live)
            .expect("child must resolve");
        assert_eq!(resolved.rule.id, filtered_id);
        assert!(matches!(resolved.rule.action, RuleAction::Block));
    }

    fn wait_for_child_pid_of_parent(parent_pid: u32, child_exe_name: &str) -> u32 {
        let target = child_exe_name.to_ascii_lowercase();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
            if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
                let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
                entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
                let mut found = None;
                unsafe {
                    if Process32FirstW(snap, &mut entry) != 0 {
                        loop {
                            let end = entry
                                .szExeFile
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(entry.szExeFile.len());
                            let name = String::from_utf16_lossy(&entry.szExeFile[..end])
                                .to_ascii_lowercase();
                            if name == target && entry.th32ParentProcessID == parent_pid {
                                found = Some(entry.th32ProcessID);
                                break;
                            }
                            if Process32NextW(snap, &mut entry) == 0 {
                                break;
                            }
                        }
                    }
                    CloseHandle(snap);
                }
                if let Some(pid) = found {
                    return pid;
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("child {child_exe_name} of parent {parent_pid} did not appear in time");
    }

    #[test]
    fn parity_a_hot_add_filtered_include_children_beats_broad_and_lower_child_rule() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};

        let make_rule = |id, name: &str, pat: String, inc: bool, action, filter| AppRule {
            id,
            name: name.into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: pat,
            include_children: inc,
            kill_switch: matches!(action, RuleAction::Block),
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: filter,
            target_scope: None,
        };

        let r1_id = Uuid::new_v4();
        let r2_id = Uuid::new_v4();
        let r3_id = Uuid::new_v4();

        // Cold-start tracker: load [R1, R2, R3], attach parent to R2's Job, then spawn child.
        let marker_c = format!("antlane-pa-cold-{}", Uuid::new_v4().simple());
        let mut p_cold = test_support::IsolatedTestExe::spawn_idle_with_marker("pa_cold", &marker_c);
        let cold_tracker = ProcessTreeTracker::new();
        let r2_cold = make_rule(
            r2_id,
            "Parent Filtered Block",
            p_cold.file_name(),
            true,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec![marker_c],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let r1_cold = make_rule(r1_id, "Parent Broad Direct", p_cold.file_name(), true, RuleAction::Direct, None);
        cold_tracker.update_rules(&[r1_cold.clone(), r2_cold.clone()]);
        assert_eq!(
            cold_tracker.resolve_record(query_live_process(p_cold.pid()).unwrap()).unwrap().rule.id,
            r2_id
        );
        let c_name_cold = p_cold.launch_idle_child("pa_cold_c");
        let c_pid_cold = wait_for_child_pid_of_parent(p_cold.pid(), &c_name_cold);
        let cold_rules = vec![
            r1_cold,
            r2_cold,
            make_rule(r3_id, "Child Block", c_name_cold, false, RuleAction::Block, None),
        ];
        cold_tracker.update_rules(&cold_rules);
        assert_eq!(
            cold_tracker.resolve_record(query_live_process(p_cold.pid()).unwrap()).unwrap().rule.id,
            r2_id
        );
        assert_eq!(
            cold_tracker.resolve_record(query_live_process(c_pid_cold).unwrap()).unwrap().rule.id,
            r2_id
        );

        // Hot-update tracker: load [R1, R3], put parent+child in R1's broad Job, then hot-add R2.
        let marker_h = format!("antlane-pa-hot-{}", Uuid::new_v4().simple());
        let mut p_hot = test_support::IsolatedTestExe::spawn_idle_with_marker("pa_hot", &marker_h);
        let r1_hot = make_rule(r1_id, "Parent Broad Direct", p_hot.file_name(), true, RuleAction::Direct, None);
        let r2_hot = make_rule(
            r2_id,
            "Parent Filtered Block",
            p_hot.file_name(),
            true,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec![marker_h],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let hot_tracker = ProcessTreeTracker::new();
        // Temporarily load [R1] first, assign parent to R1's Job, then launch child so child inherits R1's Job.
        hot_tracker.update_rules(&[r1_hot.clone()]);
        let r1_gen = hot_tracker.jobs.get(&r1_id).unwrap().generation;
        hot_tracker.assign_pid_to_rule_job_inner(p_hot.pid(), None, r1_id, Some(r1_gen));
        let c_name_hot = p_hot.launch_idle_child("pa_hot_c");
        let c_pid_hot = wait_for_child_pid_of_parent(p_hot.pid(), &c_name_hot);
        let r3_hot = make_rule(r3_id, "Child Block", c_name_hot, false, RuleAction::Block, None);
        hot_tracker.update_rules(&[r1_hot.clone(), r3_hot.clone()]);
        // Confirm child currently hits R1 (broad Direct Job) before hot-adding R2.
        assert_eq!(
            hot_tracker.resolve_record(query_live_process(c_pid_hot).unwrap()).unwrap().rule.id,
            r1_id
        );
        // Hot-add R2: parent and existing child MUST both switch to R2 (Block), matching cold start!
        hot_tracker.update_rules(&[r1_hot, r2_hot, r3_hot]);
        assert_eq!(
            hot_tracker.resolve_record(query_live_process(p_hot.pid()).unwrap()).unwrap().rule.id,
            r2_id
        );
        assert_eq!(
            hot_tracker.resolve_record(query_live_process(c_pid_hot).unwrap()).unwrap().rule.id,
            r2_id
        );
        // New descendant spawned after hot-add (spawned via interactive c_pid_hot's inherited stdin,
        // so it also proves grandchild inheritance of R2's Job!).
        let c2_name = p_hot.launch_idle_child("pa_hot_c2");
        let c2_pid = wait_for_child_pid_of_parent(c_pid_hot, &c2_name);
        assert_eq!(
            hot_tracker.resolve_record(query_live_process(c2_pid).unwrap()).unwrap().rule.id,
            r2_id
        );
    }

    #[test]
    fn parity_b_hot_add_filtered_self_only_disqualifies_broad_job_for_child() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};

        let make_rule = |id, name: &str, pat: String, inc: bool, action, filter| AppRule {
            id,
            name: name.into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: pat,
            include_children: inc,
            kill_switch: matches!(action, RuleAction::Block),
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: filter,
            target_scope: None,
        };

        let r1_id = Uuid::new_v4();
        let r2_id = Uuid::new_v4();
        let r3_id = Uuid::new_v4();

        // With R3 on child: both cold-start and hot-update must route child to R3 (Block).
        let marker = format!("antlane-pb-{}", Uuid::new_v4().simple());
        let mut parent = test_support::IsolatedTestExe::spawn_idle_with_marker("pb_hot", &marker);
        let r1 = make_rule(r1_id, "Parent Broad Direct", parent.file_name(), true, RuleAction::Direct, None);
        let r2 = make_rule(
            r2_id,
            "Parent Filtered Self Only",
            parent.file_name(),
            false,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec![marker.clone()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[r1.clone()]);
        let r1_gen = tracker.jobs.get(&r1_id).unwrap().generation;
        tracker.assign_pid_to_rule_job_inner(parent.pid(), None, r1_id, Some(r1_gen));
        let c_name = parent.launch_idle_child("pb_child");
        let c_pid = wait_for_child_pid_of_parent(parent.pid(), &c_name);
        let r3 = make_rule(r3_id, "Child Block", c_name, false, RuleAction::Block, None);

        // Hot-add R2 (include_children: false) + R3: child MUST hit R3 (Block), NOT stale R1!
        tracker.update_rules(&[r1.clone(), r2.clone(), r3]);
        assert_eq!(
            tracker.resolve_record(query_live_process(parent.pid()).unwrap()).unwrap().rule.id,
            r2_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(c_pid).unwrap()).unwrap().rule.id,
            r3_id
        );

        // Without R3 on child: child MUST resolve to None, NOT stale R1 (Direct)!
        tracker.update_rules(&[r1, r2]);
        assert!(tracker.resolve_record(query_live_process(c_pid).unwrap()).is_none());
    }

    #[test]
    fn parity_c_hot_add_lower_priority_filtered_sibling_respects_cross_target_child_block() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction, BUILTIN_MIHOMO_PROXY_ID};

        let make_rule = |id, name: &str, pat: String, inc: bool, action, filter| AppRule {
            id,
            name: name.into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: pat,
            include_children: inc,
            kill_switch: true,
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: filter,
            target_scope: None,
        };

        let r1_id = Uuid::new_v4();
        let r2_id = Uuid::new_v4();
        let r3_id = Uuid::new_v4();

        let marker = format!("antlane-pc-{}", Uuid::new_v4().simple());
        let mut parent = test_support::IsolatedTestExe::spawn_idle_with_marker("pc_hot", &marker);
        let r1 = make_rule(r1_id, "Parent Broad Direct", parent.file_name(), true, RuleAction::Direct, None);
        let r3 = make_rule(
            r3_id,
            "Parent Filtered Proxy",
            parent.file_name(),
            true,
            RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec![marker.clone()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );

        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[r1.clone()]);
        let r1_gen = tracker.jobs.get(&r1_id).unwrap().generation;
        tracker.assign_pid_to_rule_job_inner(parent.pid(), None, r1_id, Some(r1_gen));
        let c_name = parent.launch_idle_child("pc_child");
        let c_pid = wait_for_child_pid_of_parent(parent.pid(), &c_name);
        let r2 = make_rule(r2_id, "Child Block", c_name, false, RuleAction::Block, None);

        // Hot-add R2 (Child Block) and R3 (Parent Filtered Proxy at idx 2 > R2 idx 1).
        // Parent matches R3, while child MUST match R2 (Block) — matching cold start!
        tracker.update_rules(&[r1, r2, r3]);
        assert_eq!(
            tracker.resolve_record(query_live_process(parent.pid()).unwrap()).unwrap().rule.id,
            r3_id
        );
        let resolved_child = tracker
            .resolve_record(query_live_process(c_pid).unwrap())
            .expect("child must resolve");
        assert_eq!(resolved_child.rule.id, r2_id);
        assert!(matches!(resolved_child.rule.action, RuleAction::Block));
    }

    #[test]
    fn p1a_suppressed_broad_job_persists_after_parent_exit_and_reload() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};
        use std::io::Write;
        use std::process::{Command, Stdio};

        struct KillPidOnDrop(u32);
        impl Drop for KillPidOnDrop {
            fn drop(&mut self) {
                unsafe {
                    let h = OpenProcess(PROCESS_TERMINATE, 0, self.0);
                    if !h.is_null() && h != INVALID_HANDLE_VALUE {
                        windows_sys::Win32::System::Threading::TerminateProcess(h, 0);
                        CloseHandle(h);
                    }
                }
            }
        }

        let make_rule = |id, name: &str, pat: String, inc: bool, action, filter| AppRule {
            id,
            name: name.into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: pat,
            include_children: inc,
            kill_switch: matches!(action, RuleAction::Block),
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: filter,
            target_scope: None,
        };

        let dir = std::env::temp_dir().join(format!(
            "antlane_p1a_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let comspec = std::env::var_os("COMSPEC")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_file())
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let parent_name = format!("antlane_p1a_p_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let child_name = format!("antlane_p1a_c_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let parent_path = dir.join(&parent_name);
        let child_path = dir.join(&child_name);
        std::fs::copy(&comspec, &parent_path).unwrap();
        std::fs::copy(&comspec, &child_path).unwrap();

        let marker = format!("antlane-p1a-marker-{}", Uuid::new_v4().simple());
        let r1_id = Uuid::new_v4();
        let r2_id = Uuid::new_v4();
        let r3_id = Uuid::new_v4();
        let r1 = make_rule(r1_id, "Parent Broad Direct", parent_name.clone(), true, RuleAction::Direct, None);
        let r2 = make_rule(
            r2_id,
            "Parent Filtered Block SelfOnly",
            parent_name,
            false,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec![marker.clone()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let r3 = make_rule(r3_id, "Child Block", child_name.clone(), false, RuleAction::Block, None);

        // Load R1 + R3, start parent (with marker) -> detached sleeping child inside R1's Job.
        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[r1.clone(), r3.clone()]);
        let r1_gen = tracker.jobs.get(&r1_id).unwrap().generation;

        let mut parent = Command::new(&parent_path)
            .current_dir(&dir)
            .args(["/d", "/k", &format!("rem {marker}")])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn isolated p1a parent");
        let parent_pid = parent.id();
        tracker.assign_pid_to_rule_job_inner(parent_pid, None, r1_id, Some(r1_gen));

        // Spawn child while parent is STILL alive, keep parent alive until after hot-add R2!
        let mut p_stdin = parent.stdin.take().unwrap();
        let launch_line = format!(
            "start \"\" /b .\\{child_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 15\"\r\n"
        );
        p_stdin.write_all(launch_line.as_bytes()).unwrap();
        p_stdin.flush().unwrap();
        let child_pid = wait_for_child_pid_of_parent(parent_pid, &child_name);
        let _child_guard = KillPidOnDrop(child_pid);

        // Hot-add R2 (include_children: false) while parent+child are both alive.
        // Eager Job member scan MUST persist `Disqualified` for (child_pid, child_ct, r1_id, r1_gen).
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
        assert_eq!(
            tracker.jobs.get(&r1_id).unwrap().generation,
            r1_gen,
            "broad Job must stay intact"
        );

        // Now exit parent BEFORE child is ever resolved!
        p_stdin.write_all(b"exit\r\n").unwrap();
        p_stdin.flush().unwrap();
        drop(p_stdin);
        let status = parent.wait().expect("parent wait");
        assert!(status.success(), "parent must have exited cleanly");
        assert!(
            matches!(
                probe_process_exit_status(parent_pid, 0),
                ProcessExitStatus::ConfirmedExited
            ) || query_live_process(parent_pid).is_none(),
            "parent must have exited"
        );

        let child_live = query_live_process(child_pid).expect("child must still be alive");
        // Child MUST resolve to R3 (Block), NOT stale R1 (Direct)!
        let first = tracker
            .resolve_record(child_live.clone())
            .expect("child must resolve");
        assert_eq!(first.rule.id, r3_id);
        assert!(matches!(first.rule.action, RuleAction::Block));

        // Reload (R1, R2, R3) while parent is still exited: suppression MUST persist!
        tracker.update_rules(&[r1, r2, r3]);
        let after_reload = tracker
            .resolve_record(child_live)
            .expect("child must still resolve after reload");
        assert_eq!(after_reload.rule.id, r3_id);
        assert!(matches!(after_reload.rule.action, RuleAction::Block));

        drop(_child_guard);
        for _ in 0..20 {
            if std::fs::remove_dir_all(&dir).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn p1b_nearest_same_base_ancestor_owns_broad_job_blocks_grandparent_bleed() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};

        let make_rule = |id, name: &str, pat: String, inc: bool, action, filter| AppRule {
            id,
            name: name.into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: pat,
            include_children: inc,
            kill_switch: matches!(action, RuleAction::Block),
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: filter,
            target_scope: None,
        };

        let marker = format!("antlane-p1b-{}", Uuid::new_v4().simple());
        let mut gp = test_support::IsolatedTestExe::spawn_idle_with_marker("p1b_node", &marker);
        let node_name = gp.file_name();
        let gp_pid = gp.pid();

        let r1_id = Uuid::new_v4();
        let r2_id = Uuid::new_v4();
        let r3_id = Uuid::new_v4();

        let r1 = make_rule(r1_id, "Node Broad Block", node_name.clone(), true, RuleAction::Block, None);
        let r2 = make_rule(
            r2_id,
            "Node Filtered Block SelfOnly",
            node_name.clone(),
            false,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec![marker.clone()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );

        // Start with [R1] so all three enter R1's real Job cleanly.
        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[r1.clone()]);
        let r1_gen = tracker.jobs.get(&r1_id).unwrap().generation;
        tracker.assign_pid_to_rule_job_inner(gp_pid, None, r1_id, Some(r1_gen));

        // Grandparent (with marker) launches middle parent (same node_name, NO marker).
        gp.send_stdin_line(&format!(".\\{node_name} /d\r\n"));
        let mid_pid = wait_for_child_pid_of_parent(gp_pid, &node_name);

        // Middle parent (inheriting stdin) launches grandchild (distinct isolated exe).
        let gc_name = gp.launch_idle_child("p1b_gc");
        let gc_pid = wait_for_child_pid_of_parent(mid_pid, &gc_name);
        let r3 = make_rule(r3_id, "Grandchild Direct", gc_name, false, RuleAction::Direct, None);

        // Hot-add R2 (self-only filtered Block on grandparent):
        // Grandparent = R2 (Block), Middle parent = R1 (Block), Grandchild = R1 (Block, NOT R3 Direct!).
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
        assert_eq!(
            tracker.resolve_record(query_live_process(gp_pid).unwrap()).unwrap().rule.id,
            r2_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(mid_pid).unwrap()).unwrap().rule.id,
            r1_id
        );
        let gc_hot = tracker
            .resolve_record(query_live_process(gc_pid).unwrap())
            .expect("grandchild must resolve");
        assert_eq!(gc_hot.rule.id, r1_id);
        assert!(matches!(gc_hot.rule.action, RuleAction::Block));

        // Verify cold-start parity on a fresh tracker with [R1, R2, R3]:
        // resolve gp (R2) and mid (R1, attaching mid's Job) before gc spawns so gc inherits R1's Job.
        let mut gp_cold =
            test_support::IsolatedTestExe::spawn_idle_with_marker("p1b_cold_node", &marker);
        let cold_node_name = gp_cold.file_name();
        let cold_r1 = make_rule(r1_id, "Node Broad Block", cold_node_name.clone(), true, RuleAction::Block, None);
        let cold_r2 = make_rule(
            r2_id,
            "Node Filtered Block SelfOnly",
            cold_node_name.clone(),
            false,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec![marker.clone()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let cold = ProcessTreeTracker::new();
        cold.update_rules(&[cold_r1.clone(), cold_r2.clone()]);
        assert_eq!(
            cold.resolve_record(query_live_process(gp_cold.pid()).unwrap()).unwrap().rule.id,
            r2_id
        );
        gp_cold.send_stdin_line(&format!(".\\{cold_node_name} /d\r\n"));
        let mid_cold_pid = wait_for_child_pid_of_parent(gp_cold.pid(), &cold_node_name);
        assert_eq!(
            cold.resolve_record(query_live_process(mid_cold_pid).unwrap()).unwrap().rule.id,
            r1_id
        );
        let gc_cold_name = gp_cold.launch_idle_child("p1b_cold_gc");
        let gc_cold_pid = wait_for_child_pid_of_parent(mid_cold_pid, &gc_cold_name);
        let cold_r3 = make_rule(r3_id, "Grandchild Direct", gc_cold_name, false, RuleAction::Direct, None);
        cold.update_rules(&[cold_r1, cold_r2, cold_r3]);
        assert_eq!(
            cold.resolve_record(query_live_process(gp_cold.pid()).unwrap()).unwrap().rule.id,
            r2_id
        );
        assert_eq!(
            cold.resolve_record(query_live_process(mid_cold_pid).unwrap()).unwrap().rule.id,
            r1_id
        );
        let gc_cold = cold
            .resolve_record(query_live_process(gc_cold_pid).unwrap())
            .expect("grandchild must resolve on cold start");
        assert_eq!(gc_cold.rule.id, r1_id);
        assert!(matches!(gc_cold.rule.action, RuleAction::Block));
    }

    struct KillPidOnDrop(u32);
    impl Drop for KillPidOnDrop {
        fn drop(&mut self) {
            unsafe {
                let h = OpenProcess(PROCESS_TERMINATE, 0, self.0);
                if !h.is_null() && h != INVALID_HANDLE_VALUE {
                    windows_sys::Win32::System::Threading::TerminateProcess(h, 0);
                    CloseHandle(h);
                }
            }
        }
    }

    #[test]
    fn filtered_over_filtered_superseding_job_and_reload_persistence() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};
        use std::io::Write;
        use std::process::{Command, Stdio};

        let make_rule = |id, name: &str, pat: String, inc: bool, action, filter| AppRule {
            id,
            name: name.into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: pat,
            include_children: inc,
            kill_switch: matches!(action, RuleAction::Block),
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: filter,
            target_scope: None,
        };

        let dir = std::env::temp_dir().join(format!(
            "antlane_fof_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let comspec = std::env::var_os("COMSPEC")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_file())
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let parent_name = format!("antlane_fof_p_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let child_name = format!("antlane_fof_c_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let parent_path = dir.join(&parent_name);
        let child_path = dir.join(&child_name);
        std::fs::copy(&comspec, &parent_path).unwrap();
        std::fs::copy(&comspec, &child_path).unwrap();

        let r1_id = Uuid::new_v4();
        let r2_id = Uuid::new_v4();
        let r3_id = Uuid::new_v4();

        // R1: parent cmdline contains "review_example" -> Block, include_children: false
        // R2: parent cmdline contains "example"        -> Direct, include_children: true
        // R3: child exe                                -> Block, include_children: false
        let r1 = make_rule(
            r1_id,
            "Parent ReviewExample Block SelfOnly",
            parent_name.clone(),
            false,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["review_example".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let r2 = make_rule(
            r2_id,
            "Parent Example Direct WithChildren",
            parent_name.clone(),
            true,
            RuleAction::Direct,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["example".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let r3 = make_rule(r3_id, "Child Block", child_name.clone(), false, RuleAction::Block, None);

        // Hot-update scenario: load R2 + R3, start parent (--review_example) + child (both enter R2's Job).
        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[r2.clone(), r3.clone()]);
        let r2_gen = tracker.jobs.get(&r2_id).unwrap().generation;

        let mut parent = Command::new(&parent_path)
            .current_dir(&dir)
            .args(["/d", "/k", "rem --review_example"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn isolated fof parent");
        let parent_pid = parent.id();
        tracker.assign_pid_to_rule_job_inner(parent_pid, None, r2_id, Some(r2_gen));

        let mut p_stdin = parent.stdin.take().unwrap();
        let launch_c1 = format!(
            "start \"\" /b .\\{child_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 15\"\r\n"
        );
        p_stdin.write_all(launch_c1.as_bytes()).unwrap();
        p_stdin.flush().unwrap();
        let c1_pid = wait_for_child_pid_of_parent(parent_pid, &child_name);
        let _c1_guard = KillPidOnDrop(c1_pid);

        // Hot-add R1: parent = R1 (Block), existing child = R3 (Block)!
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
        assert_eq!(
            tracker.resolve_record(query_live_process(parent_pid).unwrap()).unwrap().rule.id,
            r1_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(c1_pid).unwrap()).unwrap().rule.id,
            r3_id
        );

        // Newly spawned child after hot-add (still inherits R2's Job handle from parent) -> R3 (Block)!
        let c2_name = format!("antlane_fof_c2_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        std::fs::copy(&comspec, dir.join(&c2_name)).unwrap();
        let launch_c2 = format!(
            "start \"\" /b .\\{c2_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 15\"\r\n"
        );
        p_stdin.write_all(launch_c2.as_bytes()).unwrap();
        p_stdin.flush().unwrap();
        let c2_pid = wait_for_child_pid_of_parent(parent_pid, &c2_name);
        let _c2_guard = KillPidOnDrop(c2_pid);
        // Without a direct rule on c2, it must resolve to None (NOT stale R2 Direct).
        assert!(tracker.resolve_record(query_live_process(c2_pid).unwrap()).is_none());

        // Exit parent and reload (R1, R2, R3): existing child c1 MUST stay R3 (Block)!
        p_stdin.write_all(b"exit\r\n").unwrap();
        p_stdin.flush().unwrap();
        drop(p_stdin);
        let _ = parent.wait();
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
        assert_eq!(
            tracker.resolve_record(query_live_process(c1_pid).unwrap()).unwrap().rule.id,
            r3_id
        );

        // Cold-start parity on a fresh tracker
        let cold = ProcessTreeTracker::new();
        cold.update_rules(&[r1, r2, r3]);
        assert_eq!(
            cold.resolve_record(query_live_process(c1_pid).unwrap()).unwrap().rule.id,
            r3_id
        );

        drop(_c1_guard);
        drop(_c2_guard);
        for _ in 0..20 {
            if std::fs::remove_dir_all(&dir).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn suppressed_broad_jobs_gc_reaps_expired_tombstones_and_keeps_live_entries() {
        use antlane_common::RuleAction;

        let tracker = ProcessTreeTracker::new();
        let broad_id = Uuid::new_v4();
        let filt_id = Uuid::new_v4();
        let live_pid = std::process::id();
        let live_ct = query_live_process(live_pid).unwrap().creation_time;

        let mk_sup = || BroadJobSuppression {
            kind: BroadJobSuppressionKind::Disqualified,
            filtered_rule_id: Some(filt_id),
            filtered_base: (MatchMode::ProcessName, "dummy.exe".into()),
            filtered_filter: Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["x".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: antlane_common::ProcessFilterCombineMode::All,
            }),
            filtered_include_children: false,
        };

        // Insert 1 live entry + 200 synthetic exited entries (with active tombstones).
        tracker
            .suppressed_broad_jobs
            .insert((live_pid, live_ct, broad_id, 1), mk_sup());
        for i in 0..200u32 {
            let dead_pid = 950_000 + i;
            let dead_ct = 10_000 + i as u64;
            tracker.insert_tombstone_for_test(ProcessRecord {
                pid: dead_pid,
                creation_time: dead_ct,
                parent_pid: 4,
                exe_path: r"c:\temp\dead.exe".into(),
                exe_name: "dead.exe".into(),
                package_family_name: None,
                kernel_package_family: false,
                cmdline: None,
                cwd: None,
                runtime_info_queried: false,
                matched_rule_id: None,
                strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
                root_process_name: None,
                evaluated_epoch: 0,
                evaluated_roots_epoch: 0,
                last_seen: Instant::now(),
                exited: true,
            exited_at_ms: Some(current_unix_ms()),
            });
            tracker
                .suppressed_broad_jobs
                .insert((dead_pid, dead_ct, broad_id, 1), mk_sup());
        }
        assert_eq!(tracker.suppressed_broad_jobs.len(), 201);

        // Within tombstone TTL: refresh_snapshot retains live + all 200 tombstoned entries.
        tracker.refresh_snapshot();
        assert_eq!(tracker.suppressed_broad_jobs.len(), 201);
        assert!(tracker
            .suppressed_broad_jobs
            .contains_key(&(live_pid, live_ct, broad_id, 1)));

        // Expire tombstones -> refresh_snapshot MUST reap all 200 dead entries and keep live!
        for mut entry in tracker.tombstones.iter_mut() {
            entry.last_seen = Instant::now() - Duration::from_secs(601);
        }
        tracker.refresh_snapshot();
        assert_eq!(tracker.suppressed_broad_jobs.len(), 1);
        assert!(tracker
            .suppressed_broad_jobs
            .contains_key(&(live_pid, live_ct, broad_id, 1)));

        // Also verify update_rules() reaps dead suppression entries even without expired tombstones.
        let r_broad = AppRule {
            id: broad_id,
            name: "Dummy Broad".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "dummy.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let r_filt = AppRule {
            id: filt_id,
            name: "Dummy Filt".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "dummy.exe".into(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Block,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["x".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: antlane_common::ProcessFilterCombineMode::All,
            }),
            target_scope: None,
        };
        tracker.update_rules(&[r_broad.clone(), r_filt.clone()]);
        let b_gen = tracker.jobs.get(&broad_id).unwrap().generation;
        tracker
            .suppressed_broad_jobs
            .insert((live_pid, live_ct, broad_id, b_gen), mk_sup());
        tracker
            .suppressed_broad_jobs
            .insert((960_000, 55_555, broad_id, b_gen), mk_sup());
        assert_eq!(tracker.suppressed_broad_jobs.len(), 2);
        tracker.update_rules(&[r_broad, r_filt]);
        assert_eq!(tracker.suppressed_broad_jobs.len(), 1);
        assert!(tracker
            .suppressed_broad_jobs
            .contains_key(&(live_pid, live_ct, broad_id, b_gen)));
    }

    #[test]
    fn unparsed_child_inherits_exited_parent_suppression_across_reload() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};
        use std::io::Write;
        use std::process::{Command, Stdio};

        let make_rule = |id: Uuid,
                         name: &str,
                         pattern: String,
                         include_children: bool,
                         action: RuleAction,
                         process_filter: Option<ProcessRuntimeFilter>| AppRule {
            id,
            name: name.to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern,
            include_children,
            kill_switch: matches!(action, RuleAction::Block),
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter,
            target_scope: None,
        };

        let dir = std::env::temp_dir().join(format!(
            "antlane_p11_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let comspec = std::env::var_os("COMSPEC")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_file())
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let parent_name = format!("antlane_p11_p_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let child_name = format!("antlane_p11_c_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let parent_path = dir.join(&parent_name);
        std::fs::copy(&comspec, &parent_path).unwrap();
        std::fs::copy(&comspec, dir.join(&child_name)).unwrap();

        let r1_id = Uuid::new_v4();
        let r2_id = Uuid::new_v4();
        let r3_id = Uuid::new_v4();

        let r1 = make_rule(r1_id, "Parent Broad Direct", parent_name.clone(), true, RuleAction::Direct, None);
        let r2 = make_rule(
            r2_id,
            "Parent Filtered Block SelfOnly",
            parent_name.clone(),
            false,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["p11_marker".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let r3 = make_rule(r3_id, "Child Block", child_name.clone(), false, RuleAction::Block, None);

        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[r1.clone(), r3.clone()]);
        let r1_gen = tracker.jobs.get(&r1_id).unwrap().generation;

        let mut parent = Command::new(&parent_path)
            .current_dir(&dir)
            .args(["/d", "/k", "rem --p11_marker"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn isolated p11 parent");
        let parent_pid = parent.id();
        let parent_ct = query_live_process(parent_pid).unwrap().creation_time;
        tracker.assign_pid_to_rule_job_inner(parent_pid, Some(parent_ct), r1_id, Some(r1_gen));

        // Hot-add R2 (so parent has a valid suppression entry recorded for R1).
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
        assert_eq!(
            tracker.resolve_record(query_live_process(parent_pid).unwrap()).unwrap().rule.id,
            r2_id
        );
        assert!(tracker
            .suppressed_broad_jobs
            .contains_key(&(parent_pid, parent_ct, r1_id, r1_gen)));

        // Spawn TWO isolated children (both inherit R1's Job from parent).
        let mut p_stdin = parent.stdin.take().unwrap();
        let launch_c1 = format!(
            "start \"\" /b .\\{child_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 15\"\r\n"
        );
        p_stdin.write_all(launch_c1.as_bytes()).unwrap();
        p_stdin.flush().unwrap();
        let c1_pid = wait_for_child_pid_of_parent(parent_pid, &child_name);
        let _c1_guard = KillPidOnDrop(c1_pid);
        let c1_ct = query_live_process(c1_pid).unwrap().creation_time;

        let launch_c2 = format!(
            "start \"\" /b .\\{child_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 15\"\r\n"
        );
        p_stdin.write_all(launch_c2.as_bytes()).unwrap();
        p_stdin.flush().unwrap();
        let mut c2_pid = 0u32;
        for _ in 0..100 {
            let snap = ProcessTreeTracker::new();
            snap.refresh_snapshot();
            if let Some(found) = snap.records.iter().find(|r| {
                r.parent_pid == parent_pid
                    && r.pid != c1_pid
                    && r.exe_name.eq_ignore_ascii_case(&child_name)
            }) {
                c2_pid = found.pid;
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(c2_pid != 0, "expected second isolated child c2");
        let _c2_guard = KillPidOnDrop(c2_pid);
        let c2_ct = query_live_process(c2_pid).unwrap().creation_time;

        // Resolve ONLY c1 (Block); deliberately do NOT resolve c2 yet.
        assert_eq!(
            tracker.resolve_record(query_live_process(c1_pid).unwrap()).unwrap().rule.id,
            r3_id
        );
        assert!(!tracker
            .suppressed_broad_jobs
            .contains_key(&(c2_pid, c2_ct, r1_id, r1_gen)));

        // Exit parent and wait until it is gone from process snapshots.
        p_stdin.write_all(b"exit\r\n").unwrap();
        p_stdin.flush().unwrap();
        drop(p_stdin);
        let _ = parent.wait();
        for _ in 0..50 {
            let probe = ProcessTreeTracker::new();
            probe.refresh_snapshot();
            if !probe.records.contains_key(&parent_pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        // Reload (R1, R2, R3): exited parent's suppression MUST propagate to unparsed c2
        // BEFORE tombstones are cleared and parent's suppression record is reaped!
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);

        assert!(
            !tracker
                .suppressed_broad_jobs
                .contains_key(&(parent_pid, parent_ct, r1_id, r1_gen)),
            "exited parent suppression entry must be reaped after reload"
        );
        assert!(
            tracker
                .suppressed_broad_jobs
                .contains_key(&(c1_pid, c1_ct, r1_id, r1_gen)),
            "live c1 suppression entry must remain after reload"
        );
        assert!(
            tracker
                .suppressed_broad_jobs
                .contains_key(&(c2_pid, c2_ct, r1_id, r1_gen)),
            "unparsed live c2 must inherit exited parent's suppression during reload"
        );

        assert_eq!(
            tracker.resolve_record(query_live_process(c1_pid).unwrap()).unwrap().rule.id,
            r3_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(c2_pid).unwrap()).unwrap().rule.id,
            r3_id
        );

        drop(_c1_guard);
        drop(_c2_guard);
        for _ in 0..20 {
            if std::fs::remove_dir_all(&dir).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn broad_job_with_multiple_filtered_jobs_never_lets_superseded_filtered_job_win() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};
        use std::io::Write;
        use std::process::{Command, Stdio};

        let make_rule = |id: Uuid,
                         name: &str,
                         pattern: String,
                         include_children: bool,
                         action: RuleAction,
                         process_filter: Option<ProcessRuntimeFilter>| AppRule {
            id,
            name: name.to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern,
            include_children,
            kill_switch: matches!(action, RuleAction::Block),
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter,
            target_scope: None,
        };

        let dir = std::env::temp_dir().join(format!(
            "antlane_p12_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let comspec = std::env::var_os("COMSPEC")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_file())
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let parent_name = format!("antlane_p12_p_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let child_name = format!("antlane_p12_c_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let parent_path = dir.join(&parent_name);
        std::fs::copy(&comspec, &parent_path).unwrap();
        std::fs::copy(&comspec, dir.join(&child_name)).unwrap();

        let r1_id = Uuid::new_v4();
        let r2_id = Uuid::new_v4();
        let r3_id = Uuid::new_v4();
        let r4_id = Uuid::new_v4();

        let r1 = make_rule(r1_id, "Parent Broad Block", parent_name.clone(), true, RuleAction::Block, None);
        let r2 = make_rule(
            r2_id,
            "Parent ReviewExample Block SelfOnly",
            parent_name.clone(),
            false,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["review_example".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let r3 = make_rule(
            r3_id,
            "Parent Example Direct WithChildren",
            parent_name.clone(),
            true,
            RuleAction::Direct,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["example".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let r4 = make_rule(r4_id, "Child Block", child_name.clone(), false, RuleAction::Block, None);

        // Load R1 + R4 -> start parent (--review_example) + existing child c1 (both enter R1 Job).
        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[r1.clone(), r4.clone()]);
        let r1_gen = tracker.jobs.get(&r1_id).unwrap().generation;

        let mut parent = Command::new(&parent_path)
            .current_dir(&dir)
            .args(["/d", "/k", "rem --review_example"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn isolated p12 parent");
        let parent_pid = parent.id();
        let parent_ct = query_live_process(parent_pid).unwrap().creation_time;
        tracker.assign_pid_to_rule_job_inner(parent_pid, Some(parent_ct), r1_id, Some(r1_gen));

        let mut p_stdin = parent.stdin.take().unwrap();
        let launch_cmd = format!(
            "start \"\" /b .\\{child_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 15\"\r\n"
        );
        p_stdin.write_all(launch_cmd.as_bytes()).unwrap();
        p_stdin.flush().unwrap();
        let c1_pid = wait_for_child_pid_of_parent(parent_pid, &child_name);
        let _c1_guard = KillPidOnDrop(c1_pid);

        // Hot-add R3 (R1, R3, R4) -> resolve parent so parent enters R3's Job too.
        tracker.update_rules(&[r1.clone(), r3.clone(), r4.clone()]);
        assert_eq!(
            tracker.resolve_record(query_live_process(parent_pid).unwrap()).unwrap().rule.id,
            r3_id
        );
        assert_eq!(
            tracker.find_job_in_map_for_pid(&tracker.jobs, parent_pid, &[r3_id]),
            Some(r3_id),
            "parent must belong to R3's Job before hot-adding R2"
        );

        // Hot-add R2 (R1, R2, R3, R4).
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone(), r4.clone()]);

        // Spawn two NEW children c2, c3 (both inherit R1's Job AND R3's Job from parent).
        let spawn_next_child = |p_stdin: &mut std::process::ChildStdin, existing: &[u32]| -> u32 {
            p_stdin.write_all(launch_cmd.as_bytes()).unwrap();
            p_stdin.flush().unwrap();
            for _ in 0..100 {
                let snap = ProcessTreeTracker::new();
                snap.refresh_snapshot();
                if let Some(found) = snap.records.iter().find(|r| {
                    r.parent_pid == parent_pid
                        && !existing.contains(&r.pid)
                        && r.exe_name.eq_ignore_ascii_case(&child_name)
                }) {
                    return found.pid;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
            panic!("timed out spawning next isolated child");
        };
        let c2_pid = spawn_next_child(&mut p_stdin, &[c1_pid]);
        let _c2_guard = KillPidOnDrop(c2_pid);
        let c3_pid = spawn_next_child(&mut p_stdin, &[c1_pid, c2_pid]);
        let _c3_guard = KillPidOnDrop(c3_pid);

        assert_eq!(
            tracker.resolve_record(query_live_process(parent_pid).unwrap()).unwrap().rule.id,
            r2_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(c1_pid).unwrap()).unwrap().rule.id,
            r4_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(c2_pid).unwrap()).unwrap().rule.id,
            r4_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(c3_pid).unwrap()).unwrap().rule.id,
            r4_id
        );

        // Reload keeps R4 (Block) for all children.
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone(), r4.clone()]);
        assert_eq!(
            tracker.resolve_record(query_live_process(c1_pid).unwrap()).unwrap().rule.id,
            r4_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(c2_pid).unwrap()).unwrap().rule.id,
            r4_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(c3_pid).unwrap()).unwrap().rule.id,
            r4_id
        );

        // Cold-start parity on a fresh tracker.
        let cold = ProcessTreeTracker::new();
        cold.update_rules(&[r1, r2, r3, r4]);
        assert_eq!(
            cold.resolve_record(query_live_process(c1_pid).unwrap()).unwrap().rule.id,
            r4_id
        );
        assert_eq!(
            cold.resolve_record(query_live_process(c2_pid).unwrap()).unwrap().rule.id,
            r4_id
        );
        assert_eq!(
            cold.resolve_record(query_live_process(c3_pid).unwrap()).unwrap().rule.id,
            r4_id
        );

        p_stdin.write_all(b"exit\r\n").unwrap();
        p_stdin.flush().unwrap();
        drop(p_stdin);
        let _ = parent.wait();
        drop(_c1_guard);
        drop(_c2_guard);
        drop(_c3_guard);
        for _ in 0..20 {
            if std::fs::remove_dir_all(&dir).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn expired_tombstone_propagates_suppression_to_unresolved_child_before_eviction() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};
        use std::io::Write;
        use std::process::{Command, Stdio};

        let make_rule = |id: Uuid,
                         name: &str,
                         pattern: String,
                         include_children: bool,
                         action: RuleAction,
                         process_filter: Option<ProcessRuntimeFilter>| AppRule {
            id,
            name: name.to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern,
            include_children,
            kill_switch: matches!(action, RuleAction::Block),
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter,
            target_scope: None,
        };

        let dir = std::env::temp_dir().join(format!(
            "antlane_expt_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let comspec = std::env::var_os("COMSPEC")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_file())
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let parent_name = format!("antlane_expt_p_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let child_name = format!("antlane_expt_c_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let parent_path = dir.join(&parent_name);
        std::fs::copy(&comspec, &parent_path).unwrap();
        std::fs::copy(&comspec, dir.join(&child_name)).unwrap();

        let r1_id = Uuid::new_v4();
        let r2_id = Uuid::new_v4();
        let r3_id = Uuid::new_v4();
        let r1 = make_rule(r1_id, "Parent Broad Direct", parent_name.clone(), true, RuleAction::Direct, None);
        let r2 = make_rule(
            r2_id,
            "Parent Filtered Block SelfOnly",
            parent_name.clone(),
            false,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["expt_marker".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let r3 = make_rule(r3_id, "Child Block", child_name.clone(), false, RuleAction::Block, None);

        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[r1.clone(), r3.clone()]);
        let r1_gen = tracker.jobs.get(&r1_id).unwrap().generation;

        let mut parent = Command::new(&parent_path)
            .current_dir(&dir)
            .args(["/d", "/k", "rem --expt_marker"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn isolated expt parent");
        let parent_pid = parent.id();
        let parent_ct = query_live_process(parent_pid).unwrap().creation_time;
        tracker.assign_pid_to_rule_job_inner(parent_pid, Some(parent_ct), r1_id, Some(r1_gen));

        let mut p_stdin = parent.stdin.take().unwrap();
        let launch_cmd = format!(
            "start \"\" /b .\\{child_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 15\"\r\n"
        );
        p_stdin.write_all(launch_cmd.as_bytes()).unwrap();
        p_stdin.flush().unwrap();
        let c1_pid = wait_for_child_pid_of_parent(parent_pid, &child_name);
        let _c1_guard = KillPidOnDrop(c1_pid);

        p_stdin.write_all(launch_cmd.as_bytes()).unwrap();
        p_stdin.flush().unwrap();
        let mut c2_pid = 0u32;
        for _ in 0..100 {
            let snap = ProcessTreeTracker::new();
            snap.refresh_snapshot();
            if let Some(found) = snap.records.iter().find(|r| {
                r.parent_pid == parent_pid
                    && r.pid != c1_pid
                    && r.exe_name.eq_ignore_ascii_case(&child_name)
            }) {
                c2_pid = found.pid;
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(c2_pid != 0, "expected unresolved child c2");
        let _c2_guard = KillPidOnDrop(c2_pid);
        let c2_ct = query_live_process(c2_pid).unwrap().creation_time;

        // Hot-add R2 -> resolve parent (records Disqualified on R1) + c1 (R3 Block); keep c2 unresolved.
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
        assert_eq!(
            tracker.resolve_record(query_live_process(parent_pid).unwrap()).unwrap().rule.id,
            r2_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(c1_pid).unwrap()).unwrap().rule.id,
            r3_id
        );

        // Manually clear c2's suppression record if the eager update_rules scan populated it,
        // so we strictly exercise the 600s tombstone-expiry propagation path in refresh_snapshot().
        tracker
            .suppressed_broad_jobs
            .remove(&(c2_pid, c2_ct, r1_id, r1_gen));
        tracker.records.remove(&c2_pid);

        // Exit parent -> refresh_snapshot() moves parent into tombstones.
        p_stdin.write_all(b"exit\r\n").unwrap();
        p_stdin.flush().unwrap();
        drop(p_stdin);
        let _ = parent.wait();
        for _ in 0..50 {
            let probe = ProcessTreeTracker::new();
            probe.refresh_snapshot();
            if !probe.records.contains_key(&parent_pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        tracker.refresh_snapshot();
        assert!(tracker.tombstones.contains_key(&(parent_pid, parent_ct)));
        assert!(tracker
            .suppressed_broad_jobs
            .contains_key(&(parent_pid, parent_ct, r1_id, r1_gen)));

        // Backdate parent tombstone by 601s -> refresh_snapshot() MUST propagate suppression
        // to unresolved c2 BEFORE evicting the tombstone and reaping parent's record!
        tracker
            .tombstones
            .get_mut(&(parent_pid, parent_ct))
            .unwrap()
            .last_seen = Instant::now() - Duration::from_secs(601);
        tracker.refresh_snapshot();

        assert!(
            !tracker.tombstones.contains_key(&(parent_pid, parent_ct)),
            "expired parent tombstone must be evicted"
        );
        assert!(
            !tracker
                .suppressed_broad_jobs
                .contains_key(&(parent_pid, parent_ct, r1_id, r1_gen)),
            "expired parent suppression record must be reaped"
        );
        assert!(
            tracker
                .suppressed_broad_jobs
                .contains_key(&(c2_pid, c2_ct, r1_id, r1_gen)),
            "unresolved live c2 must receive propagated suppression before tombstone eviction"
        );

        // First-time resolve of c2 after parent tombstone eviction MUST hit R3 (Block)!
        assert_eq!(
            tracker.resolve_record(query_live_process(c2_pid).unwrap()).unwrap().rule.id,
            r3_id
        );

        drop(_c1_guard);
        drop(_c2_guard);
        for _ in 0..20 {
            if std::fs::remove_dir_all(&dir).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn exited_middle_parent_preserves_broad_ownership_against_live_filtered_grandparent() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};
        use std::process::{Command, Stdio};

        let make_rule = |id: Uuid,
                         name: &str,
                         pattern: String,
                         include_children: bool,
                         action: RuleAction,
                         process_filter: Option<ProcessRuntimeFilter>| AppRule {
            id,
            name: name.to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern,
            include_children,
            kill_switch: matches!(action, RuleAction::Block),
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter,
            target_scope: None,
        };

        let dir = std::env::temp_dir().join(format!(
            "antlane_midown_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let comspec = std::env::var_os("COMSPEC")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_file())
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let node_name = format!("antlane_mid_n_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let child_name = format!("antlane_mid_c_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let node_path = dir.join(&node_name);
        std::fs::copy(&comspec, &node_path).unwrap();
        std::fs::copy(&comspec, dir.join(&child_name)).unwrap();

        let r1_id = Uuid::new_v4();
        let r2_id = Uuid::new_v4();
        let r3_id = Uuid::new_v4();
        let r1 = make_rule(r1_id, "Node Broad Block", node_name.clone(), true, RuleAction::Block, None);
        let r2 = make_rule(
            r2_id,
            "Node Filtered Block SelfOnly",
            node_name.clone(),
            false,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["mid_gp_marker".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let r3 = make_rule(r3_id, "Child Low Direct", child_name.clone(), false, RuleAction::Direct, None);

        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
        let r1_gen = tracker.jobs.get(&r1_id).unwrap().generation;

        // Live grandparent (matches R2 filtered Block self-only) -> middle parent (same exe,
        // NO marker -> owns R1 broad Block + children) -> 3 grandchildren (R3 low Direct).
        let mid_script = dir.join("mid.cmd");
        std::fs::write(
            &mid_script,
            format!(
                "@echo off\r\n\
                 start \"\" /b .\\{child_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 20\"\r\n\
                 start \"\" /b .\\{child_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 20\"\r\n\
                 start \"\" /b .\\{child_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 20\"\r\n\
                 powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 20\r\n"
            ),
        )
        .unwrap();

        let mut gp = Command::new(&node_path)
            .current_dir(&dir)
            .args(["/d", "/k", "rem --mid_gp_marker"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn isolated gp");
        let gp_pid = gp.id();
        assert_eq!(
            tracker.resolve_record(query_live_process(gp_pid).unwrap()).unwrap().rule.id,
            r2_id
        );
        use std::io::Write;
        let mut gp_stdin = gp.stdin.take().unwrap();
        let launch_mid = format!("start \"\" /b .\\{node_name} /d /c .\\mid.cmd\r\n");
        gp_stdin.write_all(launch_mid.as_bytes()).unwrap();
        gp_stdin.flush().unwrap();
        let mid_pid = wait_for_child_pid_of_parent(gp_pid, &node_name);
        let mid_ct = query_live_process(mid_pid).unwrap().creation_time;
        assert_eq!(
            tracker.resolve_record(query_live_process(mid_pid).unwrap()).unwrap().rule.id,
            r1_id
        );
        assert!(
            matches!(
                tracker
                    .suppressed_broad_jobs
                    .get(&(mid_pid, mid_ct, r1_id, r1_gen))
                    .map(|v| v.kind.clone()),
                Some(BroadJobSuppressionKind::Owned { .. })
            ),
            "middle parent must persist Owned for R1"
        );

        let mut gc_pids = Vec::new();
        for _ in 0..100 {
            let snap = ProcessTreeTracker::new();
            snap.refresh_snapshot();
            gc_pids = snap
                .records
                .iter()
                .filter(|r| {
                    r.parent_pid == mid_pid && r.exe_name.eq_ignore_ascii_case(&child_name)
                })
                .map(|r| r.pid)
                .collect();
            if gc_pids.len() >= 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(gc_pids.len() >= 3, "expected 3 grandchildren under middle parent");
        gc_pids.sort();
        let gc_live = gc_pids[0];
        let gc_after_exit = gc_pids[1];
        let gc_after_expire = gc_pids[2];
        let _g0 = KillPidOnDrop(gc_live);
        let _g1 = KillPidOnDrop(gc_after_exit);
        let _g2 = KillPidOnDrop(gc_after_expire);
        let gc_after_exit_ct = query_live_process(gc_after_exit).unwrap().creation_time;
        let gc_after_expire_ct = query_live_process(gc_after_expire).unwrap().creation_time;

        // Ensure all 3 grandchildren belong to R1's Job (simulating inheritance at spawn time).
        tracker.assign_pid_to_rule_job_inner(gc_live, None, r1_id, Some(r1_gen));
        tracker.assign_pid_to_rule_job_inner(gc_after_exit, Some(gc_after_exit_ct), r1_id, Some(r1_gen));
        tracker.assign_pid_to_rule_job_inner(gc_after_expire, Some(gc_after_expire_ct), r1_id, Some(r1_gen));

        // 1) While middle parent is alive: gc_live hits R1 (Block)!
        assert_eq!(
            tracker.resolve_record(query_live_process(gc_live).unwrap()).unwrap().rule.id,
            r1_id
        );

        // Terminate middle parent while grandparent stays ALIVE.
        drop(KillPidOnDrop(mid_pid));
        for _ in 0..50 {
            let probe = ProcessTreeTracker::new();
            probe.refresh_snapshot();
            if !probe.records.contains_key(&mid_pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        tracker.refresh_snapshot();
        assert!(tracker.tombstones.contains_key(&(mid_pid, mid_ct)));
        assert!(query_live_process(gp_pid).is_some(), "grandparent must stay alive");

        // 2) After middle parent exits: FIRST-TIME resolve of gc_after_exit MUST hit R1 (Block)!
        assert_eq!(
            tracker.resolve_record(query_live_process(gc_after_exit).unwrap()).unwrap().rule.id,
            r1_id
        );

        // Clear gc_after_expire's Owned record (if any) before reload/expiry checks.
        tracker
            .suppressed_broad_jobs
            .remove(&(gc_after_expire, gc_after_expire_ct, r1_id, r1_gen));
        tracker.records.remove(&gc_after_expire);

        // 3) Reload (R1, R2, R3) with middle parent exited: gc_after_exit stays R1 (Block)
        //    AND gc_after_expire receives propagated Owned!
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
        assert_eq!(
            tracker.resolve_record(query_live_process(gc_after_exit).unwrap()).unwrap().rule.id,
            r1_id
        );
        assert!(tracker
            .suppressed_broad_jobs
            .contains_key(&(gc_after_expire, gc_after_expire_ct, r1_id, r1_gen)));

        // 4) Also strictly test 601s tombstone expiry propagation on a fresh unresolved state:
        tracker
            .suppressed_broad_jobs
            .remove(&(gc_after_expire, gc_after_expire_ct, r1_id, r1_gen));
        tracker.records.remove(&gc_after_expire);
        // Re-insert mid's Owned tombstone to simulate 601s expiry right after parent exit.
        tracker.tombstones.insert(
            (mid_pid, mid_ct),
            ProcessRecord {
                pid: mid_pid,
                creation_time: mid_ct,
                parent_pid: gp_pid,
                exe_path: node_path.to_string_lossy().to_string(),
                exe_name: node_name.clone(),
                package_family_name: None,
                kernel_package_family: false,
                cmdline: Some(format!("\"{}\" /d /c \"rem mid_plain\"", node_path.display())),
                cwd: Some(dir.to_string_lossy().to_string()),
                runtime_info_queried: true,
                matched_rule_id: None,
                strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
                root_process_name: None,
                evaluated_epoch: 0,
                evaluated_roots_epoch: 0,
                last_seen: Instant::now() - Duration::from_secs(601),
                exited: true,
            exited_at_ms: Some(current_unix_ms()),
            },
        );
        tracker.suppressed_broad_jobs.insert(
            (mid_pid, mid_ct, r1_id, r1_gen),
            ProcessTreeTracker::make_owned_job_entry(
                &ActiveRuleEntry::new(r1.clone(), r1_gen),
                mid_pid,
                mid_ct,
            ),
        );
        tracker.refresh_snapshot();
        assert!(!tracker.tombstones.contains_key(&(mid_pid, mid_ct)));
        assert!(!tracker
            .suppressed_broad_jobs
            .contains_key(&(mid_pid, mid_ct, r1_id, r1_gen)));
        assert_eq!(
            tracker.resolve_record(query_live_process(gc_after_expire).unwrap()).unwrap().rule.id,
            r1_id
        );

        let _ = gp.kill();
        let _ = gp.wait();
        drop(_g0);
        drop(_g1);
        drop(_g2);
        for _ in 0..20 {
            if std::fs::remove_dir_all(&dir).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn exited_middle_parent_with_open_handle_preserves_broad_ownership() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};
        use std::io::Write;
        use std::process::{Command, Stdio};

        struct CloseHandleOnDrop(HANDLE);
        impl Drop for CloseHandleOnDrop {
            fn drop(&mut self) {
                unsafe {
                    if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                        CloseHandle(self.0);
                    }
                }
            }
        }

        let make_rule = |id: Uuid,
                         name: &str,
                         pattern: String,
                         include_children: bool,
                         action: RuleAction,
                         process_filter: Option<ProcessRuntimeFilter>| AppRule {
            id,
            name: name.to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern,
            include_children,
            kill_switch: matches!(action, RuleAction::Block),
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter,
            target_scope: None,
        };

        let dir = std::env::temp_dir().join(format!(
            "antlane_zombie_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let comspec = std::env::var_os("COMSPEC")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_file())
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let node_name = format!("antlane_z_n_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let child_name = format!("antlane_z_c_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let node_path = dir.join(&node_name);
        std::fs::copy(&comspec, &node_path).unwrap();
        std::fs::copy(&comspec, dir.join(&child_name)).unwrap();

        let r1_id = Uuid::new_v4();
        let r2_id = Uuid::new_v4();
        let r3_id = Uuid::new_v4();
        let r1 = make_rule(r1_id, "Node Broad Block", node_name.clone(), true, RuleAction::Block, None);
        let r2 = make_rule(
            r2_id,
            "Node Filtered Block SelfOnly",
            node_name.clone(),
            false,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["zombie_gp_marker".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let r3 = make_rule(r3_id, "Child Low Direct", child_name.clone(), false, RuleAction::Direct, None);

        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
        let r1_gen = tracker.jobs.get(&r1_id).unwrap().generation;

        let mid_script = dir.join("mid.cmd");
        std::fs::write(
            &mid_script,
            format!(
                "@echo off\r\n\
                 start \"\" /b .\\{child_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 20\"\r\n\
                 start \"\" /b .\\{child_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 20\"\r\n\
                 powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 20\r\n"
            ),
        )
        .unwrap();

        let mut gp = Command::new(&node_path)
            .current_dir(&dir)
            .args(["/d", "/k", "rem --zombie_gp_marker"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn isolated zombie gp");
        let gp_pid = gp.id();
        assert_eq!(
            tracker.resolve_record(query_live_process(gp_pid).unwrap()).unwrap().rule.id,
            r2_id
        );

        let mut gp_stdin = gp.stdin.take().unwrap();
        let launch_mid = format!("start \"\" /b .\\{node_name} /d /c .\\mid.cmd\r\n");
        gp_stdin.write_all(launch_mid.as_bytes()).unwrap();
        gp_stdin.flush().unwrap();

        let mid_pid = wait_for_child_pid_of_parent(gp_pid, &node_name);
        let mid_ct = query_live_process(mid_pid).unwrap().creation_time;
        // Explicitly HOLD an open Windows HANDLE to middle parent so Windows keeps its zombie
        // EPROCESS alive after termination.
        let held_handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                0,
                mid_pid,
            )
        };
        assert!(!held_handle.is_null() && held_handle != INVALID_HANDLE_VALUE);
        let _mid_handle_guard = CloseHandleOnDrop(held_handle);

        assert_eq!(
            tracker.resolve_record(query_live_process(mid_pid).unwrap()).unwrap().rule.id,
            r1_id
        );
        assert!(matches!(
            tracker
                .suppressed_broad_jobs
                .get(&(mid_pid, mid_ct, r1_id, r1_gen))
                .map(|v| v.kind.clone()),
            Some(BroadJobSuppressionKind::Owned { .. })
        ));

        let mut gc_pids = Vec::new();
        for _ in 0..100 {
            let snap = ProcessTreeTracker::new();
            snap.refresh_snapshot();
            gc_pids = snap
                .records
                .iter()
                .filter(|r| {
                    r.parent_pid == mid_pid && r.exe_name.eq_ignore_ascii_case(&child_name)
                })
                .map(|r| r.pid)
                .collect();
            if gc_pids.len() >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(gc_pids.len() >= 2, "expected 2 grandchildren under middle parent");
        gc_pids.sort();
        let gc_live = gc_pids[0];
        let gc_zombie = gc_pids[1];
        let _g0 = KillPidOnDrop(gc_live);
        let _g1 = KillPidOnDrop(gc_zombie);
        let gc_zombie_ct = query_live_process(gc_zombie).unwrap().creation_time;
        tracker.assign_pid_to_rule_job_inner(gc_live, None, r1_id, Some(r1_gen));
        tracker.assign_pid_to_rule_job_inner(gc_zombie, Some(gc_zombie_ct), r1_id, Some(r1_gen));

        // 1) While middle parent is alive -> grandchild hits R1 (Block).
        assert_eq!(
            tracker.resolve_record(query_live_process(gc_live).unwrap()).unwrap().rule.id,
            r1_id
        );

        // Terminate middle parent while keeping `_mid_handle_guard` OPEN and grandparent ALIVE.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(held_handle, 0);
        }
        for _ in 0..50 {
            if probe_process_exit_status(mid_pid, mid_ct) == ProcessExitStatus::ConfirmedExited {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // 2) Confirm zombie state: probe says ConfirmedExited AND lookup_process_for_parent returns exited == true.
        assert_eq!(
            probe_process_exit_status(mid_pid, mid_ct),
            ProcessExitStatus::ConfirmedExited
        );
        assert!(query_live_process(gp_pid).is_some(), "grandparent must stay alive");
        let mid_lookup = tracker
            .lookup_process_for_parent(mid_pid, gc_zombie_ct)
            .expect("lookup_process_for_parent must find zombie middle parent");
        assert!(mid_lookup.exited, "zombie middle parent must be marked exited");
        assert!(
            !mid_lookup.exe_name.is_empty(),
            "zombie middle parent must preserve cached exe_name"
        );

        // 3) First-time resolve of gc_zombie (never resolved while middle parent alive) -> R1 (Block)!
        assert_eq!(
            tracker.resolve_record(query_live_process(gc_zombie).unwrap()).unwrap().rule.id,
            r1_id
        );

        // 4) Run 3 consecutive reloads (R1, R2, R3) with handle still held open & grandparent
        //    alive -> gc_zombie MUST stay R1 (Block) AND keep Owned { owner_pid: mid_pid, owner_ct: mid_ct }!
        for reload in 1..=3 {
            tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
            assert_eq!(
                tracker.resolve_record(query_live_process(gc_zombie).unwrap()).unwrap().rule.id,
                r1_id,
                "reload {reload}: gc_zombie must remain on R1 (Block)"
            );
            assert!(
                matches!(
                    tracker
                        .suppressed_broad_jobs
                        .get(&(gc_zombie, gc_zombie_ct, r1_id, r1_gen))
                        .map(|v| v.kind.clone()),
                    Some(BroadJobSuppressionKind::Owned { owner_pid, owner_ct })
                        if owner_pid == mid_pid && owner_ct == mid_ct
                ),
                "reload {reload}: gc_zombie must keep Owned pointing to exited middle parent"
            );
        }

        // 5) Backdate any tombstones by 601s -> refresh_snapshot() -> reload again:
        //    gc_zombie MUST STILL hit R1 (Block) and stay Owned { owner_pid: mid_pid, owner_ct: mid_ct }!
        for mut entry in tracker.tombstones.iter_mut() {
            entry.last_seen = Instant::now() - Duration::from_secs(601);
        }
        tracker.refresh_snapshot();
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
        assert_eq!(
            tracker.resolve_record(query_live_process(gc_zombie).unwrap()).unwrap().rule.id,
            r1_id,
            "post-expiry reload: gc_zombie must remain on R1 (Block)"
        );
        assert!(
            matches!(
                tracker
                    .suppressed_broad_jobs
                    .get(&(gc_zombie, gc_zombie_ct, r1_id, r1_gen))
                    .map(|v| v.kind.clone()),
                Some(BroadJobSuppressionKind::Owned { owner_pid, owner_ct })
                    if owner_pid == mid_pid && owner_ct == mid_ct
            ),
            "post-expiry reload: gc_zombie must keep Owned pointing to exited middle parent"
        );

        // 6) Close handle on drop + clean up spawned processes.
        drop(_mid_handle_guard);
        drop(gp_stdin);
        let _ = gp.kill();
        let _ = gp.wait();
        drop(_g0);
        drop(_g1);
        for _ in 0..20 {
            if std::fs::remove_dir_all(&dir).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn exited_middle_inheritor_still_reevaluates_live_root_owner_on_rule_update() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};
        use std::io::Write;
        use std::process::{Command, Stdio};

        let make_rule = |id: Uuid,
                         name: &str,
                         pattern: String,
                         include_children: bool,
                         action: RuleAction,
                         process_filter: Option<ProcessRuntimeFilter>| AppRule {
            id,
            name: name.to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern,
            include_children,
            kill_switch: matches!(action, RuleAction::Block),
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter,
            target_scope: None,
        };

        let dir = std::env::temp_dir().join(format!(
            "antlane_midinh_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let comspec = std::env::var_os("COMSPEC")
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_file())
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let root_name = format!("antlane_mi_r_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let mid_name = format!("antlane_mi_m_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let leaf_name = format!("antlane_mi_l_{}_{}.exe", std::process::id(), Uuid::new_v4().simple());
        let root_path = dir.join(&root_name);
        std::fs::copy(&comspec, &root_path).unwrap();
        std::fs::copy(&comspec, dir.join(&mid_name)).unwrap();
        std::fs::copy(&comspec, dir.join(&leaf_name)).unwrap();

        let r1_id = Uuid::new_v4();
        let r2_id = Uuid::new_v4();
        let r3_id = Uuid::new_v4();

        let r1 = make_rule(
            r1_id,
            "Root ReviewExample Block SelfOnly",
            root_name.clone(),
            false,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["review_example".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let r2 = make_rule(
            r2_id,
            "Root Example Direct WithChildren",
            root_name.clone(),
            true,
            RuleAction::Direct,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["example".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let r3 = make_rule(r3_id, "Leaf Block SelfOnly", leaf_name.clone(), false, RuleAction::Block, None);

        let mid_script = dir.join("mid.cmd");
        std::fs::write(
            &mid_script,
            format!(
                "@echo off\r\n\
                 start \"\" /b .\\{leaf_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 20\"\r\n\
                 start \"\" /b .\\{leaf_name} /d /c \"powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 20\"\r\n\
                 powershell.exe -NoProfile -NonInteractive -Command Start-Sleep -Seconds 20\r\n"
            ),
        )
        .unwrap();

        // Start with a non-matching sibling R1 so `rule_has_potential_superseding_rule` is true
        // for R2 and `middle.exe` + `leaf1` genuinely persist `Owned { owner_pid: root_pid, owner_ct: root_ct }`
        // BEFORE `middle.exe` exits. Then update R1 to match `review_example`.
        let r1_placeholder = make_rule(
            r1_id,
            "Root ReviewExample Block SelfOnly",
            root_name.clone(),
            false,
            RuleAction::Block,
            Some(ProcessRuntimeFilter {
                cmdline_patterns: vec!["not_matching_yet".into()],
                cwd_prefixes: Vec::new(),
                combine_mode: ProcessFilterCombineMode::All,
            }),
        );
        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[r1_placeholder, r2.clone(), r3.clone()]);
        let r2_gen = tracker.jobs.get(&r2_id).unwrap().generation;

        // root.exe --review_example -> middle.exe (no own rule) -> (leaf1.exe, leaf2.exe)
        let mut root = Command::new(&root_path)
            .current_dir(&dir)
            .args(["/d", "/k", "rem --review_example"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn isolated root");
        let root_pid = root.id();
        let root_ct = query_live_process(root_pid).unwrap().creation_time;
        assert_eq!(
            tracker.resolve_record(query_live_process(root_pid).unwrap()).unwrap().rule.id,
            r2_id
        );

        let mut root_stdin = root.stdin.take().unwrap();
        let launch_mid = format!("start \"\" /b .\\{mid_name} /d /c .\\mid.cmd\r\n");
        root_stdin.write_all(launch_mid.as_bytes()).unwrap();
        root_stdin.flush().unwrap();
        let mid_pid = wait_for_child_pid_of_parent(root_pid, &mid_name);
        let mid_ct = query_live_process(mid_pid).unwrap().creation_time;
        tracker.assign_pid_to_rule_job_inner(mid_pid, Some(mid_ct), r2_id, Some(r2_gen));

        let mut leaf_pids = Vec::new();
        for _ in 0..100 {
            let snap = ProcessTreeTracker::new();
            snap.refresh_snapshot();
            leaf_pids = snap
                .records
                .iter()
                .filter(|r| {
                    r.parent_pid == mid_pid && r.exe_name.eq_ignore_ascii_case(&leaf_name)
                })
                .map(|r| r.pid)
                .collect();
            if leaf_pids.len() >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(leaf_pids.len() >= 2, "expected 2 leaf processes under middle.exe");
        leaf_pids.sort();
        let leaf1_pid = leaf_pids[0];
        let leaf2_pid = leaf_pids[1];
        let _l1_guard = KillPidOnDrop(leaf1_pid);
        let _l2_guard = KillPidOnDrop(leaf2_pid);
        tracker.assign_pid_to_rule_job_inner(leaf1_pid, None, r2_id, Some(r2_gen));
        tracker.assign_pid_to_rule_job_inner(leaf2_pid, None, r2_id, Some(r2_gen));

        // Resolve middle and leaf1 (leave leaf2 unresolved). All inherit R2 (Direct) owned by root.
        assert_eq!(
            tracker.resolve_record(query_live_process(mid_pid).unwrap()).unwrap().rule.id,
            r2_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(leaf1_pid).unwrap()).unwrap().rule.id,
            r2_id
        );
        assert!(matches!(
            tracker
                .suppressed_broad_jobs
                .get(&(mid_pid, mid_ct, r2_id, r2_gen))
                .map(|v| v.kind.clone()),
            Some(BroadJobSuppressionKind::Owned { owner_pid, owner_ct })
                if owner_pid == root_pid && owner_ct == root_ct
        ));

        // middle.exe exits while root, leaf1, leaf2 stay ALIVE.
        drop(KillPidOnDrop(mid_pid));
        for _ in 0..50 {
            if probe_process_exit_status(mid_pid, mid_ct) == ProcessExitStatus::ConfirmedExited {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        tracker.refresh_snapshot();
        assert!(query_live_process(root_pid).is_some(), "root must stay alive");

        // Hot-add R1 above R2 -> FIRST update MUST re-evaluate live root_owner!
        // root = R1 (Block), leaf1 = R3 (Block), leaf2 = R3 (Block)!
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
        assert_eq!(
            tracker.resolve_record(query_live_process(root_pid).unwrap()).unwrap().rule.id,
            r1_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(leaf1_pid).unwrap()).unwrap().rule.id,
            r3_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(leaf2_pid).unwrap()).unwrap().rule.id,
            r3_id
        );

        // Reload parity
        tracker.update_rules(&[r1.clone(), r2.clone(), r3.clone()]);
        assert_eq!(
            tracker.resolve_record(query_live_process(root_pid).unwrap()).unwrap().rule.id,
            r1_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(leaf1_pid).unwrap()).unwrap().rule.id,
            r3_id
        );
        assert_eq!(
            tracker.resolve_record(query_live_process(leaf2_pid).unwrap()).unwrap().rule.id,
            r3_id
        );

        // Cold-start parity on a fresh tracker
        let cold = ProcessTreeTracker::new();
        cold.update_rules(&[r1, r2, r3]);
        assert_eq!(
            cold.resolve_record(query_live_process(root_pid).unwrap()).unwrap().rule.id,
            r1_id
        );
        assert_eq!(
            cold.resolve_record(query_live_process(leaf1_pid).unwrap()).unwrap().rule.id,
            r3_id
        );
        assert_eq!(
            cold.resolve_record(query_live_process(leaf2_pid).unwrap()).unwrap().rule.id,
            r3_id
        );

        drop(root_stdin);
        let _ = root.kill();
        let _ = root.wait();
        drop(_l1_guard);
        drop(_l2_guard);
        for _ in 0..20 {
            if std::fs::remove_dir_all(&dir).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn build_lineage_snapshot_handles_tombstones_sessions_redaction_and_caps() {
        let tracker = ProcessTreeTracker::new();
        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "Code".to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "code.exe".to_string(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: Some("HK".to_string()),
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let preset_id = Uuid::new_v4();
        tracker.update_rules_with_preset(&[rule], Some(preset_id));

        // Exited tombstone parent bridges to live child under the same rule
        tracker.insert_tombstone_for_test(ProcessRecord {
            pid: 5100,
            creation_time: 100,
            parent_pid: 4,
            exe_path: r"C:\Apps\Code.exe".to_string(),
            exe_name: "Code.exe".to_string(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: Some("Code.exe --api-key=super-secret-value-123".to_string()),
            cwd: Some(r"C:\repo".to_string()),
            runtime_info_queried: true,
            matched_rule_id: Some(rule_id),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: true,
            exited_at_ms: Some(current_unix_ms()),
        });
        tracker.seed_process_for_test(ProcessRecord {
            pid: 5101,
            creation_time: 200,
            parent_pid: 5100,
            exe_path: r"C:\Program Files\nodejs\node.exe".to_string(),
            exe_name: "node.exe".to_string(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: Some("node.exe --token=sk-live-secret999 server.js".to_string()),
            cwd: Some(r"C:\repo\api".to_string()),
            runtime_info_queried: true,
            matched_rule_id: Some(rule_id),
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: Some("Code.exe".to_string()),
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        });

        // ShimSession vs CliRunSession
        let shim_sid = antlane_common::new_run_session_id();
        let mut shim_sess = make_test_run_session(shim_sid, 5200, 300, "git.exe", true, 4, 1);
        shim_sess.shim_name = Some("git".to_string());
        tracker.register_run_session(shim_sess);

        let cli_sid = antlane_common::new_run_session_id();
        let cli_sess = make_test_run_session(cli_sid, 5300, 400, "curl.exe", true, 4, 1);
        tracker.register_run_session(cli_sess);

        let mut active_conns = HashMap::new();
        active_conns.insert(5101, 4);
        let mut blocked = HashMap::new();
        blocked.insert(5101, 2);
        let mut domains = HashMap::new();
        domains.insert(
            5101,
            vec![
                "a.com".into(),
                "b.com".into(),
                "c.com".into(),
                "d.com".into(),
                "e.com".into(),
                "f.com".into(),
            ],
        );

        let snap = tracker.build_lineage_snapshot(
            &active_conns,
            &blocked,
            &domains,
            DefaultAppPolicy::Direct,
            None,
            1_700_000_000_000,
        );
        assert!(!snap.truncated);
        assert_eq!(snap.trees.len(), 3);
        assert_eq!(snap.trees[0].kind, ProcessLineageTreeKind::AppRule);
        assert_eq!(snap.trees[1].kind, ProcessLineageTreeKind::ShimSession);
        assert_eq!(snap.trees[1].shim_name.as_deref(), Some("git"));
        assert_eq!(snap.trees[2].kind, ProcessLineageTreeKind::CliRunSession);
        assert_eq!(snap.trees[2].shim_name, None);

        let app_root = &snap.trees[0].roots[0];
        assert_eq!(app_root.pid, 5100);
        assert!(!app_root.alive, "tombstone parent must have alive = false");
        assert!(
            !app_root
                .cmdline_redacted
                .as_deref()
                .unwrap_or("")
                .contains("super-secret-value-123"),
            "cmdline must be redacted"
        );
        assert_eq!(app_root.children.len(), 1);
        let child = &app_root.children[0];
        assert_eq!(child.pid, 5101);
        assert!(child.alive);
        assert_eq!(child.inheritance_source, LineageInheritanceSource::TombstoneBridge);
        assert_eq!(child.active_connections, 4);
        assert_eq!(child.recent_blocked, 2);
        assert_eq!(child.recent_domains.len(), 5, "domains must be capped at 5");
        assert!(
            !child
                .cmdline_redacted
                .as_deref()
                .unwrap_or("")
                .contains("sk-live-secret999"),
            "child cmdline must be redacted"
        );

        // Node cap test: seed 520 active unmatched live processes -> truncated = true
        let mut many_conns = HashMap::new();
        for pid in 6000..6520u32 {
            tracker.seed_process_for_test(ProcessRecord {
                pid,
                creation_time: pid as u64,
                parent_pid: 4,
                exe_path: format!(r"C:\tmp\p{pid}.exe"),
                exe_name: format!("p{pid}.exe"),
                package_family_name: None,
                kernel_package_family: false,
                cmdline: None,
                cwd: None,
                runtime_info_queried: false,
                matched_rule_id: None,
                strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
                root_process_name: None,
                evaluated_epoch: 0,
                evaluated_roots_epoch: 0,
                last_seen: Instant::now(),
                exited: false,
            exited_at_ms: None,
            });
            many_conns.insert(pid, 1);
        }
        let capped = tracker.build_lineage_snapshot(
            &many_conns,
            &HashMap::new(),
            &HashMap::new(),
            DefaultAppPolicy::Direct,
            None,
            1_700_000_000_001,
        );
        assert!(capped.truncated, "snapshot over 512 nodes must set truncated=true");
    }

    #[test]
    fn lineage_handles_strict_conflict_default_proxy_target_reload_and_pid_reuse() {
        let _roots_epoch_guard = lock_registered_windowsapps_roots_epoch_read();
        let tracker = ProcessTreeTracker::new();
        let rule_id = Uuid::new_v4();
        let direct_rule = AppRule {
            id: rule_id,
            name: "DirectTool".to_string(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "tool.exe".to_string(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        tracker.update_rules(&[direct_rule]);
        let epoch_1 = tracker.policy_epoch.load(Ordering::Acquire);

        // Windows FILETIME for 2026-01-01T00:00:00Z = 1_767_225_600_000 ms
        let start_unix_ms: u64 = 1_767_225_600_000;
        let filetime_2026: u64 = 116_444_736_000_000_000 + start_unix_ms * 10_000;

        // Node under a Direct rule tree, but strict_conflict_blocked = true -> must report block + kill_switch
        tracker.seed_process_for_test(ProcessRecord {
            pid: 7100,
            creation_time: filetime_2026,
            parent_pid: 4,
            exe_path: r"C:\tools\tool.exe".to_string(),
            exe_name: "tool.exe".to_string(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: Some(rule_id),
            matched_preset_id: None,
            matched_rules_epoch: tracker.rules_epoch.load(Ordering::Acquire),
            strict_conflict_blocked: true,
            root_process_name: Some("parent.exe".to_string()),
            evaluated_epoch: epoch_1,
            evaluated_roots_epoch: registered_windowsapps_roots_epoch(),
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        });
        tracker.lineage_meta.insert(
            7100,
            ProcessLineageMeta {
                creation_time: filetime_2026,
                epoch: epoch_1,
                root_pid: Some(7000),
                root_process_path: Some(r"C:\parent.exe".to_string()),
                inheritance_source: LineageInheritanceSource::ParentChain,
            },
        );

        // Cached lineage lookup matches while epoch and creation_time match
        let hit = tracker.lookup_cached_lineage_for_event_with_ct(7100, filetime_2026);
        assert_eq!(hit.0, Some(rule_id));
        assert_eq!(hit.2, Some(7000));
        assert_eq!(hit.3.as_deref(), Some(r"C:\parent.exe"));
        assert_eq!(hit.5, Some(LineageInheritanceSource::ParentChain));

        // PID reuse with different creation_time MUST return all None
        let reused = tracker.lookup_cached_lineage_for_event_with_ct(7100, filetime_2026 + 50_000);
        assert_eq!(reused, (None, None, None, None, None, None));

        // PID reuse filtering on event samples: event from before proc start or wrong exe_path is ignored
        let mut samples = HashMap::new();
        samples.insert(
            7100,
            vec![
                LineageEventSample {
                    timestamp_ms: start_unix_ms - 60_000, // old process before PID reuse
                    process_path: r"C:\tools\tool.exe".to_string(),
                    process_creation_time: None,
                    is_blocked: true,
                    domain_sni: Some("stale.example".to_string()),
                },
                LineageEventSample {
                    timestamp_ms: start_unix_ms - 500, // inside old 2s slack -> must now be REJECTED
                    process_path: r"C:\tools\tool.exe".to_string(),
                    process_creation_time: None,
                    is_blocked: true,
                    domain_sni: Some("pre-start-slack.example".to_string()),
                },
                LineageEventSample {
                    timestamp_ms: start_unix_ms + 5_000,
                    process_path: r"C:\tools\tool.exe".to_string(),
                    process_creation_time: Some(filetime_2026 + 99_999), // mismatched creation_time
                    is_blocked: true,
                    domain_sni: Some("wrong-ct.example".to_string()),
                },
                LineageEventSample {
                    timestamp_ms: start_unix_ms + 5_000,
                    process_path: r"C:\other\wrong.exe".to_string(),
                    process_creation_time: None,
                    is_blocked: true,
                    domain_sni: Some("wrong-exe.example".to_string()),
                },
                LineageEventSample {
                    timestamp_ms: start_unix_ms + 5_000,
                    process_path: r"C:\tools\tool.exe".to_string(),
                    process_creation_time: Some(filetime_2026),
                    is_blocked: true,
                    domain_sni: Some("fresh.example".to_string()),
                },
            ],
        );

        let snap = tracker.build_lineage_snapshot_with_events(
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &samples,
            DefaultAppPolicy::Proxy {
                mihomo_target: Some("HK-Group".to_string()),
                allow_quic: false,
            },
            Some("HK-Group".to_string()),
            start_unix_ms + 10_000,
        );
        let node = &snap.trees[0].roots[0];
        assert_eq!(node.effective_action, "block");
        assert_eq!(node.effective_target, None);
        assert!(node.kill_switch);
        assert_eq!(node.recent_blocked, 1);
        assert_eq!(node.recent_domains, vec!["fresh.example".to_string()]);

        // Rule reload clears stale lineage_meta so lookup never leaks old attribution
        tracker.update_rules(&[]);
        assert!(tracker.lineage_meta.is_empty());
        assert_eq!(
            tracker.lookup_cached_lineage_for_event(7100),
            (None, None, None, None, None, None)
        );

        // Post-exit event timestamp bound on exited ProcessRecord
        let exited_rec = ProcessRecord {
            pid: 7200,
            creation_time: filetime_2026,
            parent_pid: 4,
            exe_path: r"C:\tools\tool.exe".to_string(),
            exe_name: "tool.exe".to_string(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            strict_conflict_blocked: false,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: true,
            exited_at_ms: Some(start_unix_ms + 10_000),
        };
        assert!(event_matches_process_record(
            &LineageEventSample {
                timestamp_ms: start_unix_ms + 5_000,
                process_path: r"C:\tools\tool.exe".to_string(),
                process_creation_time: None,
                is_blocked: true,
                domain_sni: None,
            },
            &exited_rec,
        ));
        assert!(!event_matches_process_record(
            &LineageEventSample {
                timestamp_ms: start_unix_ms + 10_001, // after exit!
                process_path: r"C:\tools\tool.exe".to_string(),
                process_creation_time: None,
                is_blocked: true,
                domain_sni: None,
            },
            &exited_rec,
        ));
    }

    #[test]
    fn compiled_rule_set_matches_reference_across_all_modes_and_runtime_filters() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction, BUILTIN_MIHOMO_PROXY_ID};

        let make_rule = |id: Uuid,
                         mode: MatchMode,
                         pattern: &str,
                         enabled: bool,
                         filter: Option<ProcessRuntimeFilter>,
                         action: RuleAction| AppRule {
            id,
            name: pattern.to_string(),
            enabled,
            match_mode: mode,
            pattern: pattern.to_string(),
            include_children: false,
            kill_switch: false,
            action,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: filter,
            target_scope: None,
        };

        let disabled_id = Uuid::new_v4();
        let empty_id = Uuid::new_v4();
        let dir_id = Uuid::new_v4();
        let exe_id = Uuid::new_v4();
        let name_broad_id = Uuid::new_v4();
        let name_filtered_id = Uuid::new_v4();
        let pfn_id = Uuid::new_v4();

        let filter = ProcessRuntimeFilter {
            combine_mode: ProcessFilterCombineMode::All,
            cmdline_patterns: vec!["--profile=work".into()],
            cwd_prefixes: vec![r"D:/Projects/Work".into()],
        };

        let rules = vec![
            make_rule(disabled_id, MatchMode::ProcessName, "node.exe", false, None, RuleAction::Block),
            make_rule(empty_id, MatchMode::DirectoryPrefix, "   ", true, None, RuleAction::Block),
            make_rule(
                name_broad_id,
                MatchMode::ProcessName,
                "Node.EXE",
                true,
                None,
                RuleAction::Direct,
            ),
            make_rule(
                name_filtered_id,
                MatchMode::ProcessName,
                "node.exe",
                true,
                Some(filter),
                RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
            ),
            make_rule(
                exe_id,
                MatchMode::ExecutablePath,
                "C:/Tools/Custom/App.exe",
                true,
                None,
                RuleAction::Block,
            ),
            make_rule(
                dir_id,
                MatchMode::DirectoryPrefix,
                "C:/Tools/Custom",
                true,
                None,
                RuleAction::Direct,
            ),
            make_rule(
                pfn_id,
                MatchMode::PackageFamily,
                "  Example.App_1234567890abc ",
                true,
                None,
                RuleAction::Block,
            ),
        ];
        let entries: Vec<ActiveRuleEntry> = rules
            .iter()
            .cloned()
            .map(|r| ActiveRuleEntry::new(r, 0))
            .collect();
        let compiled = CompiledRuleSet::compile(entries);
        assert!(compiled.has_runtime_filter_rules);

        let make_rec = |pid: u32, path: &str, name: &str, pfn: Option<&str>| ProcessRecord {
            pid,
            creation_time: 100 + pid as u64,
            parent_pid: 4,
            exe_path: path.into(),
            exe_name: name.into(),
            package_family_name: pfn.map(str::to_string),
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            strict_conflict_blocked: false,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        };

        let cases = [
            // Filtered sibling beats earlier broad same-base-target rule when filter matches
            (
                make_rec(10, r"C:\Node\NODE.EXE", "NODE.EXE", None),
                (Some("node.exe --profile=work".into()), Some(r"D:\Projects\Work\repo".into())),
                Some(name_filtered_id),
            ),
            // Falls back to broad rule when filtered sibling does not match
            (
                make_rec(11, r"C:\Node\node.exe", "node.exe", None),
                (Some("node.exe --profile=home".into()), Some(r"D:\Personal".into())),
                Some(name_broad_id),
            ),
            // ExecutablePath exact match (case/slash normalized)
            (
                make_rec(12, r"C:\tools\custom\app.exe", "app.exe", None),
                (None, None),
                Some(exe_id),
            ),
            // DirectoryPrefix match
            (
                make_rec(13, r"C:\Tools\Custom\sub\other.exe", "other.exe", None),
                (None, None),
                Some(dir_id),
            ),
            // PackageFamily match
            (
                make_rec(14, r"C:\WindowsApps\x.exe", "x.exe", Some("example.app_1234567890abc")),
                (None, None),
                Some(pfn_id),
            ),
            // Unmatched
            (
                make_rec(15, r"C:\Other\miss.exe", "miss.exe", None),
                (None, None),
                None,
            ),
        ];

        for (base_rec, rt, expected_id) in cases {
            let mut ref_rec = base_rec.clone();
            let mut cmp_rec = base_rec.clone();
            let ref_hit = find_direct_rule_for_record_with_runtime(&rules, &mut ref_rec, |_, _| rt.clone())
                .map(|r| r.id);
            let cmp_hit = compiled
                .find_direct_match_with_runtime(&mut cmp_rec, |_, _| rt.clone())
                .map(|(_, e)| e.rule.id);
            assert_eq!(cmp_hit, expected_id);
            assert_eq!(cmp_hit, ref_hit);

            let ref_no_rt = find_direct_rule(
                &rules,
                &base_rec.exe_path,
                &base_rec.exe_name,
                base_rec.package_family_name.as_deref(),
            )
            .map(|r| r.id);
            let cmp_no_rt = compiled
                .find_direct_match_no_runtime(
                    &base_rec.exe_path,
                    &base_rec.exe_name,
                    base_rec.package_family_name.as_deref(),
                )
                .map(|(_, e)| e.rule.id);
            assert_eq!(cmp_no_rt, ref_no_rt);
        }
    }

    #[test]
    fn attach_matching_running_roots_skips_unchanged_and_rechecks_on_change() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};

        let tracker = ProcessTreeTracker::new();
        let rule = AppRule {
            id: Uuid::new_v4(),
            name: "AttachMemoTest".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "memo-test-target.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: Some(ProcessRuntimeFilter {
                combine_mode: ProcessFilterCombineMode::All,
                cmdline_patterns: vec!["--memo".into()],
                cwd_prefixes: Vec::new(),
            }),
            target_scope: None,
        };
        tracker.update_rules(std::slice::from_ref(&rule));

        let test_pid = 999_123u32;
        tracker.insert_record(ProcessRecord {
            pid: test_pid,
            creation_time: 1001,
            parent_pid: 4,
            exe_path: r"C:\Apps\memo-test-target.exe".into(),
            exe_name: "memo-test-target.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            strict_conflict_blocked: false,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        });

        // First pass evaluates our new process (and any live processes not yet memoized)
        let mut rt_queries = 0usize;
        let first_eval = tracker.attach_matching_running_roots_with_runtime_query(|pid, _| {
            if pid == test_pid {
                rt_queries += 1;
                return (Some("memo-test-target.exe --memo".into()), None);
            }
            (None, None)
        });
        assert!(first_eval >= 1);
        assert_eq!(rt_queries, 1);

        // Second pass with nothing changed skips all memoized processes
        let mut rt_queries_2 = 0usize;
        let second_eval = tracker.attach_matching_running_roots_with_runtime_query(|pid, _| {
            if pid == test_pid {
                rt_queries_2 += 1;
            }
            (None, None)
        });
        assert_eq!(second_eval, 0);
        assert_eq!(rt_queries_2, 0);

        // PID reuse (new creation_time) invalidates memo and triggers re-evaluation
        tracker.insert_record(ProcessRecord {
            pid: test_pid,
            creation_time: 2002,
            parent_pid: 4,
            exe_path: r"C:\Apps\memo-test-target.exe".into(),
            exe_name: "memo-test-target.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            strict_conflict_blocked: false,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        });
        let mut rt_queries_3 = 0usize;
        let third_eval = tracker.attach_matching_running_roots_with_runtime_query(|pid, _| {
            if pid == test_pid {
                rt_queries_3 += 1;
            }
            (Some("memo-test-target.exe --memo".into()), None)
        });
        assert_eq!(third_eval, 1);
        assert_eq!(rt_queries_3, 1);

        // package_family_name change invalidates memo and triggers re-evaluation
        tracker.insert_record(ProcessRecord {
            pid: test_pid,
            creation_time: 2002,
            parent_pid: 4,
            exe_path: r"C:\Apps\memo-test-target.exe".into(),
            exe_name: "memo-test-target.exe".into(),
            package_family_name: Some("pkg.family_1234567890abc".into()),
            kernel_package_family: false,
            cmdline: Some("memo-test-target.exe --memo".into()),
            cwd: None,
            runtime_info_queried: true,
            matched_rule_id: None,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            strict_conflict_blocked: false,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        });
        let fourth_eval = tracker.attach_matching_running_roots_with_runtime_query(|_, _| (None, None));
        assert_eq!(fourth_eval, 1);

        // update_rules clears root_attached_state so rules are re-evaluated
        tracker.update_rules(&[rule]);
        assert!(tracker.records.contains_key(&test_pid) || !tracker.root_attached_state.is_empty());
    }

    #[test]
    fn job_assign_assigned_cache_fast_path_and_invalidation() {
        use antlane_common::{RuleAction, BUILTIN_MIHOMO_PROXY_ID};

        let tracker = ProcessTreeTracker::new();
        let kept_rule_id = Uuid::new_v4();
        let replaced_rule_id = Uuid::new_v4();

        let kept_rule = AppRule {
            id: kept_rule_id,
            name: "Kept".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"C:\NonExistent\kept.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        let replaced_rule = AppRule {
            id: replaced_rule_id,
            name: "Replaced".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: r"C:\NonExistent\old.exe".into(),
            include_children: true,
            kill_switch: false,
            action: RuleAction::Proxy {
                proxy_id: BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        };
        tracker.update_rules(&[kept_rule.clone(), replaced_rule.clone()]);

        let kept_gen = tracker.jobs.get(&kept_rule_id).unwrap().generation;
        let replaced_gen = tracker.jobs.get(&replaced_rule_id).unwrap().generation;
        let live_self = query_live_process(std::process::id()).expect("current process info");
        let fake_pid = u32::MAX - 5;
        let fake_ct = 42_424_242u64;

        // Seed assigned memo for a non-existent PID: fast path must return true without OpenProcess
        tracker
            .job_assign_assigned
            .insert((fake_pid, fake_ct, kept_rule_id, kept_gen));
        assert!(tracker.assign_pid_to_rule_job_inner(
            fake_pid,
            Some(fake_ct),
            kept_rule_id,
            Some(kept_gen),
        ));
        // Wrong generation must NOT hit fast path
        assert!(!tracker.assign_pid_to_rule_job_inner(
            fake_pid,
            Some(fake_ct),
            kept_rule_id,
            Some(kept_gen + 999),
        ));

        // Seed live PID memos for both kept and replaced rules
        tracker.job_assign_assigned.insert((
            live_self.pid,
            live_self.creation_time,
            kept_rule_id,
            kept_gen,
        ));
        tracker.job_assign_assigned.insert((
            live_self.pid,
            live_self.creation_time,
            replaced_rule_id,
            replaced_gen,
        ));

        // Updating rules (which also runs refresh_snapshot) preserves live kept_rule_id memo,
        // evicts replaced_rule_id memo, and evicts dead fake_pid memo.
        let mut updated_replaced = replaced_rule;
        updated_replaced.pattern = r"C:\NonExistent\new.exe".into();
        tracker.update_rules(&[kept_rule, updated_replaced]);

        assert!(tracker.job_assign_assigned.contains(&(
            live_self.pid,
            live_self.creation_time,
            kept_rule_id,
            kept_gen
        )));
        assert!(!tracker.job_assign_assigned.contains(&(
            live_self.pid,
            live_self.creation_time,
            replaced_rule_id,
            replaced_gen
        )));
        assert!(!tracker
            .job_assign_assigned
            .contains(&(fake_pid, fake_ct, kept_rule_id, kept_gen)));
    }

    #[test]
    fn compiled_rule_set_shares_filtered_sibling_indices_in_linear_space() {
        use antlane_common::{ProcessFilterCombineMode, RuleAction};

        let mut entries = Vec::with_capacity(1000);
        for i in 0..500usize {
            entries.push(ActiveRuleEntry::new(
                AppRule {
                    id: Uuid::new_v4(),
                    name: format!("broad-{i}"),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "node.exe".into(),
                    include_children: false,
                    kill_switch: false,
                    action: RuleAction::Direct,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                    split_lanes: Vec::new(),
                    exit_guard: None,
                    process_filter: None,
                    target_scope: None,
                },
                0,
            ));
        }
        let mut expected_match_id = Uuid::nil();
        for i in 0..500usize {
            let id = Uuid::new_v4();
            if i == 250 {
                expected_match_id = id;
            }
            entries.push(ActiveRuleEntry::new(
                AppRule {
                    id,
                    name: format!("filt-{i}"),
                    enabled: true,
                    match_mode: MatchMode::ProcessName,
                    pattern: "NODE.EXE".into(),
                    include_children: false,
                    kill_switch: false,
                    action: RuleAction::Direct,
                    mihomo_target: None,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                    split_lanes: Vec::new(),
                    exit_guard: None,
                    process_filter: Some(ProcessRuntimeFilter {
                        combine_mode: ProcessFilterCombineMode::All,
                        cmdline_patterns: vec![format!("--tag={i};")],
                        cwd_prefixes: Vec::new(),
                    }),
                    target_scope: None,
                },
                0,
            ));
        }

        let compiled = CompiledRuleSet::compile(entries);
        assert_eq!(compiled.filtered_sibling_groups.len(), 1);
        let total_stored: usize = compiled
            .filtered_sibling_groups
            .iter()
            .map(|g| g.len())
            .sum();
        assert_eq!(total_stored, 500);
        assert_eq!(compiled.filtered_siblings_after(0).len(), 500);
        assert_eq!(compiled.filtered_siblings_after(499).len(), 500);
        assert_eq!(compiled.filtered_siblings_after(0)[0], 500);
        assert_eq!(compiled.filtered_siblings_after(499)[499], 999);

        let mut rec = ProcessRecord {
            pid: 42,
            creation_time: 100,
            parent_pid: 4,
            exe_path: r"C:\Node\node.exe".into(),
            exe_name: "node.exe".into(),
            package_family_name: None,
            kernel_package_family: false,
            cmdline: None,
            cwd: None,
            runtime_info_queried: false,
            matched_rule_id: None,
            matched_preset_id: None,
            matched_rules_epoch: 0,
            root_process_name: None,
            strict_conflict_blocked: false,
            evaluated_epoch: 0,
            evaluated_roots_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
            exited_at_ms: None,
        };
        let hit = compiled
            .find_direct_match_with_runtime(&mut rec, |_, _| {
                (Some("node.exe --tag=250;".into()), None)
            })
            .expect("should match filtered sibling 250");
        assert_eq!(hit.1.rule.id, expected_match_id);
    }

    #[test]
    fn query_live_process_exe_name_returns_basename_only_and_rejects_system_pids() {
        assert_eq!(query_live_process_exe_name(0), None);
        assert_eq!(query_live_process_exe_name(4), None);
        let name = query_live_process_exe_name(std::process::id())
            .expect("current process image name should resolve");
        assert!(!name.is_empty());
        assert!(!name.contains('\\'));
        assert!(!name.contains('/'));
    }
}
