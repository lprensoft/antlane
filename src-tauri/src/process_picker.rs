use antlane_common::{extract_package_family_from_folder_name, RunningProcessInfo};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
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

pub fn list_running_processes_local() -> Vec<RunningProcessInfo> {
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
