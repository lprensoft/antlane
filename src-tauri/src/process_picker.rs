use antlane_common::RunningProcessInfo;
use std::collections::HashMap;
use std::path::Path;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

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

fn normalize_exe_key(path: &str) -> String {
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

fn is_protected_exe_lexical(path: &str) -> bool {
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

fn query_process_exe_path(pid: u32) -> Option<String> {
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
        CloseHandle(handle);
        result
    }
}

pub fn list_running_processes_local() -> Vec<RunningProcessInfo> {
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
                    if let Some(exe_path) = query_process_exe_path(pid) {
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
                                    })
                                    .or_insert_with(|| RunningProcessInfo {
                                        pid,
                                        pids: vec![pid],
                                        name,
                                        exe_path,
                                        instance_count: 1,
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
}
