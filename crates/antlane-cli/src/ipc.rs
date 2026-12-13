use antlane_common::{IpcRequest, IpcResponse, CONTROL_PIPE_NAME, USER_PIPE_NAME};
use anyhow::{anyhow, bail, Result};
use std::ffi::c_void;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE,
    ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, EqualSid, GetTokenInformation, TokenElevation,
    WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, OPEN_EXISTING, READ_CONTROL, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT, SYNCHRONIZE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx,
    QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    ResetEvent, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
};

const SERVICE_NAME: &str = "AntlaneService";
const SERVICE_EXE_NAME: &str = "antlane-service.exe";
const MAX_IPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const DEFAULT_IPC_TIMEOUT: Duration = Duration::from_secs(15);

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as *mut c_void);
            }
        }
    }
}

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

fn create_well_known_sid_bytes(sid_type: i32) -> Option<Vec<u8>> {
    let mut sid_buf = vec![0u8; 68];
    let mut sid_len = sid_buf.len() as u32;
    let ok = unsafe {
        CreateWellKnownSid(
            sid_type,
            std::ptr::null_mut(),
            sid_buf.as_mut_ptr() as *mut c_void,
            &mut sid_len,
        )
    };
    if ok == 0 {
        None
    } else {
        Some(sid_buf)
    }
}

fn check_current_token_well_known_sid(sid_type: i32) -> bool {
    let Some(mut sid_buf) = create_well_known_sid_bytes(sid_type) else {
        return false;
    };
    let mut is_member: i32 = 0;
    // Per Microsoft Learn docs, CheckTokenMembership requires an impersonation token or NULL
    // (NULL uses the calling thread's impersonation token or duplicates the process primary token).
    let ok = unsafe {
        CheckTokenMembership(
            std::ptr::null_mut(),
            sid_buf.as_mut_ptr() as PSID,
            &mut is_member,
        )
    };
    ok != 0 && is_member != 0
}

pub fn is_current_process_elevated() -> bool {
    if check_current_token_well_known_sid(WinLocalSystemSid) {
        return true;
    }
    if !check_current_token_well_known_sid(WinBuiltinAdministratorsSid) {
        return false;
    }

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
            || token.is_null()
            || token == INVALID_HANDLE_VALUE
        {
            return false;
        }
        let _guard = OwnedHandle(token);

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok_elev = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        ok_elev != 0 && elevation.TokenIsElevated != 0
    }
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| s.strip_prefix(r"\\?\unc\"))
    {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

fn normalize_win_path_key(path: &Path) -> String {
    let clean = strip_verbatim_prefix(path);
    let mut s = clean.to_string_lossy().replace('/', "\\");
    while s.ends_with('\\') && !(s.len() == 3 && s.as_bytes().get(1) == Some(&b':')) {
        s.pop();
    }
    s.to_ascii_lowercase()
}

fn same_windows_path(a: &Path, b: &Path) -> bool {
    normalize_win_path_key(a) == normalize_win_path_key(b)
}

fn parse_service_binary_exe(raw_command: &str) -> Option<PathBuf> {
    let trimmed = raw_command.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let (exe, _) = rest.split_once('"')?;
        let clean = exe.trim();
        return (!clean.is_empty()).then(|| PathBuf::from(clean));
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find(".exe") {
        let exe = trimmed[..idx + 4].trim();
        return (!exe.is_empty()).then(|| PathBuf::from(exe));
    }
    trimmed.split_whitespace().next().map(PathBuf::from)
}

fn query_registered_service_exe_path() -> Option<PathBuf> {
    let scm_w: Vec<u16> = Vec::new();
    let _ = scm_w;
    let svc_name_w: Vec<u16> = SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return None;
        }
        let _mgr_guard = ScHandleGuard(manager);
        let service = OpenServiceW(
            manager,
            svc_name_w.as_ptr(),
            SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS,
        );
        if service.is_null() {
            return None;
        }
        let _svc_guard = ScHandleGuard(service);

        let mut needed: u32 = 0;
        let _ = QueryServiceConfigW(service, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let cfg_ptr = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
        if QueryServiceConfigW(service, cfg_ptr, needed, &mut needed) == 0 {
            return None;
        }
        let bin_ptr = (*cfg_ptr).lpBinaryPathName;
        if bin_ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *bin_ptr.add(len) != 0 {
            len += 1;
        }
        let raw = String::from_utf16_lossy(std::slice::from_raw_parts(bin_ptr, len));
        parse_service_binary_exe(&raw)
    }
}

fn query_windows_service_running_pid() -> Option<u32> {
    let svc_name_w: Vec<u16> = SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return None;
        }
        let _mgr_guard = ScHandleGuard(manager);
        let service = OpenServiceW(manager, svc_name_w.as_ptr(), SERVICE_QUERY_STATUS);
        if service.is_null() {
            return None;
        }
        let _svc_guard = ScHandleGuard(service);
        let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut needed: u32 = 0;
        let ok = QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            &mut ssp as *mut _ as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        );
        if ok != 0
            && matches!(ssp.dwCurrentState, SERVICE_RUNNING | SERVICE_START_PENDING)
            && ssp.dwProcessId > 4
        {
            Some(ssp.dwProcessId)
        } else {
            None
        }
    }
}

fn is_pid_service_exe_via_toolhelp(target_pid: u32) -> bool {
    if target_pid <= 4 {
        return false;
    }
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return false;
        }
        let _snap_guard = OwnedHandle(snap);
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                if entry.th32ProcessID == target_pid {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                    return exe_name.eq_ignore_ascii_case(SERVICE_EXE_NAME);
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        false
    }
}

fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    if pid <= 4 {
        return None;
    }
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() || process == INVALID_HANDLE_VALUE {
            return None;
        }
        let _proc_guard = OwnedHandle(process);
        let mut image_buf = vec![0u16; 32768];
        let mut image_len = image_buf.len() as u32;
        let ok = QueryFullProcessImageNameW(process, 0, image_buf.as_mut_ptr(), &mut image_len);
        if ok == 0 || image_len == 0 {
            return None;
        }
        Some(PathBuf::from(std::ffi::OsString::from_wide(
            &image_buf[..image_len as usize],
        )))
    }
}

fn expected_service_server_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(cur_exe) = std::env::current_exe() {
        if let Some(dir) = cur_exe.parent() {
            paths.push(dir.join(SERVICE_EXE_NAME));
        }
    }
    if let Some(svc_exe) = query_registered_service_exe_path() {
        paths.push(svc_exe);
    }
    for env_key in ["ProgramW6432", "ProgramFiles"] {
        if let Some(pf) = std::env::var_os(env_key) {
            paths.push(PathBuf::from(pf).join("Antlane").join(SERVICE_EXE_NAME));
        }
    }
    paths
}

fn verify_pipe_server(pipe_handle: HANDLE) -> Result<()> {
    let mut server_pid: u32 = 0;
    let ok = unsafe { GetNamedPipeServerProcessId(pipe_handle, &mut server_pid) };
    if ok == 0 || server_pid <= 4 {
        bail!("无法确认 Antlane 服务通道服务端进程身份，已关闭连接");
    }

    unsafe {
        let mut owner_sid: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = GetSecurityInfo(
            pipe_handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        let _sd_guard = SecurityDescriptorGuard(sd);
        if rc != ERROR_SUCCESS || sd.is_null() || owner_sid.is_null() {
            bail!("无法读取 Antlane 服务通道安全所有权 (win32={rc})");
        }

        let owner_is_system = create_well_known_sid_bytes(WinLocalSystemSid)
            .is_some_and(|mut sid| EqualSid(owner_sid, sid.as_mut_ptr() as *mut c_void) != 0);
        let owner_is_admin = create_well_known_sid_bytes(WinBuiltinAdministratorsSid)
            .is_some_and(|mut sid| EqualSid(owner_sid, sid.as_mut_ptr() as *mut c_void) != 0);

        if !owner_is_system && !owner_is_admin {
            bail!("Antlane 服务通道所有者既非 SYSTEM 亦非管理员，已拒绝通信");
        }

        if let Some(image_path) = query_process_image_path(server_pid) {
            if !expected_service_server_paths()
                .iter()
                .any(|expected| same_windows_path(expected, &image_path))
            {
                bail!(
                    "服务通道对端进程 '{}' 不是已安装的 Antlane 服务程序",
                    image_path.display()
                );
            }
            return Ok(());
        }

        if owner_is_system && query_windows_service_running_pid() == Some(server_pid) {
            return Ok(());
        }
        if owner_is_admin && is_pid_service_exe_via_toolhelp(server_pid) {
            return Ok(());
        }

        bail!("无法校验 Antlane 服务进程 (PID {server_pid}) 身份，已拒绝通信");
    }
}

fn open_pipe_client(pipe_name: &str) -> std::io::Result<HANDLE> {
    let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let desired_access = FILE_READ_DATA
        | FILE_WRITE_DATA
        | FILE_READ_ATTRIBUTES
        | FILE_WRITE_ATTRIBUTES
        | READ_CONTROL
        | SYNCHRONIZE;
    let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
    let handle = unsafe {
        CreateFileW(
            wide_name.as_ptr(),
            desired_access,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    Ok(handle)
}

fn create_manual_reset_event() -> Result<OwnedHandle> {
    let ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if ev.is_null() || ev == INVALID_HANDLE_VALUE {
        return Err(anyhow!(
            "CreateEventW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(OwnedHandle(ev))
}

fn wait_overlapped(handle: HANDLE, ov: &mut OVERLAPPED, deadline: Instant) -> Result<u32> {
    let now = Instant::now();
    if now >= deadline {
        unsafe {
            let _ = CancelIoEx(handle, ov as *const OVERLAPPED);
            let mut transferred = 0u32;
            let _ = GetOverlappedResult(handle, ov as *const OVERLAPPED, &mut transferred, 1);
        }
        bail!("等待 Antlane 后台服务响应超时");
    }
    let rem_ms = deadline
        .saturating_duration_since(now)
        .as_millis()
        .min(u32::MAX as u128) as u32;
    let wait_rc = unsafe { WaitForSingleObject(ov.hEvent, rem_ms) };
    if wait_rc == WAIT_OBJECT_0 {
        let mut transferred = 0u32;
        let ok = unsafe { GetOverlappedResult(handle, ov as *const OVERLAPPED, &mut transferred, 1) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        return Ok(transferred);
    }
    unsafe {
        let _ = CancelIoEx(handle, ov as *const OVERLAPPED);
        let mut transferred = 0u32;
        let _ = GetOverlappedResult(handle, ov as *const OVERLAPPED, &mut transferred, 1);
    }
    if wait_rc == WAIT_TIMEOUT {
        bail!("等待 Antlane 后台服务响应超时");
    }
    bail!("WaitForSingleObject failed on IPC event (rc={wait_rc})");
}

fn write_all_overlapped(handle: HANDLE, event: HANDLE, data: &[u8], deadline: Instant) -> Result<()> {
    let mut offset = 0usize;
    while offset < data.len() {
        let chunk_len = (data.len() - offset).min(64 * 1024) as u32;
        unsafe {
            let _ = ResetEvent(event);
        }
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event;
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(
                handle,
                data[offset..].as_ptr(),
                chunk_len,
                &mut written,
                &mut ov,
            )
        };
        if ok != 0 {
            offset += written as usize;
            continue;
        }
        let err = unsafe { GetLastError() };
        if err != ERROR_IO_PENDING as u32 {
            return Err(std::io::Error::from_raw_os_error(err as i32).into());
        }
        let n = wait_overlapped(handle, &mut ov, deadline)?;
        if n == 0 {
            bail!("向 Antlane 服务写入请求失败（写入 0 字节）");
        }
        offset += n as usize;
    }
    Ok(())
}

fn read_line_overlapped(
    handle: HANDLE,
    event: HANDLE,
    max_bytes: usize,
    deadline: Instant,
) -> Result<String> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        unsafe {
            let _ = ResetEvent(event);
        }
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event;
        let mut read_bytes = 0u32;
        let ok = unsafe {
            ReadFile(
                handle,
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                &mut read_bytes,
                &mut ov,
            )
        };
        let n = if ok != 0 {
            read_bytes as usize
        } else {
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE as u32 {
                break;
            }
            if err != ERROR_IO_PENDING as u32 {
                return Err(std::io::Error::from_raw_os_error(err as i32).into());
            }
            match wait_overlapped(handle, &mut ov, deadline) {
                Ok(n) => n as usize,
                Err(e) => {
                    if e.downcast_ref::<std::io::Error>()
                        .and_then(|ioe| ioe.raw_os_error())
                        == Some(ERROR_BROKEN_PIPE as i32)
                    {
                        break;
                    }
                    return Err(e);
                }
            }
        };
        if n == 0 {
            break;
        }
        if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
            if buf.len() + pos + 1 > max_bytes {
                bail!("Antlane 服务响应超出大小限制");
            }
            buf.extend_from_slice(&chunk[..=pos]);
            break;
        }
        if buf.len() + n > max_bytes {
            bail!("Antlane 服务响应超出大小限制");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    if buf.is_empty() {
        bail!("Antlane 后台服务未返回有效响应");
    }
    String::from_utf8(buf).map_err(|_| anyhow!("Antlane 后台服务响应不是有效 UTF-8"))
}

pub fn send_request_with_timeout(req: &IpcRequest, timeout: Duration) -> Result<IpcResponse> {
    let elevated = is_current_process_elevated();
    if !elevated && !req.is_standard_user_allowed() {
        bail!("该操作需要管理员权限");
    }
    let pipe_name = if elevated {
        CONTROL_PIPE_NAME
    } else {
        USER_PIPE_NAME
    };

    let mut attempts = 0;
    let pipe_handle = loop {
        match open_pipe_client(pipe_name) {
            Ok(h) => break OwnedHandle(h),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && attempts < 5 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                if elevated {
                    bail!("无权访问 Antlane 控制通道，请确认以管理员身份运行");
                } else {
                    bail!("无权访问 Antlane 用户通道，请确认当前命令行本身未受代理规则管控");
                }
            }
            Err(e) => {
                bail!("无法连接 Antlane 后台服务（请先启动 Antlane 或 AntlaneService）：{e}");
            }
        }
    };

    verify_pipe_server(pipe_handle.0)?;

    let event = create_manual_reset_event()?;
    let deadline = Instant::now() + timeout;
    let mut payload = serde_json::to_vec(req)?;
    payload.push(b'\n');

    write_all_overlapped(pipe_handle.0, event.0, &payload, deadline)?;
    let line = read_line_overlapped(pipe_handle.0, event.0, MAX_IPC_RESPONSE_BYTES, deadline)?;
    let resp: IpcResponse = serde_json::from_str(line.trim())?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::WinWorldSid;

    #[test]
    fn check_token_membership_uses_null_for_current_process_and_recognizes_everyone_sid() {
        assert!(
            check_current_token_well_known_sid(WinWorldSid),
            "CheckTokenMembership(NULL, WinWorldSid) must succeed for the current process"
        );
        let expected_elevated = check_current_token_well_known_sid(WinLocalSystemSid)
            || check_current_token_well_known_sid(WinBuiltinAdministratorsSid);
        if !expected_elevated {
            assert!(!is_current_process_elevated());
        } else {
            let _ = is_current_process_elevated();
        }
    }
}
