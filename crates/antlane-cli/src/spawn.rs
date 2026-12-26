use anyhow::{anyhow, Result};
use std::ffi::{c_void, OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, FILETIME, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT,
};
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, QueryInformationJobObject, SetInformationJobObject,
    JobObjectAssociateCompletionPortInformation, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_BREAKAWAY_OK,
};

const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: u32 = 4;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, GetProcessTimes, ResumeThread, TerminateProcess,
    WaitForSingleObject, CREATE_NEW_PROCESS_GROUP, CREATE_SUSPENDED, DETACHED_PROCESS, INFINITE,
    PROCESS_INFORMATION, STARTUPINFOW,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedCommand {
    Executable(PathBuf),
    BatchScript(PathBuf),
}

impl ResolvedCommand {
    pub fn display_path(&self) -> &Path {
        match self {
            Self::Executable(p) | Self::BatchScript(p) => p.as_path(),
        }
    }

    pub fn is_batch(&self) -> bool {
        matches!(self, Self::BatchScript(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpawnError {
    NotFound(String),
    NotExec(String),
}

impl SpawnError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::NotFound(_) => 127,
            Self::NotExec(_) => 126,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::NotFound(m) | Self::NotExec(m) => m,
        }
    }
}

fn is_batch_file(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
}

pub(crate) fn pathext_extensions() -> Vec<String> {
    let raw = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
    let mut exts: Vec<String> = raw
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with('.') {
                s.to_ascii_lowercase()
            } else {
                format!(".{}", s.to_ascii_lowercase())
            }
        })
        .collect();
    if exts.is_empty() {
        exts = vec![
            ".com".to_string(),
            ".exe".to_string(),
            ".bat".to_string(),
            ".cmd".to_string(),
        ];
    }
    exts
}

fn classify_resolved_path(path: PathBuf) -> ResolvedCommand {
    if is_batch_file(&path) {
        ResolvedCommand::BatchScript(path)
    } else {
        ResolvedCommand::Executable(path)
    }
}

fn has_file_extension(name: &OsStr) -> bool {
    Path::new(name).extension().is_some()
}

pub(crate) fn try_resolve_in_dir(
    dir: &Path,
    name: &OsStr,
    has_ext: bool,
    pathext: &[String],
) -> Option<ResolvedCommand> {
    if has_ext {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(classify_resolved_path(candidate));
        }
        return None;
    }

    for ext in pathext {
        let mut os_name = name.to_os_string();
        os_name.push(ext);
        let candidate = dir.join(&os_name);
        if candidate.is_file() {
            return Some(classify_resolved_path(candidate));
        }
    }

    let exact = dir.join(name);
    if exact.is_file() {
        return Some(classify_resolved_path(exact));
    }
    None
}

fn contains_path_separator_or_drive(cmd: &OsStr) -> bool {
    let lossy = cmd.to_string_lossy();
    lossy.contains('\\') || lossy.contains('/') || lossy.contains(':')
}

fn clean_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn normalize_dir_for_compare(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
        .unwrap_or(raw.as_ref());
    stripped
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

pub fn resolve_command(cmd: &OsStr, cwd: Option<&Path>) -> Result<ResolvedCommand, SpawnError> {
    resolve_command_excluding_dirs(cmd, cwd, &[])
}

pub fn resolve_command_excluding_dirs(
    cmd: &OsStr,
    cwd: Option<&Path>,
    exclude_dirs: &[PathBuf],
) -> Result<ResolvedCommand, SpawnError> {
    if cmd.is_empty() {
        return Err(SpawnError::NotFound("命令不能为空".to_string()));
    }
    let pathext = pathext_extensions();
    let excluded_norm: Vec<String> = exclude_dirs
        .iter()
        .map(|d| normalize_dir_for_compare(d))
        .filter(|s| !s.is_empty())
        .collect();
    let is_excluded_dir = |dir: &Path| {
        if excluded_norm.is_empty() {
            return false;
        }
        let norm = normalize_dir_for_compare(dir);
        excluded_norm.iter().any(|ex| ex == &norm)
    };
    let is_excluded_file = |file: &Path| {
        if excluded_norm.is_empty() {
            return false;
        }
        file.parent().is_some_and(is_excluded_dir)
    };

    let base_dir = match cwd {
        Some(dir) => dir.to_path_buf(),
        None => std::env::current_dir().map_err(|e| {
            SpawnError::NotExec(format!("无法读取当前工作目录: {e}"))
        })?,
    };

    if contains_path_separator_or_drive(cmd) {
        let raw_path = Path::new(cmd);
        let candidate = clean_lexical_path(&if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            base_dir.join(raw_path)
        });
        if candidate.is_dir() {
            return Err(SpawnError::NotExec(format!(
                "'{}' 是一个目录，无法作为可执行程序运行",
                candidate.display()
            )));
        }
        if candidate.is_file() {
            if is_excluded_file(&candidate) {
                return Err(SpawnError::NotExec(format!(
                    "拒绝递归调用 Antlane 垫片目录中的文件 '{}'",
                    candidate.display()
                )));
            }
            return Ok(classify_resolved_path(candidate));
        }
        if candidate.extension().is_none() {
            for ext in &pathext {
                let mut os = candidate.as_os_str().to_os_string();
                os.push(ext);
                let with_ext = PathBuf::from(os);
                if with_ext.is_file() {
                    if is_excluded_file(&with_ext) {
                        return Err(SpawnError::NotExec(format!(
                            "拒绝递归调用 Antlane 垫片目录中的文件 '{}'",
                            with_ext.display()
                        )));
                    }
                    return Ok(classify_resolved_path(with_ext));
                }
            }
        }
        return Err(SpawnError::NotFound(format!(
            "找不到指定的程序 '{}'",
            cmd.to_string_lossy()
        )));
    }

    let has_ext = has_file_extension(cmd);
    if let Some(path_env) = std::env::var_os("PATH") {
        for raw_entry in std::env::split_paths(&path_env) {
            let trimmed = raw_entry.to_string_lossy();
            let clean_dir = trimmed.trim().trim_matches('"');
            if clean_dir.is_empty() {
                continue;
            }
            let dir_path = Path::new(clean_dir);
            if is_excluded_dir(dir_path) {
                continue;
            }
            if let Some(found) = try_resolve_in_dir(dir_path, cmd, has_ext, &pathext) {
                return Ok(found);
            }
        }
    }

    if !is_excluded_dir(&base_dir) {
        if let Some(found) = try_resolve_in_dir(&base_dir, cmd, has_ext, &pathext) {
            return Ok(found);
        }
    }

    let sys32 = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32");
    if !is_excluded_dir(&sys32) {
        if let Some(found) = try_resolve_in_dir(&sys32, cmd, has_ext, &pathext) {
            return Ok(found);
        }
    }

    Err(SpawnError::NotFound(format!(
        "在 PATH 和工作目录中找不到可执行命令 '{}'",
        cmd.to_string_lossy()
    )))
}

fn append_quoted_win32_arg(out: &mut Vec<u16>, arg: &OsStr) {
    let units: Vec<u16> = arg.encode_wide().collect();
    let needs_quotes = units.is_empty()
        || units
            .iter()
            .any(|&u| u == b' ' as u16 || u == b'\t' as u16 || u == b'"' as u16);

    if !needs_quotes {
        out.extend_from_slice(&units);
        return;
    }

    out.push(b'"' as u16);
    let mut backslashes = 0usize;
    for &u in &units {
        if u == b'\\' as u16 {
            backslashes += 1;
        } else if u == b'"' as u16 {
            for _ in 0..(backslashes * 2 + 1) {
                out.push(b'\\' as u16);
            }
            out.push(b'"' as u16);
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push(b'\\' as u16);
            }
            backslashes = 0;
            out.push(u);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push(b'\\' as u16);
    }
    out.push(b'"' as u16);
}

pub fn build_windows_command_line(program: &OsStr, args: &[OsString]) -> Vec<u16> {
    let mut out = Vec::new();
    append_quoted_win32_arg(&mut out, program);
    for arg in args {
        out.push(b' ' as u16);
        append_quoted_win32_arg(&mut out, arg.as_os_str());
    }
    out.push(0);
    out
}

fn validate_cmd_arg_safe(raw: &OsStr, label: &str) -> Result<(), SpawnError> {
    for u in raw.encode_wide() {
        let bad_desc = match u {
            0 => "NUL 字符",
            0x0D => "回车符 (\\r)",
            0x0A => "换行符 (\\n)",
            0x22 => "双引号 (\")",
            0x25 => "百分号 (%)",
            _ => continue,
        };
        return Err(SpawnError::NotExec(format!(
            "批处理脚本 (.bat/.cmd) 的{label}包含无法通过 cmd.exe 可靠保真透传的字符：{bad_desc}。由于 cmd.exe 二次解析限制，请改用 .exe/.com 可执行文件（或通过 powershell.exe -File 启动）"
        )));
    }
    Ok(())
}

pub fn validate_launch_args(resolved: &ResolvedCommand, args: &[OsString]) -> Result<(), SpawnError> {
    if let ResolvedCommand::BatchScript(script) = resolved {
        validate_cmd_arg_safe(script.as_os_str(), "脚本路径")?;
        for (idx, arg) in args.iter().enumerate() {
            validate_cmd_arg_safe(arg.as_os_str(), &format!("第 {} 个参数", idx + 1))?;
        }
    }
    Ok(())
}

fn append_quoted_cmd_arg(out: &mut Vec<u16>, arg: &OsStr, always_quote: bool) {
    let units: Vec<u16> = arg.encode_wide().collect();
    let needs_quotes = always_quote
        || units.is_empty()
        || units.iter().any(|&u| {
            matches!(
                u as u8,
                b' ' | b'\t' | b'&' | b'|' | b'<' | b'>' | b'(' | b')' | b'^' | b',' | b';' | b'=' | b'!'
            ) && u <= 0x7F
        });

    if !needs_quotes {
        out.extend_from_slice(&units);
        return;
    }

    // cmd.exe does not treat `\` as a quote escape character, so closing quotes remain literal.
    out.push(b'"' as u16);
    out.extend_from_slice(&units);
    out.push(b'"' as u16);
}

pub fn build_batch_command_line(
    cmd_exe: &Path,
    script: &Path,
    args: &[OsString],
) -> Result<Vec<u16>, SpawnError> {
    validate_cmd_arg_safe(script.as_os_str(), "脚本路径")?;
    for (idx, arg) in args.iter().enumerate() {
        validate_cmd_arg_safe(arg.as_os_str(), &format!("第 {} 个参数", idx + 1))?;
    }

    let mut inner = Vec::new();
    append_quoted_cmd_arg(&mut inner, script.as_os_str(), true);
    for arg in args {
        inner.push(b' ' as u16);
        append_quoted_cmd_arg(&mut inner, arg.as_os_str(), false);
    }

    let mut out = Vec::new();
    append_quoted_win32_arg(&mut out, cmd_exe.as_os_str());
    out.extend(" /d /v:off /s /c \"".encode_utf16());
    out.extend_from_slice(&inner);
    out.push(b'"' as u16);
    out.push(0);
    Ok(out)
}

pub fn default_cmd_exe_path() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("cmd.exe")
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

pub struct SuspendedChild {
    process_handle: HANDLE,
    thread_handle: HANDLE,
    pub pid: u32,
    pub creation_time: u64,
    resumed: bool,
}

impl SuspendedChild {
    pub fn process_handle(&self) -> HANDLE {
        self.process_handle
    }

    pub fn terminate_and_wait(&mut self) {
        if !self.resumed
            && !self.process_handle.is_null()
            && self.process_handle != INVALID_HANDLE_VALUE
        {
            unsafe {
                if TerminateProcess(self.process_handle, 1) != 0 {
                    let _ = WaitForSingleObject(self.process_handle, 3000);
                }
            }
        }
    }

    pub fn resume(&mut self) -> Result<()> {
        let rc = unsafe { ResumeThread(self.thread_handle) };
        if rc == u32::MAX {
            return Err(anyhow!(
                "ResumeThread 失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        self.resumed = true;
        Ok(())
    }

    pub fn wait_for_exit(&mut self) -> Result<u32> {
        let wait_rc = unsafe { WaitForSingleObject(self.process_handle, INFINITE) };
        if wait_rc != WAIT_OBJECT_0 {
            return Err(anyhow!(
                "等待目标进程退出失败 (rc={wait_rc}): {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut exit_code: u32 = 1;
        if unsafe { GetExitCodeProcess(self.process_handle, &mut exit_code) } == 0 {
            return Err(anyhow!(
                "获取目标进程退出码失败: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(exit_code)
    }
}

impl Drop for SuspendedChild {
    fn drop(&mut self) {
        self.terminate_and_wait();
        if !self.thread_handle.is_null() && self.thread_handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.thread_handle);
            }
        }
        if !self.process_handle.is_null() && self.process_handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.process_handle);
            }
        }
    }
}

pub fn spawn_passthrough(
    resolved: &ResolvedCommand,
    args: &[OsString],
    cwd: Option<&Path>,
) -> Result<i32, SpawnError> {
    let (app_path, mut cmd_line) = match resolved {
        ResolvedCommand::Executable(exe) => (
            exe.clone(),
            build_windows_command_line(exe.as_os_str(), args),
        ),
        ResolvedCommand::BatchScript(script) => {
            let cmd_exe = default_cmd_exe_path();
            if !cmd_exe.is_file() {
                return Err(SpawnError::NotExec(format!(
                    "找不到用于执行批处理脚本的 cmd.exe: {}",
                    cmd_exe.display()
                )));
            }
            let line = build_batch_command_line(&cmd_exe, script, args)?;
            (cmd_exe, line)
        }
    };

    let app_w: Vec<u16> = app_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let cwd_w: Option<Vec<u16>> = cwd.map(|dir| {
        dir.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });
    let cwd_ptr = cwd_w
        .as_ref()
        .map(|w| w.as_ptr())
        .unwrap_or(std::ptr::null());

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        CreateProcessW(
            app_w.as_ptr(),
            cmd_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, // inherit stdin/stdout/stderr
            0,
            std::ptr::null(),
            cwd_ptr,
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        let win_err = unsafe { GetLastError() };
        let io_err = std::io::Error::from_raw_os_error(win_err as i32);
        let msg = format!("启动目标程序 '{}' 失败: {io_err}", app_path.display());
        if win_err == ERROR_FILE_NOT_FOUND || win_err == ERROR_PATH_NOT_FOUND {
            return Err(SpawnError::NotFound(msg));
        }
        return Err(SpawnError::NotExec(msg));
    }

    unsafe {
        CloseHandle(pi.hThread);
    }

    let ctrl_guard = ConsoleCtrlGuard::install();
    let wait_rc = unsafe { WaitForSingleObject(pi.hProcess, INFINITE) };
    let result = if wait_rc != WAIT_OBJECT_0 {
        Err(SpawnError::NotExec(format!(
            "等待目标进程退出失败 (rc={wait_rc}): {}",
            std::io::Error::last_os_error()
        )))
    } else {
        let mut exit_code: u32 = 1;
        if unsafe { GetExitCodeProcess(pi.hProcess, &mut exit_code) } == 0 {
            Err(SpawnError::NotExec(format!(
                "获取目标进程退出码失败: {}",
                std::io::Error::last_os_error()
            )))
        } else {
            Ok(exit_code as i32)
        }
    };
    drop(ctrl_guard);
    unsafe {
        CloseHandle(pi.hProcess);
    }
    result
}

pub fn spawn_suspended(
    resolved: &ResolvedCommand,
    args: &[OsString],
    cwd: Option<&Path>,
    detached: bool,
) -> Result<SuspendedChild, SpawnError> {
    let (app_path, mut cmd_line) = match resolved {
        ResolvedCommand::Executable(exe) => (
            exe.clone(),
            build_windows_command_line(exe.as_os_str(), args),
        ),
        ResolvedCommand::BatchScript(script) => {
            let cmd_exe = default_cmd_exe_path();
            if !cmd_exe.is_file() {
                return Err(SpawnError::NotExec(format!(
                    "找不到用于执行批处理脚本的 cmd.exe: {}",
                    cmd_exe.display()
                )));
            }
            let line = build_batch_command_line(&cmd_exe, script, args)?;
            (cmd_exe, line)
        }
    };

    let app_w: Vec<u16> = app_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let cwd_w: Option<Vec<u16>> = cwd.map(|dir| {
        dir.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });
    let cwd_ptr = cwd_w
        .as_ref()
        .map(|w| w.as_ptr())
        .unwrap_or(std::ptr::null());

    let creation_flags = if detached {
        CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS
    } else {
        CREATE_SUSPENDED
    };
    let inherit_handles = if detached { 0 } else { 1 };

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        CreateProcessW(
            app_w.as_ptr(),
            cmd_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            inherit_handles,
            creation_flags,
            std::ptr::null(),
            cwd_ptr,
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        let win_err = unsafe { GetLastError() };
        let io_err = std::io::Error::from_raw_os_error(win_err as i32);
        let msg = format!("启动目标程序 '{}' 失败: {io_err}", app_path.display());
        if win_err == ERROR_FILE_NOT_FOUND || win_err == ERROR_PATH_NOT_FOUND {
            return Err(SpawnError::NotFound(msg));
        }
        return Err(SpawnError::NotExec(msg));
    }

    let creation_time = query_process_creation_time(pi.hProcess);
    if creation_time == 0 {
        unsafe {
            let _ = TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        return Err(SpawnError::NotExec(
            "无法读取新启动进程的 CreationTime".to_string(),
        ));
    }

    Ok(SuspendedChild {
        process_handle: pi.hProcess,
        thread_handle: pi.hThread,
        pid: pi.dwProcessId,
        creation_time,
        resumed: false,
    })
}

static CTRL_FORWARDING_ACTIVE: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    if CTRL_FORWARDING_ACTIVE.load(Ordering::Acquire)
        && (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT)
    {
        return 1;
    }
    0
}

pub struct ConsoleCtrlGuard {
    installed: bool,
}

impl ConsoleCtrlGuard {
    pub fn install() -> Self {
        CTRL_FORWARDING_ACTIVE.store(true, Ordering::Release);
        let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) };
        Self { installed: ok != 0 }
    }
}

impl Drop for ConsoleCtrlGuard {
    fn drop(&mut self) {
        CTRL_FORWARDING_ACTIVE.store(false, Ordering::Release);
        if self.installed {
            unsafe {
                let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
            }
        }
    }
}

pub struct ChildTreeWaitJob {
    job: HANDLE,
    iocp: HANDLE,
}

impl ChildTreeWaitJob {
    pub fn create_and_assign(process_handle: HANDLE) -> Result<Self> {
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return Err(anyhow!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 1);
            if iocp.is_null() {
                CloseHandle(job);
                return Err(anyhow!(
                    "CreateIoCompletionPort failed: {}",
                    std::io::Error::last_os_error()
                ));
            }

            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_BREAKAWAY_OK;
            let _ = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );

            let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
                CompletionKey: job,
                CompletionPort: iocp,
            };
            if SetInformationJobObject(
                job,
                JobObjectAssociateCompletionPortInformation,
                &assoc as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
            ) == 0
            {
                let err = std::io::Error::last_os_error();
                CloseHandle(iocp);
                CloseHandle(job);
                return Err(anyhow!("Associate JobObject IOCP failed: {err}"));
            }

            if AssignProcessToJobObject(job, process_handle) == 0 {
                let err = std::io::Error::last_os_error();
                CloseHandle(iocp);
                CloseHandle(job);
                return Err(anyhow!("AssignProcessToJobObject failed: {err}"));
            }

            Ok(Self { job, iocp })
        }
    }

    fn active_processes(&self) -> Option<u32> {
        unsafe {
            let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = std::mem::zeroed();
            let mut ret_len = 0u32;
            if QueryInformationJobObject(
                self.job,
                JobObjectBasicAccountingInformation,
                &mut info as *mut _ as *mut c_void,
                std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                &mut ret_len,
            ) != 0
            {
                Some(info.ActiveProcesses)
            } else {
                None
            }
        }
    }

    pub fn wait_all_exited(&self) -> Result<()> {
        let mut consecutive_query_failures = 0u32;
        loop {
            match self.active_processes() {
                Some(0) => return Ok(()),
                Some(_) => consecutive_query_failures = 0,
                None => {
                    consecutive_query_failures += 1;
                    if consecutive_query_failures >= 10 {
                        return Err(anyhow!("查询子进程树作业状态连续失败"));
                    }
                }
            }
            let mut msg_id: u32 = 0;
            let mut completion_key: usize = 0;
            let mut overlapped: *mut OVERLAPPED = std::ptr::null_mut();
            let ok = unsafe {
                GetQueuedCompletionStatus(
                    self.iocp,
                    &mut msg_id,
                    &mut completion_key,
                    &mut overlapped,
                    250,
                )
            };
            if ok != 0 && msg_id == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO {
                return Ok(());
            }
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == WAIT_TIMEOUT {
                    consecutive_query_failures = 0;
                } else {
                    match self.active_processes() {
                        Some(0) => return Ok(()),
                        Some(_) => consecutive_query_failures = 0,
                        None => {
                            consecutive_query_failures += 1;
                            if consecutive_query_failures >= 10 {
                                return Err(anyhow!(
                                    "监控子进程树退出失败 (GetQueuedCompletionStatus win32={err})"
                                ));
                            }
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    }
}

impl Drop for ChildTreeWaitJob {
    fn drop(&mut self) {
        unsafe {
            if !self.iocp.is_null() {
                CloseHandle(self.iocp);
            }
            if !self.job.is_null() {
                CloseHandle(self.job);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn win32_command_line_quotes_spaces_quotes_empty_and_backslashes() {
        let line_u16 = build_windows_command_line(
            OsStr::new(r"C:\Program Files\My App\tool.exe"),
            &[
                OsString::from("plain"),
                OsString::from("two words"),
                OsString::from(""),
                OsString::from(r#"say "hi""#),
                OsString::from(r"C:\Path With Space\"),
            ],
        );
        assert_eq!(line_u16.last(), Some(&0));
        let rendered = String::from_utf16_lossy(&line_u16[..line_u16.len() - 1]);
        assert_eq!(
            rendered,
            r#""C:\Program Files\My App\tool.exe" plain "two words" "" "say \"hi\"" "C:\Path With Space\\""#
        );
    }

    #[test]
    fn batch_command_line_wraps_script_and_args_under_cmd_c() {
        let line_u16 = build_batch_command_line(
            Path::new(r"C:\Windows\System32\cmd.exe"),
            Path::new(r"C:\My Scripts\run me.cmd"),
            &[
                OsString::from("--flag"),
                OsString::from("hello world"),
                OsString::from(r"C:\dir with space\"),
                OsString::from("a&b"),
            ],
        )
        .expect("safe batch args build cleanly");
        let rendered = String::from_utf16_lossy(&line_u16[..line_u16.len() - 1]);
        assert_eq!(
            rendered,
            r#"C:\Windows\System32\cmd.exe /d /v:off /s /c ""C:\My Scripts\run me.cmd" --flag "hello world" "C:\dir with space\" "a&b"""#
        );

        for unsafe_arg in [r#"say "hi""#, "%OS%", "line1\nline2", "line1\rline2", "a\0b"] {
            let err = build_batch_command_line(
                Path::new(r"C:\Windows\System32\cmd.exe"),
                Path::new(r"C:\My Scripts\run me.cmd"),
                &[OsString::from(unsafe_arg)],
            )
            .unwrap_err();
            assert_eq!(err.exit_code(), 126, "expected 126 for {unsafe_arg:?}");
        }
    }

    #[test]
    fn batch_command_real_cmd_readback_preserves_empty_spaces_unicode_and_metacharacters() {
        let temp_dir =
            std::env::temp_dir().join(format!("antlane_cli_cmd_readback_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let bat_path = temp_dir.join("echo args.cmd");
        let raw1_path = temp_dir.join("raw1.txt");
        let env_path = temp_dir.join("env.txt");
        let bat_body = format!(
            "@echo off\r\nchcp 65001 >nul\r\nsetlocal DisableDelayedExpansion\r\n> \"{}\" echo %1\r\nset \"ANTLANE_ARG_2=%~2\"\r\nset \"ANTLANE_ARG_3=%~3\"\r\nset \"ANTLANE_ARG_4=%~4\"\r\nset \"ANTLANE_ARG_5=%~5\"\r\nset \"ANTLANE_ARG_6=%~6\"\r\nset \"ANTLANE_ARG_7=%~7\"\r\n(set ANTLANE_ARG_) > \"{}\"\r\n",
            raw1_path.display(),
            env_path.display(),
        );
        std::fs::write(&bat_path, bat_body.as_bytes()).unwrap();

        let args = vec![
            OsString::from(""),
            OsString::from("hello world"),
            OsString::from("a&b|c<d>e(f)^g,h;i=j!k"),
            OsString::from(r"C:\dir with space\"),
            OsString::from("中文参数 日本語"),
            OsString::from("--flag"),
            OsString::from("--key=val"),
        ];
        let resolved = ResolvedCommand::BatchScript(bat_path.clone());
        let mut child = spawn_suspended(&resolved, &args, Some(&temp_dir), false)
            .expect("spawn safe batch script");
        child.resume().expect("resume batch script");
        let code = child.wait_for_exit().expect("wait batch script exit");
        assert_eq!(code, 0);

        let raw1 = std::fs::read_to_string(&raw1_path).expect("read raw1.txt");
        assert_eq!(raw1.trim(), "\"\"");
        let env_out = std::fs::read_to_string(&env_path).expect("read env.txt");
        let lines: Vec<&str> = env_out.lines().collect();
        assert_eq!(
            lines,
            vec![
                "ANTLANE_ARG_2=hello world",
                "ANTLANE_ARG_3=a&b|c<d>e(f)^g,h;i=j!k",
                r"ANTLANE_ARG_4=C:\dir with space\",
                "ANTLANE_ARG_5=中文参数 日本語",
                "ANTLANE_ARG_6=--flag",
                "ANTLANE_ARG_7=--key=val",
            ]
        );

        // Unsafe batch inputs must be rejected before launching cmd.exe
        for rejected in [r#"say "hi""#, "%TEMP%"] {
            let err = spawn_suspended(&resolved, &[OsString::from(rejected)], Some(&temp_dir), false)
                .err()
                .expect("unsafe batch argument must be rejected");
            assert_eq!(err.exit_code(), 126);
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn resolve_command_handles_relative_exe_batch_missing_and_directory() {
        let temp_dir = std::env::temp_dir().join(format!("antlane_cli_resolve_{}", Uuid::new_v4()));
        std::fs::create_dir_all(temp_dir.join("sub")).unwrap();
        let exe_path = temp_dir.join("hello.exe");
        let cmd_path = temp_dir.join("sub").join("build.cmd");
        std::fs::write(&exe_path, b"").unwrap();
        std::fs::write(&cmd_path, b"@echo off\r\n").unwrap();

        // Extensionless relative lookup in cwd via PATHEXT
        let res_exe = resolve_command(OsStr::new("hello"), Some(&temp_dir)).unwrap();
        assert!(!res_exe.is_batch());
        assert!(res_exe
            .display_path()
            .to_string_lossy()
            .eq_ignore_ascii_case(&exe_path.to_string_lossy()));

        // Explicit relative batch path
        let res_cmd = resolve_command(OsStr::new(r".\sub\build"), Some(&temp_dir)).unwrap();
        assert!(res_cmd.is_batch());
        assert!(res_cmd
            .display_path()
            .to_string_lossy()
            .eq_ignore_ascii_case(&cmd_path.to_string_lossy()));

        // Directory is rejected as NotExec (exit 126)
        let dir_err = resolve_command(OsStr::new(r".\sub"), Some(&temp_dir)).unwrap_err();
        assert_eq!(dir_err.exit_code(), 126);

        // Missing executable returns NotFound (exit 127)
        let missing_err =
            resolve_command(OsStr::new("definitely_not_existing_antlane_bin_xyz"), Some(&temp_dir))
                .unwrap_err();
        assert_eq!(missing_err.exit_code(), 127);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    const WAIT_JOB_ROOT_SENTINEL: &str = ".antlane_wait_job_root_sentinel";
    const WAIT_JOB_GRANDCHILD_MARKER_ENV: &str = "ANTLANE_TEST_WAIT_JOB_GRANDCHILD_MARKER";
    const WAIT_JOB_MARKER_FILE: &str = "child_done.txt";

    #[test]
    fn child_tree_wait_job_helper() {
        if let Some(marker) = std::env::var_os(WAIT_JOB_GRANDCHILD_MARKER_ENV) {
            std::thread::sleep(std::time::Duration::from_millis(600));
            std::fs::write(&marker, b"done").expect("grandchild write marker");
            return;
        }

        let Ok(cwd) = std::env::current_dir() else {
            return;
        };
        if !cwd.join(WAIT_JOB_ROOT_SENTINEL).is_file() {
            return;
        }

        let exe = std::env::current_exe().expect("resolve current test binary");
        let marker = cwd.join(WAIT_JOB_MARKER_FILE);
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        let _grandchild = Command::new(&exe)
            .args([
                "--exact",
                "spawn::tests::child_tree_wait_job_helper",
                "--nocapture",
            ])
            .current_dir(std::env::temp_dir())
            .env(WAIT_JOB_GRANDCHILD_MARKER_ENV, &marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("spawn grandchild test helper");
    }

    #[test]
    fn child_tree_wait_job_waits_for_grandchild_after_root_exits() {
        let temp_dir =
            std::env::temp_dir().join(format!("antlane_cli_wait_job_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let sentinel = temp_dir.join(WAIT_JOB_ROOT_SENTINEL);
        std::fs::write(&sentinel, b"root").unwrap();
        let marker = temp_dir.join(WAIT_JOB_MARKER_FILE);

        let exe = std::env::current_exe().expect("resolve current test binary");
        let resolved = ResolvedCommand::Executable(exe);
        let args = vec![
            OsString::from("--exact"),
            OsString::from("spawn::tests::child_tree_wait_job_helper"),
            OsString::from("--nocapture"),
        ];
        let mut child = spawn_suspended(&resolved, &args, Some(&temp_dir), true)
            .expect("spawn suspended root test helper");
        let job = ChildTreeWaitJob::create_and_assign(child.process_handle())
            .expect("create and assign ChildTreeWaitJob");
        child.resume().expect("resume child");
        let code = child.wait_for_exit().expect("wait root exit");
        assert_eq!(code, 0);
        // ChildTreeWaitJob must not return until the background grandchild finishes writing marker
        job.wait_all_exited().expect("wait entire child tree");
        assert!(
            marker.is_file(),
            "marker file must exist after ChildTreeWaitJob::wait_all_exited returns"
        );
        assert_eq!(
            std::fs::read_to_string(&marker).expect("read marker file"),
            "done"
        );
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
