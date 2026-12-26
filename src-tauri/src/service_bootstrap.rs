use crate::ipc_client;
use crate::tray::AppLocale;
use crate::view_state::RelaunchViewState;
use antlane_common::BackupUiPrefs;
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::NamedPipeServer;
use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_CANCELLED, ERROR_SUCCESS, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, DuplicateTokenEx, EqualSid, GetTokenInformation,
    IsTokenRestricted, SecurityImpersonation, TokenElevation, TokenGroups, TokenPrimary,
    TokenRestrictedSids, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SID_AND_ATTRIBUTES, TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS,
    TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatus,
    QueryServiceStatusEx, QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_DISABLED, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_PROCESS,
    SERVICE_STOPPED, SERVICE_STOP_PENDING,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessWithTokenW, GetCurrentProcess, GetExitCodeProcess, GetProcessId, OpenProcess,
    OpenProcessToken, QueryFullProcessImageNameW, WaitForSingleObject, CREATE_UNICODE_ENVIRONMENT,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, ShellExecuteW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetShellWindow, GetWindowThreadProcessId, SW_HIDE, SW_SHOWNORMAL,
};

const SERVICE_NAME: &str = "AntlaneService";
const SERVICE_EXE_NAME: &str = "antlane-service.exe";
const SE_ERR_ACCESSDENIED: isize = 5;
const SE_GROUP_ENABLED: u32 = 0x0000_0004;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;
const TOKEN_MAXIMUM_ALLOWED: u32 = 0x0200_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ElevatedServiceAction {
    Daemon,
    StartService,
    InstallService,
    UninstallService,
    UnlockAll,
}

impl ElevatedServiceAction {
    pub(crate) fn as_arg(self) -> &'static str {
        match self {
            Self::Daemon => "daemon",
            Self::StartService => "start-service",
            Self::InstallService => "install-service",
            Self::UninstallService => "uninstall-service",
            Self::UnlockAll => "unlock-all",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendStartupPhase {
    Checking,
    Starting,
    Running,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackendStartupStatus {
    pub seq: u64,
    pub phase: BackendStartupPhase,
    #[serde(default)]
    pub error_code: Option<String>,
    pub message: Option<String>,
}

pub struct ServiceBootstrapState {
    status: Mutex<BackendStartupStatus>,
    next_seq: AtomicU64,
    in_progress: AtomicBool,
}

impl ServiceBootstrapState {
    pub fn new() -> Self {
        Self {
            status: Mutex::new(BackendStartupStatus {
                seq: 0,
                phase: BackendStartupPhase::Checking,
                error_code: None,
                message: None,
            }),
            next_seq: AtomicU64::new(1),
            in_progress: AtomicBool::new(false),
        }
    }

    pub fn snapshot(&self) -> BackendStartupStatus {
        self.status
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or(BackendStartupStatus {
                seq: 0,
                phase: BackendStartupPhase::Checking,
                error_code: None,
                message: None,
            })
    }

    fn update_and_emit(
        &self,
        app: &AppHandle,
        phase: BackendStartupPhase,
        error_code: Option<&str>,
        message: Option<String>,
    ) {
        let phase_label = match phase {
            BackendStartupPhase::Checking => "checking",
            BackendStartupPhase::Starting => "starting",
            BackendStartupPhase::Running => "running",
            BackendStartupPhase::Failed => "failed",
        };
        let log_msg = match (error_code, message.as_deref()) {
            (Some(code), Some(msg)) => format!("Service bootstrap -> {phase_label} ({code}): {msg}"),
            (Some(code), None) => format!("Service bootstrap -> {phase_label} ({code})"),
            (None, Some(msg)) => format!("Service bootstrap -> {phase_label}: {msg}"),
            (None, None) => format!("Service bootstrap -> {phase_label}"),
        };
        match phase {
            BackendStartupPhase::Failed => crate::app_log::error(&log_msg),
            BackendStartupPhase::Starting => crate::app_log::info(&log_msg),
            BackendStartupPhase::Running => crate::app_log::info(&log_msg),
            BackendStartupPhase::Checking => crate::app_log::info(&log_msg),
        }

        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let next = BackendStartupStatus {
            seq,
            phase,
            error_code: error_code.map(str::to_string),
            message,
        };
        if let Ok(mut guard) = self.status.lock() {
            *guard = next.clone();
        }
        crate::tray::update_tray_tooltip(app, &next);
        let _ = app.emit("service-startup-state", &next);
    }
}

struct InProgressGuard<'a>(&'a AtomicBool);

impl Drop for InProgressGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsServiceState {
    NotInstalled,
    Running,
    StartPending,
    StopPending,
    Stopped,
    Disabled,
    Other,
}

fn localized_missing_exe_msg(locale: AppLocale) -> String {
    match locale {
        AppLocale::ZhCn => {
            "未找到 antlane-service.exe，请先确保服务程序位于应用同目录".to_string()
        }
        AppLocale::ZhTw => {
            "找不到 antlane-service.exe，請確認服務執行檔位於應用程式相同資料夾".to_string()
        }
        AppLocale::En => {
            "antlane-service.exe was not found in the application directory.".to_string()
        }
        AppLocale::Ru => {
            "Файл antlane-service.exe не найден в папке приложения.".to_string()
        }
    }
}

fn localized_uac_cancelled_msg(locale: AppLocale, code: isize) -> String {
    match locale {
        AppLocale::ZhCn => format!("已取消管理员提权或权限被拒绝 (code={code})"),
        AppLocale::ZhTw => format!("已取消系統管理員權限驗證或存取遭拒 (code={code})"),
        AppLocale::En => format!("Administrator elevation was cancelled or denied (code={code})."),
        AppLocale::Ru => format!("Повышение прав администратора отменено или отклонено (код: {code})."),
    }
}

fn localized_uac_failed_msg(locale: AppLocale, code: isize) -> String {
    match locale {
        AppLocale::ZhCn => format!("UAC 提权启动失败 (ShellExecuteW={code})"),
        AppLocale::ZhTw => format!("UAC 權限提升啟動失敗 (ShellExecuteW={code})"),
        AppLocale::En => format!("UAC elevation failed (ShellExecuteW={code})."),
        AppLocale::Ru => format!("Сбой повышения прав UAC (ShellExecuteW={code})."),
    }
}

fn service_exe_candidate() -> Option<PathBuf> {
    let current = std::env::current_exe().ok()?;
    let dir = current.parent()?;
    let sibling = dir.join(SERVICE_EXE_NAME);
    if sibling.is_file() {
        return Some(sibling);
    }

    #[cfg(debug_assertions)]
    for profile in ["debug", "release"] {
        let fallback = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("target")
            .join(profile)
            .join(SERVICE_EXE_NAME);
        if fallback.is_file() {
            return Some(fallback);
        }
    }

    None
}

pub(crate) fn find_service_exe(locale: AppLocale) -> Result<PathBuf, String> {
    service_exe_candidate().ok_or_else(|| localized_missing_exe_msg(locale))
}

fn run_elevated_service_action(
    action: ElevatedServiceAction,
    locale: AppLocale,
) -> Result<(), (&'static str, String)> {
    crate::app_log::info(&format!(
        "Launching elevated service action '{}'",
        action.as_arg()
    ));
    let exe = find_service_exe(locale).map_err(|msg| ("service_exe_missing", msg))?;
    let dir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params: Vec<u16> = action
        .as_arg()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let workdir: Vec<u16> = dir
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            workdir.as_ptr(),
            SW_HIDE,
        )
    };
    let code = res as isize;
    if code <= 32 {
        if code == SE_ERR_ACCESSDENIED {
            return Err(("uac_cancelled", localized_uac_cancelled_msg(locale, code)));
        }
        return Err(("uac_failed", localized_uac_failed_msg(locale, code)));
    }
    Ok(())
}

pub(crate) fn run_elevated_service_action_and_wait(
    action: ElevatedServiceAction,
    locale: AppLocale,
    timeout: Duration,
) -> Result<(), String> {
    run_elevated_service_args_and_wait(action.as_arg(), locale, timeout)
}

pub(crate) fn run_elevated_service_args_and_wait(
    args: &str,
    locale: AppLocale,
    timeout: Duration,
) -> Result<(), String> {
    run_elevated_service_args_and_wait_coded(args, locale, timeout).map_err(|(_, msg)| msg)
}

/// Starts the installed service and waits for the elevated helper, preserving a failure code so
/// the caller can distinguish a refused unsafe service path from a generic launch failure.
pub(crate) fn run_elevated_service_start_and_wait(
    locale: AppLocale,
) -> Result<(), (&'static str, String)> {
    run_elevated_service_args_and_wait_coded(
        ElevatedServiceAction::StartService.as_arg(),
        locale,
        Duration::from_secs(30),
    )
}

fn map_elevated_exit_code(exit_code: u32, locale: AppLocale) -> Option<(&'static str, String)> {
    match exit_code {
        20 => Some((
            "unsafe_install_dir",
            match locale {
                AppLocale::ZhCn => {
                    "拒绝注册系统服务：当前所在目录或其上级目录允许普通用户写入，存在本地提权风险。请使用安装包将 Antlane 安装到 C:\\Program Files\\Antlane 等受保护目录后再启用系统服务；当前目录仅支持以临时后台模式运行。".to_string()
                }
                AppLocale::ZhTw => {
                    "拒絕註冊系統服務：目前所在資料夾或其上層目錄允許一般使用者寫入，存在本機權限提升風險。請使用安裝程式將 Antlane 安裝至 C:\\Program Files\\Antlane 等受保護目錄後再啟用系統服務；目前資料夾僅支援以暫時背景模式執行。".to_string()
                }
                AppLocale::En => {
                    "Refused registering Windows Service: the current directory or one of its parent directories is writable by standard users (LocalSystem privilege-escalation risk). Please install Antlane into a protected directory such as C:\\Program Files\\Antlane, or run in temporary daemon mode.".to_string()
                }
                AppLocale::Ru => {
                    "Регистрация службы Windows отклонена: текущий каталог или один из родительских каталогов доступен для записи обычным пользователям (риск повышения привилегий LocalSystem). Установите Antlane в защищённый каталог, например C:\\Program Files\\Antlane, или используйте временный фоновый режим.".to_string()
                }
            },
        )),
        21 => Some((
            "unsafe_dir_disable_failed",
            match locale {
                AppLocale::ZhCn => {
                    "拒绝注册系统服务（所在目录存在本地提权风险），且自动禁用指向不安全目录的旧版 AntlaneService 失败。请立即以管理员身份运行命令行执行 'sc stop AntlaneService' 与 'sc delete AntlaneService' 清理旧服务。".to_string()
                }
                AppLocale::ZhTw => {
                    "拒絕註冊系統服務（所在資料夾存在本機權限提升風險），且自動停用指向不安全目錄的舊版 AntlaneService 失敗。請立即以系統管理員身分執行 'sc stop AntlaneService' 與 'sc delete AntlaneService' 清理舊服務。".to_string()
                }
                AppLocale::En => {
                    "Refused registering Windows Service (unsafe directory permissions); additionally, disabling the existing unsafe AntlaneService failed. Please run 'sc stop AntlaneService' and 'sc delete AntlaneService' as Administrator.".to_string()
                }
                AppLocale::Ru => {
                    "Регистрация службы Windows отклонена (небезопасные права каталога), при этом не удалось отключить существующую небезопасную службу AntlaneService. Выполните 'sc stop AntlaneService' и 'sc delete AntlaneService' от имени администратора.".to_string()
                }
            },
        )),
        // Mirrors service_security::EXIT_CODE_UNSAFE_SERVICE_START in the antlane-service crate.
        22 => Some((
            "unsafe_service_start",
            match locale {
                AppLocale::ZhCn => {
                    "已注册的 Antlane 服务指向普通用户可写、不可信或路径存在歧义的目录，已阻止以 LocalSystem 权限启动并自动禁用其开机自启。请使用安装包将 Antlane 安装到受管理员保护的目录（如 C:\\Program Files\\Antlane）后重新安装服务。".to_string()
                }
                AppLocale::ZhTw => {
                    "已註冊的 Antlane 服務指向一般使用者可寫入、不受信任或路徑存在歧義的資料夾，已阻止以 LocalSystem 權限啟動並自動停用其開機自啟。請使用安裝程式將 Antlane 安裝至受系統管理員保護的資料夾（例如 C:\\Program Files\\Antlane）後重新安裝服務。".to_string()
                }
                AppLocale::En => {
                    "The registered Antlane service points to a standard-user-writable, untrusted, or ambiguous path, so starting it with LocalSystem privileges was blocked and its auto-start has been disabled. Please install Antlane into a protected directory such as C:\\Program Files\\Antlane and reinstall the service.".to_string()
                }
                AppLocale::Ru => {
                    "Зарегистрированная служба Antlane указывает на недоверенный, неоднозначный или доступный для записи обычным пользователям путь; её запуск с правами LocalSystem заблокирован, а автозапуск отключён. Установите Antlane в защищённый каталог, например C:\\Program Files\\Antlane, и переустановите службу.".to_string()
                }
            },
        )),
        // Mirrors service_security::EXIT_CODE_UNSAFE_SERVICE_START_DISABLE_FAILED in the antlane-service crate.
        23 => Some((
            "unsafe_service_start_disable_failed",
            match locale {
                AppLocale::ZhCn => {
                    "已阻止启动指向不安全或存在歧义路径的 Antlane 服务，且自动禁用其开机自启失败。请立即以管理员身份运行命令行执行 'sc stop AntlaneService' 与 'sc delete AntlaneService' 清理旧服务，并使用安装包将 Antlane 安装到受管理员保护的目录（如 C:\\Program Files\\Antlane）后重新安装服务。".to_string()
                }
                AppLocale::ZhTw => {
                    "已阻止啟動指向不安全或存在歧義路徑的 Antlane 服務，且自動停用其開機自啟失敗。請立即以系統管理員身分執行 'sc stop AntlaneService' 與 'sc delete AntlaneService' 清理舊服務，並使用安裝程式將 Antlane 安裝至受系統管理員保護的資料夾（例如 C:\\Program Files\\Antlane）後重新安裝服務。".to_string()
                }
                AppLocale::En => {
                    "Blocked starting an Antlane service with an unsafe or ambiguous path; additionally, disabling its auto-start failed. Please run 'sc stop AntlaneService' and 'sc delete AntlaneService' as Administrator immediately, then install Antlane into a protected directory such as C:\\Program Files\\Antlane and reinstall the service.".to_string()
                }
                AppLocale::Ru => {
                    "Запуск службы Antlane с небезопасным или неоднозначным путём заблокирован, при этом не удалось отключить её автозапуск. Немедленно выполните 'sc stop AntlaneService' и 'sc delete AntlaneService' от имени администратора, затем установите Antlane в защищённый каталог, например C:\\Program Files\\Antlane, и переустановите службу.".to_string()
                }
            },
        )),
        _ => None,
    }
}

fn run_elevated_service_args_and_wait_coded(
    args: &str,
    locale: AppLocale,
    timeout: Duration,
) -> Result<(), (&'static str, String)> {
    crate::app_log::info(&format!("Running elevated service command: {args}"));
    let exe = find_service_exe(locale).map_err(|msg| ("service_exe_missing", msg))?;
    let dir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params: Vec<u16> = args
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let workdir: Vec<u16> = dir
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.lpDirectory = workdir.as_ptr();
    sei.nShow = SW_HIDE;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err(("uac_cancelled", localized_uac_cancelled_msg(locale, err as isize)));
        }
        return Err(("uac_failed", localized_uac_failed_msg(locale, err as isize)));
    }

    if sei.hProcess.is_null() {
        return Err((
            "uac_failed",
            match locale {
                AppLocale::ZhCn => "无法获取提权进程句柄以确认执行结果".to_string(),
                AppLocale::ZhTw => "無法取得權限提升程序控制代碼以確認執行結果".to_string(),
                AppLocale::En => {
                    "Unable to obtain elevated process handle to verify completion.".to_string()
                }
                AppLocale::Ru => {
                    "Не удалось получить дескриптор процесса с повышенными правами для проверки завершения.".to_string()
                }
            },
        ));
    }

    let wait_ms = timeout.as_millis().min(u32::MAX as u128) as u32;
    let wait_res = unsafe { WaitForSingleObject(sei.hProcess, wait_ms) };
    let mut exit_code: u32 = 1;
    let got_code = unsafe { GetExitCodeProcess(sei.hProcess, &mut exit_code) };
    unsafe { CloseHandle(sei.hProcess) };

    if wait_res == WAIT_TIMEOUT {
        return Err((
            "elevated_timeout",
            match locale {
                AppLocale::ZhCn => "提权操作超时，请检查或手动运行管理员命令".to_string(),
                AppLocale::ZhTw => "權限提升操作逾時，請檢查或手動執行系統管理員命令".to_string(),
                AppLocale::En => "Elevated operation timed out.".to_string(),
                AppLocale::Ru => "Превышено время ожидания операции с повышенными правами.".to_string(),
            },
        ));
    }
    if wait_res != WAIT_OBJECT_0 {
        return Err((
            "elevated_failed",
            format!(
                "Failed waiting for elevated process (wait_res=0x{:08x})",
                wait_res
            ),
        ));
    }
    if got_code == 0 {
        return Err((
            "elevated_failed",
            match locale {
                AppLocale::ZhCn => "无法读取提权命令的退出状态码".to_string(),
                AppLocale::ZhTw => "無法讀取權限提升命令的結束狀態碼".to_string(),
                AppLocale::En => "Failed reading elevated process exit code.".to_string(),
                AppLocale::Ru => "Не удалось прочитать код завершения процесса с повышенными правами.".to_string(),
            },
        ));
    }
    if let Some(mapped) = map_elevated_exit_code(exit_code, locale) {
        return Err(mapped);
    }
    if exit_code != 0 {
        return Err((
            "elevated_failed",
            match locale {
                AppLocale::ZhCn => {
                    format!("提权命令执行失败 (exit_code={exit_code})，请查看服务日志或以管理员身份运行命令行排查")
                }
                AppLocale::ZhTw => {
                    format!("權限提升命令執行失敗 (exit_code={exit_code})，請檢視服務紀錄檔或以系統管理員身分排查")
                }
                AppLocale::En => {
                    format!("Elevated command failed with exit code {exit_code}.")
                }
                AppLocale::Ru => {
                    format!("Команда с повышенными правами завершилась с ошибкой (код выхода: {exit_code}).")
                }
            },
        ));
    }

    Ok(())
}

unsafe fn query_service_is_disabled(svc: SC_HANDLE) -> bool {
    let mut bytes_needed: u32 = 0;
    QueryServiceConfigW(svc, std::ptr::null_mut(), 0, &mut bytes_needed);
    if bytes_needed == 0 || bytes_needed > 64 * 1024 {
        return false;
    }
    let words = (bytes_needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut aligned_buf = vec![0u64; words];
    let ok = QueryServiceConfigW(
        svc,
        aligned_buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW,
        (words * std::mem::size_of::<u64>()) as u32,
        &mut bytes_needed,
    );
    if ok == 0 {
        return false;
    }
    let cfg = &*(aligned_buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
    cfg.dwStartType == SERVICE_DISABLED
}

pub(crate) fn query_windows_service_state() -> WindowsServiceState {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return WindowsServiceState::NotInstalled;
        }
        let service_name_w: Vec<u16> = SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut has_query_config = true;
        let mut svc = OpenServiceW(
            scm,
            service_name_w.as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        );
        if svc.is_null() {
            has_query_config = false;
            svc = OpenServiceW(scm, service_name_w.as_ptr(), SERVICE_QUERY_STATUS);
        }
        if svc.is_null() {
            CloseServiceHandle(scm);
            return WindowsServiceState::NotInstalled;
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let ok = QueryServiceStatus(svc, &mut status);
        let is_disabled = ok != 0
            && status.dwCurrentState == SERVICE_STOPPED
            && has_query_config
            && query_service_is_disabled(svc);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok == 0 {
            return WindowsServiceState::NotInstalled;
        }
        if is_disabled {
            return WindowsServiceState::Disabled;
        }
        match status.dwCurrentState {
            SERVICE_RUNNING => WindowsServiceState::Running,
            SERVICE_START_PENDING => WindowsServiceState::StartPending,
            SERVICE_STOP_PENDING => WindowsServiceState::StopPending,
            SERVICE_STOPPED => WindowsServiceState::Stopped,
            _ => WindowsServiceState::Other,
        }
    }
}

fn query_registered_service_exe() -> Option<PathBuf> {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let service_name_w: Vec<u16> = SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let svc = OpenServiceW(scm, service_name_w.as_ptr(), SERVICE_QUERY_CONFIG);
        let mut result = None;
        if !svc.is_null() {
            let mut bytes_needed: u32 = 0;
            QueryServiceConfigW(svc, std::ptr::null_mut(), 0, &mut bytes_needed);
            if bytes_needed > 0 && bytes_needed <= 64 * 1024 {
                let words = (bytes_needed as usize).div_ceil(std::mem::size_of::<u64>());
                let mut aligned_buf = vec![0u64; words];
                if QueryServiceConfigW(
                    svc,
                    aligned_buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW,
                    (words * std::mem::size_of::<u64>()) as u32,
                    &mut bytes_needed,
                ) != 0
                {
                    let cfg = &*(aligned_buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
                    if !cfg.lpBinaryPathName.is_null() {
                        let mut len = 0usize;
                        while *cfg.lpBinaryPathName.add(len) != 0 {
                            len += 1;
                        }
                        let command_line = std::ffi::OsString::from_wide(
                            std::slice::from_raw_parts(cfg.lpBinaryPathName, len),
                        );
                        result = parse_service_image_path(&command_line.to_string_lossy());
                    }
                }
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        result
    }
}

/// Extracts the executable path from an SCM `ImagePath` value such as
/// `"C:\Program Files\Antlane\antlane-service.exe" service`, rejecting
/// ambiguous unquoted paths with spaces or malformed quoting.
fn parse_service_image_path(command_line: &str) -> Option<PathBuf> {
    let trimmed_end = command_line.trim_end();
    if trimmed_end.is_empty() || trimmed_end.starts_with(char::is_whitespace) {
        return None;
    }
    if let Some(rest) = trimmed_end.strip_prefix('"') {
        let end_quote = rest.find('"')?;
        let exe_str = &rest[..end_quote];
        if exe_str.trim().is_empty()
            || exe_str.ends_with('\\')
            || !exe_str.to_ascii_lowercase().ends_with(".exe")
        {
            return None;
        }
        let tail = &rest[end_quote + 1..];
        if !tail.is_empty() && !tail.starts_with(char::is_whitespace) {
            return None;
        }
        return Some(PathBuf::from(exe_str));
    }

    let first_token = match trimmed_end.find(char::is_whitespace) {
        Some(idx) => &trimmed_end[..idx],
        None => trimmed_end,
    };
    if first_token.contains('"') || !first_token.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    Some(PathBuf::from(first_token))
}

fn normalize_windows_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.clone()
    };
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn same_windows_path(a: &Path, b: &Path) -> bool {
    normalize_windows_path_key(a) == normalize_windows_path_key(b)
}

/// Returns the executable paths a legitimate control-pipe server can run from: the service binary
/// shipped next to the UI (temporary elevated daemon) and the path registered in the SCM (installed
/// service). The registered path can only be changed by an administrator.
fn expected_service_server_paths() -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(2);
    if let Some(exe) = service_exe_candidate() {
        paths.push(exe);
    }
    if let Some(registered) = query_registered_service_exe() {
        if !paths
            .iter()
            .any(|existing| same_windows_path(existing, &registered))
        {
            paths.push(registered);
        }
    }
    paths
}

fn group_attributes_enable_sid(attrs: u32) -> bool {
    (attrs & SE_GROUP_ENABLED) != 0 && (attrs & SE_GROUP_USE_FOR_DENY_ONLY) == 0
}

fn restricted_sid_attributes_allow(attrs: u32) -> bool {
    (attrs & SE_GROUP_USE_FOR_DENY_ONLY) == 0
}

unsafe fn create_well_known_sid_bytes(sid_type: i32) -> Option<[u8; 68]> {
    let mut sid_buf = [0u8; 68];
    let mut sid_len = sid_buf.len() as u32;
    if CreateWellKnownSid(
        sid_type,
        std::ptr::null_mut(),
        sid_buf.as_mut_ptr() as *mut c_void,
        &mut sid_len,
    ) == 0
    {
        return None;
    }
    Some(sid_buf)
}

unsafe fn token_user_matches_sid(token: HANDLE, target_sid: *mut c_void) -> bool {
    let mut needed: u32 = 0;
    GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    if needed < std::mem::size_of::<TOKEN_USER>() as u32 || needed > 4096 {
        return false;
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    if GetTokenInformation(
        token,
        TokenUser,
        buf.as_mut_ptr() as *mut c_void,
        (words * std::mem::size_of::<u64>()) as u32,
        &mut needed,
    ) == 0
        || needed < std::mem::size_of::<TOKEN_USER>() as u32
    {
        return false;
    }
    let user = &*(buf.as_ptr() as *const TOKEN_USER);
    !user.User.Sid.is_null()
        && (user.User.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) == 0
        && EqualSid(user.User.Sid, target_sid) != 0
}

/// Safely parses the variable-length `SID_AND_ATTRIBUTES` array from a raw `TOKEN_GROUPS`
/// buffer returned by `GetTokenInformation`, without constructing an `&TOKEN_GROUPS`
/// reference before verifying the buffer covers the header and all entries.
unsafe fn parse_token_groups_entries<'a>(
    buf: &'a [u64],
    valid_bytes: usize,
) -> Option<&'a [SID_AND_ATTRIBUTES]> {
    let buf_bytes = buf.len().checked_mul(std::mem::size_of::<u64>())?;
    if valid_bytes > buf_bytes || valid_bytes < std::mem::size_of::<u32>() {
        return None;
    }
    let base_ptr = buf.as_ptr() as *const u8;
    let count = *(base_ptr as *const u32) as usize;
    if count == 0 {
        return Some(&[]);
    }
    let groups_offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    let required_bytes = count
        .checked_mul(std::mem::size_of::<SID_AND_ATTRIBUTES>())
        .and_then(|n| n.checked_add(groups_offset))?;
    if required_bytes > valid_bytes {
        return None;
    }
    let entries_ptr = base_ptr.add(groups_offset) as *const SID_AND_ATTRIBUTES;
    if (entries_ptr as usize) % std::mem::align_of::<SID_AND_ATTRIBUTES>() != 0 {
        return None;
    }
    Some(std::slice::from_raw_parts(entries_ptr, count))
}

unsafe fn token_group_list_matches_sid(
    token: HANDLE,
    info_class: TOKEN_INFORMATION_CLASS,
    target_sid: *mut c_void,
    require_enabled_flag: bool,
) -> bool {
    let mut needed: u32 = 0;
    GetTokenInformation(token, info_class, std::ptr::null_mut(), 0, &mut needed);
    const MAX_TOKEN_GROUPS_BYTES: u32 = 256 * 1024;
    if needed < std::mem::size_of::<u32>() as u32 || needed > MAX_TOKEN_GROUPS_BYTES {
        return false;
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    if GetTokenInformation(
        token,
        info_class,
        buf.as_mut_ptr() as *mut c_void,
        (words * std::mem::size_of::<u64>()) as u32,
        &mut needed,
    ) == 0
    {
        return false;
    }
    let Some(entries) = parse_token_groups_entries(&buf, needed as usize) else {
        return false;
    };
    entries.iter().any(|entry| {
        if entry.Sid.is_null() {
            return false;
        }
        let attrs_ok = if require_enabled_flag {
            group_attributes_enable_sid(entry.Attributes)
        } else {
            restricted_sid_attributes_allow(entry.Attributes)
        };
        attrs_ok && EqualSid(entry.Sid, target_sid) != 0
    })
}

unsafe fn token_has_enabled_well_known_sid(token: HANDLE, sid_type: i32) -> bool {
    let Some(mut target_sid) = create_well_known_sid_bytes(sid_type) else {
        return false;
    };
    let target_ptr = target_sid.as_mut_ptr() as *mut c_void;
    let in_token = token_user_matches_sid(token, target_ptr)
        || token_group_list_matches_sid(token, TokenGroups, target_ptr, true);
    if !in_token {
        return false;
    }
    if IsTokenRestricted(token) != 0
        && !token_group_list_matches_sid(token, TokenRestrictedSids, target_ptr, false)
    {
        return false;
    }
    true
}

unsafe fn process_token_is_system_or_elevated_admin(process: HANDLE) -> bool {
    let mut token: HANDLE = std::ptr::null_mut();
    if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0
        || token.is_null()
        || token == INVALID_HANDLE_VALUE
    {
        return false;
    }
    let is_system = token_has_enabled_well_known_sid(token, WinLocalSystemSid);
    let is_admin = token_has_enabled_well_known_sid(token, WinBuiltinAdministratorsSid);
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len: u32 = 0;
    let ok_elev = GetTokenInformation(
        token,
        TokenElevation,
        &mut elevation as *mut _ as *mut c_void,
        std::mem::size_of::<TOKEN_ELEVATION>() as u32,
        &mut ret_len,
    );
    CloseHandle(token);
    is_system || (is_admin && ok_elev != 0 && elevation.TokenIsElevated != 0)
}

/// Verifies that the process serving the control pipe is an elevated Antlane service binary.
/// A local process that pre-creates the pipe could otherwise impersonate the service and receive
/// the credentials (proxy passwords, subscription tokens) that the UI writes to it.
pub(crate) fn verify_service_server_process(server_pid: u32) -> Result<PathBuf, String> {
    if server_pid == 0 {
        return Err("无法确认控制通道服务端进程身份".to_string());
    }
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, server_pid);
        if process.is_null() {
            return Err(format!(
                "无法打开控制通道服务端进程 (PID {server_pid}) 以校验其身份"
            ));
        }
        let mut image_buf = vec![0u16; 32768];
        let mut image_len = image_buf.len() as u32;
        let image_ok =
            QueryFullProcessImageNameW(process, 0, image_buf.as_mut_ptr(), &mut image_len);
        let token_trusted = process_token_is_system_or_elevated_admin(process);
        CloseHandle(process);

        if image_ok == 0 || image_len == 0 {
            return Err(format!(
                "无法读取控制通道服务端进程 (PID {server_pid}) 的映像路径"
            ));
        }
        let image_path =
            PathBuf::from(String::from_utf16_lossy(&image_buf[..image_len as usize]));
        if !token_trusted {
            return Err(format!(
                "控制通道对端进程 '{}' 未以 SYSTEM 或管理员权限运行，可能为伪造服务",
                image_path.display()
            ));
        }
        if !expected_service_server_paths()
            .iter()
            .any(|expected| same_windows_path(expected, &image_path))
        {
            return Err(format!(
                "控制通道对端进程 '{}' 不是已安装的 Antlane 服务程序",
                image_path.display()
            ));
        }
        Ok(image_path)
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

fn query_windows_service_running_pid() -> Option<u32> {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let service_name_w: Vec<u16> = SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let svc = OpenServiceW(scm, service_name_w.as_ptr(), SERVICE_QUERY_STATUS);
        let mut pid = None;
        if !svc.is_null() {
            let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut bytes_needed: u32 = 0;
            if QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                &mut ssp as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes_needed,
            ) != 0
                && ssp.dwProcessId != 0
                && matches!(
                    ssp.dwCurrentState,
                    SERVICE_RUNNING | SERVICE_START_PENDING
                )
            {
                pid = Some(ssp.dwProcessId);
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        pid
    }
}

fn is_pid_service_exe_via_toolhelp(target_pid: u32) -> bool {
    if target_pid == 0 {
        return false;
    }
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return false;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = false;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                if entry.th32ProcessID == target_pid {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                    found = exe_name.eq_ignore_ascii_case(SERVICE_EXE_NAME);
                    break;
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }
}

fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() || process == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut image_buf = vec![0u16; 32768];
        let mut image_len = image_buf.len() as u32;
        let ok = QueryFullProcessImageNameW(process, 0, image_buf.as_mut_ptr(), &mut image_len);
        CloseHandle(process);
        if ok == 0 || image_len == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(
            &image_buf[..image_len as usize],
        )))
    }
}

/// Verifies the IPC pipe server for both elevated and non-elevated callers.
/// For elevated callers, performs strict process token & image path verification.
/// For non-elevated callers connecting to `LocalSystem` or elevated `AntlaneService`
/// (where `OpenProcessToken` fails with `ACCESS_DENIED`), verifies kernel pipe owner
/// (`SYSTEM` or `Administrators`) plus SCM service PID / image identity.
pub(crate) fn verify_pipe_handle_server_for_current_privilege(
    pipe_handle: HANDLE,
    server_pid: u32,
) -> Result<(), String> {
    if pipe_handle.is_null() || pipe_handle == INVALID_HANDLE_VALUE || server_pid == 0 {
        return Err("无法确认服务通道对端句柄或服务端进程 PID".to_string());
    }
    if verify_service_server_process(server_pid).is_ok() {
        return Ok(());
    }
    if is_current_process_elevated() {
        return verify_service_server_process(server_pid).map(|_| ());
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
            return Err(format!(
                "无法读取服务通道所有权安全信息 (win32={rc})，已拒绝发送请求以防止凭据泄露"
            ));
        }

        let owner_is_system = create_well_known_sid_bytes(WinLocalSystemSid)
            .is_some_and(|mut sid| EqualSid(owner_sid, sid.as_mut_ptr() as *mut c_void) != 0);
        let owner_is_admin = create_well_known_sid_bytes(WinBuiltinAdministratorsSid)
            .is_some_and(|mut sid| EqualSid(owner_sid, sid.as_mut_ptr() as *mut c_void) != 0);

        if !owner_is_system && !owner_is_admin {
            return Err(
                "服务通道服务端所有者既非 SYSTEM 亦非管理员，可能存在本地伪造监听进程，已拒绝通信"
                    .to_string(),
            );
        }

        if let Some(image_path) = query_process_image_path(server_pid) {
            if !expected_service_server_paths()
                .iter()
                .any(|expected| same_windows_path(expected, &image_path))
            {
                return Err(format!(
                    "服务通道对端进程 '{}' 不是已安装的 Antlane 服务程序",
                    image_path.display()
                ));
            }
            return Ok(());
        }

        if owner_is_system && query_windows_service_running_pid() == Some(server_pid) {
            return Ok(());
        }
        if owner_is_admin && is_pid_service_exe_via_toolhelp(server_pid) {
            return Ok(());
        }

        Err(format!(
            "无法验证服务通道对端进程 (PID {server_pid}) 为受信任的 Antlane 服务实例，已拒绝发送请求"
        ))
    }
}

fn is_service_process_alive() -> bool {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return false;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = false;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if exe_name.eq_ignore_ascii_case(SERVICE_EXE_NAME) {
                    found = true;
                    break;
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }
}

/// Check whether the backend service is alive; if not, wait briefly for any
/// concurrent startup or prompt for UAC elevation to start it automatically.
pub async fn ensure_service_running(app: AppHandle) -> Result<(), String> {
    let state = app.state::<ServiceBootstrapState>();
    if state
        .in_progress
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Ok(());
    }
    let _guard = InProgressGuard(&state.in_progress);
    let locale = app.state::<crate::tray::AppLifecycleState>().locale();

    state.update_and_emit(&app, BackendStartupPhase::Checking, None, None);

    // 1. Fast path: IPC pipe already responds
    if ipc_client::ping().await {
        state.update_and_emit(&app, BackendStartupPhase::Running, None, None);
        return Ok(());
    }

    // 2. Grace wait if service/process is already starting up (avoid duplicate UAC)
    let (svc_state, proc_alive) = match tokio::task::spawn_blocking(|| {
        (query_windows_service_state(), is_service_process_alive())
    })
    .await
    {
        Ok(res) => res,
        Err(e) => {
            let msg = format!("Service probe failed: {e}");
            state.update_and_emit(&app, BackendStartupPhase::Failed, None, Some(msg.clone()));
            return Err(msg);
        }
    };

    if matches!(
        svc_state,
        WindowsServiceState::Running | WindowsServiceState::StartPending
    ) || proc_alive
    {
        let wait_msg = match locale {
            AppLocale::ZhCn => "检测到后台服务正在初始化，正在等待连接...",
            AppLocale::ZhTw => "偵測到背景服務正在初始化，正在等待連線...",
            AppLocale::En => "Background service is initializing, waiting for connection...",
            AppLocale::Ru => "Фоновая служба инициализируется, ожидание подключения...",
        };
        state.update_and_emit(
            &app,
            BackendStartupPhase::Starting,
            None,
            Some(wait_msg.into()),
        );
        for _ in 0..12 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if ipc_client::ping().await {
                state.update_and_emit(&app, BackendStartupPhase::Running, None, None);
                return Ok(());
            }
        }
    }

    // Re-query Windows Service state after the grace wait before deciding whether to launch
    let latest_svc_state = match tokio::task::spawn_blocking(query_windows_service_state).await {
        Ok(res) => res,
        Err(e) => {
            let msg = format!("Service state re-probe failed: {e}");
            state.update_and_emit(&app, BackendStartupPhase::Failed, None, Some(msg.clone()));
            return Err(msg);
        }
    };

    if matches!(
        latest_svc_state,
        WindowsServiceState::Running | WindowsServiceState::StartPending
    ) {
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            if ipc_client::ping().await {
                state.update_and_emit(&app, BackendStartupPhase::Running, None, None);
                return Ok(());
            }
        }
        let msg = match locale {
            AppLocale::ZhCn => "检测到 Windows 服务正在运行但 IPC 未响应，请检查服务状态或重启服务",
            AppLocale::ZhTw => "偵測到 Windows 服務正在運作但 IPC 未回應，請檢查或重新啟動服務",
            AppLocale::En => {
                "Windows service is running, but IPC did not respond. Please check or restart the service."
            }
            AppLocale::Ru => {
                "Служба Windows запущена, но IPC не отвечает. Проверьте или перезапустите службу."
            }
        }
        .to_string();
        state.update_and_emit(
            &app,
            BackendStartupPhase::Failed,
            Some("service_ipc_unresponsive"),
            Some(msg.clone()),
        );
        return Err(msg);
    }

    // 3. Not running -> request UAC elevation to launch either installed service or daemon
    if latest_svc_state == WindowsServiceState::Disabled {
        crate::app_log::info(
            "Detected AntlaneService is Disabled; launching temporary elevated daemon instead of StartService",
        );
    }
    let action = if matches!(
        latest_svc_state,
        WindowsServiceState::Stopped | WindowsServiceState::StopPending
    ) {
        ElevatedServiceAction::StartService
    } else {
        ElevatedServiceAction::Daemon
    };

    let prompt_msg = match locale {
        AppLocale::ZhCn => "未检测到后台服务，正在请求管理员权限启动...",
        AppLocale::ZhTw => "未偵測到背景服務，正在要求系統管理員權限啟動...",
        AppLocale::En => "Background service not detected. Requesting administrator elevation...",
        AppLocale::Ru => "Фоновая служба не обнаружена. Запрос прав администратора...",
    };
    state.update_and_emit(
        &app,
        BackendStartupPhase::Starting,
        None,
        Some(prompt_msg.into()),
    );

    let launch_res = match tokio::task::spawn_blocking(move || match action {
        ElevatedServiceAction::StartService => run_elevated_service_start_and_wait(locale),
        _ => run_elevated_service_action(action, locale),
    })
    .await
    {
        Ok(res) => res,
        Err(e) => {
            let msg = format!("Elevated launch task failed: {e}");
            state.update_and_emit(&app, BackendStartupPhase::Failed, None, Some(msg.clone()));
            return Err(msg);
        }
    };

    let mut deferred_launch_error: Option<(&'static str, String)> = None;
    if let Err((err_code, err_msg)) = launch_res {
        // A refusal or a UAC failure is final. Other failures can mean the elevated helper gave up
        // while the service was still starting, so keep polling IPC before reporting them.
        if matches!(
            err_code,
            "unsafe_service_start"
                | "unsafe_service_start_disable_failed"
                | "unsafe_install_dir"
                | "unsafe_dir_disable_failed"
                | "uac_cancelled"
                | "uac_failed"
                | "service_exe_missing"
        ) {
            state.update_and_emit(
                &app,
                BackendStartupPhase::Failed,
                Some(err_code),
                Some(err_msg.clone()),
            );
            return Err(err_msg);
        }
        deferred_launch_error = Some((err_code, err_msg));
    }

    // 4. Poll IPC until service finishes initializing
    let connect_msg = match locale {
        AppLocale::ZhCn => "后台服务已启动，正在等待连接...",
        AppLocale::ZhTw => "背景服務已啟動，正在等待連線...",
        AppLocale::En => "Background service started, waiting for IPC connection...",
        AppLocale::Ru => "Фоновая служба запущена, ожидание подключения IPC...",
    };
    if deferred_launch_error.is_none() {
        state.update_and_emit(
            &app,
            BackendStartupPhase::Starting,
            None,
            Some(connect_msg.into()),
        );
    }

    for _ in 0..26 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        if ipc_client::ping().await {
            state.update_and_emit(&app, BackendStartupPhase::Running, None, None);
            return Ok(());
        }
    }

    if let Some((err_code, err_msg)) = deferred_launch_error {
        state.update_and_emit(
            &app,
            BackendStartupPhase::Failed,
            Some(err_code),
            Some(err_msg.clone()),
        );
        return Err(err_msg);
    }

    let timeout_msg = match locale {
        AppLocale::ZhCn => "后台服务已提权启动但暂未响应 IPC，请稍候或手动重试",
        AppLocale::ZhTw => "背景服務已以系統管理員權限啟動，但暫時未回應 IPC，請稍候或手動重試",
        AppLocale::En => {
            "Background service was launched, but IPC did not respond in time. Please wait or retry."
        }
        AppLocale::Ru => {
            "Фоновая служба запущена, но IPC не ответил вовремя. Подождите или повторите попытку."
        }
    }
    .to_string();
    state.update_and_emit(
        &app,
        BackendStartupPhase::Failed,
        Some("startup_ipc_timeout"),
        Some(timeout_msg.clone()),
    );
    Err(timeout_msg)
}

pub(crate) async fn install_service_and_wait(app: AppHandle) -> Result<WindowsServiceState, String> {
    let locale = app.state::<crate::tray::AppLifecycleState>().locale();
    tokio::task::spawn_blocking(move || {
        run_elevated_service_action_and_wait(
            ElevatedServiceAction::InstallService,
            locale,
            Duration::from_secs(30),
        )
    })
    .await
    .map_err(|e| e.to_string())??;

    let mut latest = WindowsServiceState::NotInstalled;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        latest = tokio::task::spawn_blocking(query_windows_service_state)
            .await
            .map_err(|e| e.to_string())?;
        if latest == WindowsServiceState::Running && ipc_client::ping().await {
            app.state::<ServiceBootstrapState>().update_and_emit(
                &app,
                BackendStartupPhase::Running,
                None,
                None,
            );
            return Ok(latest);
        }
    }
    Ok(latest)
}

pub(crate) async fn uninstall_service_and_wait(
    app: AppHandle,
) -> Result<WindowsServiceState, String> {
    let locale = app.state::<crate::tray::AppLifecycleState>().locale();
    tokio::task::spawn_blocking(move || {
        run_elevated_service_action_and_wait(
            ElevatedServiceAction::UninstallService,
            locale,
            Duration::from_secs(30),
        )
    })
    .await
    .map_err(|e| e.to_string())??;

    let mut latest = WindowsServiceState::Other;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        latest = tokio::task::spawn_blocking(query_windows_service_state)
            .await
            .map_err(|e| e.to_string())?;
        if latest == WindowsServiceState::NotInstalled {
            return Ok(latest);
        }
    }
    Ok(latest)
}

const EXPORT_BACKUP_CHANNEL_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(D;;GA;;;NU)";
const MAX_EXPORT_CHANNEL_RESP_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Serialize)]
struct ExportBackupChannelRequest {
    passphrase: Option<String>,
    ui_prefs: Option<BackupUiPrefs>,
}

#[derive(Debug, Deserialize)]
struct ExportBackupChannelResponse {
    ok: bool,
    json_content: Option<String>,
    error: Option<String>,
}

struct OwnedProcessHandle(isize);

impl OwnedProcessHandle {
    fn as_handle(&self) -> HANDLE {
        self.0 as HANDLE
    }
}

impl Drop for OwnedProcessHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                CloseHandle(self.0 as HANDLE);
            }
        }
    }
}

fn check_well_known_sid_membership_raw(token: HANDLE, sid_type: i32) -> Result<bool, u32> {
    let mut sid_buf = [0u8; 68];
    let mut sid_len = sid_buf.len() as u32;
    let ok_sid = unsafe {
        CreateWellKnownSid(
            sid_type,
            std::ptr::null_mut(),
            sid_buf.as_mut_ptr() as *mut c_void,
            &mut sid_len,
        )
    };
    if ok_sid == 0 {
        return Err(unsafe { GetLastError() });
    }
    let mut is_member: i32 = 0;
    let ok_chk = unsafe {
        CheckTokenMembership(token, sid_buf.as_ptr() as *mut c_void, &mut is_member)
    };
    if ok_chk == 0 {
        return Err(unsafe { GetLastError() });
    }
    Ok(is_member != 0)
}

fn check_well_known_sid_membership(token: HANDLE, sid_type: i32) -> bool {
    check_well_known_sid_membership_raw(token, sid_type).unwrap_or(false)
}

pub(crate) fn is_current_process_elevated() -> bool {
    unsafe {
        // CheckTokenMembership requires an impersonation token or NULL (which checks the caller's
        // current effective token). Passing a primary process token fails with ERROR_NO_IMPERSONATION_TOKEN.
        let is_system = check_well_known_sid_membership(std::ptr::null_mut(), WinLocalSystemSid);
        let is_admin =
            check_well_known_sid_membership(std::ptr::null_mut(), WinBuiltinAdministratorsSid);

        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
            || token.is_null()
            || token == INVALID_HANDLE_VALUE
        {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok_elev = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);

        is_system || (is_admin && ok_elev != 0 && elevation.TokenIsElevated != 0)
    }
}

static RELAUNCH_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

pub(crate) fn relaunch_gui_as_admin(
    app: &AppHandle,
    locale: AppLocale,
    view_state: Option<RelaunchViewState>,
) -> Result<(), String> {
    if is_current_process_elevated() {
        return Ok(());
    }
    if RELAUNCH_IN_PROGRESS
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Ok(());
    }

    let current_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            RELAUNCH_IN_PROGRESS.store(false, Ordering::SeqCst);
            return Err(format!("Failed resolving current executable path: {e}"));
        }
    };
    let workdir = current_exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = current_exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params_str = format_takeover_params(view_state.as_ref());
    let params: Vec<u16> = params_str
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let dir: Vec<u16> = workdir
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = 0;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.lpDirectory = dir.as_ptr();
    sei.nShow = SW_SHOWNORMAL;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        RELAUNCH_IN_PROGRESS.store(false, Ordering::SeqCst);
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err(localized_uac_cancelled_msg(locale, err as isize));
        }
        return Err(localized_uac_failed_msg(locale, err as isize));
    }

    crate::app_log::info("Elevated Antlane GUI launched; handing over single-instance lock and exiting");
    crate::tray::capture_and_persist_main_window_bounds(app);
    app.state::<crate::tray::AppLifecycleState>().mark_quitting();
    if let Some(guard) = app.try_state::<crate::single_instance::SingleInstanceGuard>() {
        guard.signal_shutdown();
        guard.release();
    }
    app.exit(0);
    Ok(())
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest.get(..4).is_some_and(|p| p.eq_ignore_ascii_case(r"unc\")) {
            return PathBuf::from(format!(r"\\{}", &rest[4..]));
        }
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

fn format_takeover_params(view: Option<&RelaunchViewState>) -> String {
    match view.and_then(|v| v.to_cli_arg()) {
        Some(arg) => format!("--takeover-instance {arg}"),
        None => "--takeover-instance".to_string(),
    }
}

fn format_takeover_command_line(exe_path: &Path, view: Option<&RelaunchViewState>) -> String {
    let clean = strip_verbatim_prefix(exe_path);
    let params = format_takeover_params(view);
    format!(r#""{}" {}"#, clean.to_string_lossy(), params)
}

fn to_wide_null(os: &std::ffi::OsStr) -> Vec<u16> {
    os.encode_wide().chain(std::iter::once(0)).collect()
}

pub(crate) fn relaunch_gui_as_standard_user(
    app: &AppHandle,
    locale: AppLocale,
    view_state: Option<RelaunchViewState>,
) -> Result<(), String> {
    if !is_current_process_elevated() {
        return Ok(());
    }
    if RELAUNCH_IN_PROGRESS
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Ok(());
    }

    let current_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            RELAUNCH_IN_PROGRESS.store(false, Ordering::SeqCst);
            return Err(format!("Failed resolving current executable path: {e}"));
        }
    };
    let clean_exe = strip_verbatim_prefix(&current_exe);
    let workdir = clean_exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    let spawn_res: Result<(), String> = unsafe {
        let shell_hwnd = GetShellWindow();
        if shell_hwnd.is_null() {
            Err(match locale {
                AppLocale::ZhCn => "无法定位桌面 Explorer 窗口，无法切换为普通用户模式".to_string(),
                AppLocale::ZhTw => "無法定位桌面 Explorer 視窗，無法切換為一般使用者模式".to_string(),
                AppLocale::En => {
                    "Could not locate the desktop Explorer shell window to switch to standard user mode."
                        .to_string()
                }
                AppLocale::Ru => {
                    "Не удалось найти окно оболочки рабочего стола Explorer для переключения в режим обычного пользователя."
                        .to_string()
                }
            })
        } else {
            let mut shell_pid: u32 = 0;
            GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
            if shell_pid == 0 {
                Err(match locale {
                    AppLocale::ZhCn => "无法解析桌面 Explorer 进程 PID".to_string(),
                    AppLocale::ZhTw => "無法解析桌面 Explorer 程序 PID".to_string(),
                    AppLocale::En => "Failed resolving desktop Explorer shell PID.".to_string(),
                    AppLocale::Ru => "Не удалось определить PID оболочки рабочего стола Explorer.".to_string(),
                })
            } else {
                let proc_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, shell_pid);
                if proc_handle.is_null() || proc_handle == INVALID_HANDLE_VALUE {
                    let err = GetLastError();
                    Err(match locale {
                        AppLocale::ZhCn => {
                            format!("无法打开桌面 Explorer 进程以获取普通用户令牌 (win32={err})")
                        }
                        AppLocale::ZhTw => {
                            format!("無法開啟桌面 Explorer 程序以取得一般使用者權杖 (win32={err})")
                        }
                        AppLocale::En => {
                            format!("Failed opening desktop Explorer process (win32={err}).")
                        }
                        AppLocale::Ru => {
                            format!("Не удалось открыть процесс рабочего стола Explorer (win32={err}).")
                        }
                    })
                } else {
                    let mut shell_token: HANDLE = std::ptr::null_mut();
                    let ok_tok = OpenProcessToken(
                        proc_handle,
                        TOKEN_DUPLICATE | TOKEN_QUERY,
                        &mut shell_token,
                    );
                    let tok_err = if ok_tok == 0 { GetLastError() } else { 0 };
                    CloseHandle(proc_handle);

                    if ok_tok == 0 || shell_token.is_null() {
                        Err(match locale {
                            AppLocale::ZhCn => {
                                format!("读取桌面 Explorer 令牌失败 (win32={tok_err})")
                            }
                            AppLocale::ZhTw => {
                                format!("讀取桌面 Explorer 權杖失敗 (win32={tok_err})")
                            }
                            AppLocale::En => {
                                format!("OpenProcessToken(shell) failed (win32={tok_err}).")
                            }
                            AppLocale::Ru => {
                                format!("Сбой OpenProcessToken(shell) (win32={tok_err}).")
                            }
                        })
                    } else {
                        let mut shell_elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
                        let mut ret_len: u32 = 0;
                        let ok_elev = GetTokenInformation(
                            shell_token,
                            TokenElevation,
                            &mut shell_elev as *mut _ as *mut c_void,
                            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                            &mut ret_len,
                        );
                        if ok_elev == 0 {
                            let elev_err = GetLastError();
                            CloseHandle(shell_token);
                            Err(match locale {
                                AppLocale::ZhCn => {
                                    format!("查询桌面 Explorer 提权状态失败，无法确认降权安全性 (win32={elev_err})")
                                }
                                AppLocale::ZhTw => {
                                    format!("查詢桌面 Explorer 權限提升狀態失敗，無法確認降權安全性 (win32={elev_err})")
                                }
                                AppLocale::En => {
                                    format!("Failed querying desktop Explorer elevation status (win32={elev_err}).")
                                }
                                AppLocale::Ru => {
                                    format!("Не удалось проверить уровень привилегий процесса Explorer (win32={elev_err}).")
                                }
                            })
                        } else if shell_elev.TokenIsElevated != 0 {
                            CloseHandle(shell_token);
                            Err(match locale {
                                AppLocale::ZhCn => {
                                    "当前桌面会话（Explorer）本身已处于提权状态，无法降权返回普通用户模式"
                                        .to_string()
                                }
                                AppLocale::ZhTw => {
                                    "目前桌面工作階段（Explorer）本身已處於系統管理員權限狀態，無法降權返回一般使用者模式"
                                        .to_string()
                                }
                                AppLocale::En => {
                                    "The active desktop shell (Explorer) is itself elevated, so Antlane cannot de-elevate to a standard user session."
                                        .to_string()
                                }
                                AppLocale::Ru => {
                                    "Текущая оболочка рабочего стола (Explorer) сама запущена с повышенными правами, поэтому Antlane не может вернуться в режим обычного пользователя."
                                        .to_string()
                                }
                            })
                        } else {
                            let mut primary_token: HANDLE = std::ptr::null_mut();
                            let ok_dup = DuplicateTokenEx(
                                shell_token,
                                TOKEN_MAXIMUM_ALLOWED,
                                std::ptr::null(),
                                SecurityImpersonation,
                                TokenPrimary,
                                &mut primary_token,
                            );
                            let dup_err = if ok_dup == 0 { GetLastError() } else { 0 };
                            CloseHandle(shell_token);

                            if ok_dup == 0 || primary_token.is_null() {
                                Err(match locale {
                                    AppLocale::ZhCn => {
                                        format!("复制桌面普通用户令牌失败 (win32={dup_err})")
                                    }
                                    AppLocale::ZhTw => {
                                        format!("複製桌面一般使用者權杖失敗 (win32={dup_err})")
                                    }
                                    AppLocale::En => {
                                        format!("DuplicateTokenEx failed (win32={dup_err}).")
                                    }
                                    AppLocale::Ru => {
                                        format!("Сбой DuplicateTokenEx (win32={dup_err}).")
                                    }
                                })
                            } else {
                                let mut env_block: *mut c_void = std::ptr::null_mut();
                                let ok_env = CreateEnvironmentBlock(&mut env_block, primary_token, 0);
                                if ok_env == 0 || env_block.is_null() {
                                    let err = GetLastError();
                                    CloseHandle(primary_token);
                                    Err(match locale {
                                        AppLocale::ZhCn => {
                                            format!("创建普通用户环境块失败 (win32={err})")
                                        }
                                        AppLocale::ZhTw => {
                                            format!("建立一般使用者環境區塊失敗 (win32={err})")
                                        }
                                        AppLocale::En => {
                                            format!("CreateEnvironmentBlock failed (win32={err}).")
                                        }
                                        AppLocale::Ru => {
                                            format!("Сбой CreateEnvironmentBlock (win32={err}).")
                                        }
                                    })
                                } else {
                                    let exe_w = to_wide_null(clean_exe.as_os_str());
                                    let cmd_str = format_takeover_command_line(
                                        &clean_exe,
                                        view_state.as_ref(),
                                    );
                                    let mut cmd_w: Vec<u16> =
                                        cmd_str.encode_utf16().chain(std::iter::once(0)).collect();
                                    let dir_w = to_wide_null(workdir.as_os_str());

                                    let mut si: STARTUPINFOW = std::mem::zeroed();
                                    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
                                    let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

                                    let ok_proc = CreateProcessWithTokenW(
                                        primary_token,
                                        0,
                                        exe_w.as_ptr(),
                                        cmd_w.as_mut_ptr(),
                                        CREATE_UNICODE_ENVIRONMENT,
                                        env_block,
                                        dir_w.as_ptr(),
                                        &si,
                                        &mut pi,
                                    );
                                    let proc_err = if ok_proc == 0 { GetLastError() } else { 0 };

                                    DestroyEnvironmentBlock(env_block);
                                    CloseHandle(primary_token);

                                    if ok_proc == 0 {
                                        Err(match locale {
                                            AppLocale::ZhCn => {
                                                format!("以普通用户身份重启界面失败 (win32={proc_err})")
                                            }
                                            AppLocale::ZhTw => {
                                                format!("以一般使用者身分重新啟動介面失敗 (win32={proc_err})")
                                            }
                                            AppLocale::En => {
                                                format!(
                                                    "CreateProcessWithTokenW failed (win32={proc_err})."
                                                )
                                            }
                                            AppLocale::Ru => {
                                                format!(
                                                    "Сбой CreateProcessWithTokenW (win32={proc_err})."
                                                )
                                            }
                                        })
                                    } else {
                                        CloseHandle(pi.hThread);
                                        CloseHandle(pi.hProcess);
                                        Ok(())
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    if let Err(err) = spawn_res {
        RELAUNCH_IN_PROGRESS.store(false, Ordering::SeqCst);
        return Err(err);
    }

    crate::app_log::info(
        "Standard-user Antlane GUI launched; handing over single-instance lock and exiting",
    );
    crate::tray::capture_and_persist_main_window_bounds(app);
    app.state::<crate::tray::AppLifecycleState>().mark_quitting();
    if let Some(guard) = app.try_state::<crate::single_instance::SingleInstanceGuard>() {
        guard.signal_shutdown();
        guard.release();
    }
    app.exit(0);
    Ok(())
}

fn create_ephemeral_export_pipe(
    pipe_name: &str,
    admin_only_sddl: bool,
) -> Result<NamedPipeServer, String> {
    let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };

    let sa_ptr = if admin_only_sddl {
        let wide_sddl: Vec<u16> = EXPORT_BACKUP_CHANNEL_SDDL
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1, // SDDL_REVISION_1
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {err}"
            ));
        }
        sa.lpSecurityDescriptor = sd;
        &mut sa as *mut SECURITY_ATTRIBUTES
    } else {
        std::ptr::null_mut()
    };

    let handle: HANDLE = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            65536,
            65536,
            0,
            sa_ptr,
        )
    };

    if !sd.is_null() {
        unsafe {
            LocalFree(sd as *mut c_void);
        }
    }

    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateNamedPipeW({pipe_name}) failed: {err}"));
    }

    unsafe { NamedPipeServer::from_raw_handle(handle as RawHandle) }.map_err(|e| e.to_string())
}

fn spawn_elevated_export_helper(
    pipe_name: &str,
    locale: AppLocale,
) -> Result<(OwnedProcessHandle, u32), String> {
    crate::app_log::info("Launching elevated encrypted backup export helper");
    let exe = find_service_exe(locale)?;
    let dir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    let args = format!("export-backup --channel {pipe_name}");
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params: Vec<u16> = args
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let workdir: Vec<u16> = dir
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.lpDirectory = workdir.as_ptr();
    sei.nShow = SW_HIDE;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err(localized_uac_cancelled_msg(locale, err as isize));
        }
        return Err(localized_uac_failed_msg(locale, err as isize));
    }

    if sei.hProcess.is_null() {
        return Err(match locale {
            AppLocale::ZhCn => "无法获取提权进程句柄以确认执行结果".to_string(),
            AppLocale::ZhTw => "無法取得權限提升程序控制代碼以確認執行結果".to_string(),
            AppLocale::En => {
                "Unable to obtain elevated process handle to verify completion.".to_string()
            }
            AppLocale::Ru => {
                "Не удалось получить дескриптор процесса с повышенными правами для проверки завершения.".to_string()
            }
        });
    }

    let owned = OwnedProcessHandle(sei.hProcess as isize);
    let pid = unsafe { GetProcessId(owned.as_handle()) };
    if pid == 0 {
        return Err(match locale {
            AppLocale::ZhCn => "无法校验提权辅助进程的 PID".to_string(),
            AppLocale::ZhTw => "無法驗證權限提升輔助程序的 PID".to_string(),
            AppLocale::En => "Unable to verify PID of elevated backup export helper.".to_string(),
            AppLocale::Ru => "Не удалось проверить PID вспомогательного процесса экспорта резервной копии.".to_string(),
        });
    }

    Ok((owned, pid))
}

fn verify_pipe_client_pid(pipe_server: &NamedPipeServer, expected_pid: u32) -> Result<(), String> {
    let mut actual_pid: u32 = 0;
    let ok = unsafe {
        GetNamedPipeClientProcessId(pipe_server.as_raw_handle() as HANDLE, &mut actual_pid)
    };
    if ok == 0 || actual_pid == 0 || actual_pid != expected_pid {
        return Err(format!(
            "备份导出通道客户端 PID 校验失败 (expected={expected_pid}, actual={actual_pid})"
        ));
    }
    Ok(())
}

async fn exchange_export_backup_over_pipe(
    pipe_server: NamedPipeServer,
    passphrase: Option<String>,
    ui_prefs: Option<BackupUiPrefs>,
) -> Result<String, String> {
    let (reader, mut writer) = tokio::io::split(pipe_server);
    let req = ExportBackupChannelRequest {
        passphrase,
        ui_prefs,
    };
    let mut req_line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    req_line.push('\n');
    writer
        .write_all(req_line.as_bytes())
        .await
        .map_err(|e| format!("写入提权导出通道失败：{e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("刷新提权导出通道失败：{e}"))?;

    let mut buf_reader = BufReader::new(reader);
    let resp_line = tokio::time::timeout(
        Duration::from_secs(45),
        ipc_client::read_bounded_response_line(&mut buf_reader, MAX_EXPORT_CHANNEL_RESP_BYTES),
    )
    .await
    .map_err(|_| "等待提权备份导出响应超时".to_string())?
    .map_err(|e| format!("读取提权备份导出响应失败：{e}"))?
    .ok_or_else(|| "提权备份导出通道意外关闭".to_string())?;

    let resp: ExportBackupChannelResponse =
        serde_json::from_str(resp_line.trim()).map_err(|e| format!("解析导出响应失败：{e}"))?;
    if resp.ok {
        resp.json_content
            .ok_or_else(|| "提权导出响应缺少备份内容".to_string())
    } else {
        Err(resp
            .error
            .unwrap_or_else(|| "提权导出备份失败".to_string()))
    }
}

pub(crate) async fn run_elevated_encrypted_backup_export(
    passphrase: Option<String>,
    ui_prefs: Option<BackupUiPrefs>,
    locale: AppLocale,
) -> Result<String, String> {
    let pipe_name = format!(r"\\.\pipe\AntlaneBackupExport-{}", Uuid::new_v4().simple());
    let pipe_server = create_ephemeral_export_pipe(&pipe_name, true)?;

    let helper_pipe_name = pipe_name.clone();
    let (proc_handle, expected_pid) = tokio::task::spawn_blocking(move || {
        spawn_elevated_export_helper(&helper_pipe_name, locale)
    })
    .await
    .map_err(|e| e.to_string())??;

    let mut waiter_handle = tokio::task::spawn_blocking(move || -> Result<u32, String> {
        let wait_ms = 45_000u32;
        let wait_res = unsafe { WaitForSingleObject(proc_handle.as_handle(), wait_ms) };
        let mut exit_code: u32 = 1;
        let got_code = unsafe { GetExitCodeProcess(proc_handle.as_handle(), &mut exit_code) };
        if wait_res == WAIT_TIMEOUT {
            return Err("提权备份导出进程执行超时".to_string());
        }
        if wait_res != WAIT_OBJECT_0 || got_code == 0 {
            return Err("无法确认提权备份导出进程的退出状态".to_string());
        }
        Ok(exit_code)
    });

    let connect_res = tokio::select! {
        res = tokio::time::timeout(Duration::from_secs(45), pipe_server.connect()) => {
            match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(format!("等待提权备份导出通道连接失败：{e}")),
                Err(_) => Err("等待提权备份导出通道连接超时".to_string()),
            }
        }
        wait_out = &mut waiter_handle => {
            let exit_desc = match wait_out {
                Ok(Ok(code)) => format!("exit_code={code}"),
                Ok(Err(msg)) => msg,
                Err(e) => e.to_string(),
            };
            Err(format!("提权备份导出进程在建立通道前已退出 ({exit_desc})"))
        }
    };
    connect_res?;

    verify_pipe_client_pid(&pipe_server, expected_pid)?;
    let export_result = exchange_export_backup_over_pipe(pipe_server, passphrase, ui_prefs).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), waiter_handle).await;
    export_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_status_serializes_as_expected() {
        let status = BackendStartupStatus {
            seq: 7,
            phase: BackendStartupPhase::Starting,
            error_code: Some("uac_cancelled".to_string()),
            message: Some("启动中".to_string()),
        };
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(
            json,
            r#"{"seq":7,"phase":"starting","error_code":"uac_cancelled","message":"启动中"}"#
        );
    }

    #[test]
    fn windows_service_state_serializes_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&WindowsServiceState::NotInstalled).unwrap(),
            r#""not_installed""#
        );
        assert_eq!(
            serde_json::to_string(&WindowsServiceState::Running).unwrap(),
            r#""running""#
        );
        assert_eq!(
            serde_json::to_string(&WindowsServiceState::Stopped).unwrap(),
            r#""stopped""#
        );
        assert_eq!(
            serde_json::to_string(&WindowsServiceState::Disabled).unwrap(),
            r#""disabled""#
        );
    }

    #[test]
    fn elevated_service_action_maps_to_expected_args() {
        assert_eq!(ElevatedServiceAction::Daemon.as_arg(), "daemon");
        assert_eq!(ElevatedServiceAction::StartService.as_arg(), "start-service");
        assert_eq!(
            ElevatedServiceAction::InstallService.as_arg(),
            "install-service"
        );
        assert_eq!(
            ElevatedServiceAction::UninstallService.as_arg(),
            "uninstall-service"
        );
        assert_eq!(ElevatedServiceAction::UnlockAll.as_arg(), "unlock-all");
    }

    #[test]
    fn read_only_service_and_process_probes_do_not_panic() {
        let _ = query_windows_service_state();
        let _ = is_service_process_alive();
        let _ = is_current_process_elevated();
    }

    #[tokio::test]
    async fn ephemeral_export_pipe_creation_with_admin_sddl_succeeds() {
        let pipe_name = format!(r"\\.\pipe\AntlaneBackupExport-{}", Uuid::new_v4().simple());
        let server = create_ephemeral_export_pipe(&pipe_name, true);
        assert!(
            server.is_ok(),
            "creating ephemeral export pipe with admin-only SDDL failed: {:?}",
            server.err()
        );
    }

    #[tokio::test]
    async fn export_backup_channel_roundtrip_and_pid_check() {
        let pipe_name = format!(r"\\.\pipe\AntlaneBackupExport-{}", Uuid::new_v4().simple());
        let server = create_ephemeral_export_pipe(&pipe_name, false).unwrap();

        let client_pipe = pipe_name.clone();
        let client_task = tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            let client = tokio::net::windows::named_pipe::ClientOptions::new()
                .open(&client_pipe)
                .unwrap();
            let (reader, mut writer) = tokio::io::split(client);
            let mut lines = BufReader::new(reader).lines();
            let req_line = lines.next_line().await.unwrap().unwrap();
            let req: serde_json::Value = serde_json::from_str(&req_line).unwrap();
            assert_eq!(req["passphrase"], "secret-pass-123");
            let resp = serde_json::json!({
                "ok": true,
                "json_content": "{\"ok\":1}",
                "error": null
            });
            let mut out = serde_json::to_string(&resp).unwrap();
            out.push('\n');
            writer.write_all(out.as_bytes()).await.unwrap();
            writer.flush().await.unwrap();
        });

        server.connect().await.unwrap();
        verify_pipe_client_pid(&server, std::process::id()).unwrap();
        assert!(verify_pipe_client_pid(&server, std::process::id().wrapping_add(1)).is_err());

        let exported =
            exchange_export_backup_over_pipe(server, Some("secret-pass-123".to_string()), None)
                .await
                .unwrap();
        assert_eq!(exported, "{\"ok\":1}");
        client_task.await.unwrap();
    }

    #[test]
    fn parse_service_image_path_handles_quoted_and_argument_forms() {
        assert_eq!(
            parse_service_image_path(r#""C:\Program Files\Antlane\antlane-service.exe" service"#),
            Some(PathBuf::from(r"C:\Program Files\Antlane\antlane-service.exe"))
        );
        assert_eq!(
            parse_service_image_path(r#""C:\Program Files\Antlane\antlane-service.exe""#),
            Some(PathBuf::from(r"C:\Program Files\Antlane\antlane-service.exe"))
        );
        assert_eq!(
            parse_service_image_path(r"C:\Antlane\antlane-service.exe service"),
            Some(PathBuf::from(r"C:\Antlane\antlane-service.exe"))
        );
        assert_eq!(
            parse_service_image_path(r"C:\Antlane\antlane-service.exe"),
            Some(PathBuf::from(r"C:\Antlane\antlane-service.exe"))
        );

        for invalid in [
            "   ",
            r"C:\Program Files\Antlane\antlane-service.exe service",
            r"C:\Program Files\Antlane\antlane-service.exe",
            r#""C:\Program Files\Antlane\antlane-service.exe service"#,
            r#""C:\Program Files\Antlane\antlane-service.exe"service"#,
            r#" "C:\Program Files\Antlane\antlane-service.exe" service"#,
            r#""" service"#,
            r"C:\Antlane\antlane-service service",
            r#"C:\Antlane\"antlane-service.exe""#,
        ] {
            assert_eq!(
                parse_service_image_path(invalid),
                None,
                "expected None for ambiguous/invalid ImagePath '{invalid}'"
            );
        }
    }

    #[test]
    fn group_attributes_enable_sid_requires_enabled_and_not_deny_only() {
        assert!(group_attributes_enable_sid(SE_GROUP_ENABLED));
        assert!(!group_attributes_enable_sid(0));
        assert!(!group_attributes_enable_sid(SE_GROUP_USE_FOR_DENY_ONLY));
        assert!(!group_attributes_enable_sid(
            SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY
        ));
    }

    #[test]
    fn process_token_admin_and_elevation_check_matches_current_process_effective_token() {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            let ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token);
            assert_ne!(ok, 0);
            for sid in [
                WinBuiltinAdministratorsSid,
                WinLocalSystemSid,
                windows_sys::Win32::Security::WinWorldSid,
            ] {
                assert_eq!(
                    token_has_enabled_well_known_sid(token, sid),
                    check_well_known_sid_membership(std::ptr::null_mut(), sid),
                    "SID membership mismatch for well-known SID {sid}"
                );
            }
            CloseHandle(token);

            assert_eq!(
                process_token_is_system_or_elevated_admin(GetCurrentProcess()),
                is_current_process_elevated()
            );
        }
    }

    #[test]
    fn map_elevated_exit_code_covers_unsafe_start_and_disable_failure() {
        assert_eq!(
            map_elevated_exit_code(20, AppLocale::En).map(|(c, _)| c),
            Some("unsafe_install_dir")
        );
        assert_eq!(
            map_elevated_exit_code(21, AppLocale::En).map(|(c, _)| c),
            Some("unsafe_dir_disable_failed")
        );
        assert_eq!(
            map_elevated_exit_code(22, AppLocale::En).map(|(c, _)| c),
            Some("unsafe_service_start")
        );
        assert_eq!(
            map_elevated_exit_code(23, AppLocale::En).map(|(c, _)| c),
            Some("unsafe_service_start_disable_failed")
        );
        assert!(map_elevated_exit_code(1, AppLocale::En).is_none());
    }

    #[test]
    fn windows_path_keys_compare_case_insensitively() {
        assert!(same_windows_path(
            Path::new(r"C:\Program Files\Antlane\antlane-service.exe"),
            Path::new(r"c:/program files/ANTLANE/ANTLANE-SERVICE.EXE")
        ));
        assert!(!same_windows_path(
            Path::new(r"C:\Program Files\Antlane\antlane-service.exe"),
            Path::new(r"C:\Temp\antlane-service.exe")
        ));
    }

    #[test]
    fn service_server_identity_check_fails_closed_for_invalid_pids() {
        assert!(verify_service_server_process(0).is_err());
        assert!(verify_service_server_process(u32::MAX).is_err());
        assert!(verify_pipe_handle_server_for_current_privilege(std::ptr::null_mut(), 0).is_err());
        assert!(
            verify_pipe_handle_server_for_current_privilege(INVALID_HANDLE_VALUE, 1234).is_err()
        );
    }

    #[test]
    fn takeover_command_line_strips_verbatim_prefix_and_quotes_spaces() {
        assert_eq!(
            format_takeover_command_line(
                Path::new(r"\\?\C:\Program Files\Antlane\antlane.exe"),
                None
            ),
            r#""C:\Program Files\Antlane\antlane.exe" --takeover-instance"#
        );
        assert_eq!(
            format_takeover_command_line(Path::new(r"C:\Antlane\antlane.exe"), None),
            r#""C:\Antlane\antlane.exe" --takeover-instance"#
        );
        assert_eq!(
            format_takeover_command_line(Path::new(r"\\?\UNC\server\share\antlane.exe"), None),
            r#""\\server\share\antlane.exe" --takeover-instance"#
        );

        let settings_view = RelaunchViewState {
            page: "settings".to_string(),
            proxy_sub_tab: None,
            rules_sub_tab: None,
            routing_sub_tab: None,
            logs_sub_tab: None,
            connections_sub_tab: None,
            traffic_tab: None,
            traffic_range: None,
            scroll_top: Some(420),
        };
        assert_eq!(
            format_takeover_command_line(
                Path::new(r"C:\Antlane\antlane.exe"),
                Some(&settings_view)
            ),
            r#""C:\Antlane\antlane.exe" --takeover-instance --restore-view=page=settings,scroll=420"#
        );

        let default_dash = RelaunchViewState::page_only("dashboard").unwrap();
        assert_eq!(
            format_takeover_command_line(
                Path::new(r"C:\Antlane\antlane.exe"),
                Some(&default_dash)
            ),
            r#""C:\Antlane\antlane.exe" --takeover-instance"#
        );
    }

    #[test]
    fn check_token_membership_uses_null_for_current_process_effective_token() {
        use windows_sys::Win32::Security::WinWorldSid;

        const ERROR_NO_IMPERSONATION_TOKEN: u32 = 1309;

        // With NULL, CheckTokenMembership inspects the caller's effective token
        // without failing with ERROR_NO_IMPERSONATION_TOKEN (1309). Note that inside
        // restricted sandboxes (e.g. Low-IL), the membership boolean itself may be false
        // even for WinWorldSid, whereas passing a primary process token always errors 1309.
        assert!(check_well_known_sid_membership_raw(std::ptr::null_mut(), WinWorldSid).is_ok());

        unsafe {
            let mut primary_token: HANDLE = std::ptr::null_mut();
            let ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut primary_token);
            assert_ne!(ok, 0);
            assert_eq!(
                check_well_known_sid_membership_raw(primary_token, WinWorldSid),
                Err(ERROR_NO_IMPERSONATION_TOKEN)
            );
            CloseHandle(primary_token);
        }
    }

    #[test]
    fn parse_token_groups_entries_validates_bounds_and_handles_short_empty_and_multi_entry_buffers() {
        unsafe {
            // Short empty buffer (8 bytes < size_of::<TOKEN_GROUPS>()) must succeed with 0 entries
            // without constructing an out-of-bounds &TOKEN_GROUPS reference.
            let empty_buf = [0u64; 1];
            assert!(parse_token_groups_entries(&empty_buf, 0).is_none());
            assert!(parse_token_groups_entries(&empty_buf, 2).is_none());
            assert!(parse_token_groups_entries(&empty_buf, 9).is_none());
            assert_eq!(
                parse_token_groups_entries(&empty_buf, 4).map(|s| s.len()),
                Some(0)
            );
            assert_eq!(
                parse_token_groups_entries(&empty_buf, 8).map(|s| s.len()),
                Some(0)
            );

            // Overflowing GroupCount must fail safely.
            let mut overflow_buf = [0u64; 4];
            *(overflow_buf.as_mut_ptr() as *mut u32) = u32::MAX;
            assert!(parse_token_groups_entries(&overflow_buf, 32).is_none());

            // Truncated multi-entry buffer must be rejected.
            let groups_offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
            let entry_size = std::mem::size_of::<SID_AND_ATTRIBUTES>();
            let two_entry_bytes = groups_offset + 2 * entry_size;
            let mut raw = vec![0u64; two_entry_bytes.div_ceil(std::mem::size_of::<u64>())];
            let base = raw.as_mut_ptr() as *mut u8;
            *(base as *mut u32) = 2;
            let entries_ptr = base.add(groups_offset) as *mut SID_AND_ATTRIBUTES;
            let mut dummy_sid1: u32 = 1;
            let mut dummy_sid2: u32 = 2;
            *entries_ptr.add(0) = SID_AND_ATTRIBUTES {
                Sid: (&mut dummy_sid1 as *mut u32).cast(),
                Attributes: SE_GROUP_ENABLED,
            };
            *entries_ptr.add(1) = SID_AND_ATTRIBUTES {
                Sid: (&mut dummy_sid2 as *mut u32).cast(),
                Attributes: SE_GROUP_USE_FOR_DENY_ONLY,
            };

            assert!(parse_token_groups_entries(&raw, groups_offset + entry_size).is_none());
            let parsed = parse_token_groups_entries(&raw, two_entry_bytes).unwrap();
            assert_eq!(parsed.len(), 2);
            assert_eq!(parsed[0].Sid, (&mut dummy_sid1 as *mut u32).cast());
            assert_eq!(parsed[0].Attributes, SE_GROUP_ENABLED);
            assert_eq!(parsed[1].Sid, (&mut dummy_sid2 as *mut u32).cast());
            assert_eq!(parsed[1].Attributes, SE_GROUP_USE_FOR_DENY_ONLY);
        }
    }
}
