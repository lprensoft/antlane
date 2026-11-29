use crate::ipc_client;
use crate::tray::AppLocale;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_CANCELLED, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOPPED,
    SERVICE_STOP_PENDING,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, ShellExecuteW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

const SERVICE_NAME: &str = "AntlaneService";
const SERVICE_EXE_NAME: &str = "antlane-service.exe";
const SE_ERR_ACCESSDENIED: isize = 5;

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
    }
}

fn localized_uac_cancelled_msg(locale: AppLocale, code: isize) -> String {
    match locale {
        AppLocale::ZhCn => format!("已取消管理员提权或权限被拒绝 (code={code})"),
        AppLocale::ZhTw => format!("已取消系統管理員權限驗證或存取遭拒 (code={code})"),
        AppLocale::En => format!("Administrator elevation was cancelled or denied (code={code})."),
    }
}

fn localized_uac_failed_msg(locale: AppLocale, code: isize) -> String {
    match locale {
        AppLocale::ZhCn => format!("UAC 提权启动失败 (ShellExecuteW={code})"),
        AppLocale::ZhTw => format!("UAC 提權啟動失敗 (ShellExecuteW={code})"),
        AppLocale::En => format!("UAC elevation failed (ShellExecuteW={code})."),
    }
}

pub(crate) fn find_service_exe(locale: AppLocale) -> Result<PathBuf, String> {
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    if let Some(dir) = current.parent() {
        let sibling = dir.join(SERVICE_EXE_NAME);
        if sibling.is_file() {
            return Ok(sibling);
        }
    }

    #[cfg(debug_assertions)]
    for profile in ["debug", "release"] {
        let fallback = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("target")
            .join(profile)
            .join(SERVICE_EXE_NAME);
        if fallback.is_file() {
            return Ok(fallback);
        }
    }

    Err(localized_missing_exe_msg(locale))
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
    crate::app_log::info(&format!("Running elevated service command: {args}"));
    let exe = find_service_exe(locale)?;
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
            return Err(localized_uac_cancelled_msg(locale, err as isize));
        }
        return Err(localized_uac_failed_msg(locale, err as isize));
    }

    if sei.hProcess.is_null() {
        return Err(match locale {
            AppLocale::ZhCn => "无法获取提权进程句柄以确认执行结果".to_string(),
            AppLocale::ZhTw => "無法取得權限提升程序控制代碼以確認執行結果".to_string(),
            AppLocale::En => "Unable to obtain elevated process handle to verify completion.".to_string(),
        });
    }

    let wait_ms = timeout.as_millis().min(u32::MAX as u128) as u32;
    let wait_res = unsafe { WaitForSingleObject(sei.hProcess, wait_ms) };
    let mut exit_code: u32 = 1;
    let got_code = unsafe { GetExitCodeProcess(sei.hProcess, &mut exit_code) };
    unsafe { CloseHandle(sei.hProcess) };

    if wait_res == WAIT_TIMEOUT {
        return Err(match locale {
            AppLocale::ZhCn => "提权操作超时，请检查或手动运行管理员命令".to_string(),
            AppLocale::ZhTw => "權限提升操作逾時，請檢查或手動執行系統管理員命令".to_string(),
            AppLocale::En => "Elevated operation timed out.".to_string(),
        });
    }
    if wait_res != WAIT_OBJECT_0 {
        return Err(format!(
            "Failed waiting for elevated process (wait_res=0x{:08x})",
            wait_res
        ));
    }
    if got_code == 0 {
        return Err(match locale {
            AppLocale::ZhCn => "无法读取提权命令的退出状态码".to_string(),
            AppLocale::ZhTw => "無法讀取權限提升命令的結束狀態碼".to_string(),
            AppLocale::En => "Failed reading elevated process exit code.".to_string(),
        });
    }
    if exit_code != 0 {
        return Err(match locale {
            AppLocale::ZhCn => {
                format!("提权命令执行失败 (exit_code={exit_code})，请查看服务日志或以管理员身份运行命令行排查")
            }
            AppLocale::ZhTw => {
                format!("權限提升命令執行失敗 (exit_code={exit_code})，請檢視服務紀錄檔或以系統管理員身分排查")
            }
            AppLocale::En => {
                format!("Elevated command failed with exit code {exit_code}.")
            }
        });
    }

    Ok(())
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
        let svc = OpenServiceW(scm, service_name_w.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return WindowsServiceState::NotInstalled;
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let ok = QueryServiceStatus(svc, &mut status);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok == 0 {
            return WindowsServiceState::NotInstalled;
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
    };
    state.update_and_emit(
        &app,
        BackendStartupPhase::Starting,
        None,
        Some(prompt_msg.into()),
    );

    let launch_res = match tokio::task::spawn_blocking(move || {
        run_elevated_service_action(action, locale)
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

    if let Err((err_code, err_msg)) = launch_res {
        state.update_and_emit(
            &app,
            BackendStartupPhase::Failed,
            Some(err_code),
            Some(err_msg.clone()),
        );
        return Err(err_msg);
    }

    // 4. Poll IPC until service finishes initializing
    let connect_msg = match locale {
        AppLocale::ZhCn => "后台服务已启动，正在等待连接...",
        AppLocale::ZhTw => "背景服務已啟動，正在等待連線...",
        AppLocale::En => "Background service started, waiting for IPC connection...",
    };
    state.update_and_emit(
        &app,
        BackendStartupPhase::Starting,
        None,
        Some(connect_msg.into()),
    );

    for _ in 0..26 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        if ipc_client::ping().await {
            state.update_and_emit(&app, BackendStartupPhase::Running, None, None);
            return Ok(());
        }
    }

    let timeout_msg = match locale {
        AppLocale::ZhCn => "后台服务已提权启动但暂未响应 IPC，请稍候或手动重试",
        AppLocale::ZhTw => "背景服務已以管理員權限啟動，但暫時未回應 IPC，請稍候或手動重試",
        AppLocale::En => {
            "Background service was launched, but IPC did not respond in time. Please wait or retry."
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
    }
}
