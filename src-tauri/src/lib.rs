mod autostart;
mod exe_icon;
mod ipc_client;
mod service_bootstrap;
mod single_instance;
mod tray;

use antlane_common::{
    AppRule, ConnectionEvent, EngineStatus, IpcRequest, IpcResponse, ProxyHealthStatus,
    ProxyServerConfig,
};
use service_bootstrap::{
    BackendStartupStatus, ElevatedServiceAction, ServiceBootstrapState, WindowsServiceState,
};
use std::path::PathBuf;
use tauri::Manager;
use uuid::Uuid;

fn map_err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

#[tauri::command]
async fn get_status() -> Result<EngineStatus, String> {
    match ipc_client::request(IpcRequest::GetStatus)
        .await
        .map_err(map_err)?
    {
        IpcResponse::Status { data } => Ok(data),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn get_recent_events(since_id: u64, limit: usize) -> Result<Vec<ConnectionEvent>, String> {
    match ipc_client::request(IpcRequest::GetRecentEvents { since_id, limit })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Events { items } => Ok(items),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn clear_events() -> Result<(), String> {
    match ipc_client::request(IpcRequest::ClearEvents)
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn set_engine_enabled(enabled: bool) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SetEngineEnabled { enabled })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn save_proxy(proxy: ProxyServerConfig) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SaveProxy { proxy })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn delete_proxy(proxy_id: Uuid) -> Result<(), String> {
    match ipc_client::request(IpcRequest::DeleteProxy { proxy_id })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn test_proxy(proxy: ProxyServerConfig) -> Result<ProxyHealthStatus, String> {
    match ipc_client::request(IpcRequest::TestProxy { proxy })
        .await
        .map_err(map_err)?
    {
        IpcResponse::ProxyTested { result } => Ok(result),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn save_rule(rule: AppRule) -> Result<(), String> {
    match ipc_client::request(IpcRequest::SaveRule { rule })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn delete_rule(rule_id: Uuid) -> Result<(), String> {
    match ipc_client::request(IpcRequest::DeleteRule { rule_id })
        .await
        .map_err(map_err)?
    {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => Err(message),
        _ => Err("Unexpected IPC response".into()),
    }
}

#[tauri::command]
async fn emergency_unlock(app: tauri::AppHandle) -> Result<(), String> {
    if let Ok(resp) = ipc_client::request(IpcRequest::EmergencyUnlock).await {
        return match resp {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error { message } => Err(message),
            _ => Err("Unexpected IPC response".into()),
        };
    }
    let locale = app.state::<tray::AppLifecycleState>().locale();
    // Service offline -> run elevated unlock-all directly via UAC and wait for exit code
    tokio::task::spawn_blocking(move || {
        service_bootstrap::run_elevated_service_action_and_wait(
            ElevatedServiceAction::UnlockAll,
            locale,
            std::time::Duration::from_secs(30),
        )
    })
    .await
    .map_err(map_err)?
}

#[tauri::command]
fn pick_executable() -> Option<String> {
    rfd::FileDialog::new()
        .add_filter("Windows Executable", &["exe"])
        .pick_file()
        .map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
fn pick_directory() -> Option<String> {
    rfd::FileDialog::new()
        .pick_folder()
        .map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
async fn get_exe_icon(path: String) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || exe_icon::get_exe_icon_data_url(&path))
        .await
        .map_err(map_err)
}

#[tauri::command]
fn resolve_preset_executable(preset: String) -> Option<String> {
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let program_files = std::env::var_os("ProgramFiles").map(PathBuf::from);
    let program_files_x86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
    let system_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));

    let mut candidates: Vec<PathBuf> = Vec::new();
    match preset.as_str() {
        "Cursor" => {
            if let Some(d) = &local_app_data {
                candidates.push(d.join("Programs").join("cursor").join("Cursor.exe"));
            }
            if let Some(d) = &program_files {
                candidates.push(d.join("cursor").join("Cursor.exe"));
            }
        }
        "Claude" => {
            if let Some(d) = &local_app_data {
                candidates.push(d.join("AnthropicClaude").join("claude.exe"));
                candidates.push(d.join("Programs").join("claude").join("Claude.exe"));
            }
        }
        "VS Code" => {
            if let Some(d) = &local_app_data {
                candidates.push(d.join("Programs").join("Microsoft VS Code").join("Code.exe"));
            }
            if let Some(d) = &program_files {
                candidates.push(d.join("Microsoft VS Code").join("Code.exe"));
            }
            if let Some(d) = &program_files_x86 {
                candidates.push(d.join("Microsoft VS Code").join("Code.exe"));
            }
        }
        "Curl" => {
            candidates.push(system_root.join("System32").join("curl.exe"));
        }
        _ => {}
    }

    candidates
        .into_iter()
        .find(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
fn set_window_theme(app: tauri::AppHandle, mode: String) -> Result<String, String> {
    let theme = match mode.as_str() {
        "light" => Some(tauri::Theme::Light),
        "dark" => Some(tauri::Theme::Dark),
        _ => None,
    };
    if let Some(win) = app.get_webview_window("main") {
        win.set_theme(theme).map_err(map_err)?;
        let actual = match win.theme() {
            Ok(tauri::Theme::Light) => "light",
            _ => "dark",
        };
        return Ok(actual.to_string());
    }
    Ok("dark".to_string())
}

#[tauri::command]
fn set_app_locale(app: tauri::AppHandle, locale: String) -> Result<(), String> {
    tray::apply_locale(&app, tray::AppLocale::from_tag(&locale)).map_err(map_err)
}

#[tauri::command]
fn get_startup_state(state: tauri::State<'_, ServiceBootstrapState>) -> BackendStartupStatus {
    state.snapshot()
}

#[tauri::command]
async fn start_daemon_elevated(app: tauri::AppHandle) -> Result<(), String> {
    service_bootstrap::ensure_service_running(app).await
}

#[tauri::command]
async fn get_windows_service_state() -> Result<WindowsServiceState, String> {
    tokio::task::spawn_blocking(service_bootstrap::query_windows_service_state)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn install_service_elevated(app: tauri::AppHandle) -> Result<WindowsServiceState, String> {
    service_bootstrap::install_service_and_wait(app).await
}

#[tauri::command]
async fn uninstall_service_elevated(app: tauri::AppHandle) -> Result<WindowsServiceState, String> {
    service_bootstrap::uninstall_service_and_wait(app).await
}

#[tauri::command]
fn get_app_version(app: tauri::AppHandle) -> String {
    app.package_info().version.to_string()
}

#[tauri::command]
fn get_autostart_enabled() -> Result<bool, String> {
    autostart::is_autostart_enabled()
}

#[tauri::command]
fn set_autostart_enabled(enabled: bool) -> Result<bool, String> {
    autostart::set_autostart_enabled(enabled)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let Some(instance_guard) = single_instance::SingleInstanceGuard::try_acquire() else {
        return;
    };

    tauri::Builder::default()
        .manage(instance_guard)
        .manage(tray::AppLifecycleState::new())
        .manage(ServiceBootstrapState::new())
        .setup(|app| {
            tray::setup_tray(app)?;
            if !autostart::is_launched_with_autostart() {
                tray::show_main_window(app.handle());
            }
            app.state::<single_instance::SingleInstanceGuard>()
                .spawn_activation_listener(app.handle().clone());
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let _ = service_bootstrap::ensure_service_running(handle).await;
            });
            Ok(())
        })
        .on_window_event(tray::handle_window_event)
        .invoke_handler(tauri::generate_handler![
            get_status,
            get_startup_state,
            get_recent_events,
            clear_events,
            set_engine_enabled,
            save_proxy,
            delete_proxy,
            test_proxy,
            save_rule,
            delete_rule,
            emergency_unlock,
            pick_executable,
            pick_directory,
            get_exe_icon,
            resolve_preset_executable,
            start_daemon_elevated,
            get_windows_service_state,
            install_service_elevated,
            uninstall_service_elevated,
            set_window_theme,
            set_app_locale,
            get_app_version,
            get_autostart_enabled,
            set_autostart_enabled,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
