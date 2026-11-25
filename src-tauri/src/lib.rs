mod ipc_client;

use agentwall_common::{
    AppRule, ConnectionEvent, EngineStatus, IpcRequest, IpcResponse, ProxyHealthStatus,
    ProxyServerConfig,
};
use std::path::PathBuf;
use uuid::Uuid;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

fn map_err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

fn find_service_exe() -> Result<PathBuf, String> {
    let current = std::env::current_exe().map_err(map_err)?;
    if let Some(dir) = current.parent() {
        let sibling = dir.join("agentwall-service.exe");
        if sibling.exists() {
            return Ok(sibling);
        }
    }
    for profile in ["release", "debug"] {
        let fallback = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("target")
            .join(profile)
            .join("agentwall-service.exe");
        if fallback.exists() {
            return Ok(fallback);
        }
    }
    Err("未找到 agentwall-service.exe，请先执行 cargo build --workspace".to_string())
}

fn run_elevated_service_cmd(args: &str) -> Result<(), String> {
    let exe = find_service_exe()?;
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
    let params: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();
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
    if (res as isize) <= 32 {
        return Err(format!("UAC 提权启动失败 (ShellExecuteW={})", res as isize));
    }
    Ok(())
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
async fn emergency_unlock() -> Result<(), String> {
    if let Ok(resp) = ipc_client::request(IpcRequest::EmergencyUnlock).await {
        return match resp {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error { message } => Err(message),
            _ => Err("Unexpected IPC response".into()),
        };
    }
    // Service offline -> run elevated unlock-all directly via UAC
    run_elevated_service_cmd("unlock-all")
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
fn start_daemon_elevated() -> Result<(), String> {
    run_elevated_service_cmd("daemon")
}

#[tauri::command]
fn install_service_elevated() -> Result<(), String> {
    run_elevated_service_cmd("install-service")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_status,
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
            resolve_preset_executable,
            start_daemon_elevated,
            install_service_elevated,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
