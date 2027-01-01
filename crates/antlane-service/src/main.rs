mod automation_coordinator;
mod ipc_server;
mod log_store;
mod service_security;
mod single_instance;
mod updater;

use antlane_common::{
    BackupUiPrefs, IpcRequest, IpcResponse, CONTROL_PIPE_NAME, STATUS_PIPE_NAME, USER_PIPE_NAME,
};
use antlane_core::automation::{wait_debounced_event_batch, WLAN_EVENT_DEBOUNCE};
use antlane_core::network_watcher::{NetworkChangeEvent, NetworkEventWatcher};
use antlane_core::power_watcher::{
    run_power_resume_worker_loop_with_suspend, PowerWatcher, SystemPowerEvent,
    POWER_RESUME_COOLDOWN, POWER_RESUME_DEBOUNCE,
};
use antlane_core::wfp::{WfpCleanupReport, WfpManager};
use antlane_core::AntlaneEngine;
use automation_coordinator::AutomationCoordinator;
use anyhow::{anyhow, bail, Result};
use ipc_server::{
    create_pipe_server, create_status_pipe_server, create_user_pipe_server, read_bounded_line,
    send_single_ipc_request, serve_ipc_server, serve_status_ipc_server, serve_user_ipc_server,
    ServiceIpcHandler, ServiceStatusIpcHandler, ServiceUserIpcHandler, CONTROL_PIPE_SDDL,
    STATUS_PIPE_SDDL, USER_PIPE_SDDL,
};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use windows_service::service::{
    PowerEventParam, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceDependency,
    ServiceErrorControl, ServiceExitCode, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE,
    KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
    SERVICE_CHANGE_CONFIG, SERVICE_DISABLED, SERVICE_NO_CHANGE,
};
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, DETACHED_PROCESS};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};

const SERVICE_NAME: &str = "AntlaneService";
const SERVICE_DISPLAY_NAME: &str = "Antlane Per-App Proxy & Kill Switch Service";
const WINDIVERT_DRIVER_SERVICE: &str = "WinDivert";

define_windows_service!(ffi_service_main, windows_service_main);

fn spawn_deferred_backup_cleanup() {
    let _ = std::thread::Builder::new()
        .name("antlane-bak-cleanup".to_string())
        .spawn(|| {
            std::thread::sleep(Duration::from_secs(5));
            updater::cleanup_stale_backups_in_exe_dir();
        });
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("daemon");

    match cmd {
        "service" => {
            init_logging();
            spawn_deferred_backup_cleanup();
            service_dispatcher::start(SERVICE_NAME, ffi_service_main)
                .map_err(|e| anyhow!("Windows service dispatcher failed: {e}"))?;
        }
        "daemon" => {
            init_logging();
            spawn_deferred_backup_cleanup();
            run_daemon_blocking()?;
        }
        "install-service" => {
            init_logging();
            let target_exe = parse_install_service_target_exe(&args[2..])?;
            if let Err(e) = install_windows_service_for_path(target_exe.as_deref()) {
                exit_if_unsafe_service_path_error(e).or_else(exit_if_unsafe_service_start_error)?;
            }
        }
        "verify-install-dir" => {
            init_logging();
            let (target_dir, opts) = parse_verify_install_dir_args(&args[2..])?;
            if let Err(e) = service_security::validate_service_install_dir_security(&target_dir, opts)
            {
                let wrapped = handle_unsafe_service_path_error(e);
                exit_if_unsafe_service_path_error(wrapped)?;
            }
        }
        "check-windivert-current" => {
            let target_dir = match parse_check_windivert_current_args(&args[2..]) {
                Ok(dir) => dir,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(2);
                }
            };
            let clean_dir = updater::strip_verbatim_prefix(&target_dir);
            let dll_ok = is_windivert_file_current(
                &clean_dir,
                "WinDivert.dll",
                antlane_core::windivert_ffi::WINDIVERT_DLL_SHA256,
            );
            let sys_ok = is_windivert_file_current(
                &clean_dir,
                "WinDivert64.sys",
                antlane_core::windivert_ffi::WINDIVERT64_SYS_SHA256,
            );
            let scm_ok = is_windivert_scm_current_for_dir(&clean_dir);
            std::process::exit(windivert_current_status_exit_code(dll_ok, sys_ok, scm_ok));
        }
        "start-service" => {
            init_logging();
            if let Err(e) = start_windows_service_or_daemon_if_disabled() {
                exit_if_unsafe_service_start_error(e)?;
            }
        }
        "disable-unsafe-service" => {
            if !args[2..].is_empty() {
                bail!("Usage: antlane-service disable-unsafe-service");
            }
            init_logging();
            if let Err(e) = disable_existing_service_if_unsafe() {
                error!("{e}");
                eprintln!("{e}");
                std::process::exit(service_security::EXIT_CODE_UNSAFE_DIR_DISABLE_FAILED);
            }
        }
        "uninstall-service" => {
            init_logging();
            uninstall_windows_service()?;
        }
        "unlock-all" => {
            init_logging();
            run_unlock_all()?;
        }
        "wfp-status" => {
            init_logging();
            let filters = WfpManager::list_active_filters()?;
            println!("{}", serde_json::to_string_pretty(&filters)?);
        }
        "status" => {
            let resp = send_cli_ipc_request_with_timeout(
                CONTROL_PIPE_NAME,
                &IpcRequest::GetStatus {
                    include_dashboard_sockets: false,
                },
                Duration::from_secs(5),
            )?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        "stop" => {
            let resp = send_cli_ipc_request_with_timeout(
                CONTROL_PIPE_NAME,
                &IpcRequest::Shutdown,
                Duration::from_secs(5),
            )?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        "apply-update" => {
            init_logging();
            updater::run_apply_update(&args[2..])?;
        }
        "set-mihomo-binary" => {
            init_logging();
            run_set_mihomo_binary(&args[2..])?;
        }
        "export-backup" => {
            init_logging();
            run_export_backup(&args[2..])?;
        }
        "manage-path" => {
            init_logging();
            run_manage_path(&args[2..])?;
        }
        other => {
            eprintln!(
                "Unknown subcommand '{other}'. Usage: antlane-service.exe [daemon|service|verify-install-dir|check-windivert-current|disable-unsafe-service|install-service|start-service|uninstall-service|unlock-all|wfp-status|status|stop|apply-update|set-mihomo-binary|export-backup|manage-path]"
            );
            std::process::exit(2);
        }
    }

    Ok(())
}

fn send_cli_ipc_request_with_timeout(
    pipe_name: &str,
    req: &IpcRequest,
    timeout: Duration,
) -> Result<IpcResponse> {
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        tokio::time::timeout(timeout, send_single_ipc_request(pipe_name, req))
            .await
            .map_err(|_| {
                anyhow!(
                    "Timed out waiting for IPC response from Antlane service after {}ms",
                    timeout.as_millis()
                )
            })?
    })
}

fn default_log_path() -> PathBuf {
    if let Ok(program_data) = std::env::var("ProgramData") {
        return PathBuf::from(program_data)
            .join("Antlane")
            .join("antlane-service.log");
    }
    PathBuf::from("antlane-service.log")
}

#[cfg(debug_assertions)]
const DEFAULT_LOG_FILTER: &str = "info,antlane_core=debug";
#[cfg(not(debug_assertions))]
const DEFAULT_LOG_FILTER: &str = "info";

fn init_logging() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));
    let store = log_store::init_global_log_store(default_log_path());
    let writer = store.make_writer();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer)
        .with_ansi(false)
        .with_target(false)
        .try_init();
}

fn try_ipc_emergency_unlock() -> bool {
    let Ok(rt) = tokio::runtime::Runtime::new() else {
        return false;
    };
    rt.block_on(async {
        matches!(
            tokio::time::timeout(
                Duration::from_secs(8),
                send_single_ipc_request(CONTROL_PIPE_NAME, &IpcRequest::EmergencyUnlock),
            )
            .await,
            Ok(Ok(IpcResponse::Ok))
        )
    })
}

fn sync_audit_after_unlock(unlock_ok: bool) {
    if unlock_ok {
        if let Err(e) = AntlaneEngine::clear_wfp_audit_manifest(None) {
            warn!("Failed clearing WFP audit manifest: {}", e);
        }
    } else if let Ok(rem) = WfpManager::list_active_filters() {
        let _ = antlane_core::wfp::write_wfp_audit_manifest(
            &AntlaneEngine::default_config_path(),
            &[],
            &rem,
        );
    }
}

fn run_set_mihomo_binary(args: &[String]) -> Result<()> {
    let mut source_path: Option<String> = None;
    let mut clear = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--path" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| anyhow!("Missing value for --path"))?;
                source_path = Some(val.clone());
            }
            "--clear" => {
                clear = true;
            }
            other => {
                return Err(anyhow!("Unknown argument for set-mihomo-binary: {other}"));
            }
        }
        i += 1;
    }
    if !clear && source_path.as_deref().map(str::trim).unwrap_or("").is_empty() {
        return Err(anyhow!("Usage: antlane-service.exe set-mihomo-binary --path <exe> | --clear"));
    }
    let next_opt = if clear { None } else { source_path };

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let request = IpcRequest::GetStatus {
            include_dashboard_sockets: false,
        };
        if let Ok(IpcResponse::Status { data }) =
            send_single_ipc_request(CONTROL_PIPE_NAME, &request).await
        {
            let mut cfg = data.mihomo.config;
            cfg.custom_binary_path = next_opt;
            return match send_single_ipc_request(
                CONTROL_PIPE_NAME,
                &IpcRequest::SaveMihomoConfig {
                    config: cfg,
                    apply_bundled_binary_name: false,
                    expected_preset_id: None,
                    expected_revision: None,
                },
            )
            .await?
            {
                IpcResponse::Ok => Ok(()),
                IpcResponse::Error { message } => Err(anyhow!(message)),
                _ => Err(anyhow!("Unexpected IPC response")),
            };
        }

        antlane_core::mihomo::install_custom_mihomo_binary_offline(
            &AntlaneEngine::default_config_path(),
            next_opt.as_deref(),
        )
        .await
    })
}

fn normalize_env_path_entry(raw: &str) -> String {
    let mut s = raw.trim().replace('/', "\\");
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        s = s[1..s.len() - 1].trim().to_string();
    }
    while s.ends_with('\\') && !(s.len() == 3 && s.as_bytes().get(1) == Some(&b':')) {
        s.pop();
    }
    s.to_ascii_lowercase()
}

fn clean_dir_for_path(raw: &str) -> String {
    let mut s = raw.trim().replace('/', "\\");
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        s = s[1..s.len() - 1].trim().to_string();
    }
    while s.ends_with('\\') && !(s.len() == 3 && s.as_bytes().get(1) == Some(&b':')) {
        s.pop();
    }
    s
}

fn add_dir_to_path_value(current: &str, dir: &str) -> (String, bool) {
    let clean = clean_dir_for_path(dir);
    let target_key = normalize_env_path_entry(&clean);
    if target_key.is_empty() {
        return (current.to_string(), false);
    }
    let existing: Vec<&str> = current
        .split(';')
        .filter(|seg| !seg.trim().is_empty())
        .collect();
    if existing
        .iter()
        .any(|seg| normalize_env_path_entry(seg) == target_key)
    {
        return (current.to_string(), false);
    }
    let mut out = existing
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>();
    out.push(clean);
    (out.join(";"), true)
}

fn remove_dir_from_path_value(current: &str, dir: &str) -> (String, bool) {
    let target_key = normalize_env_path_entry(dir);
    if target_key.is_empty() {
        return (current.to_string(), false);
    }
    let mut kept: Vec<&str> = Vec::new();
    let mut removed = false;
    for seg in current.split(';') {
        if seg.trim().is_empty() {
            continue;
        }
        if normalize_env_path_entry(seg) == target_key {
            removed = true;
        } else {
            kept.push(seg);
        }
    }
    if !removed {
        return (current.to_string(), false);
    }
    (kept.join(";"), true)
}

enum ManagePathAction {
    Add(String),
    Remove(String),
}

fn parse_manage_path_args(args: &[String]) -> Result<ManagePathAction> {
    match args {
        [flag, dir] if flag == "--add" => {
            let clean = clean_dir_for_path(dir);
            if clean.is_empty() {
                bail!("--add requires a non-empty directory path");
            }
            Ok(ManagePathAction::Add(clean))
        }
        [flag, dir] if flag == "--remove" => {
            let clean = clean_dir_for_path(dir);
            if clean.is_empty() {
                bail!("--remove requires a non-empty directory path");
            }
            Ok(ManagePathAction::Remove(clean))
        }
        _ => bail!("Usage: antlane-service.exe manage-path (--add <dir> | --remove <dir>)"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManagedPathState {
    path_value: String,
    reg_type: REG_VALUE_TYPE,
    owned_entries: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ManagedPathMutation {
    path_changed: bool,
    ownership_changed: bool,
}

fn decode_owned_entries(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for seg in raw.split(';') {
        let clean = clean_dir_for_path(seg);
        let key = normalize_env_path_entry(&clean);
        if !key.is_empty()
            && !out
                .iter()
                .any(|existing: &String| normalize_env_path_entry(existing) == key)
        {
            out.push(clean);
        }
    }
    out
}

fn encode_owned_entries(entries: &[String]) -> String {
    entries.join(";")
}

fn apply_managed_path_add(state: &mut ManagedPathState, dir: &str) -> ManagedPathMutation {
    let clean = clean_dir_for_path(dir);
    let target_key = normalize_env_path_entry(&clean);
    if target_key.is_empty() {
        return ManagedPathMutation {
            path_changed: false,
            ownership_changed: false,
        };
    }

    let (next_path, path_changed) = add_dir_to_path_value(&state.path_value, &clean);
    if !path_changed {
        // Directory is already present in PATH: do NOT claim ownership over a manual user entry,
        // while keeping any previously recorded installer ownership intact.
        return ManagedPathMutation {
            path_changed: false,
            ownership_changed: false,
        };
    }

    state.path_value = next_path;
    let mut ownership_changed = false;
    if !state
        .owned_entries
        .iter()
        .any(|existing| normalize_env_path_entry(existing) == target_key)
    {
        state.owned_entries.push(clean);
        ownership_changed = true;
    }
    ManagedPathMutation {
        path_changed: true,
        ownership_changed,
    }
}

fn apply_managed_path_remove(state: &mut ManagedPathState, dir: &str) -> ManagedPathMutation {
    let target_key = normalize_env_path_entry(dir);
    if target_key.is_empty() {
        return ManagedPathMutation {
            path_changed: false,
            ownership_changed: false,
        };
    }

    let before_len = state.owned_entries.len();
    state
        .owned_entries
        .retain(|existing| normalize_env_path_entry(existing) != target_key);
    let ownership_changed = state.owned_entries.len() != before_len;
    if !ownership_changed {
        // Never remove PATH entries that were not added and owned by the Antlane installer.
        return ManagedPathMutation {
            path_changed: false,
            ownership_changed: false,
        };
    }

    let (next_path, path_changed) = remove_dir_from_path_value(&state.path_value, dir);
    state.path_value = next_path;
    ManagedPathMutation {
        path_changed,
        ownership_changed: true,
    }
}

fn read_registry_string_with_type(
    hkey: HKEY,
    value_w: &[u16],
    value_label: &str,
) -> Result<Option<(String, REG_VALUE_TYPE)>> {
    let mut reg_type: REG_VALUE_TYPE = 0;
    let mut byte_len: u32 = 0;
    let query_rc = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if query_rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if query_rc != ERROR_SUCCESS {
        bail!("Failed querying {value_label} value length (win32={query_rc})");
    }

    let mut buf: Vec<u16> = vec![0u16; (byte_len as usize).div_ceil(2) + 2];
    loop {
        let mut actual_bytes = (buf.len() * 2) as u32;
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                value_w.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                buf.as_mut_ptr() as *mut u8,
                &mut actual_bytes,
            )
        };
        if rc2 == ERROR_MORE_DATA {
            buf.resize((actual_bytes as usize).div_ceil(2) + 2, 0);
            continue;
        }
        if rc2 != ERROR_SUCCESS {
            bail!("Failed reading {value_label} value (win32={rc2})");
        }
        if reg_type != REG_EXPAND_SZ && reg_type != REG_SZ {
            bail!("Unexpected registry value type for {value_label}: {reg_type}");
        }
        let u16_count = (actual_bytes as usize / 2).min(buf.len());
        let end = buf[..u16_count]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(u16_count);
        return Ok(Some((String::from_utf16_lossy(&buf[..end]), reg_type)));
    }
}

fn write_registry_string_with_type(
    hkey: HKEY,
    value_w: &[u16],
    value: &str,
    reg_type: REG_VALUE_TYPE,
    value_label: &str,
) -> Result<()> {
    let wide: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let cb_data = u32::try_from(wide.len() * 2)
        .map_err(|_| anyhow!("{value_label} exceeded Windows registry size limit"))?;
    let set_rc = unsafe {
        RegSetValueExW(
            hkey,
            value_w.as_ptr(),
            0,
            reg_type,
            wide.as_ptr() as *const u8,
            cb_data,
        )
    };
    if set_rc != ERROR_SUCCESS {
        bail!("Failed writing {value_label} value (win32={set_rc})");
    }
    Ok(())
}

fn run_manage_path(args: &[String]) -> Result<()> {
    const ENV_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
    const OWNERSHIP_SUBKEY: &str = r"Software\Antlane";
    const OWNERSHIP_VALUE: &str = "ManagedPathEntries";

    struct RegKeyGuard(HKEY);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    let action = parse_manage_path_args(args)?;
    let env_subkey_w: Vec<u16> = ENV_SUBKEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let path_value_w: Vec<u16> = "Path".encode_utf16().chain(std::iter::once(0)).collect();
    let own_subkey_w: Vec<u16> = OWNERSHIP_SUBKEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let own_value_w: Vec<u16> = OWNERSHIP_VALUE
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut env_hkey: HKEY = std::ptr::null_mut();
    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            env_subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
            &mut env_hkey,
        )
    };
    if open_rc != ERROR_SUCCESS || env_hkey.is_null() {
        bail!("Failed opening machine Environment registry key (win32={open_rc})");
    }
    let _env_guard = RegKeyGuard(env_hkey);

    let (current_path, path_reg_type) =
        match read_registry_string_with_type(env_hkey, &path_value_w, "machine Path")? {
            Some((val, ty)) => (val, ty),
            None => (String::new(), REG_EXPAND_SZ),
        };

    let mut existing_own_hkey: HKEY = std::ptr::null_mut();
    let own_open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            own_subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut existing_own_hkey,
        )
    };
    let owned_entries = if own_open_rc == ERROR_SUCCESS && !existing_own_hkey.is_null() {
        let _read_own_guard = RegKeyGuard(existing_own_hkey);
        match read_registry_string_with_type(
            existing_own_hkey,
            &own_value_w,
            "Antlane ManagedPathEntries",
        )? {
            Some((val, _)) => decode_owned_entries(&val),
            None => Vec::new(),
        }
    } else if own_open_rc == ERROR_FILE_NOT_FOUND {
        Vec::new()
    } else {
        bail!("Failed opening Antlane ownership registry key (win32={own_open_rc})");
    };

    let mut state = ManagedPathState {
        path_value: current_path,
        reg_type: path_reg_type,
        owned_entries,
    };

    let mutation = match action {
        ManagePathAction::Add(ref dir) => apply_managed_path_add(&mut state, dir),
        ManagePathAction::Remove(ref dir) => apply_managed_path_remove(&mut state, dir),
    };

    if mutation.path_changed {
        write_registry_string_with_type(
            env_hkey,
            &path_value_w,
            &state.path_value,
            state.reg_type,
            "machine Path",
        )?;

        let env_w: Vec<u16> = "Environment"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut msg_result: usize = 0;
        let _ = unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                env_w.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                2000,
                &mut msg_result,
            )
        };
    }

    if mutation.ownership_changed {
        if state.owned_entries.is_empty() {
            let mut del_hkey: HKEY = std::ptr::null_mut();
            let rc = unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    own_subkey_w.as_ptr(),
                    0,
                    KEY_SET_VALUE | KEY_WOW64_64KEY,
                    &mut del_hkey,
                )
            };
            if rc == ERROR_SUCCESS && !del_hkey.is_null() {
                {
                    let _del_guard = RegKeyGuard(del_hkey);
                    let _ = unsafe { RegDeleteValueW(del_hkey, own_value_w.as_ptr()) };
                }
                let _ = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, own_subkey_w.as_ptr()) };
            }
        } else {
            let mut write_own_hkey: HKEY = std::ptr::null_mut();
            let create_rc = unsafe {
                RegCreateKeyExW(
                    HKEY_LOCAL_MACHINE,
                    own_subkey_w.as_ptr(),
                    0,
                    std::ptr::null(),
                    0,
                    KEY_SET_VALUE | KEY_WOW64_64KEY,
                    std::ptr::null(),
                    &mut write_own_hkey,
                    std::ptr::null_mut(),
                )
            };
            if create_rc != ERROR_SUCCESS || write_own_hkey.is_null() {
                bail!("Failed creating Antlane ownership registry key (win32={create_rc})");
            }
            let _write_own_guard = RegKeyGuard(write_own_hkey);
            write_registry_string_with_type(
                write_own_hkey,
                &own_value_w,
                &encode_owned_entries(&state.owned_entries),
                REG_SZ,
                "Antlane ManagedPathEntries",
            )?;
        }
    }

    Ok(())
}

fn run_unlock_all_with<FTryIpc, FListFilters, FOfflineUnlock, FAudit>(
    try_ipc_fn: FTryIpc,
    list_filters_fn: FListFilters,
    offline_unlock_fn: FOfflineUnlock,
    audit_fn: FAudit,
) -> Result<()>
where
    FTryIpc: FnOnce() -> bool,
    FListFilters: FnOnce() -> Result<Vec<antlane_common::WfpFilterRecord>>,
    FOfflineUnlock: FnOnce() -> Result<WfpCleanupReport>,
    FAudit: FnOnce(bool),
{
    if try_ipc_fn() {
        match list_filters_fn() {
            Ok(rem) if rem.is_empty() => {
                println!(
                    "Unlocked via running service. Verified 0 Antlane/AgentWall WFP filters remaining."
                );
                return Ok(());
            }
            Ok(rem) => {
                warn!(
                    "Service EmergencyUnlock reported success, but {} WFP filters remain; running offline emergency unlock.",
                    rem.len()
                );
            }
            Err(e) => {
                tracing::debug!(
                    "Skipping local BFE verification after service unlock (requires elevated BFE access): {}",
                    e
                );
                println!("Unlocked and verified via running service.");
                return Ok(());
            }
        }
    }

    let unlock_res = offline_unlock_fn();
    audit_fn(unlock_res.is_ok());

    let report = unlock_res?;
    println!(
        "Unlocked and removed {} Antlane + {} legacy AgentWall WFP filters (verified 0 remaining).",
        report.deleted_filters, report.deleted_legacy_filters
    );
    Ok(())
}

fn run_unlock_all() -> Result<()> {
    run_unlock_all_with(
        try_ipc_emergency_unlock,
        WfpManager::list_active_filters,
        || AntlaneEngine::emergency_unlock_offline(None),
        sync_audit_after_unlock,
    )
}

const NETWORK_WATCHER_RETRY_INITIAL: Duration = Duration::from_secs(5);
const NETWORK_WATCHER_RETRY_MAX: Duration = Duration::from_secs(60);

async fn run_automation_worker_loop<W, StartFn, EvalFn, EvalFut>(
    mut start_watcher: StartFn,
    mut evaluate_network: EvalFn,
    power_resume_notify: std::sync::Arc<tokio::sync::Notify>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    debounce: Duration,
    retry_initial: Duration,
    retry_max: Duration,
) where
    StartFn: FnMut() -> Result<(W, tokio::sync::mpsc::Receiver<NetworkChangeEvent>)>,
    EvalFn: FnMut() -> EvalFut,
    EvalFut: std::future::Future<Output = ()>,
{
    let mut retry_delay = retry_initial;
    let mut consecutive_failures = 0u32;
    let mut evaluated_on_start_failure = false;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let (watcher, mut net_rx) = match start_watcher() {
            Ok(pair) => {
                if consecutive_failures > 0 {
                    info!(
                        "Network event watcher recovered after {} failed attempt(s)",
                        consecutive_failures
                    );
                }
                consecutive_failures = 0;
                retry_delay = retry_initial;
                evaluated_on_start_failure = false;
                pair
            }
            Err(e) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures == 1 {
                    warn!(
                        "Network event watcher unavailable (will retry with backoff): {}",
                        e
                    );
                } else {
                    tracing::debug!(
                        "Network event watcher still unavailable (attempt {}): {}",
                        consecutive_failures,
                        e
                    );
                }
                if !evaluated_on_start_failure {
                    evaluated_on_start_failure = true;
                    evaluate_network().await;
                }
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = power_resume_notify.notified() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        evaluate_network().await;
                        continue;
                    }
                    _ = tokio::time::sleep(retry_delay) => {}
                }
                retry_delay = retry_delay.saturating_mul(2).min(retry_max);
                continue;
            }
        };

        evaluate_network().await;

        let mut should_retry = false;
        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = power_resume_notify.notified() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    evaluate_network().await;
                }
                batch = wait_debounced_event_batch(&mut net_rx, debounce) => {
                    match batch {
                        Some(_count) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            evaluate_network().await;
                        }
                        None => {
                            warn!("Network event watcher channel closed; will re-initialize");
                            should_retry = true;
                            break;
                        }
                    }
                }
            }
        }
        drop(watcher);
        if !should_retry || *shutdown_rx.borrow() {
            break;
        }
        consecutive_failures = consecutive_failures.saturating_add(1);
        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = power_resume_notify.notified() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                evaluate_network().await;
                continue;
            }
            _ = tokio::time::sleep(retry_delay) => {}
        }
        retry_delay = retry_delay.saturating_mul(2).min(retry_max);
    }
}

fn spawn_automation_worker(
    automation: std::sync::Arc<AutomationCoordinator>,
    power_resume_notify: std::sync::Arc<tokio::sync::Notify>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Note: This runs strictly AFTER `AntlaneEngine::start` has completed startup recovery
        // (`pending_emergency_unlock.marker`, `pending_preset_switch.journal.json`, and presets reconciliation).
        run_automation_worker_loop(
            NetworkEventWatcher::start,
            || {
                let auto = std::sync::Arc::clone(&automation);
                async move {
                    let _ = auto.evaluate_current_network().await;
                }
            },
            power_resume_notify,
            shutdown_rx,
            WLAN_EVENT_DEBOUNCE,
            NETWORK_WATCHER_RETRY_INITIAL,
            NETWORK_WATCHER_RETRY_MAX,
        )
        .await;
    })
}

fn service_controls_accepted() -> ServiceControlAccept {
    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN | ServiceControlAccept::POWER_EVENT
}

fn map_service_power_event(param: &PowerEventParam) -> Option<SystemPowerEvent> {
    match param {
        PowerEventParam::Suspend => Some(SystemPowerEvent::Suspend),
        PowerEventParam::ResumeAutomatic => Some(SystemPowerEvent::ResumeAutomatic),
        PowerEventParam::ResumeSuspend => Some(SystemPowerEvent::ResumeSuspend),
        PowerEventParam::ResumeCritical => Some(SystemPowerEvent::ResumeCritical),
        _ => None,
    }
}

fn spawn_power_resume_worker(
    engine: std::sync::Arc<AntlaneEngine>,
    power_tx: tokio::sync::mpsc::Sender<SystemPowerEvent>,
    power_rx: tokio::sync::mpsc::Receiver<SystemPowerEvent>,
    power_resume_notify: std::sync::Arc<tokio::sync::Notify>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let watcher = match PowerWatcher::start_into(power_tx) {
            Ok(w) => {
                info!("Registered Windows suspend/resume power notification watcher");
                Some(w)
            }
            Err(e) => {
                warn!(
                    "Windows suspend/resume power watcher unavailable (relying on SCM power events if running as service): {}",
                    e
                );
                None
            }
        };
        let on_suspend_engine = std::sync::Arc::clone(&engine);
        run_power_resume_worker_loop_with_suspend(
            power_rx,
            move || {
                on_suspend_engine.note_system_suspend();
            },
            || {
                let eng = std::sync::Arc::clone(&engine);
                let notify = std::sync::Arc::clone(&power_resume_notify);
                async move {
                    eng.handle_system_resume().await;
                    notify.notify_one();
                }
            },
            shutdown_rx,
            POWER_RESUME_DEBOUNCE,
            POWER_RESUME_COOLDOWN,
        )
        .await;
        drop(watcher);
    })
}

async fn stop_power_resume_worker(power_task: tokio::task::JoinHandle<()>) {
    let abort_handle = power_task.abort_handle();
    if tokio::time::timeout(Duration::from_millis(500), power_task)
        .await
        .is_err()
    {
        abort_handle.abort();
    }
}

fn run_daemon_blocking() -> Result<()> {
    let _instance_guard = single_instance::ServiceInstanceGuard::try_acquire()?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let first_pipe = create_pipe_server(CONTROL_PIPE_NAME, Some(CONTROL_PIPE_SDDL), true)?;
        let first_status_pipe =
            create_status_pipe_server(STATUS_PIPE_NAME, Some(STATUS_PIPE_SDDL), true)?;
        let first_user_pipe =
            create_user_pipe_server(USER_PIPE_NAME, Some(USER_PIPE_SDDL), true)?;
        let engine = AntlaneEngine::start(None).await?;
        let automation = std::sync::Arc::new(AutomationCoordinator::new(engine.clone()));
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

        let handler = std::sync::Arc::new(ServiceIpcHandler {
            engine: engine.clone(),
            shutdown_tx: shutdown_tx.clone(),
            require_elevation: true,
            automation: automation.clone(),
        });
        let status_handler = std::sync::Arc::new(ServiceStatusIpcHandler {
            engine: engine.clone(),
        });
        let user_handler = std::sync::Arc::new(ServiceUserIpcHandler {
            engine: engine.clone(),
            automation: automation.clone(),
        });
        let power_resume_notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let automation_task = spawn_automation_worker(
            automation,
            power_resume_notify.clone(),
            shutdown_rx.clone(),
        );
        let (power_tx, power_rx) = tokio::sync::mpsc::channel::<SystemPowerEvent>(32);
        let power_task = spawn_power_resume_worker(
            engine.clone(),
            power_tx,
            power_rx,
            power_resume_notify,
            shutdown_rx.clone(),
        );
        let ipc_shutdown = shutdown_rx.clone();
        let ipc_err_tx = shutdown_tx.clone();
        let ipc_task = tokio::spawn(async move {
            if let Err(e) = serve_ipc_server(
                handler,
                first_pipe,
                CONTROL_PIPE_NAME.to_string(),
                Some(CONTROL_PIPE_SDDL),
                ipc_shutdown,
            )
            .await
            {
                error!("IPC server error: {}", e);
                let _ = ipc_err_tx.send(true);
            }
        });
        let status_shutdown = shutdown_rx.clone();
        let status_err_tx = shutdown_tx.clone();
        let status_ipc_task = tokio::spawn(async move {
            if let Err(e) = serve_status_ipc_server(
                status_handler,
                first_status_pipe,
                STATUS_PIPE_NAME.to_string(),
                Some(STATUS_PIPE_SDDL),
                status_shutdown,
            )
            .await
            {
                error!("Status IPC server error: {}", e);
                let _ = status_err_tx.send(true);
            }
        });
        let user_shutdown = shutdown_rx.clone();
        let user_err_tx = shutdown_tx.clone();
        let user_ipc_task = tokio::spawn(async move {
            if let Err(e) = serve_user_ipc_server(
                user_handler,
                first_user_pipe,
                USER_PIPE_NAME.to_string(),
                Some(USER_PIPE_SDDL),
                user_shutdown,
            )
            .await
            {
                error!("Standard-user IPC server error: {}", e);
                let _ = user_err_tx.send(true);
            }
        });

        info!("Antlane daemon running. Press Ctrl+C to stop (persistent Kill Switch stays armed).");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = shutdown_rx.changed() => {}
        }
        info!("Shutting down Antlane daemon...");
        let _ = shutdown_tx.send(true);
        automation_task.abort();
        stop_power_resume_worker(power_task).await;
        engine.shutdown().await;
        ipc_task.abort();
        status_ipc_task.abort();
        user_ipc_task.abort();
        Ok::<(), anyhow::Error>(())
    })
}

fn windows_service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_windows_service() {
        error!("Antlane Windows Service failed: {:?}", e);
    }
}

fn run_windows_service() -> Result<()> {
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let ipc_shutdown_tx = shutdown_tx.clone();
    let (power_tx, power_rx) = tokio::sync::mpsc::channel::<SystemPowerEvent>(32);
    let scm_power_tx = power_tx.clone();

    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::PowerEvent(param) => {
                if let Some(ev) = map_service_power_event(&param) {
                    let _ = scm_power_tx.try_send(ev);
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(5),
        process_id: None,
    })?;

    let _instance_guard = match single_instance::ServiceInstanceGuard::try_acquire_with_retry(
        15,
        Duration::from_millis(200),
    ) {
        Ok(guard) => guard,
        Err(e) => {
            let _ = status_handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::Stopped,
                controls_accepted: ServiceControlAccept::empty(),
                exit_code: ServiceExitCode::Win32(1),
                checkpoint: 0,
                wait_hint: Duration::from_secs(0),
                process_id: None,
            });
            return Err(e);
        }
    };

    let rt = tokio::runtime::Runtime::new()?;
    let result = rt.block_on(async {
        let first_pipe = create_pipe_server(CONTROL_PIPE_NAME, Some(CONTROL_PIPE_SDDL), true)?;
        let first_status_pipe =
            create_status_pipe_server(STATUS_PIPE_NAME, Some(STATUS_PIPE_SDDL), true)?;
        let first_user_pipe =
            create_user_pipe_server(USER_PIPE_NAME, Some(USER_PIPE_SDDL), true)?;
        let engine = AntlaneEngine::start(None).await?;
        let automation = std::sync::Arc::new(AutomationCoordinator::new(engine.clone()));
        let handler = std::sync::Arc::new(ServiceIpcHandler {
            engine: engine.clone(),
            shutdown_tx: ipc_shutdown_tx.clone(),
            require_elevation: true,
            automation: automation.clone(),
        });
        let status_handler = std::sync::Arc::new(ServiceStatusIpcHandler {
            engine: engine.clone(),
        });
        let user_handler = std::sync::Arc::new(ServiceUserIpcHandler {
            engine: engine.clone(),
            automation: automation.clone(),
        });
        let power_resume_notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let automation_task = spawn_automation_worker(
            automation,
            power_resume_notify.clone(),
            shutdown_rx.clone(),
        );
        let power_task = spawn_power_resume_worker(
            engine.clone(),
            power_tx,
            power_rx,
            power_resume_notify,
            shutdown_rx.clone(),
        );
        let ipc_shutdown = shutdown_rx.clone();
        let ipc_err_tx = ipc_shutdown_tx.clone();
        let ipc_task = tokio::spawn(async move {
            if let Err(e) = serve_ipc_server(
                handler,
                first_pipe,
                CONTROL_PIPE_NAME.to_string(),
                Some(CONTROL_PIPE_SDDL),
                ipc_shutdown,
            )
            .await
            {
                error!("Service IPC server error: {}", e);
                let _ = ipc_err_tx.send(true);
            }
        });
        let status_shutdown = shutdown_rx.clone();
        let status_err_tx = ipc_shutdown_tx.clone();
        let status_ipc_task = tokio::spawn(async move {
            if let Err(e) = serve_status_ipc_server(
                status_handler,
                first_status_pipe,
                STATUS_PIPE_NAME.to_string(),
                Some(STATUS_PIPE_SDDL),
                status_shutdown,
            )
            .await
            {
                error!("Service Status IPC server error: {}", e);
                let _ = status_err_tx.send(true);
            }
        });
        let user_shutdown = shutdown_rx.clone();
        let user_err_tx = ipc_shutdown_tx;
        let user_ipc_task = tokio::spawn(async move {
            if let Err(e) = serve_user_ipc_server(
                user_handler,
                first_user_pipe,
                USER_PIPE_NAME.to_string(),
                Some(USER_PIPE_SDDL),
                user_shutdown,
            )
            .await
            {
                error!("Service Standard-user IPC server error: {}", e);
                let _ = user_err_tx.send(true);
            }
        });

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: service_controls_accepted(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(0),
            process_id: None,
        })?;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StopPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        })?;

        automation_task.abort();
        stop_power_resume_worker(power_task).await;
        engine.shutdown().await;
        ipc_task.abort();
        status_ipc_task.abort();
        user_ipc_task.abort();
        Ok::<(), anyhow::Error>(())
    });

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(if result.is_ok() { 0 } else { 1 }),
        checkpoint: 0,
        wait_hint: Duration::from_secs(0),
        process_id: None,
    });

    result
}

fn configure_service_failure_recovery() {
    // Configure automatic restart on failure using absolute SystemRoot path
    let sc_path = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("sc.exe");
    let _ = std::process::Command::new(sc_path)
        .args([
            "failure",
            SERVICE_NAME,
            "reset=",
            "60",
            "actions=",
            "restart/1000/restart/2000/restart/5000",
        ])
        .output();
}

fn stop_standalone_daemon_gracefully() {
    // Best-effort graceful stop if a standalone `daemon` is currently holding the pipe / WinDivert
    if let Ok(rt) = tokio::runtime::Runtime::new() {
        let stopped = rt.block_on(async {
            matches!(
                tokio::time::timeout(
                    Duration::from_millis(500),
                    send_single_ipc_request(CONTROL_PIPE_NAME, &IpcRequest::Shutdown),
                )
                .await,
                Ok(Ok(_))
            )
        });
        if stopped {
            // Wait until the daemon actually closes the Named Pipe and releases WinDivert/WFP
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(150));
                let still_alive = rt.block_on(async {
                    matches!(
                        tokio::time::timeout(
                            Duration::from_millis(150),
                            send_single_ipc_request(CONTROL_PIPE_NAME, &IpcRequest::Ping),
                        )
                        .await,
                        Ok(Ok(_))
                    )
                });
                if !still_alive {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }
}

fn normalize_driver_image_path(raw: &Path) -> PathBuf {
    let raw_str = raw.to_string_lossy();
    let trimmed = raw_str.trim();
    let unquoted = if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    let without_nt_prefix = if unquoted
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"\??\"))
    {
        &unquoted[4..]
    } else {
        unquoted
    };
    updater::strip_verbatim_prefix(Path::new(without_nt_prefix.trim()))
}

fn windivert_driver_path_differs(configured: &Path, expected_sys: &Path) -> bool {
    updater::normalize_path_key(&normalize_driver_image_path(configured))
        != updater::normalize_path_key(&updater::strip_verbatim_prefix(expected_sys))
}

fn should_reset_windivert_driver_service(
    path_differs: bool,
    state: ServiceState,
    start_type: ServiceStartType,
) -> bool {
    path_differs || (state == ServiceState::Stopped && start_type == ServiceStartType::Disabled)
}

fn reset_foreign_windivert_driver_service_best_effort(expected_exe_path: &Path) {
    let Some(expected_sys) = updater::strip_verbatim_prefix(expected_exe_path)
        .parent()
        .map(|dir| dir.join("WinDivert64.sys"))
    else {
        return;
    };
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return;
    };
    let Ok(driver) = manager.open_service(
        WINDIVERT_DRIVER_SERVICE,
        ServiceAccess::QUERY_CONFIG
            | ServiceAccess::QUERY_STATUS
            | ServiceAccess::STOP
            | ServiceAccess::DELETE,
    ) else {
        return;
    };
    let Ok(cfg) = driver.query_config() else {
        return;
    };
    let path_differs = windivert_driver_path_differs(&cfg.executable_path, &expected_sys);
    let status = driver.query_status().ok();
    let should_reset = match status.as_ref() {
        Some(st) => {
            should_reset_windivert_driver_service(path_differs, st.current_state, cfg.start_type)
        }
        None => path_differs,
    };
    if !should_reset {
        return;
    }

    info!(
        "Resetting stale WinDivert driver service (configured={}, expected={}, path_differs={}, start_type={:?})",
        cfg.executable_path.display(),
        expected_sys.display(),
        path_differs,
        cfg.start_type
    );
    if let Some(st) = status {
        if matches!(
            st.current_state,
            ServiceState::Running | ServiceState::StartPending | ServiceState::StopPending
        ) {
            let _ = driver.stop();
            for _ in 0..20 {
                if let Ok(cur) = driver.query_status() {
                    if cur.current_state == ServiceState::Stopped {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    }
    const ERROR_SERVICE_MARKED_FOR_DELETE: i32 = 1072;
    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    if let Err(e) = driver.delete() {
        let already_deleting = matches!(
            &e,
            windows_service::Error::Winapi(win_err)
                if win_err.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE)
        );
        if !already_deleting {
            warn!("Failed deleting stale WinDivert driver service: {e}");
            return;
        }
    }
    drop(driver);

    for _ in 0..15 {
        match manager.open_service(WINDIVERT_DRIVER_SERVICE, ServiceAccess::QUERY_STATUS) {
            Err(windows_service::Error::Winapi(e))
                if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) =>
            {
                break;
            }
            Err(_) => break,
            Ok(svc) => {
                drop(svc);
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

fn parse_check_windivert_current_args(args: &[String]) -> Result<PathBuf> {
    let mut target_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target-dir" => {
                if target_dir.is_some() {
                    bail!("Duplicate --target-dir flag");
                }
                let path = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("--target-dir requires a directory path"))?;
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    bail!("--target-dir requires a non-empty directory path");
                }
                target_dir = Some(PathBuf::from(trimmed));
                i += 2;
            }
            other => {
                bail!(
                    "Unknown flag '{other}'. Usage: antlane-service check-windivert-current --target-dir <dir>"
                );
            }
        }
    }
    target_dir.ok_or_else(|| {
        anyhow!("Usage: antlane-service check-windivert-current --target-dir <dir>")
    })
}

fn is_regular_non_reparse_file(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => meta.is_file() && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
        Err(_) => false,
    }
}

fn is_non_reparse_dir(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => meta.is_dir() && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
        Err(_) => false,
    }
}

const WINDIVERT_CHECK_EXIT_BASE: i32 = 100;
const WINDIVERT_CHECK_BIT_DLL: i32 = 1;
const WINDIVERT_CHECK_BIT_SYS: i32 = 2;
const WINDIVERT_CHECK_BIT_SCM: i32 = 4;

fn windivert_current_status_exit_code(dll_ok: bool, sys_ok: bool, scm_ok: bool) -> i32 {
    let mut mask = 0;
    if dll_ok {
        mask |= WINDIVERT_CHECK_BIT_DLL;
    }
    if sys_ok {
        mask |= WINDIVERT_CHECK_BIT_SYS;
    }
    if scm_ok {
        mask |= WINDIVERT_CHECK_BIT_SCM;
    }
    WINDIVERT_CHECK_EXIT_BASE + mask
}

fn is_windivert_file_current(dir: &Path, filename: &str, expected_sha256: &str) -> bool {
    if !is_non_reparse_dir(dir) {
        return false;
    }
    let file_path = dir.join(filename);
    if !is_regular_non_reparse_file(&file_path) {
        return false;
    }
    let Ok(actual_hash) = updater::sha256_file_hex(&file_path) else {
        return false;
    };
    actual_hash.eq_ignore_ascii_case(expected_sha256)
}

fn is_windivert_scm_current_for_dir(target_dir: &Path) -> bool {
    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return false;
    };
    let driver = match manager.open_service(
        WINDIVERT_DRIVER_SERVICE,
        ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS,
    ) {
        Ok(svc) => svc,
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) =>
        {
            return true;
        }
        Err(_) => return false,
    };
    let Ok(cfg) = driver.query_config() else {
        return false;
    };
    let Ok(status) = driver.query_status() else {
        return false;
    };
    let expected_sys = target_dir.join("WinDivert64.sys");
    let path_differs = windivert_driver_path_differs(&cfg.executable_path, &expected_sys);
    !should_reset_windivert_driver_service(path_differs, status.current_state, cfg.start_type)
}

fn default_service_dependencies() -> Vec<ServiceDependency> {
    vec![
        ServiceDependency::Service(OsString::from("Tcpip")),
        ServiceDependency::Service(OsString::from("BFE")),
    ]
}

fn service_dependencies_match(existing: &[ServiceDependency]) -> bool {
    let expected = default_service_dependencies();
    expected.iter().all(|req| {
        existing.iter().any(|cur| match (cur, req) {
            (ServiceDependency::Service(a), ServiceDependency::Service(b)) => {
                a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
            }
            _ => false,
        })
    })
}

fn merge_service_dependencies(existing: &[ServiceDependency]) -> Vec<ServiceDependency> {
    let mut merged = existing.to_vec();
    for req in default_service_dependencies() {
        let already_present = merged.iter().any(|cur| match (cur, &req) {
            (ServiceDependency::Service(a), ServiceDependency::Service(b)) => {
                a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
            }
            _ => false,
        });
        if !already_present {
            merged.push(req);
        }
    }
    merged
}

fn parse_install_service_target_exe(args: &[String]) -> Result<Option<PathBuf>> {
    match args {
        [] => Ok(None),
        [flag, path] if flag == "--target-exe" => {
            let trimmed = path.trim();
            if trimmed.is_empty() {
                bail!("--target-exe requires a non-empty executable path");
            }
            Ok(Some(PathBuf::from(trimmed)))
        }
        _ => bail!("Usage: antlane-service install-service [--target-exe <path>]"),
    }
}

fn parse_verify_install_dir_args(
    args: &[String],
) -> Result<(PathBuf, service_security::InstallDirValidationOptions)> {
    let mut target_dir: Option<PathBuf> = None;
    let mut opts = service_security::InstallDirValidationOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--target-dir" => {
                if target_dir.is_some() {
                    bail!("Duplicate --target-dir flag");
                }
                let path = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("--target-dir requires a directory path"))?;
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    bail!("--target-dir requires a non-empty directory path");
                }
                target_dir = Some(PathBuf::from(trimmed));
                i += 2;
            }
            "--require-exists" => {
                if opts.require_exists {
                    bail!("Duplicate --require-exists flag");
                }
                opts.require_exists = true;
                i += 1;
            }
            "--allow-unhardened-leaf" => {
                if opts.allow_unhardened_leaf {
                    bail!("Duplicate --allow-unhardened-leaf flag");
                }
                opts.allow_unhardened_leaf = true;
                i += 1;
            }
            other => {
                bail!(
                    "Unknown flag '{other}'. Usage: antlane-service verify-install-dir --target-dir <dir> [--require-exists] [--allow-unhardened-leaf]"
                );
            }
        }
    }
    let dir = target_dir.ok_or_else(|| {
        anyhow!("Usage: antlane-service verify-install-dir --target-dir <dir> [--require-exists] [--allow-unhardened-leaf]")
    })?;
    Ok((dir, opts))
}

fn exit_if_unsafe_service_path_error(err: anyhow::Error) -> Result<()> {
    if err
        .downcast_ref::<service_security::UnsafeServicePathDisableFailedError>()
        .is_some()
    {
        error!("{err}");
        eprintln!("{err}");
        std::process::exit(service_security::EXIT_CODE_UNSAFE_DIR_DISABLE_FAILED);
    }
    if err
        .downcast_ref::<service_security::UnsafeServicePathError>()
        .is_some()
    {
        error!("{err}");
        eprintln!("{err}");
        std::process::exit(service_security::EXIT_CODE_UNSAFE_INSTALL_DIR);
    }
    Err(err)
}

fn exit_if_unsafe_service_start_error(err: anyhow::Error) -> Result<()> {
    if err
        .downcast_ref::<service_security::UnsafeServiceStartDisableFailedError>()
        .is_some()
    {
        error!("{err}");
        eprintln!("{err}");
        std::process::exit(service_security::EXIT_CODE_UNSAFE_SERVICE_START_DISABLE_FAILED);
    }
    if err
        .downcast_ref::<service_security::UnsafeServiceStartError>()
        .is_some()
    {
        error!("{err}");
        eprintln!("{err}");
        std::process::exit(service_security::EXIT_CODE_UNSAFE_SERVICE_START);
    }
    Err(err)
}

fn disable_service_start_type_only(service_name: &str) -> Result<()> {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(anyhow!(
                "OpenSCManagerW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let name_w: Vec<u16> = service_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_CHANGE_CONFIG);
        if svc.is_null() {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(scm);
            return Err(anyhow!("OpenServiceW('{service_name}') failed: {err}"));
        }
        // Only change dwStartType to SERVICE_DISABLED; pass null/SERVICE_NO_CHANGE for all
        // other fields so the existing ImagePath (including CLI arguments) stays verbatim.
        let ok = ChangeServiceConfigW(
            svc,
            SERVICE_NO_CHANGE,
            SERVICE_DISABLED,
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        let err = if ok == 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if let Some(e) = err {
            return Err(anyhow!("ChangeServiceConfigW('{service_name}') failed: {e}"));
        }
        Ok(())
    }
}

pub(crate) fn disable_existing_service_if_unsafe() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG | ServiceAccess::STOP,
    ) {
        Ok(svc) => svc,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => return Ok(()),
        Err(e) => return Err(e.into()),
    };

    let cfg = service.query_config()?;
    let is_safe = match updater::parse_service_binary_exe_strict(&cfg.executable_path) {
        Ok(configured_exe) => {
            service_security::validate_service_binary_security(&configured_exe).is_ok()
        }
        Err(_) => false,
    };
    if is_safe {
        return Ok(());
    }

    warn!(
        "Existing service '{}' has unsafe or ambiguous ImagePath '{}'; disabling auto-start to prevent LocalSystem privilege escalation",
        SERVICE_NAME,
        cfg.executable_path.display()
    );

    let mut still_running = false;
    let st = service.query_status()?;
    if matches!(
        st.current_state,
        ServiceState::Running | ServiceState::StartPending | ServiceState::StopPending
    ) {
        if st.current_state == ServiceState::Running {
            let _ = service.stop();
        }
        let mut stopped = false;
        for _ in 0..40 {
            if let Ok(cur) = service.query_status() {
                if cur.current_state == ServiceState::Stopped {
                    stopped = true;
                    break;
                }
                if cur.current_state == ServiceState::Running {
                    let _ = service.stop();
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        if !stopped {
            still_running = service
                .query_status()
                .map(|cur| cur.current_state != ServiceState::Stopped)
                .unwrap_or(true);
        }
    }

    if cfg.start_type != ServiceStartType::Disabled {
        disable_service_start_type_only(SERVICE_NAME)?;
    }

    if still_running {
        return Err(anyhow!(
            "Existing unsafe service '{}' did not reach Stopped state within timeout",
            SERVICE_NAME
        ));
    }

    Ok(())
}

fn handle_unsafe_service_path_error(err: anyhow::Error) -> anyhow::Error {
    if let Err(disable_err) = disable_existing_service_if_unsafe() {
        warn!(
            "Failed disabling unsafe existing service '{}': {disable_err}",
            SERVICE_NAME
        );
        return service_security::UnsafeServicePathDisableFailedError(format!(
            "{err}；此外，禁用指向不安全目录的旧版系统服务 '{}' 也失败：{disable_err}",
            SERVICE_NAME
        ))
        .into();
    }
    err
}

fn handle_unsafe_service_start_error_with<F>(
    err: anyhow::Error,
    disable_fn: F,
) -> anyhow::Error
where
    F: FnOnce() -> Result<()>,
{
    if let Err(disable_err) = disable_fn() {
        warn!(
            "Failed disabling unsafe existing service '{}' during start refusal: {disable_err}",
            SERVICE_NAME
        );
        return service_security::UnsafeServiceStartDisableFailedError(format!(
            "{err}；此外，自动禁用不安全旧版系统服务 '{}' 的开机自启失败：{disable_err}",
            SERVICE_NAME
        ))
        .into();
    }
    err
}

fn handle_unsafe_service_start_error(err: anyhow::Error) -> anyhow::Error {
    handle_unsafe_service_start_error_with(err, disable_existing_service_if_unsafe)
}

fn registered_service_path_needs_migration(
    raw_image_path: &Path,
    clean_exe_path: &Path,
) -> bool {
    match updater::parse_service_binary_exe_strict(raw_image_path) {
        Ok(configured_exe) => {
            updater::normalize_path_key(&configured_exe)
                != updater::normalize_path_key(clean_exe_path)
        }
        Err(_) => true,
    }
}

fn disarm_unsafe_service_after_migration_failure(migration_err: anyhow::Error) -> anyhow::Error {
    if let Err(disable_err) = disable_existing_service_if_unsafe() {
        warn!(
            "Failed disabling unsafe existing service '{}' after migration failure: {disable_err}",
            SERVICE_NAME
        );
        return service_security::UnsafeServicePathDisableFailedError(format!(
            "迁移不安全旧版系统服务 '{}' 失败（{migration_err}），且自动禁用其开机自启也失败：{disable_err}",
            SERVICE_NAME
        ))
        .into();
    }
    anyhow!(
        "迁移不安全旧版系统服务 '{}' 失败（{migration_err}），已自动禁用旧服务的开机自启。",
        SERVICE_NAME
    )
}

fn install_windows_service_for_path(target_exe: Option<&Path>) -> Result<()> {
    let exe_path = match target_exe {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe()?,
    };
    let clean_exe_path = updater::strip_verbatim_prefix(&exe_path);
    if let Err(err) = service_security::validate_service_binary_security(&clean_exe_path) {
        return Err(handle_unsafe_service_path_error(err));
    }
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;

    match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS
            | ServiceAccess::QUERY_CONFIG
            | ServiceAccess::CHANGE_CONFIG
            | ServiceAccess::STOP
            | ServiceAccess::START,
    ) {
        Ok(service) => {
            let cfg = service.query_config()?;
            let existing_is_safe = updater::parse_service_binary_exe_strict(&cfg.executable_path)
                .ok()
                .as_deref()
                .is_some_and(|exe| service_security::validate_service_binary_security(exe).is_ok());
            let path_differs =
                registered_service_path_needs_migration(&cfg.executable_path, &clean_exe_path);
            let start_differs = cfg.start_type != ServiceStartType::AutoStart;
            let deps_differ = !service_dependencies_match(&cfg.dependencies);
            if path_differs || start_differs || deps_differ {
                if path_differs {
                    let st = service.query_status()?;
                    if matches!(
                        st.current_state,
                        ServiceState::Running
                            | ServiceState::StartPending
                            | ServiceState::StopPending
                    ) {
                        let mut stop_sent = st.current_state == ServiceState::StopPending;
                        if st.current_state == ServiceState::Running {
                            match service.stop() {
                                Ok(_) => stop_sent = true,
                                Err(e) => {
                                    warn!("Failed stopping existing AntlaneService before path migration: {e}");
                                }
                            }
                        }
                        for _ in 0..60 {
                            if let Ok(cur) = service.query_status() {
                                match cur.current_state {
                                    ServiceState::Stopped => break,
                                    ServiceState::Running if !stop_sent => {
                                        match service.stop() {
                                            Ok(_) => stop_sent = true,
                                            Err(e) => {
                                                warn!("Failed stopping AntlaneService after StartPending: {e}");
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            std::thread::sleep(Duration::from_millis(250));
                        }
                    }
                    let final_status = service.query_status()?;
                    if final_status.current_state != ServiceState::Stopped {
                        let migration_err = anyhow!(
                            "Existing AntlaneService did not reach Stopped state before path migration (state={:?})",
                            final_status.current_state
                        );
                        if !existing_is_safe {
                            drop(service);
                            drop(manager);
                            return Err(disarm_unsafe_service_after_migration_failure(
                                migration_err,
                            ));
                        }
                        return Err(migration_err);
                    }
                    info!(
                        "Migrating AntlaneService binary path from {} to {}",
                        cfg.executable_path.display(),
                        clean_exe_path.display()
                    );
                } else {
                    info!("Updating AntlaneService start type and service dependencies");
                }
                let updated = ServiceInfo {
                    name: OsString::from(SERVICE_NAME),
                    display_name: cfg.display_name,
                    service_type: cfg.service_type,
                    start_type: ServiceStartType::AutoStart,
                    error_control: cfg.error_control,
                    executable_path: clean_exe_path.clone(),
                    launch_arguments: vec![OsString::from("service")],
                    dependencies: merge_service_dependencies(&cfg.dependencies),
                    account_name: None,
                    account_password: None,
                };
                if let Err(e) = service.change_config(&updated) {
                    let migration_err: anyhow::Error = e.into();
                    if !existing_is_safe {
                        drop(service);
                        drop(manager);
                        return Err(disarm_unsafe_service_after_migration_failure(
                            migration_err,
                        ));
                    }
                    return Err(migration_err);
                }
                configure_service_failure_recovery();
            }
            let status = service.query_status()?;
            if status.current_state == ServiceState::Stopped {
                stop_standalone_daemon_gracefully();
                reset_foreign_windivert_driver_service_best_effort(&clean_exe_path);
            }
            if status.current_state != ServiceState::Running {
                if let Err(e) = antlane_core::firewall::ensure_relay_inbound_rule(
                    &clean_exe_path,
                    antlane_core::interceptor::DEFAULT_RELAY_PORT,
                ) {
                    warn!("Failed ensuring Windows Firewall inbound rule during service install: {e}");
                }
            }
            return start_windows_service();
        }
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {}
        Err(e) => return Err(e.into()),
    }

    stop_standalone_daemon_gracefully();

    let service_info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: clean_exe_path.clone(),
        launch_arguments: vec![OsString::from("service")],
        dependencies: default_service_dependencies(),
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = manager.create_service(&service_info, ServiceAccess::ALL_ACCESS)?;
    let _ = service.set_description(
        "Provides kernel-enforced per-app transparent proxy, subprocess inheritance, and persistent Kill Switch for Antlane.",
    );

    configure_service_failure_recovery();
    reset_foreign_windivert_driver_service_best_effort(&clean_exe_path);
    if let Err(e) = antlane_core::firewall::ensure_relay_inbound_rule(
        &clean_exe_path,
        antlane_core::interceptor::DEFAULT_RELAY_PORT,
    ) {
        warn!("Failed ensuring Windows Firewall inbound rule during service install: {e}");
    }

    start_windows_service()?;
    println!("Service '{SERVICE_NAME}' installed and started.");
    Ok(())
}

fn is_service_disabled_error(err: &anyhow::Error) -> bool {
    const ERROR_SERVICE_DISABLED: i32 = 1058;
    matches!(
        err.downcast_ref::<windows_service::Error>(),
        Some(windows_service::Error::Winapi(io_err))
            if io_err.raw_os_error() == Some(ERROR_SERVICE_DISABLED)
    )
}

fn build_detached_daemon_command(exe: &Path) -> Command {
    let mut cmd = Command::new(exe);
    cmd.arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }
    cmd
}

fn spawn_detached_daemon_process() -> Result<()> {
    let exe = std::env::current_exe()?;
    let mut child = build_detached_daemon_command(&exe).spawn()?;
    std::thread::sleep(Duration::from_millis(150));
    if let Some(status) = child.try_wait()? {
        if !status.success() {
            return Err(anyhow!(
                "Fallback daemon process '{}' exited prematurely with status {}",
                exe.display(),
                status
            ));
        }
    }
    Ok(())
}

fn start_windows_service_or_daemon_if_disabled() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_CONFIG) {
        Ok(service) => {
            if let Ok(cfg) = service.query_config() {
                if cfg.start_type == ServiceStartType::Disabled {
                    warn!(
                        "Service '{}' is Disabled; spawning detached 'daemon' process instead of StartService",
                        SERVICE_NAME
                    );
                    drop(service);
                    drop(manager);
                    return spawn_detached_daemon_process();
                }
            }
        }
        Err(_) => {}
    }
    drop(manager);

    match start_windows_service() {
        Ok(()) => Ok(()),
        Err(e) if is_service_disabled_error(&e) => {
            warn!(
                "StartService for '{}' failed with ERROR_SERVICE_DISABLED (1058); spawning detached 'daemon' process",
                SERVICE_NAME
            );
            spawn_detached_daemon_process()
        }
        Err(e) => Err(e),
    }
}

fn start_windows_service() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::START | ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    )?;

    let cfg = service.query_config()?;
    if let Err(err) = service_security::validate_registered_service_image_path(&cfg.executable_path)
    {
        drop(service);
        drop(manager);
        return Err(handle_unsafe_service_start_error(err));
    }

    let mut status = service.query_status()?;
    match status.current_state {
        ServiceState::Running => {
            println!("Service '{SERVICE_NAME}' is already running.");
            return Ok(());
        }
        ServiceState::StopPending => {
            for _ in 0..25 {
                std::thread::sleep(Duration::from_millis(200));
                status = service.query_status()?;
                match status.current_state {
                    ServiceState::Stopped => break,
                    ServiceState::Running => {
                        println!("Service '{SERVICE_NAME}' is already running.");
                        return Ok(());
                    }
                    ServiceState::StopPending => {}
                    _ => break,
                }
            }
            if status.current_state == ServiceState::StopPending {
                return Err(anyhow!(
                    "Service '{SERVICE_NAME}' is still stopping; please retry."
                ));
            }
        }
        _ => {}
    }

    if status.current_state == ServiceState::Stopped {
        service.start(&[] as &[&str])?;
    }

    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(200));
        let st = service.query_status()?;
        match st.current_state {
            ServiceState::Running => {
                println!("Service '{SERVICE_NAME}' started.");
                return Ok(());
            }
            ServiceState::Stopped => {
                return Err(anyhow!(
                    "Service '{SERVICE_NAME}' stopped unexpectedly while starting."
                ));
            }
            _ => {}
        }
    }

    Err(anyhow!("Timed out waiting for service '{SERVICE_NAME}' to start."))
}

fn cleanup_wfp_only_for_uninstall_with<FUnlock, FAudit>(
    unlock_fn: FUnlock,
    audit_fn: FAudit,
) -> Result<WfpCleanupReport>
where
    FUnlock: FnOnce() -> Result<WfpCleanupReport>,
    FAudit: FnOnce(bool),
{
    let unlock_res = unlock_fn();
    audit_fn(unlock_res.is_ok());
    unlock_res
}

fn uninstall_windows_service() -> Result<()> {
    // Decoupled from EmergencyUnlock (§4.2): stopping the service/daemon drops the dynamic
    // WFP session cleanly without mutating user-saved `presets.json`, `config.json`, or `automation.json`.
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
    ) {
        Ok(service) => {
            let _ = service.stop();
            for _ in 0..50 {
                if let Ok(st) = service.query_status() {
                    if st.current_state == ServiceState::Stopped {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            service.delete()?;
            println!("Service '{SERVICE_NAME}' stopped and uninstalled.");
        }
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {
            println!("Service '{SERVICE_NAME}' was not installed; proceeding with WFP cleanup.");
        }
        Err(e) => return Err(e.into()),
    }

    // Also stop any standalone elevated daemon that may still hold a dynamic WFP session.
    stop_standalone_daemon_gracefully();

    match antlane_core::firewall::remove_relay_inbound_rule() {
        Ok(true) => info!("Removed Windows Firewall inbound rule for AntlaneService."),
        Ok(false) => {}
        Err(e) => warn!("Failed removing Windows Firewall inbound rule during uninstall: {e}"),
    }
    match antlane_core::firewall::remove_wsl_mixed_inbound_rules() {
        Ok(true) => info!("Removed Windows Firewall WSL mixed proxy rules."),
        Ok(false) => {}
        Err(e) => {
            warn!("Failed removing Windows Firewall WSL mixed proxy rules during uninstall: {e}")
        }
    }
    match antlane_core::firewall::remove_custom_listeners_lan_inbound_rules() {
        Ok(true) => info!("Removed Windows Firewall custom inbound listener rules."),
        Ok(false) => {}
        Err(e) => warn!(
            "Failed removing Windows Firewall custom inbound listener rules during uninstall: {e}"
        ),
    }

    // Only clean WFP filter rules and audit manifest on uninstall; preserve user presets & automation config.
    let report = cleanup_wfp_only_for_uninstall_with(
        WfpManager::unlock_all_persistent,
        sync_audit_after_unlock,
    )?;
    println!(
        "Cleaned up {} Antlane + {} legacy AgentWall WFP filters (verified 0 remaining).",
        report.deleted_filters, report.deleted_legacy_filters
    );
    Ok(())
}

const EXPORT_BACKUP_PIPE_PREFIX: &str = r"\\.\pipe\AntlaneBackupExport-";
const MAX_EXPORT_CHANNEL_REQ_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
struct ExportBackupChannelRequest {
    passphrase: Option<String>,
    ui_prefs: Option<BackupUiPrefs>,
}

#[derive(Debug, Serialize)]
struct ExportBackupChannelResponse {
    ok: bool,
    json_content: Option<String>,
    error: Option<String>,
}

fn validate_export_backup_channel_name(channel: &str) -> Result<()> {
    let Some(suffix) = channel.strip_prefix(EXPORT_BACKUP_PIPE_PREFIX) else {
        bail!("Invalid export-backup channel pipe prefix");
    };
    if suffix.len() != 32
        || !suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("Invalid export-backup channel pipe token");
    }
    Ok(())
}

fn run_export_backup(args: &[String]) -> Result<()> {
    let mut channel: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--channel" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| anyhow!("Missing value for --channel"))?;
                channel = Some(val.clone());
            }
            other => {
                return Err(anyhow!("Unknown argument for export-backup: {other}"));
            }
        }
        i += 1;
    }
    let channel = channel
        .ok_or_else(|| anyhow!("Usage: antlane-service.exe export-backup --channel <pipe>"))?;
    validate_export_backup_channel_name(&channel)?;

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        use tokio::io::{AsyncWriteExt, BufReader};
        use tokio::net::windows::named_pipe::ClientOptions;

        const ERROR_PIPE_BUSY: i32 = 231;
        let mut attempts = 0usize;
        let client = loop {
            match ClientOptions::new().open(&channel) {
                Ok(c) => break c,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 10 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
                Err(e) => return Err(anyhow!("Failed connecting to export-backup channel: {e}")),
            }
        };

        let (reader, mut writer) = tokio::io::split(client);
        let mut buf_reader = BufReader::new(reader);
        let req_line = read_bounded_line(&mut buf_reader, MAX_EXPORT_CHANNEL_REQ_BYTES)
            .await?
            .ok_or_else(|| anyhow!("Empty export-backup channel request"))?;
        let req: ExportBackupChannelRequest = serde_json::from_str(req_line.trim())?;

        let channel_resp = match send_single_ipc_request(
            CONTROL_PIPE_NAME,
            &IpcRequest::ExportBackup {
                encrypted: true,
                passphrase: req.passphrase,
                ui_prefs: req.ui_prefs,
            },
        )
        .await
        {
            Ok(IpcResponse::BackupExported { json_content }) => ExportBackupChannelResponse {
                ok: true,
                json_content: Some(json_content),
                error: None,
            },
            Ok(IpcResponse::Error { message }) => ExportBackupChannelResponse {
                ok: false,
                json_content: None,
                error: Some(message),
            },
            Ok(_) => ExportBackupChannelResponse {
                ok: false,
                json_content: None,
                error: Some("Unexpected IPC response".to_string()),
            },
            Err(e) => ExportBackupChannelResponse {
                ok: false,
                json_content: None,
                error: Some(format!("连接后台服务失败：{e}")),
            },
        };

        let mut out = serde_json::to_string(&channel_resp)?;
        out.push('\n');
        writer.write_all(out.as_bytes()).await?;
        writer.flush().await?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_backup_channel_name_validation_accepts_only_32_lowercase_hex_uuid() {
        let valid = format!(
            "{EXPORT_BACKUP_PIPE_PREFIX}{}",
            uuid::Uuid::new_v4().simple()
        );
        assert!(validate_export_backup_channel_name(&valid).is_ok());

        for bad in [
            r"\\.\pipe\AntlaneControl",
            r"\\.\pipe\AntlaneBackupExport-",
            r"\\.\pipe\AntlaneBackupExport-1234",
            r"\\.\pipe\AntlaneBackupExport-0123456789abcdef0123456789abcdeG",
            r"\\.\pipe\AntlaneBackupExport-0123456789ABCDEF0123456789ABCDEF",
            r"\\.\pipe\AntlaneBackupExport-0123456789abcdef0123456789abcdef\extra",
            r"\\other\pipe\AntlaneBackupExport-0123456789abcdef0123456789abcdef",
        ] {
            assert!(
                validate_export_backup_channel_name(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn windivert_driver_path_comparison_normalizes_nt_verbatim_quotes_and_case() {
        let expected = Path::new(r"C:\Program Files\Antlane\WinDivert64.sys");

        assert_eq!(
            normalize_driver_image_path(Path::new(r"\??\C:\Program Files\Antlane\WinDivert64.sys")),
            expected
        );
        assert_eq!(
            normalize_driver_image_path(Path::new(
                r#""\\?\C:\Program Files\Antlane\WinDivert64.sys""#
            )),
            expected
        );
        assert!(!windivert_driver_path_differs(
            Path::new(r"\??\c:\program files\antlane\WinDivert64.sys"),
            expected
        ));
        assert!(windivert_driver_path_differs(
            Path::new(r"\??\D:\Portable\Antlane\WinDivert64.sys"),
            expected
        ));
    }

    #[test]
    fn cli_ipc_request_times_out_when_pipe_server_stalls() {
        let pipe_name = format!(
            r"\\.\pipe\AntlaneCliTimeoutTest_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
        let pipe_for_server = pipe_name.clone();
        let server_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let server = create_pipe_server(&pipe_for_server, None, true).unwrap();
                let _ = ready_tx.send(());
                if matches!(
                    tokio::time::timeout(Duration::from_secs(5), server.connect()).await,
                    Ok(Ok(()))
                ) {
                    let _ = hold_rx.recv_timeout(Duration::from_secs(5));
                }
                drop(server);
            });
        });

        ready_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("pipe server failed to initialize");

        let started = std::time::Instant::now();
        let err = send_cli_ipc_request_with_timeout(
            &pipe_name,
            &IpcRequest::Shutdown,
            Duration::from_millis(150),
        )
        .unwrap_err();
        let elapsed = started.elapsed();

        let _ = hold_tx.send(());
        let _ = server_thread.join();

        assert!(
            err.to_string().contains("Timed out waiting for IPC response"),
            "unexpected error: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn service_dependencies_match_requires_tcpip_and_bfe_case_insensitively() {
        assert!(!service_dependencies_match(&[]));
        assert!(!service_dependencies_match(&[ServiceDependency::Service(
            OsString::from("Tcpip"),
        )]));
        assert!(!service_dependencies_match(&[ServiceDependency::Group(
            OsString::from("Tcpip"),
        )]));
        assert!(service_dependencies_match(&default_service_dependencies()));
        assert!(service_dependencies_match(&[
            ServiceDependency::Service(OsString::from("bfe")),
            ServiceDependency::Service(OsString::from("TCPIP")),
            ServiceDependency::Service(OsString::from("Dnscache")),
        ]));
    }

    #[test]
    fn merge_service_dependencies_preserves_existing_and_adds_missing_without_duplicates() {
        let merged = merge_service_dependencies(&[
            ServiceDependency::Service(OsString::from("Dnscache")),
            ServiceDependency::Service(OsString::from("tcpip")),
        ]);
        assert_eq!(
            merged,
            vec![
                ServiceDependency::Service(OsString::from("Dnscache")),
                ServiceDependency::Service(OsString::from("tcpip")),
                ServiceDependency::Service(OsString::from("BFE")),
            ]
        );
    }

    #[test]
    fn parse_install_service_target_exe_validates_flags() {
        assert_eq!(parse_install_service_target_exe(&[]).unwrap(), None);
        assert_eq!(
            parse_install_service_target_exe(&[
                "--target-exe".to_string(),
                r"C:\Program Files\Antlane\antlane-service.exe".to_string(),
            ])
            .unwrap(),
            Some(PathBuf::from(r"C:\Program Files\Antlane\antlane-service.exe"))
        );
        assert!(parse_install_service_target_exe(&["--target-exe".to_string()]).is_err());
        assert!(parse_install_service_target_exe(&[
            "--target-exe".to_string(),
            "   ".to_string(),
        ])
        .is_err());
        assert!(parse_install_service_target_exe(&[
            "--unknown".to_string(),
            "C:\\a.exe".to_string(),
        ])
        .is_err());
    }

    #[test]
    fn parse_verify_install_dir_args_validates_flags() {
        let (dir, opts) = parse_verify_install_dir_args(&[
            "--target-dir".to_string(),
            r"D:\Antlane".to_string(),
            "--allow-unhardened-leaf".to_string(),
            "--require-exists".to_string(),
        ])
        .unwrap();
        assert_eq!(dir, PathBuf::from(r"D:\Antlane"));
        assert!(opts.allow_unhardened_leaf);
        assert!(opts.require_exists);

        let (dir2, opts2) = parse_verify_install_dir_args(&[
            "--target-dir".to_string(),
            r"C:\Program Files\Antlane".to_string(),
        ])
        .unwrap();
        assert_eq!(dir2, PathBuf::from(r"C:\Program Files\Antlane"));
        assert!(!opts2.allow_unhardened_leaf);
        assert!(!opts2.require_exists);

        assert!(parse_verify_install_dir_args(&[]).is_err());
        assert!(parse_verify_install_dir_args(&["--target-dir".to_string()]).is_err());
        assert!(parse_verify_install_dir_args(&[
            "--target-dir".to_string(),
            "   ".to_string(),
        ])
        .is_err());
        assert!(parse_verify_install_dir_args(&[
            "--target-dir".to_string(),
            r"D:\Antlane".to_string(),
            "--unknown".to_string(),
        ])
        .is_err());
    }

    #[test]
    fn is_service_disabled_error_matches_win32_error_1058_only() {
        let disabled_err: anyhow::Error =
            windows_service::Error::Winapi(std::io::Error::from_raw_os_error(1058)).into();
        assert!(is_service_disabled_error(&disabled_err));

        let other_winapi_err: anyhow::Error =
            windows_service::Error::Winapi(std::io::Error::from_raw_os_error(1060)).into();
        assert!(!is_service_disabled_error(&other_winapi_err));

        let generic_err = anyhow!("some other failure");
        assert!(!is_service_disabled_error(&generic_err));
    }

    #[test]
    fn build_detached_daemon_command_passes_daemon_arg_and_parent_dir() {
        let exe = Path::new(r"C:\Program Files\Antlane\antlane-service.exe");
        let cmd = build_detached_daemon_command(exe);
        assert_eq!(cmd.get_program(), exe.as_os_str());
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args, vec![std::ffi::OsStr::new("daemon")]);
        assert_eq!(
            cmd.get_current_dir(),
            Some(Path::new(r"C:\Program Files\Antlane"))
        );
    }

    #[test]
    fn handle_unsafe_service_start_error_preserves_or_escalates_disable_failure() {
        let orig: anyhow::Error =
            service_security::UnsafeServiceStartError("unsafe start".into()).into();
        let preserved = handle_unsafe_service_start_error_with(orig, || Ok(()));
        assert!(preserved
            .downcast_ref::<service_security::UnsafeServiceStartError>()
            .is_some());

        let orig2: anyhow::Error =
            service_security::UnsafeServiceStartError("unsafe start".into()).into();
        let escalated = handle_unsafe_service_start_error_with(orig2, || {
            Err(anyhow!("access denied modifying SCM"))
        });
        assert!(escalated
            .downcast_ref::<service_security::UnsafeServiceStartDisableFailedError>()
            .is_some());
        assert!(escalated
            .to_string()
            .contains("access denied modifying SCM"));
    }

    #[test]
    fn registered_service_path_needs_migration_flags_ambiguous_and_mismatched_paths() {
        let target_spaced = Path::new(r"C:\Program Files\Antlane\antlane-service.exe");
        assert!(registered_service_path_needs_migration(
            Path::new(r"C:\Program Files\Antlane\antlane-service.exe service"),
            target_spaced,
        ));
        assert!(!registered_service_path_needs_migration(
            Path::new(r#""C:\Program Files\Antlane\antlane-service.exe" service"#),
            target_spaced,
        ));
        assert!(registered_service_path_needs_migration(
            Path::new(r#""C:\Old\Antlane\antlane-service.exe" service"#),
            target_spaced,
        ));

        let target_nospace = Path::new(r"C:\Antlane\antlane-service.exe");
        assert!(!registered_service_path_needs_migration(
            Path::new(r"C:\Antlane\antlane-service.exe service"),
            target_nospace,
        ));
    }

    #[test]
    fn should_reset_windivert_driver_service_checks_path_and_disabled_stopped_state() {
        assert!(should_reset_windivert_driver_service(
            true,
            ServiceState::Running,
            ServiceStartType::OnDemand,
        ));
        assert!(should_reset_windivert_driver_service(
            false,
            ServiceState::Stopped,
            ServiceStartType::Disabled,
        ));
        assert!(!should_reset_windivert_driver_service(
            false,
            ServiceState::Running,
            ServiceStartType::Disabled,
        ));
        assert!(!should_reset_windivert_driver_service(
            false,
            ServiceState::Stopped,
            ServiceStartType::OnDemand,
        ));
    }

    #[test]
    fn windivert_file_current_and_exit_code_are_independent() {
        use sha2::{Digest, Sha256};

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "antlane_wd_current_test_{}_{}",
            std::process::id(),
            nonce
        ));
        assert!(!is_windivert_file_current(&dir, "WinDivert.dll", "aa"));
        assert!(!is_windivert_file_current(&dir, "WinDivert64.sys", "bb"));

        std::fs::create_dir_all(&dir).unwrap();
        let dll_bytes = b"mock-windivert-dll";
        let sys_bytes = b"mock-windivert64-sys";
        let dll_hash = format!("{:x}", Sha256::digest(dll_bytes));
        let sys_hash = format!("{:x}", Sha256::digest(sys_bytes));

        // Only SYS present -> SYS ok independently even when DLL is missing
        std::fs::write(dir.join("WinDivert64.sys"), sys_bytes).unwrap();
        assert!(!is_windivert_file_current(&dir, "WinDivert.dll", &dll_hash));
        assert!(is_windivert_file_current(
            &dir,
            "WinDivert64.sys",
            &sys_hash.to_ascii_uppercase()
        ));
        assert_eq!(windivert_current_status_exit_code(false, true, false), 102);

        // Both present and matching
        std::fs::write(dir.join("WinDivert.dll"), dll_bytes).unwrap();
        assert!(is_windivert_file_current(
            &dir,
            "WinDivert.dll",
            &dll_hash.to_ascii_uppercase()
        ));
        assert_eq!(windivert_current_status_exit_code(true, true, false), 103);
        assert_eq!(windivert_current_status_exit_code(true, true, true), 107);
        assert_eq!(windivert_current_status_exit_code(false, false, false), 100);
        assert_eq!(windivert_current_status_exit_code(false, true, true), 106);

        // Mismatched hash only invalidates that file
        assert!(!is_windivert_file_current(&dir, "WinDivert64.sys", &"0".repeat(64)));
        assert!(is_windivert_file_current(&dir, "WinDivert.dll", &dll_hash));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_check_windivert_current_args_validates_target_dir() {
        let ok = parse_check_windivert_current_args(&[
            "--target-dir".into(),
            r"C:\Program Files\Antlane".into(),
        ])
        .unwrap();
        assert_eq!(ok, PathBuf::from(r"C:\Program Files\Antlane"));

        assert!(parse_check_windivert_current_args(&[]).is_err());
        assert!(parse_check_windivert_current_args(&["--target-dir".into()]).is_err());
        assert!(parse_check_windivert_current_args(&["--target-dir".into(), "   ".into()]).is_err());
        assert!(parse_check_windivert_current_args(&[
            "--target-dir".into(),
            r"C:\A".into(),
            "--target-dir".into(),
            r"C:\B".into(),
        ])
        .is_err());
        assert!(parse_check_windivert_current_args(&["--unknown".into()]).is_err());
    }

    #[test]
    fn manage_path_helpers_preserve_entries_and_handle_long_paths() {
        let mut long_base = vec![r"%SystemRoot%\system32".to_string(), r"%SystemRoot%".to_string()];
        for i in 0..160 {
            long_base.push(format!(r"C:\Tools\VeryLongDirectoryNameForSdk_{i:03}\bin"));
        }
        let initial = long_base.join(";");
        assert!(initial.len() > 4096);

        let (added, changed) = add_dir_to_path_value(&initial, r"C:\Program Files\Antlane\");
        assert!(changed);
        assert!(added.contains(r"%SystemRoot%\system32"));
        assert!(added.ends_with(r";C:\Program Files\Antlane"));

        // Case-insensitive + trailing slash idempotence
        let (again, changed_again) = add_dir_to_path_value(&added, r"c:/program files/antlane");
        assert!(!changed_again);
        assert_eq!(again, added);

        // Removing missing path is a no-op
        let (unchanged, changed_missing) = remove_dir_from_path_value(&added, r"D:\Missing");
        assert!(!changed_missing);
        assert_eq!(unchanged, added);

        // Removing existing path restores entries without losing %SystemRoot% or long items
        let (removed, changed_rm) =
            remove_dir_from_path_value(&added, r"C:\Program Files\Antlane\");
        assert!(changed_rm);
        assert_eq!(removed, initial);
    }

    #[test]
    fn managed_path_ownership_protects_manual_entries_and_preserves_reg_type() {
        // 1. Pre-existing manual PATH entry (REG_SZ): --add does NOT claim ownership,
        //    and subsequent uncheck/uninstall --remove MUST keep the user's manual entry untouched.
        let mut manual_state = ManagedPathState {
            path_value: r"C:\Windows\System32;C:\Program Files\Antlane".into(),
            reg_type: REG_SZ,
            owned_entries: Vec::new(),
        };
        let add_manual = apply_managed_path_add(&mut manual_state, r"C:\Program Files\Antlane\");
        assert_eq!(
            add_manual,
            ManagedPathMutation {
                path_changed: false,
                ownership_changed: false,
            }
        );
        assert!(manual_state.owned_entries.is_empty());

        let rm_manual = apply_managed_path_remove(&mut manual_state, r"C:\Program Files\Antlane");
        assert_eq!(
            rm_manual,
            ManagedPathMutation {
                path_changed: false,
                ownership_changed: false,
            }
        );
        assert_eq!(
            manual_state.path_value,
            r"C:\Windows\System32;C:\Program Files\Antlane"
        );
        assert_eq!(manual_state.reg_type, REG_SZ);

        // 2. Clean install (--add) -> upgrade repeat (--add) -> upgrade uncheck (--remove)
        //    -> re-check (--add) -> uninstall (--remove), preserving REG_SZ.
        let mut state = ManagedPathState {
            path_value: r"C:\Windows\System32".into(),
            reg_type: REG_SZ,
            owned_entries: Vec::new(),
        };
        assert_eq!(
            apply_managed_path_add(&mut state, r"C:\Program Files\Antlane\"),
            ManagedPathMutation {
                path_changed: true,
                ownership_changed: true,
            }
        );
        assert_eq!(
            state.path_value,
            r"C:\Windows\System32;C:\Program Files\Antlane"
        );
        assert_eq!(state.owned_entries, vec![r"C:\Program Files\Antlane"]);
        assert_eq!(state.reg_type, REG_SZ);

        // Upgrade with option still checked (idempotent)
        assert_eq!(
            apply_managed_path_add(&mut state, r"c:/program files/antlane"),
            ManagedPathMutation {
                path_changed: false,
                ownership_changed: false,
            }
        );
        assert_eq!(state.owned_entries, vec![r"C:\Program Files\Antlane"]);

        // Upgrade with option unchecked removes installer-owned entry and clears ownership
        assert_eq!(
            apply_managed_path_remove(&mut state, r"C:\Program Files\Antlane"),
            ManagedPathMutation {
                path_changed: true,
                ownership_changed: true,
            }
        );
        assert_eq!(state.path_value, r"C:\Windows\System32");
        assert!(state.owned_entries.is_empty());
        assert_eq!(state.reg_type, REG_SZ);

        // Re-check adds back cleanly and uninstall removes again
        assert_eq!(
            apply_managed_path_add(&mut state, r"C:\Program Files\Antlane"),
            ManagedPathMutation {
                path_changed: true,
                ownership_changed: true,
            }
        );
        assert_eq!(
            apply_managed_path_remove(&mut state, r"C:\Program Files\Antlane\"),
            ManagedPathMutation {
                path_changed: true,
                ownership_changed: true,
            }
        );
        assert_eq!(state.path_value, r"C:\Windows\System32");

        // 3. Multi-install stale directory removal leaves active install and manual entries intact
        let mut multi_state = ManagedPathState {
            path_value: r"C:\Manual;D:\AntlaneOld;C:\Program Files\Antlane".into(),
            reg_type: REG_EXPAND_SZ,
            owned_entries: vec![r"D:\AntlaneOld".into(), r"C:\Program Files\Antlane".into()],
        };
        assert_eq!(
            apply_managed_path_remove(&mut multi_state, r"D:\AntlaneOld"),
            ManagedPathMutation {
                path_changed: true,
                ownership_changed: true,
            }
        );
        assert_eq!(
            multi_state.path_value,
            r"C:\Manual;C:\Program Files\Antlane"
        );
        assert_eq!(
            multi_state.owned_entries,
            vec![r"C:\Program Files\Antlane"]
        );
        assert_eq!(multi_state.reg_type, REG_EXPAND_SZ);
        let encoded = encode_owned_entries(&multi_state.owned_entries);
        assert_eq!(decode_owned_entries(&encoded), multi_state.owned_entries);
    }

    #[test]
    fn uninstall_cleanup_preserves_user_presets_and_automation_configs() {
        let dir = std::env::temp_dir().join(format!(
            "antlane-uninstall-decouple-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let cfg_path = dir.join("config.json");
        let presets_path = dir.join("presets.json");
        let auto_path = dir.join("automation.json");

        let cfg_raw = r#"{"engine_enabled":true,"default_app_policy":{"type":"block"},"rules":[{"id":"11111111-1111-4111-8111-111111111111","name":"ks","enabled":true,"match_mode":"process_name","pattern":"app.exe","kill_switch":true,"action":{"type":"block"}}]}"#;
        let presets_raw = r#"{"active_preset_id":"00000000-0000-4000-8000-646566707273","revision":3,"presets":[{"id":"00000000-0000-4000-8000-646566707273","name":"Default","default_app_policy":{"type":"block"},"rules":[{"id":"11111111-1111-4111-8111-111111111111","name":"ks","enabled":true,"match_mode":"process_name","pattern":"app.exe","kill_switch":true,"action":{"type":"block"}}]}]}"#;
        let auto_raw = r#"{"enabled":true,"fallback":"switch_to_default","wifi_rules":[{"id":"22222222-2222-4222-8222-222222222222","enabled":true,"ssid":"Office-5G","target_preset_id":"00000000-0000-4000-8000-646566707273"}]}"#;

        std::fs::write(&cfg_path, cfg_raw).unwrap();
        std::fs::write(&presets_path, presets_raw).unwrap();
        std::fs::write(&auto_path, auto_raw).unwrap();

        let mut audit_called_with = None;
        let report = cleanup_wfp_only_for_uninstall_with(
            || {
                Ok(WfpCleanupReport {
                    deleted_filters: 4,
                    deleted_legacy_filters: 1,
                    ..Default::default()
                })
            },
            |ok| {
                audit_called_with = Some(ok);
            },
        )
        .unwrap();

        assert_eq!(report.deleted_filters, 4);
        assert_eq!(report.deleted_legacy_filters, 1);
        assert_eq!(audit_called_with, Some(true));

        // User-saved presets.json, config.json, and automation.json MUST remain untouched.
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), cfg_raw);
        assert_eq!(std::fs::read_to_string(&presets_path).unwrap(), presets_raw);
        assert_eq!(std::fs::read_to_string(&auto_path).unwrap(), auto_raw);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_unlock_all_with_uses_offline_fallback_and_propagates_errors() {
        // 1. IPC succeeds and BFE confirms 0 remaining filters -> offline unlock is skipped.
        let mut offline_called = false;
        let mut audit_called = None;
        run_unlock_all_with(
            || true,
            || Ok(Vec::new()),
            || {
                offline_called = true;
                Ok(WfpCleanupReport::default())
            },
            |ok| audit_called = Some(ok),
        )
        .unwrap();
        assert!(!offline_called);
        assert_eq!(audit_called, None);

        // 2. IPC unavailable -> delegates to offline unlock and records audit success.
        let mut offline_called = false;
        let mut audit_called = None;
        run_unlock_all_with(
            || false,
            || panic!("list_filters must not be called when IPC fails"),
            || {
                offline_called = true;
                Ok(WfpCleanupReport {
                    deleted_filters: 3,
                    deleted_legacy_filters: 2,
                    ..Default::default()
                })
            },
            |ok| audit_called = Some(ok),
        )
        .unwrap();
        assert!(offline_called);
        assert_eq!(audit_called, Some(true));

        // 3. IPC succeeds but filters remain -> falls back to offline unlock.
        let mut offline_called = false;
        let mut audit_called = None;
        run_unlock_all_with(
            || true,
            || {
                Ok(vec![antlane_common::WfpFilterRecord {
                    filter_id: 42,
                    name: "Leftover".into(),
                    layer: "ALE".into(),
                    action: "BLOCK".into(),
                    persistent: true,
                    boottime: false,
                    dynamic: false,
                    weight: None,
                    legacy: false,
                }])
            },
            || {
                offline_called = true;
                Ok(WfpCleanupReport {
                    deleted_filters: 1,
                    ..Default::default()
                })
            },
            |ok| audit_called = Some(ok),
        )
        .unwrap();
        assert!(offline_called);
        assert_eq!(audit_called, Some(true));

        // 4. Offline unlock error propagates strictly and records audit failure.
        let mut audit_called = None;
        let err = run_unlock_all_with(
            || false,
            || Ok(Vec::new()),
            || Err(anyhow!("offline unlock persistence failure")),
            |ok| audit_called = Some(ok),
        )
        .unwrap_err();
        assert!(err.to_string().contains("offline unlock persistence failure"));
        assert_eq!(audit_called, Some(false));
    }

    #[test]
    fn emergency_unlock_offline_keeps_marker_and_propagates_presets_and_automation_errors() {
        use antlane_core::presets::{
            automation_config_path, has_emergency_unlock_marker, load_automation_config_if_exists,
            load_presets_registry, presets_path, remove_emergency_unlock_marker,
        };

        let dir = std::env::temp_dir().join(format!(
            "antlane-svc-offline-unlock-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let presets_file = presets_path(&cfg_path);
        let auto_file = automation_config_path(&cfg_path);

        let cfg_raw = r#"{"engine_enabled":true,"default_app_policy":{"type":"block"},"rules":[{"id":"11111111-1111-4111-8111-111111111111","name":"ks","enabled":true,"match_mode":"process_name","pattern":"app.exe","kill_switch":true,"action":{"type":"block"}}]}"#;
        let presets_raw = r#"{"active_preset_id":"00000000-0000-4000-8000-646566707273","revision":3,"presets":[{"id":"00000000-0000-4000-8000-646566707273","name":"Default","default_app_policy":{"type":"block"},"rules":[{"id":"11111111-1111-4111-8111-111111111111","name":"ks","enabled":true,"match_mode":"process_name","pattern":"app.exe","kill_switch":true,"action":{"type":"block"}}]}]}"#;
        let auto_raw = r#"{"enabled":true,"fallback":"switch_to_default","wifi_rules":[]}"#;

        std::fs::write(&cfg_path, cfg_raw).unwrap();
        std::fs::write(&presets_file, presets_raw).unwrap();

        // 1. Automation persistence failure (automation.json is a directory) -> error propagated & marker kept.
        std::fs::create_dir_all(&auto_file).unwrap();
        let auto_err = AntlaneEngine::emergency_unlock_offline_with_wfp(
            Some(cfg_path.clone()),
            || Ok(antlane_core::wfp::WfpCleanupReport::default()),
        )
        .unwrap_err();
        assert!(
            auto_err.to_string().contains("automation.json"),
            "expected automation.json error, got: {auto_err}"
        );
        assert!(
            has_emergency_unlock_marker(&cfg_path),
            "emergency unlock marker must stay on disk when automation.json persistence fails"
        );
        std::fs::remove_dir_all(&auto_file).unwrap();

        // 2. Presets persistence/read failure (corrupted presets.json) -> error propagated & marker kept.
        remove_emergency_unlock_marker(&cfg_path).unwrap();
        std::fs::write(&auto_file, auto_raw).unwrap();
        std::fs::write(&presets_file, "{corrupted-presets-json").unwrap();
        let presets_err = AntlaneEngine::emergency_unlock_offline_with_wfp(
            Some(cfg_path.clone()),
            || Ok(antlane_core::wfp::WfpCleanupReport::default()),
        )
        .unwrap_err();
        assert!(
            presets_err.to_string().contains("presets.json"),
            "expected presets.json error, got: {presets_err}"
        );
        assert!(
            has_emergency_unlock_marker(&cfg_path),
            "emergency unlock marker must stay on disk when presets.json fails"
        );
        assert!(
            !load_automation_config_if_exists(&cfg_path)
                .unwrap()
                .unwrap()
                .enabled,
            "automation.json should still be disabled on disk"
        );

        // 3. Mock WFP unlock failure -> error propagated & marker kept on disk, while presets.json & automation.json are still unlocked.
        remove_emergency_unlock_marker(&cfg_path).unwrap();
        std::fs::write(&cfg_path, cfg_raw).unwrap();
        std::fs::write(&presets_file, presets_raw).unwrap();
        std::fs::write(&auto_file, auto_raw).unwrap();
        let wfp_err = AntlaneEngine::emergency_unlock_offline_with_wfp(
            Some(cfg_path.clone()),
            || Err(anyhow::anyhow!("mock wfp unlock failure")),
        )
        .unwrap_err();
        assert!(
            wfp_err.to_string().contains("mock wfp unlock failure"),
            "expected mock wfp unlock failure error, got: {wfp_err}"
        );
        assert!(
            has_emergency_unlock_marker(&cfg_path),
            "emergency unlock marker must stay on disk when WFP unlock fails"
        );
        let reg = load_presets_registry(&presets_file).unwrap().unwrap();
        assert_eq!(
            reg.presets[0].default_app_policy,
            antlane_common::DefaultAppPolicy::Direct
        );
        assert!(!reg.presets[0].rules[0].kill_switch);
        assert!(!load_automation_config_if_exists(&cfg_path)
            .unwrap()
            .unwrap()
            .enabled);

        // 4. Valid presets.json & automation.json with mock WFP cleanup success ->
        //    kill switches are disabled on disk and marker is cleared.
        remove_emergency_unlock_marker(&cfg_path).unwrap();
        std::fs::write(&cfg_path, cfg_raw).unwrap();
        std::fs::write(&presets_file, presets_raw).unwrap();
        std::fs::write(&auto_file, auto_raw).unwrap();
        AntlaneEngine::emergency_unlock_offline_with_wfp(
            Some(cfg_path.clone()),
            || Ok(antlane_core::wfp::WfpCleanupReport::default()),
        )
        .unwrap();
        let reg = load_presets_registry(&presets_file).unwrap().unwrap();
        assert_eq!(
            reg.presets[0].default_app_policy,
            antlane_common::DefaultAppPolicy::Direct
        );
        assert!(!reg.presets[0].rules[0].kill_switch);
        assert!(!load_automation_config_if_exists(&cfg_path)
            .unwrap()
            .unwrap()
            .enabled);
        assert!(
            !has_emergency_unlock_marker(&cfg_path),
            "emergency unlock marker must be cleared when offline unlock succeeds"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn automation_worker_retries_initial_watcher_failure_recovers_and_handles_events() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let start_attempts = Arc::new(AtomicUsize::new(0));
        let eval_count = Arc::new(AtomicUsize::new(0));
        let active_tx: Arc<Mutex<Option<tokio::sync::mpsc::Sender<NetworkChangeEvent>>>> =
            Arc::new(Mutex::new(None));
        let power_resume_notify = Arc::new(tokio::sync::Notify::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let start_attempts_c = Arc::clone(&start_attempts);
        let active_tx_c = Arc::clone(&active_tx);
        let eval_count_c = Arc::clone(&eval_count);
        let notify_c = Arc::clone(&power_resume_notify);

        let handle = tokio::spawn(async move {
            run_automation_worker_loop(
                move || {
                    let n = start_attempts_c.fetch_add(1, Ordering::SeqCst) + 1;
                    if n <= 2 {
                        Err(anyhow!("network watcher not ready yet (attempt {n})"))
                    } else {
                        let (tx, rx) = tokio::sync::mpsc::channel(8);
                        *active_tx_c.lock().unwrap() = Some(tx);
                        Ok(((), rx))
                    }
                },
                move || {
                    let ec = Arc::clone(&eval_count_c);
                    async move {
                        ec.fetch_add(1, Ordering::SeqCst);
                    }
                },
                notify_c,
                shutdown_rx,
                Duration::from_millis(10),
                Duration::from_millis(15),
                Duration::from_millis(60),
            )
            .await;
        });

        // Wait until recovery succeeds (attempt 3) -> eval_count reaches 2 (1 on initial fail + 1 on recovery).
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if start_attempts.load(Ordering::SeqCst) >= 3
                    && eval_count.load(Ordering::SeqCst) >= 2
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("worker must recover after initial watcher failures");
        assert_eq!(eval_count.load(Ordering::SeqCst), 2);

        // Send a burst of network change events and confirm debounce coalesces into one evaluation.
        let tx = active_tx.lock().unwrap().clone().unwrap();
        tx.send(NetworkChangeEvent::Wlan).await.unwrap();
        tx.send(NetworkChangeEvent::Route).await.unwrap();
        tx.send(NetworkChangeEvent::NetworkCategory)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if eval_count.load(Ordering::SeqCst) >= 3 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("recovered watcher must evaluate network change events");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(eval_count.load(Ordering::SeqCst), 3);

        // Trigger a power-resume notification and confirm immediate re-evaluation.
        power_resume_notify.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if eval_count.load(Ordering::SeqCst) >= 4 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("power resume notify must trigger re-evaluation");

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn automation_worker_recovers_after_channel_close_and_exits_promptly_on_shutdown() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let start_attempts = Arc::new(AtomicUsize::new(0));
        let eval_count = Arc::new(AtomicUsize::new(0));
        let active_tx: Arc<Mutex<Option<tokio::sync::mpsc::Sender<NetworkChangeEvent>>>> =
            Arc::new(Mutex::new(None));
        let power_resume_notify = Arc::new(tokio::sync::Notify::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let start_attempts_c = Arc::clone(&start_attempts);
        let active_tx_c = Arc::clone(&active_tx);
        let eval_count_c = Arc::clone(&eval_count);
        let notify_c = Arc::clone(&power_resume_notify);

        let handle = tokio::spawn(async move {
            run_automation_worker_loop(
                move || {
                    start_attempts_c.fetch_add(1, Ordering::SeqCst);
                    let (tx, rx) = tokio::sync::mpsc::channel(8);
                    *active_tx_c.lock().unwrap() = Some(tx);
                    Ok(((), rx))
                },
                move || {
                    let ec = Arc::clone(&eval_count_c);
                    async move {
                        ec.fetch_add(1, Ordering::SeqCst);
                    }
                },
                notify_c,
                shutdown_rx,
                Duration::from_millis(10),
                Duration::from_millis(15),
                Duration::from_millis(60),
            )
            .await;
        });

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if eval_count.load(Ordering::SeqCst) >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        // Drop sender to simulate notification channel closing -> must re-init and re-evaluate.
        let _ = active_tx.lock().unwrap().take();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if start_attempts.load(Ordering::SeqCst) >= 2
                    && eval_count.load(Ordering::SeqCst) >= 2
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("worker must re-initialize watcher when channel closes");

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .unwrap()
            .unwrap();

        // Verify prompt shutdown exit during a long backoff sleep.
        let (shutdown_tx2, shutdown_rx2) = tokio::sync::watch::channel(false);
        let handle2 = tokio::spawn(async move {
            run_automation_worker_loop(
                || -> Result<((), tokio::sync::mpsc::Receiver<NetworkChangeEvent>)> {
                    Err(anyhow!("persistent network watcher error"))
                },
                || async {},
                Arc::new(tokio::sync::Notify::new()),
                shutdown_rx2,
                Duration::from_millis(10),
                Duration::from_secs(30),
                Duration::from_secs(60),
            )
            .await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = shutdown_tx2.send(true);
        tokio::time::timeout(Duration::from_millis(500), handle2)
            .await
            .expect("shutdown must interrupt backoff sleep promptly")
            .unwrap();
    }

    #[test]
    fn service_controls_accepted_includes_power_event() {
        let accepted = service_controls_accepted();
        assert!(accepted.contains(ServiceControlAccept::STOP));
        assert!(accepted.contains(ServiceControlAccept::SHUTDOWN));
        assert!(accepted.contains(ServiceControlAccept::POWER_EVENT));
    }

    #[test]
    fn map_service_power_event_maps_suspend_and_resume_variants() {
        assert_eq!(
            map_service_power_event(&PowerEventParam::Suspend),
            Some(SystemPowerEvent::Suspend)
        );
        assert_eq!(
            map_service_power_event(&PowerEventParam::ResumeAutomatic),
            Some(SystemPowerEvent::ResumeAutomatic)
        );
        assert_eq!(
            map_service_power_event(&PowerEventParam::ResumeSuspend),
            Some(SystemPowerEvent::ResumeSuspend)
        );
        assert_eq!(
            map_service_power_event(&PowerEventParam::ResumeCritical),
            Some(SystemPowerEvent::ResumeCritical)
        );
        assert_eq!(
            map_service_power_event(&PowerEventParam::PowerStatusChange),
            None
        );
    }
}
