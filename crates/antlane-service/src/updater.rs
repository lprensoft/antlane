use crate::ipc_server::send_single_ipc_request;
use antlane_common::{IpcRequest, IpcResponse, CONTROL_PIPE_NAME};
use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};
use windows_service::service::{ServiceAccess, ServiceInfo, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_DUPLICATE,
};
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    MOVEFILE_DELAY_UNTIL_REBOOT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Threading::{
    CreateProcessWithTokenW, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, STARTUPINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

const SERVICE_NAME: &str = "AntlaneService";
const WINDIVERT_DRIVER_SERVICE: &str = "WinDivert";
const TOKEN_MAXIMUM_ALLOWED: u32 = 0x0200_0000;

/// Allowlisted files from a release archive that `apply-update` may install into `target_dir`.
pub const ALLOWED_UPDATE_FILES: &[&str] = &[
    "antlane.exe",
    "antlane-service.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "mihomo.exe",
    "geoip.metadb",
    "geoip.dat",
    "geosite.dat",
    "country.mmdb",
    "LICENSE",
    "README.md",
    "README.zh-TW.md",
    "README.en.md",
];

#[derive(Debug, Clone)]
struct ApplyUpdateArgs {
    target_dir: PathBuf,
    stage_dir: PathBuf,
    wait_gui_pid: Option<u32>,
    restart_gui: bool,
    verify_sha256: HashMap<String, String>,
    error_file: Option<PathBuf>,
}

fn parse_verify_sha256_pair(raw: &str) -> Result<(String, String)> {
    let (name_raw, hash_raw) = raw
        .split_once('=')
        .ok_or_else(|| anyhow!("Invalid --verify-sha256 entry (expected name=hex): {raw}"))?;
    let name_trimmed = name_raw.trim();
    let canonical = ALLOWED_UPDATE_FILES
        .iter()
        .find(|allowed| allowed.eq_ignore_ascii_case(name_trimmed))
        .ok_or_else(|| anyhow!("Disallowed filename in --verify-sha256: {name_trimmed}"))?;
    let hash_lower = hash_raw.trim().to_ascii_lowercase();
    if hash_lower.len() != 64 || !hash_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("Invalid SHA-256 hex digest for {canonical}");
    }
    Ok((canonical.to_lowercase(), hash_lower))
}

fn parse_args(args: &[String]) -> Result<ApplyUpdateArgs> {
    let mut target_dir: Option<PathBuf> = None;
    let mut stage_dir: Option<PathBuf> = None;
    let mut wait_gui_pid: Option<u32> = None;
    let mut restart_gui = false;
    let mut verify_sha256 = HashMap::new();
    let mut error_file: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target-dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| anyhow!("Missing value for --target-dir"))?;
                target_dir = Some(PathBuf::from(val));
            }
            "--stage-dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| anyhow!("Missing value for --stage-dir"))?;
                stage_dir = Some(PathBuf::from(val));
            }
            "--wait-gui-pid" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| anyhow!("Missing value for --wait-gui-pid"))?;
                wait_gui_pid = Some(
                    val.parse::<u32>()
                        .with_context(|| format!("Invalid --wait-gui-pid: {val}"))?,
                );
            }
            "--restart-gui" => {
                restart_gui = true;
            }
            "--verify-sha256" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| anyhow!("Missing value for --verify-sha256"))?;
                let (name, hash) = parse_verify_sha256_pair(val)?;
                verify_sha256.insert(name, hash);
            }
            "--error-file" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| anyhow!("Missing value for --error-file"))?;
                error_file = Some(PathBuf::from(val));
            }
            other => bail!("Unknown argument for apply-update: {other}"),
        }
        i += 1;
    }

    let target_dir = target_dir.ok_or_else(|| anyhow!("--target-dir is required"))?;
    let stage_dir = stage_dir.ok_or_else(|| anyhow!("--stage-dir is required"))?;
    Ok(ApplyUpdateArgs {
        target_dir,
        stage_dir,
        wait_gui_pid,
        restart_gui,
        verify_sha256,
        error_file,
    })
}

fn is_reparse_point(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok((meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn ensure_not_reparse_point(path: &Path) -> Result<()> {
    if is_reparse_point(path)? {
        bail!("Refusing symlink or reparse point: {}", path.display());
    }
    Ok(())
}

fn ensure_existing_regular_file(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("Missing file {}", path.display()))?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
        bail!("Expected regular non-reparse file: {}", path.display());
    }
    Ok(())
}

fn validate_update_dirs(target_dir: &Path, stage_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    ensure_not_reparse_point(target_dir)?;
    ensure_not_reparse_point(stage_dir)?;

    if !target_dir.is_dir() {
        bail!("Target directory does not exist: {}", target_dir.display());
    }
    if !stage_dir.is_dir() {
        bail!("Stage directory does not exist: {}", stage_dir.display());
    }

    let canon_target = fs::canonicalize(target_dir)
        .with_context(|| format!("Failed canonicalizing target dir {}", target_dir.display()))?;
    let canon_stage = fs::canonicalize(stage_dir)
        .with_context(|| format!("Failed canonicalizing stage dir {}", stage_dir.display()))?;

    if canon_target == canon_stage {
        bail!("Stage directory must not equal target directory");
    }
    if canon_stage.starts_with(&canon_target) {
        bail!("Stage directory must not reside inside target directory");
    }

    for required in ["antlane.exe", "antlane-service.exe"] {
        ensure_existing_regular_file(&canon_stage.join(required))?;
    }

    Ok((canon_target, canon_stage))
}

fn normalize_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\").to_lowercase();
    let stripped = raw
        .strip_prefix("\\\\?\\unc\\")
        .map(|rest| format!("\\\\{rest}"))
        .or_else(|| raw.strip_prefix("\\\\?\\").map(str::to_string))
        .unwrap_or(raw);
    stripped.trim_end_matches('\\').to_string()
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

fn parse_service_binary_exe(raw: &Path) -> PathBuf {
    let s = raw.to_string_lossy();
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end_quote) = rest.find('"') {
            return PathBuf::from(&rest[..end_quote]);
        }
    }
    if let Some(idx) = trimmed.to_ascii_lowercase().find(".exe") {
        let exe_end = idx + 4;
        let tail = &trimmed[exe_end..];
        if tail.is_empty() || tail.starts_with(char::is_whitespace) {
            return PathBuf::from(&trimmed[..exe_end]);
        }
    }
    PathBuf::from(trimmed.split_whitespace().next().unwrap_or(trimmed))
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn sha256_file(path: &Path) -> Result<[u8; 32]> {
    let mut file =
        File::open(path).with_context(|| format!("Failed opening file {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn sha256_file_hex(path: &Path) -> Result<String> {
    Ok(bytes_to_hex(&sha256_file(path)?))
}

fn private_stage_root() -> PathBuf {
    if let Some(program_data) = std::env::var_os("ProgramData") {
        return PathBuf::from(program_data)
            .join("Antlane")
            .join("update-stage");
    }
    std::env::temp_dir().join("Antlane").join("update-stage")
}

struct PrivateStageGuard(PathBuf);

impl Drop for PrivateStageGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Immediately copy staged files from the user-writable stage directory into an Admin-only
/// hardened directory and verify SHA-256 against the immutable CLI hashes before waiting or stopping services.
fn stage_to_private_admin_dir_at(
    canon_stage: &Path,
    private_root: &Path,
    expected_hashes: &HashMap<String, String>,
    enforce_admin_acl: bool,
) -> Result<PathBuf> {
    for &req in ["antlane.exe", "antlane-service.exe"].iter() {
        if !expected_hashes.contains_key(&req.to_lowercase()) {
            bail!("Missing --verify-sha256 digest for mandatory binary {req}");
        }
    }

    if let Some(parent) = private_root.parent() {
        ensure_not_reparse_point(parent)?;
    }
    ensure_not_reparse_point(private_root)?;

    fs::create_dir_all(private_root)
        .with_context(|| format!("Failed creating private stage root {}", private_root.display()))?;
    ensure_not_reparse_point(private_root)?;
    if enforce_admin_acl {
        antlane_core::engine::harden_admin_only_dir(private_root)
            .with_context(|| format!("Failed hardening ACL on {}", private_root.display()))?;
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let private_dir = private_root.join(format!("run-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&private_dir)
        .with_context(|| format!("Failed creating private stage dir {}", private_dir.display()))?;
    ensure_not_reparse_point(&private_dir)?;
    if enforce_admin_acl {
        antlane_core::engine::harden_admin_only_dir(&private_dir)
            .with_context(|| format!("Failed hardening ACL on {}", private_dir.display()))?;
    }

    let copy_res: Result<()> = (|| {
        for &name in ALLOWED_UPDATE_FILES {
            let src = canon_stage.join(name);
            if !src.exists() {
                continue;
            }
            ensure_existing_regular_file(&src)?;

            let Some(expected) = expected_hashes.get(&name.to_lowercase()) else {
                bail!("Missing --verify-sha256 digest for staged file {name}");
            };

            let dst = private_dir.join(name);
            fs::copy(&src, &dst)
                .with_context(|| format!("Failed staging {name} into protected directory"))?;
            let actual_hex = sha256_file_hex(&dst)?;
            if &actual_hex != expected {
                bail!(
                    "SHA-256 verification failed in protected staging for {name}: expected {expected}, got {actual_hex}"
                );
            }
        }
        Ok(())
    })();

    if let Err(err) = copy_res {
        let _ = fs::remove_dir_all(&private_dir);
        return Err(err);
    }

    Ok(private_dir)
}

fn query_process_exe_path(pid: u32) -> Option<PathBuf> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 || size == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(&buf[..size as usize])))
    }
}

fn is_exe_running_in_dir(target_dir: &Path, exe_name: &str, exclude_pid: Option<u32>) -> bool {
    let expected = normalize_path_key(&target_dir.join(exe_name));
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
                let pid = entry.th32ProcessID;
                if Some(pid) != exclude_pid {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                    if name.eq_ignore_ascii_case(exe_name) {
                        if let Some(exe_path) = query_process_exe_path(pid) {
                            if normalize_path_key(&exe_path) == expected {
                                found = true;
                                break;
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
        found
    }
}

fn wait_for_gui_exit(target_dir: &Path, wait_gui_pid: Option<u32>) -> Result<()> {
    if let Some(pid) = wait_gui_pid {
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                let res = WaitForSingleObject(handle, 15_000);
                CloseHandle(handle);
                if res != WAIT_OBJECT_0 {
                    warn!("Timed out waiting for GUI pid={pid} to exit");
                }
            }
        }
    }

    for _ in 0..20 {
        if !is_exe_running_in_dir(target_dir, "antlane.exe", None) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    bail!("Existing antlane.exe process did not exit in time; aborting update");
}

fn ipc_ping_blocking() -> bool {
    let Ok(rt) = tokio::runtime::Runtime::new() else {
        return false;
    };
    rt.block_on(async {
        matches!(
            tokio::time::timeout(
                Duration::from_millis(250),
                send_single_ipc_request(CONTROL_PIPE_NAME, &IpcRequest::Ping),
            )
            .await,
            Ok(Ok(IpcResponse::Pong))
        )
    })
}

fn ipc_shutdown_blocking() -> bool {
    let Ok(rt) = tokio::runtime::Runtime::new() else {
        return false;
    };
    rt.block_on(async {
        matches!(
            tokio::time::timeout(
                Duration::from_millis(800),
                send_single_ipc_request(CONTROL_PIPE_NAME, &IpcRequest::Shutdown),
            )
            .await,
            Ok(Ok(_))
        )
    })
}

#[derive(Debug, Clone, Copy)]
struct BackendServiceSnapshot {
    was_service_installed: bool,
    was_service_running: bool,
    was_standalone_daemon_running: bool,
}

fn ensure_service_binary_path(
    service: &windows_service::service::Service,
    expected_svc_exe: &Path,
) {
    let clean_svc_exe = strip_verbatim_prefix(expected_svc_exe);
    let Ok(cfg) = service.query_config() else {
        return;
    };
    let configured_exe = parse_service_binary_exe(&cfg.executable_path);
    if normalize_path_key(&configured_exe) == normalize_path_key(&clean_svc_exe) {
        return;
    }

    info!(
        "Updating AntlaneService binary path from {} to {}",
        configured_exe.display(),
        clean_svc_exe.display()
    );
    let updated = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: cfg.display_name,
        service_type: cfg.service_type,
        start_type: cfg.start_type,
        error_control: cfg.error_control,
        executable_path: clean_svc_exe,
        launch_arguments: vec![OsString::from("service")],
        dependencies: cfg.dependencies,
        account_name: None,
        account_password: None,
    };
    if let Err(e) = service.change_config(&updated) {
        warn!("Failed updating AntlaneService binary path: {e}");
    }
}

fn stop_backend_gracefully(target_dir: &Path) -> Result<BackendServiceSnapshot> {
    let self_pid = std::process::id();
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;

    let mut was_service_installed = false;
    let mut was_service_running = false;

    if let Ok(service) = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS
            | ServiceAccess::QUERY_CONFIG
            | ServiceAccess::CHANGE_CONFIG
            | ServiceAccess::STOP
            | ServiceAccess::START,
    ) {
        was_service_installed = true;
        if let Ok(st) = service.query_status() {
            was_service_running = matches!(
                st.current_state,
                ServiceState::Running | ServiceState::StartPending
            );
            if was_service_running || st.current_state == ServiceState::StopPending {
                info!("Stopping Windows service '{SERVICE_NAME}' for update (keeping WFP rules intact)...");
                let _ = service.stop();
                for _ in 0..80 {
                    if let Ok(cur) = service.query_status() {
                        if cur.current_state == ServiceState::Stopped {
                            break;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
    }

    let daemon_proc_alive = is_exe_running_in_dir(target_dir, "antlane-service.exe", Some(self_pid));
    let ipc_alive = ipc_ping_blocking();
    let was_standalone_daemon_running = !was_service_running && (daemon_proc_alive || ipc_alive);

    if daemon_proc_alive || ipc_alive {
        info!("Sending graceful IPC Shutdown to running daemon...");
        let _ = ipc_shutdown_blocking();
        for _ in 0..40 {
            let still_proc =
                is_exe_running_in_dir(target_dir, "antlane-service.exe", Some(self_pid));
            if !still_proc && !ipc_ping_blocking() {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    std::thread::sleep(Duration::from_millis(250));
    Ok(BackendServiceSnapshot {
        was_service_installed,
        was_service_running,
        was_standalone_daemon_running,
    })
}

fn stop_windivert_driver_best_effort() {
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return;
    };
    let Ok(driver) = manager.open_service(
        WINDIVERT_DRIVER_SERVICE,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP,
    ) else {
        return;
    };
    let Ok(st) = driver.query_status() else {
        return;
    };
    if matches!(
        st.current_state,
        ServiceState::Running | ServiceState::StartPending | ServiceState::StopPending
    ) {
        info!("Stopping WinDivert kernel driver service before replacing WinDivert64.sys...");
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

fn retry_io<F>(attempts: usize, delay: Duration, mut op: F) -> std::io::Result<()>
where
    F: FnMut() -> std::io::Result<()>,
{
    let mut last_err = None;
    for idx in 0..attempts {
        match op() {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if idx + 1 < attempts {
                    std::thread::sleep(delay);
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("retry_io failed")))
}

fn remove_file_with_retry(path: &Path, attempts: usize, delay: Duration) -> std::io::Result<()> {
    retry_io(attempts, delay, || match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    })
}

fn schedule_delete_on_reboot(path: &Path) {
    let wide = to_wide_null(path);
    unsafe {
        let _ = MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
    }
}

pub fn cleanup_stale_backups_in_exe_dir() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };
    for &name in ALLOWED_UPDATE_FILES {
        let bak = dir.join(format!("{name}.bak"));
        if bak.exists() && !is_reparse_point(&bak).unwrap_or(true) {
            let _ = remove_file_with_retry(&bak, 3, Duration::from_millis(100));
        }
    }
}

fn rollback_files(created_new: &[PathBuf], backups: &[(PathBuf, PathBuf)]) {
    for path in created_new.iter().rev() {
        let _ = remove_file_with_retry(path, 10, Duration::from_millis(200));
    }
    for (dest, bak) in backups.iter().rev() {
        if let Err(e) = remove_file_with_retry(dest, 10, Duration::from_millis(200)) {
            warn!("Failed removing partial file {} during rollback: {e}", dest.display());
        }
        if let Err(e) = retry_io(10, Duration::from_millis(200), || fs::rename(bak, dest)) {
            warn!(
                "Failed restoring backup {} -> {}: {}",
                bak.display(),
                dest.display(),
                e
            );
        }
    }
}

/// Replace allowlisted files from `private_stage_dir` into `canon_target` transactionally,
/// skipping byte-identical files and rolling back backups if any write fails.
fn replace_staged_files_with_hook<F>(
    canon_target: &Path,
    private_stage_dir: &Path,
    mut before_copy: F,
) -> Result<()>
where
    F: FnMut(&str) -> Result<()>,
{
    ensure_not_reparse_point(canon_target)?;
    ensure_not_reparse_point(private_stage_dir)?;

    let mut backups: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut created_new: Vec<PathBuf> = Vec::new();

    let result: Result<()> = (|| {
        for &name in ALLOWED_UPDATE_FILES {
            let stage_path = private_stage_dir.join(name);
            if !stage_path.exists() {
                continue;
            }
            ensure_existing_regular_file(&stage_path)?;

            let dest_path = canon_target.join(name);
            ensure_not_reparse_point(&dest_path)?;

            let stage_hash = sha256_file(&stage_path)?;

            if dest_path.is_file() {
                if let Ok(dest_hash) = sha256_file(&dest_path) {
                    if dest_hash == stage_hash {
                        info!("Skipping unchanged file: {name}");
                        continue;
                    }
                }
            }

            if name.eq_ignore_ascii_case("WinDivert64.sys") {
                stop_windivert_driver_best_effort();
            }

            before_copy(name)?;

            if dest_path.exists() {
                let bak_path = canon_target.join(format!("{name}.bak"));
                ensure_not_reparse_point(&bak_path)?;
                if bak_path.exists() {
                    let _ = remove_file_with_retry(&bak_path, 5, Duration::from_millis(150));
                }
                retry_io(20, Duration::from_millis(250), || {
                    fs::rename(&dest_path, &bak_path)
                })
                .with_context(|| {
                    format!(
                        "Failed moving existing file {} to backup {}",
                        dest_path.display(),
                        bak_path.display()
                    )
                })?;
                backups.push((dest_path.clone(), bak_path));
            } else {
                created_new.push(dest_path.clone());
            }

            retry_io(10, Duration::from_millis(200), || {
                fs::copy(&stage_path, &dest_path).map(|_| ())
            })
            .with_context(|| {
                format!(
                    "Failed copying staged file {} -> {}",
                    stage_path.display(),
                    dest_path.display()
                )
            })?;

            let installed_hash = sha256_file(&dest_path)?;
            if installed_hash != stage_hash {
                bail!(
                    "SHA-256 verification failed after copying {}",
                    dest_path.display()
                );
            }
            info!("Updated file: {name}");
        }
        Ok(())
    })();

    if let Err(err) = result {
        warn!("Update replacement failed ({err}); rolling back previous files...");
        rollback_files(&created_new, &backups);
        return Err(err);
    }

    for (_, bak) in backups {
        if remove_file_with_retry(&bak, 5, Duration::from_millis(150)).is_err() {
            schedule_delete_on_reboot(&bak);
        }
    }
    Ok(())
}

fn restart_backend_after_update(
    canon_target: &Path,
    snap: BackendServiceSnapshot,
) -> Result<()> {
    let clean_target = strip_verbatim_prefix(canon_target);

    if snap.was_service_installed && snap.was_service_running {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let service = manager.open_service(
            SERVICE_NAME,
            ServiceAccess::START
                | ServiceAccess::QUERY_STATUS
                | ServiceAccess::QUERY_CONFIG
                | ServiceAccess::CHANGE_CONFIG,
        )?;
        let expected_svc_exe = clean_target.join("antlane-service.exe");
        ensure_service_binary_path(&service, &expected_svc_exe);
        info!("Restarting Windows service '{SERVICE_NAME}'...");
        service.start(&[] as &[&str])?;
        for _ in 0..60 {
            if let Ok(st) = service.query_status() {
                if st.current_state == ServiceState::Running {
                    info!("Windows service '{SERVICE_NAME}' restarted.");
                    return Ok(());
                }
                if st.current_state == ServiceState::Stopped {
                    bail!("Windows service '{SERVICE_NAME}' stopped unexpectedly after restart.");
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        bail!("Timed out waiting for Windows service '{SERVICE_NAME}' to restart.");
    }

    if snap.was_standalone_daemon_running {
        let exe = clean_target.join("antlane-service.exe");
        info!("Relaunching standalone Antlane daemon: {}", exe.display());
        std::process::Command::new(&exe)
            .arg("daemon")
            .current_dir(&clean_target)
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
            .spawn()
            .with_context(|| format!("Failed starting daemon {}", exe.display()))?;
    }

    Ok(())
}

fn to_wide_null(s: &Path) -> Vec<u16> {
    let mut os = OsString::from(s.as_os_str());
    os.push("\0");
    use std::os::windows::ffi::OsStrExt;
    os.encode_wide().collect()
}

fn to_quoted_cmd_wide_null(exe_path: &Path) -> Vec<u16> {
    let mut cmd = OsString::from("\"");
    cmd.push(exe_path.as_os_str());
    cmd.push("\"\0");
    use std::os::windows::ffi::OsStrExt;
    cmd.encode_wide().collect()
}

/// Relaunch `antlane.exe` strictly under the active desktop shell's non-elevated token.
/// Never falls back to spawning WebView2 elevated as Administrator.
fn relaunch_gui_as_desktop_user(exe_path: &Path) -> Result<()> {
    let clean_exe = strip_verbatim_prefix(exe_path);
    ensure_existing_regular_file(&clean_exe)?;

    unsafe {
        let shell_hwnd = GetShellWindow();
        if shell_hwnd.is_null() {
            bail!("GetShellWindow returned null; refusing elevated GUI fallback");
        }
        let mut shell_pid: u32 = 0;
        GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
        if shell_pid == 0 {
            bail!("Shell PID is 0; refusing elevated GUI fallback");
        }

        let proc_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, shell_pid);
        if proc_handle.is_null() || proc_handle == INVALID_HANDLE_VALUE {
            let err = GetLastError();
            bail!("OpenProcess(shell) failed (win32={err}); refusing elevated GUI fallback");
        }
        let mut shell_token: HANDLE = std::ptr::null_mut();
        let ok_tok = OpenProcessToken(proc_handle, TOKEN_DUPLICATE, &mut shell_token);
        let tok_err = if ok_tok == 0 { GetLastError() } else { 0 };
        CloseHandle(proc_handle);
        if ok_tok == 0 || shell_token.is_null() {
            bail!("OpenProcessToken(shell) failed (win32={tok_err}); refusing elevated GUI fallback");
        }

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
            bail!("DuplicateTokenEx failed (win32={dup_err}); refusing elevated GUI fallback");
        }

        let mut env_block: *mut core::ffi::c_void = std::ptr::null_mut();
        let ok_env = CreateEnvironmentBlock(&mut env_block, primary_token, 0);
        if ok_env == 0 || env_block.is_null() {
            let err = GetLastError();
            CloseHandle(primary_token);
            bail!(
                "CreateEnvironmentBlock failed (win32={err}); refusing to launch GUI with elevated environment"
            );
        }

        let exe_w = to_wide_null(&clean_exe);
        let mut cmd_w = to_quoted_cmd_wide_null(&clean_exe);
        let dir_path = clean_exe.parent().unwrap_or_else(|| Path::new("."));
        let dir_w = to_wide_null(dir_path);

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
            bail!("CreateProcessWithTokenW failed (win32={proc_err}); refusing elevated GUI fallback");
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        Ok(())
    }
}

fn write_error_file_best_effort(error_file: Option<&Path>, msg: &str) {
    let Some(path) = error_file else {
        return;
    };
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if is_reparse_point(ancestor).unwrap_or(true) {
            return;
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if fs::create_dir_all(parent).is_err() {
                return;
            }
            if is_reparse_point(parent).unwrap_or(true) {
                return;
            }
        }
    }
    let Ok(mut file) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    else {
        return;
    };
    let Ok(meta) = file.metadata() else {
        return;
    };
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
        return;
    }
    let _ = file.write_all(msg.as_bytes());
}

pub fn run_apply_update(args: &[String]) -> Result<()> {
    let parsed = parse_args(args)?;
    let mut error_written = false;
    let res: Result<()> = (|| {
        let (canon_target, canon_stage) =
            validate_update_dirs(&parsed.target_dir, &parsed.stage_dir)?;
        let private_stage_dir = stage_to_private_admin_dir_at(
            &canon_stage,
            &private_stage_root(),
            &parsed.verify_sha256,
            true,
        )?;
        let _stage_guard = PrivateStageGuard(private_stage_dir.clone());

        info!(
            "Applying Antlane update: stage={} -> private={} -> target={}",
            canon_stage.display(),
            private_stage_dir.display(),
            canon_target.display()
        );

        wait_for_gui_exit(&canon_target, parsed.wait_gui_pid)?;
        let backend_snap = stop_backend_gracefully(&canon_target)?;

        let replace_res =
            replace_staged_files_with_hook(&canon_target, &private_stage_dir, |_| Ok(()));
        let restart_res = restart_backend_after_update(&canon_target, backend_snap);
        if let Err(ref e) = restart_res {
            warn!("Failed restarting backend after update: {e}");
        }

        let outcome = replace_res.and(restart_res);
        if let Err(ref err) = outcome {
            write_error_file_best_effort(parsed.error_file.as_deref(), &err.to_string());
            error_written = true;
        }

        if parsed.restart_gui {
            let gui_exe = strip_verbatim_prefix(&canon_target).join("antlane.exe");
            if let Err(e) = relaunch_gui_as_desktop_user(&gui_exe) {
                warn!("Failed relaunching GUI {}: {e}", gui_exe.display());
            }
        }

        outcome?;
        info!("Update applied successfully.");
        Ok(())
    })();

    if let Err(ref err) = res {
        if !error_written {
            write_error_file_best_effort(parsed.error_file.as_deref(), &err.to_string());
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "antlane_svc_upd_{label}_{}_{}",
            std::process::id(),
            nonce
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parse_args_supports_restart_flag_and_verify_sha256() {
        let h1 = "a".repeat(64);
        let h2 = "B".repeat(64);
        let args = vec![
            "--target-dir".into(),
            r"C:\Antlane".into(),
            "--stage-dir".into(),
            r"C:\Temp\stage".into(),
            "--wait-gui-pid".into(),
            "4242".into(),
            "--restart-gui".into(),
            "--verify-sha256".into(),
            format!("antlane.exe={h1}"),
            "--verify-sha256".into(),
            format!("antlane-service.exe={h2}"),
            "--verify-sha256".into(),
            format!("mihomo.exe={h1}"),
            "--verify-sha256".into(),
            format!("geoip.metadb={h2}"),
        ];
        let parsed = parse_args(&args).unwrap();
        assert!(parsed.restart_gui);
        assert_eq!(parsed.wait_gui_pid, Some(4242));
        assert_eq!(parsed.verify_sha256.get("antlane.exe"), Some(&h1));
        assert_eq!(
            parsed.verify_sha256.get("antlane-service.exe"),
            Some(&"b".repeat(64))
        );
        assert_eq!(parsed.verify_sha256.get("mihomo.exe"), Some(&h1));
        assert_eq!(
            parsed.verify_sha256.get("geoip.metadb"),
            Some(&"b".repeat(64))
        );

        let bad = vec![
            "--target-dir".into(),
            r"C:\Antlane".into(),
            "--stage-dir".into(),
            r"C:\Temp\stage".into(),
            "--verify-sha256".into(),
            format!("evil.exe={h1}"),
        ];
        assert!(parse_args(&bad).is_err());
    }

    #[test]
    fn parse_service_binary_exe_extracts_quoted_and_unquoted_paths() {
        assert_eq!(
            parse_service_binary_exe(Path::new(
                r#""C:\Program Files\Antlane\antlane-service.exe" service"#
            )),
            PathBuf::from(r"C:\Program Files\Antlane\antlane-service.exe")
        );
        assert_eq!(
            parse_service_binary_exe(Path::new(r"C:\Antlane\antlane-service.exe service")),
            PathBuf::from(r"C:\Antlane\antlane-service.exe")
        );
    }

    #[test]
    fn validate_update_dirs_rejects_same_or_nested_stage() {
        let target = make_temp_dir("target");
        let nested_stage = target.join("stage");
        fs::create_dir_all(&nested_stage).unwrap();
        fs::write(nested_stage.join("antlane.exe"), b"a").unwrap();
        fs::write(nested_stage.join("antlane-service.exe"), b"b").unwrap();

        assert!(validate_update_dirs(&target, &target).is_err());
        assert!(validate_update_dirs(&target, &nested_stage).is_err());

        let outside_stage = make_temp_dir("outside_stage");
        fs::write(outside_stage.join("antlane.exe"), b"a").unwrap();
        assert!(validate_update_dirs(&target, &outside_stage).is_err());

        fs::write(outside_stage.join("antlane-service.exe"), b"b").unwrap();
        assert!(validate_update_dirs(&target, &outside_stage).is_ok());

        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&outside_stage);
    }

    #[test]
    fn stage_to_private_admin_dir_verifies_hashes_and_rejects_tampering() {
        let stage = make_temp_dir("priv_stage");
        let priv_root = make_temp_dir("priv_root");
        let gui = b"gui-bin";
        let svc = b"svc-bin";
        fs::write(stage.join("antlane.exe"), gui).unwrap();
        fs::write(stage.join("antlane-service.exe"), svc).unwrap();

        let mut hashes = HashMap::new();
        hashes.insert("antlane.exe".into(), bytes_to_hex(&Sha256::digest(gui)));
        hashes.insert(
            "antlane-service.exe".into(),
            bytes_to_hex(&Sha256::digest(svc)),
        );

        let priv_dir = stage_to_private_admin_dir_at(&stage, &priv_root, &hashes, false).unwrap();
        assert!(priv_dir.join("antlane.exe").is_file());
        let _ = fs::remove_dir_all(&priv_dir);

        // Missing hash on non-binary allowlisted file must reject
        let readme = b"readme content";
        fs::write(stage.join("README.md"), readme).unwrap();
        assert!(stage_to_private_admin_dir_at(&stage, &priv_root, &hashes, false).is_err());

        // Adding valid hash for README.md must succeed
        hashes.insert("readme.md".into(), bytes_to_hex(&Sha256::digest(readme)));
        let priv_dir2 = stage_to_private_admin_dir_at(&stage, &priv_root, &hashes, false).unwrap();
        assert!(priv_dir2.join("README.md").is_file());
        let _ = fs::remove_dir_all(&priv_dir2);

        // Tampered hash must reject
        hashes.insert("antlane.exe".into(), "0".repeat(64));
        assert!(stage_to_private_admin_dir_at(&stage, &priv_root, &hashes, false).is_err());

        let _ = fs::remove_dir_all(&stage);
        let _ = fs::remove_dir_all(&priv_root);
    }

    #[test]
    fn strip_verbatim_prefix_handles_drive_unc_and_normal_paths() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\Program Files\Antlane")),
            PathBuf::from(r"C:\Program Files\Antlane")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\a.exe")),
            PathBuf::from(r"\\server\share\a.exe")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"C:\Antlane")),
            PathBuf::from(r"C:\Antlane")
        );
    }

    #[test]
    fn replace_staged_files_updates_changed_and_skips_identical() {
        let target = make_temp_dir("replace_target");
        let stage = make_temp_dir("replace_stage");

        fs::write(target.join("antlane.exe"), b"old-gui").unwrap();
        fs::write(target.join("antlane-service.exe"), b"old-svc").unwrap();
        fs::write(target.join("WinDivert.dll"), b"same-dll").unwrap();

        fs::write(stage.join("antlane.exe"), b"new-gui").unwrap();
        fs::write(stage.join("antlane-service.exe"), b"new-svc").unwrap();
        fs::write(stage.join("WinDivert.dll"), b"same-dll").unwrap();
        fs::write(stage.join("mihomo.exe"), b"new-mihomo").unwrap();
        fs::write(stage.join("geoip.metadb"), b"new-geoip").unwrap();
        fs::write(stage.join("README.md"), b"new-readme").unwrap();

        let mut touched = Vec::new();
        replace_staged_files_with_hook(&target, &stage, |name| {
            touched.push(name.to_string());
            Ok(())
        })
        .unwrap();

        assert_eq!(fs::read(target.join("antlane.exe")).unwrap(), b"new-gui");
        assert_eq!(
            fs::read(target.join("antlane-service.exe")).unwrap(),
            b"new-svc"
        );
        assert_eq!(fs::read(target.join("WinDivert.dll")).unwrap(), b"same-dll");
        assert_eq!(fs::read(target.join("mihomo.exe")).unwrap(), b"new-mihomo");
        assert_eq!(fs::read(target.join("geoip.metadb")).unwrap(), b"new-geoip");
        assert_eq!(fs::read(target.join("README.md")).unwrap(), b"new-readme");
        assert!(!touched.iter().any(|n| n == "WinDivert.dll"));
        assert!(!target.join("antlane.exe.bak").exists());

        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn replace_staged_files_rolls_back_on_error() {
        let target = make_temp_dir("rb_target");
        let stage = make_temp_dir("rb_stage");

        fs::write(target.join("antlane.exe"), b"orig-gui").unwrap();
        fs::write(target.join("antlane-service.exe"), b"orig-svc").unwrap();

        fs::write(stage.join("antlane.exe"), b"new-gui").unwrap();
        fs::write(stage.join("antlane-service.exe"), b"new-svc").unwrap();
        fs::write(stage.join("README.md"), b"new-readme").unwrap();

        let err = replace_staged_files_with_hook(&target, &stage, |name| {
            if name == "antlane-service.exe" {
                bail!("simulated failure");
            }
            Ok(())
        });
        assert!(err.is_err());

        assert_eq!(fs::read(target.join("antlane.exe")).unwrap(), b"orig-gui");
        assert_eq!(
            fs::read(target.join("antlane-service.exe")).unwrap(),
            b"orig-svc"
        );
        assert!(!target.join("README.md").exists());
        assert!(!target.join("antlane.exe.bak").exists());

        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&stage);
    }
}
