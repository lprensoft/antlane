use crate::ipc_server::send_single_ipc_request;
use antlane_common::{IpcRequest, IpcResponse, CONTROL_PIPE_NAME};
use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};
use windows_service::service::{
    ServiceAccess, ServiceConfig, ServiceInfo, ServiceStartType, ServiceState,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_DUPLICATE,
};
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessWithTokenW, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, STARTUPINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

const SERVICE_NAME: &str = "AntlaneService";
const WINDIVERT_DRIVER_SERVICE: &str = "WinDivert";
const TOKEN_MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const UNINSTALL_REG_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Antlane";

/// Allowlisted files from a release archive that `apply-update` may install into `target_dir`.
pub const ALLOWED_UPDATE_FILES: &[&str] = &[
    "antlane.exe",
    "antlane.com",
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
    "README.ru.md",
];

#[derive(Debug, Clone)]
struct ApplyUpdateArgs {
    target_dir: PathBuf,
    stage_dir: PathBuf,
    wait_gui_pid: Option<u32>,
    restart_gui: bool,
    verify_sha256: HashMap<String, String>,
    error_file: Option<PathBuf>,
    ready_file: Option<PathBuf>,
    new_version: Option<String>,
}

fn parse_new_version_arg(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() > 64 {
        bail!("Invalid --new-version: {raw}");
    }
    let bytes = stripped.as_bytes();
    if !bytes[0].is_ascii_digit()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        bail!("Invalid --new-version: {raw}");
    }
    Ok(stripped.to_string())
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
    let mut ready_file: Option<PathBuf> = None;
    let mut new_version: Option<String> = None;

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
            "--ready-file" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| anyhow!("Missing value for --ready-file"))?;
                ready_file = Some(PathBuf::from(val));
            }
            "--new-version" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| anyhow!("Missing value for --new-version"))?;
                new_version = Some(parse_new_version_arg(val)?);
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
        ready_file,
        new_version,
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

pub(crate) fn normalize_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\").to_lowercase();
    let stripped = raw
        .strip_prefix("\\\\?\\unc\\")
        .map(|rest| format!("\\\\{rest}"))
        .or_else(|| raw.strip_prefix("\\\\?\\").map(str::to_string))
        .unwrap_or(raw);
    stripped.trim_end_matches('\\').to_string()
}

pub(crate) fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest.get(..4).is_some_and(|p| p.eq_ignore_ascii_case(r"unc\")) {
            return PathBuf::from(format!(r"\\{}", &rest[4..]));
        }
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

pub(crate) fn parse_service_binary_exe_strict(raw: &Path) -> Result<PathBuf> {
    let s = raw.to_string_lossy();
    let trimmed_end = s.trim_end();
    if trimmed_end.is_empty() {
        bail!("Service ImagePath is empty");
    }
    if trimmed_end.starts_with(char::is_whitespace) {
        bail!("Service ImagePath has leading whitespace");
    }
    if let Some(rest) = trimmed_end.strip_prefix('"') {
        let Some(end_quote) = rest.find('"') else {
            bail!("Service ImagePath has an unclosed quote");
        };
        let exe_str = &rest[..end_quote];
        if exe_str.trim().is_empty()
            || exe_str.ends_with('\\')
            || !exe_str.to_ascii_lowercase().ends_with(".exe")
        {
            bail!(
                "Service ImagePath quoted target '{}' is not a valid .exe path",
                exe_str
            );
        }
        let tail = &rest[end_quote + 1..];
        if !tail.is_empty() && !tail.starts_with(char::is_whitespace) {
            bail!(
                "Service ImagePath has unexpected trailing text '{}' after closing quote",
                tail
            );
        }
        return Ok(PathBuf::from(exe_str));
    }

    let (first_token, _tail) = match trimmed_end.find(char::is_whitespace) {
        Some(idx) => (&trimmed_end[..idx], Some(&trimmed_end[idx..])),
        None => (trimmed_end, None),
    };
    if first_token.contains('"') {
        bail!(
            "Service ImagePath unquoted token '{}' contains a quote",
            first_token
        );
    }
    if !first_token.to_ascii_lowercase().ends_with(".exe") {
        bail!(
            "Service ImagePath '{}' is ambiguous or does not end with .exe",
            first_token
        );
    }
    Ok(PathBuf::from(first_token))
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

trait ServiceConfigHandle {
    fn query_config(&self) -> Result<ServiceConfig>;
    fn change_config(&self, info: &ServiceInfo) -> Result<()>;
}

impl ServiceConfigHandle for windows_service::service::Service {
    fn query_config(&self) -> Result<ServiceConfig> {
        self.query_config().map_err(Into::into)
    }

    fn change_config(&self, info: &ServiceInfo) -> Result<()> {
        self.change_config(info).map_err(Into::into)
    }
}

fn ensure_service_binary_path_with<H: ServiceConfigHandle>(
    service: &H,
    expected_svc_exe: &Path,
    validate_binary: impl Fn(&Path) -> Result<()>,
) -> Result<()> {
    let clean_svc_exe = strip_verbatim_prefix(expected_svc_exe);
    validate_binary(&clean_svc_exe)?;
    let expected_key = normalize_path_key(&clean_svc_exe);

    let cfg = service
        .query_config()
        .context("Failed querying AntlaneService configuration before restart")?;
    let already_matches = match parse_service_binary_exe_strict(&cfg.executable_path) {
        Ok(configured_exe) => normalize_path_key(&configured_exe) == expected_key,
        Err(err) => {
            warn!(
                "Existing AntlaneService ImagePath '{}' is invalid or ambiguous ({err}); rewriting configuration before restart",
                cfg.executable_path.display()
            );
            false
        }
    };

    if !already_matches {
        info!(
            "Updating AntlaneService binary path from {} to {}",
            cfg.executable_path.display(),
            clean_svc_exe.display()
        );
        let updated = ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: cfg.display_name,
            service_type: cfg.service_type,
            start_type: cfg.start_type,
            error_control: cfg.error_control,
            executable_path: clean_svc_exe.clone(),
            launch_arguments: vec![OsString::from("service")],
            dependencies: cfg.dependencies,
            account_name: None,
            account_password: None,
        };
        service
            .change_config(&updated)
            .context("Failed updating AntlaneService binary path before restart")?;
    }

    let verified_cfg = service
        .query_config()
        .context("Failed re-reading AntlaneService configuration before restart")?;
    let verified_exe = parse_service_binary_exe_strict(&verified_cfg.executable_path).map_err(|err| {
        anyhow!(
            "Refusing to start AntlaneService: verified SCM ImagePath '{}' is invalid or ambiguous ({err})",
            verified_cfg.executable_path.display()
        )
    })?;
    if normalize_path_key(&verified_exe) != expected_key {
        bail!(
            "Refusing to start AntlaneService: SCM ImagePath '{}' does not point to validated executable '{}'",
            verified_exe.display(),
            clean_svc_exe.display()
        );
    }
    validate_binary(&verified_exe)?;
    Ok(())
}

fn ensure_service_binary_path(
    service: &windows_service::service::Service,
    expected_svc_exe: &Path,
) -> Result<()> {
    ensure_service_binary_path_with(
        service,
        expected_svc_exe,
        crate::service_security::validate_service_binary_security,
    )
}

fn reconcile_stopped_service_registration_with<H: ServiceConfigHandle>(
    service: &H,
    expected_svc_exe: &Path,
    validate_binary: impl Fn(&Path) -> Result<()>,
    disable_unsafe_service: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let clean_svc_exe = strip_verbatim_prefix(expected_svc_exe);
    let expected_key = normalize_path_key(&clean_svc_exe);

    let cfg = service
        .query_config()
        .context("Failed querying stopped AntlaneService configuration before completing update")?;
    if cfg.start_type == ServiceStartType::Disabled {
        return Ok(());
    }

    let existing_exe = parse_service_binary_exe_strict(&cfg.executable_path);
    let existing_is_safe = existing_exe
        .as_ref()
        .is_ok_and(|exe| validate_binary(exe).is_ok());

    if validate_binary(&clean_svc_exe).is_ok() {
        let already_matches = existing_exe
            .as_ref()
            .is_ok_and(|exe| normalize_path_key(exe) == expected_key);
        if existing_is_safe && already_matches {
            return Ok(());
        }
        if let Err(err) =
            ensure_service_binary_path_with(service, &clean_svc_exe, &validate_binary)
        {
            if !existing_is_safe {
                if let Err(disable_err) = disable_unsafe_service() {
                    return Err(anyhow!(
                        "{err}; additionally failed disabling unsafe stopped AntlaneService: {disable_err}"
                    ));
                }
            }
            return Err(err);
        }
        return Ok(());
    }

    if !existing_is_safe {
        warn!(
            "Stopped service '{}' has unsafe or ambiguous ImagePath '{}' and update target '{}' is not a protected service path; disabling service auto-start before completing update",
            SERVICE_NAME,
            cfg.executable_path.display(),
            clean_svc_exe.display()
        );
        disable_unsafe_service().context(
            "Failed disabling unsafe stopped AntlaneService before completing update",
        )?;
        let verified_cfg = service.query_config().context(
            "Failed re-reading AntlaneService configuration after disabling unsafe service",
        )?;
        if verified_cfg.start_type != ServiceStartType::Disabled {
            bail!(
                "Refusing to commit update: unsafe AntlaneService start type is {:?} instead of Disabled",
                verified_cfg.start_type
            );
        }
    }

    Ok(())
}

fn reconcile_stopped_service_registration(
    service: &windows_service::service::Service,
    expected_svc_exe: &Path,
) -> Result<()> {
    reconcile_stopped_service_registration_with(
        service,
        expected_svc_exe,
        crate::service_security::validate_service_binary_security,
        crate::disable_existing_service_if_unsafe,
    )
}

fn stop_backend_gracefully(target_dir: &Path) -> Result<BackendServiceSnapshot> {
    let self_pid = std::process::id();
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;

    let mut was_service_installed = false;
    let mut was_service_running = false;

    match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS
            | ServiceAccess::QUERY_CONFIG
            | ServiceAccess::CHANGE_CONFIG
            | ServiceAccess::STOP
            | ServiceAccess::START,
    ) {
        Ok(service) => {
            was_service_installed = true;
            let st = service
                .query_status()
                .context("Failed querying AntlaneService status before update")?;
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
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {}
        Err(e) => {
            return Err(anyhow!("Failed opening AntlaneService before update: {e}"));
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

fn replace_file_atomic(src: &Path, dest: &Path) -> std::io::Result<()> {
    let src_w = to_wide_null(src);
    let dest_w = to_wide_null(dest);
    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dest_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn txn_lock_filename(txn_tag: &str) -> String {
    format!(".antlane-{txn_tag}.lock")
}

struct UpdateTxnLock {
    file: Option<File>,
    path: PathBuf,
    keep_file_on_drop: bool,
}

impl UpdateTxnLock {
    fn acquire(dir: &Path, txn_tag: &str) -> Result<Self> {
        let path = dir.join(txn_lock_filename(txn_tag));
        ensure_not_reparse_point(&path)?;
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .share_mode(0)
            .open(&path)
            .with_context(|| format!("Failed acquiring update transaction lock {}", path.display()))?;
        let _ = writeln!(file, "ACTIVE {txn_tag}");
        let _ = file.flush();
        Ok(Self {
            file: Some(file),
            path,
            keep_file_on_drop: false,
        })
    }

    fn release(mut self) {
        self.release_inner();
    }

    fn mark_retained_and_close(mut self) {
        if let Some(ref mut file) = self.file {
            // Overwrite the pre-allocated header in-place so retention succeeds even if the disk is full.
            if file.seek(SeekFrom::Start(0)).is_ok() {
                let _ = file.write_all(b"RETAIN\n");
                let _ = file.flush();
            }
        }
        self.keep_file_on_drop = true;
        let _ = self.file.take();
    }

    fn release_inner(&mut self) {
        // Drop the exclusive file handle before deleting the lock file on Windows.
        let _ = self.file.take();
        if !self.keep_file_on_drop {
            let _ = remove_file_with_retry(&self.path, 3, Duration::from_millis(50));
        }
    }
}

impl Drop for UpdateTxnLock {
    fn drop(&mut self) {
        self.release_inner();
    }
}

fn is_lock_file_retained(lock_path: &Path) -> bool {
    if !lock_path.exists() {
        return false;
    }
    if is_reparse_point(lock_path).unwrap_or(true) {
        return true;
    }
    match fs::read(lock_path) {
        Ok(bytes) => bytes.starts_with(b"RETAIN"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

fn is_lock_file_active(lock_path: &Path) -> bool {
    if !lock_path.exists() {
        return false;
    }
    if is_reparse_point(lock_path).unwrap_or(true) {
        return true;
    }
    match OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(lock_path)
    {
        Ok(_unlocked) => false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

fn is_txn_lock_filename(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.starts_with(".antlane-upd-") && lower.ends_with(".lock")
}

fn extract_backup_txn_tag(file_name: &str) -> Option<Option<String>> {
    let lower_file = file_name.to_ascii_lowercase();
    for &name in ALLOWED_UPDATE_FILES {
        let lower_name = name.to_ascii_lowercase();
        if lower_file == format!("{lower_name}.bak") {
            return Some(None);
        }
        let prefix = format!("{lower_name}.");
        if let Some(rest) = lower_file.strip_prefix(&prefix) {
            if let Some(tag) = rest.strip_suffix(".bak") {
                if tag.starts_with("upd-") && tag.len() > 4 {
                    return Some(Some(tag.to_string()));
                }
            }
        }
    }
    None
}

fn backup_keep_marker_path(bak_path: &Path) -> PathBuf {
    let mut os = bak_path.as_os_str().to_os_string();
    os.push(".keep");
    PathBuf::from(os)
}

fn parse_keep_marker_backup_name(file_name: &str) -> Option<&str> {
    let bytes = file_name.as_bytes();
    if bytes.len() <= 5 || !bytes[bytes.len() - 5..].eq_ignore_ascii_case(b".keep") {
        return None;
    }
    let bak_name = &file_name[..bytes.len() - 5];
    if extract_backup_txn_tag(bak_name).is_some() {
        Some(bak_name)
    } else {
        None
    }
}

fn mark_unrecovered_backups_for_retention_with<FWrite>(
    backups: &[PathBuf],
    mut write_marker: FWrite,
) -> Vec<String>
where
    FWrite: FnMut(&Path, &str) -> std::io::Result<()>,
{
    let mut errors = Vec::new();
    for bak in backups {
        if !bak.is_file() || is_reparse_point(bak).unwrap_or(true) {
            continue;
        }
        let marker = backup_keep_marker_path(bak);
        if is_reparse_point(&marker).unwrap_or(true) {
            warn!(
                "Refusing to write retention marker on reparse point {}",
                marker.display()
            );
            errors.push(format!(
                "保留标记 {} 为重解析点，拒绝写入（已锁定备份文件保护）",
                marker.display()
            ));
            continue;
        }
        if let Err(e) = write_marker(
            &marker,
            "Preserved by Antlane updater after partial rollback failure.\n",
        ) {
            warn!(
                "Failed writing retention marker {} for unrecovered backup {}: {}",
                marker.display(),
                bak.display(),
                e
            );
            errors.push(format!(
                "写入未恢复备份 {} 的保留标记失败（{e}）",
                bak.display()
            ));
        }
    }
    errors
}

fn cleanup_stale_backups_in_dir(dir: &Path, stale_after: Duration) {
    cleanup_stale_backups_in_dir_with_probe(dir, stale_after, is_lock_file_active);
}

fn cleanup_stale_backups_in_dir_with_probe<FProbe>(
    dir: &Path,
    stale_after: Duration,
    probe_lock_active: FProbe,
) where
    FProbe: FnMut(&Path) -> bool,
{
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let collected: Vec<std::io::Result<PathBuf>> =
        entries.map(|item| item.map(|entry| entry.path())).collect();
    cleanup_stale_backups_with_entries_and_probe(dir, collected, stale_after, probe_lock_active);
}

fn cleanup_stale_backups_with_entries_and_probe<FProbe>(
    dir: &Path,
    entries: Vec<std::io::Result<PathBuf>>,
    stale_after: Duration,
    mut probe_lock_active: FProbe,
) where
    FProbe: FnMut(&Path) -> bool,
{
    let mut scan_complete = true;
    let mut all_paths: Vec<PathBuf> = Vec::new();
    for item in entries {
        match item {
            Ok(path) => all_paths.push(path),
            Err(e) => {
                scan_complete = false;
                warn!("Incomplete directory entry while scanning backups in {}: {}", dir.display(), e);
            }
        }
    }
    let mut any_active_txn = false;
    let mut inactive_locks: Vec<(PathBuf, SystemTime)> = Vec::new();
    for path in &all_paths {
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_txn_lock_filename(file_name) {
            continue;
        }
        if is_lock_file_active(path) {
            any_active_txn = true;
        } else if let Ok(meta) = fs::symlink_metadata(path) {
            if let Ok(m) = meta.modified() {
                inactive_locks.push((path.clone(), m));
            }
        }
    }

    let now = SystemTime::now();
    let mut remaining_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
    for path in &all_paths {
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(txn_tag_opt) = extract_backup_txn_tag(file_name) else {
            continue;
        };
        match is_reparse_point(path) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => {
                scan_complete = false;
                if let Some(txn_tag) = txn_tag_opt {
                    remaining_tags.insert(txn_tag);
                }
                continue;
            }
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            scan_complete = false;
            if let Some(txn_tag) = txn_tag_opt {
                remaining_tags.insert(txn_tag);
            }
            continue;
        };
        if !meta.is_file() {
            continue;
        }

        let is_stale = match txn_tag_opt {
            Some(ref txn_tag) => {
                let lock_path = dir.join(txn_lock_filename(txn_tag));
                if probe_lock_active(&lock_path) {
                    remaining_tags.insert(txn_tag.clone());
                    continue;
                }
                // Re-check both the RETAIN lock marker and .keep marker AFTER confirming the exclusive lock
                // is released, preventing the race where rollback creates the marker just before unlocking.
                if is_lock_file_retained(&lock_path) || backup_keep_marker_path(path).exists() {
                    remaining_tags.insert(txn_tag.clone());
                    continue;
                }
                let ref_time = fs::symlink_metadata(&lock_path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .or_else(|| meta.modified().ok());
                ref_time
                    .map(|m| now.duration_since(m).unwrap_or(Duration::ZERO) >= stale_after)
                    .unwrap_or(false)
            }
            None => {
                if any_active_txn || backup_keep_marker_path(path).exists() {
                    continue;
                }
                meta.modified()
                    .map(|m| now.duration_since(m).unwrap_or(Duration::ZERO) >= stale_after)
                    .unwrap_or(false)
            }
        };

        if is_stale {
            if remove_file_with_retry(path, 3, Duration::from_millis(100)).is_err() {
                if let Some(txn_tag) = txn_tag_opt {
                    remaining_tags.insert(txn_tag);
                }
            }
        } else if let Some(txn_tag) = txn_tag_opt {
            remaining_tags.insert(txn_tag);
        }
    }

    if !scan_complete {
        return;
    }

    for path in &all_paths {
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(bak_name) = parse_keep_marker_backup_name(file_name) else {
            continue;
        };
        if !dir.join(bak_name).exists() && !is_reparse_point(path).unwrap_or(true) {
            let _ = remove_file_with_retry(path, 2, Duration::from_millis(50));
        }
    }

    for (lock_path, lock_mtime) in inactive_locks {
        let Some(file_name) = lock_path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower = file_name.to_ascii_lowercase();
        let tag = lower
            .strip_prefix(".antlane-")
            .and_then(|s| s.strip_suffix(".lock"))
            .unwrap_or("");
        if !remaining_tags.contains(tag)
            && !is_lock_file_active(&lock_path)
            && (is_lock_file_retained(&lock_path)
                || now.duration_since(lock_mtime).unwrap_or(Duration::ZERO) >= stale_after)
        {
            let _ = remove_file_with_retry(&lock_path, 2, Duration::from_millis(50));
        }
    }
}

pub fn cleanup_stale_backups_in_exe_dir() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };
    cleanup_stale_backups_in_dir(dir, Duration::from_secs(600));
}

#[derive(Debug, Default)]
struct RollbackReport {
    restored: Vec<PathBuf>,
    removed_new: Vec<PathBuf>,
    unrecovered_backups: Vec<PathBuf>,
    failures: Vec<String>,
}

impl RollbackReport {
    fn is_complete(&self) -> bool {
        self.failures.is_empty()
    }

    fn failure_summary(&self) -> String {
        self.failures.join("; ")
    }
}

fn rollback_files(created_new: &[PathBuf], backups: &[(PathBuf, PathBuf)]) -> RollbackReport {
    let mut report = RollbackReport::default();
    for path in created_new.iter().rev() {
        if !path.exists() {
            continue;
        }
        match remove_file_with_retry(path, 10, Duration::from_millis(200)) {
            Ok(()) => report.removed_new.push(path.clone()),
            Err(e) => {
                warn!("Failed removing newly added file {} during rollback: {e}", path.display());
                report.failures.push(format!("删除新增文件 {} 失败: {e}", path.display()));
            }
        }
    }
    for (dest, bak) in backups.iter().rev() {
        if !bak.is_file() || is_reparse_point(bak).unwrap_or(true) {
            warn!(
                "Backup {} is missing or unsafe during rollback; preserving existing {}",
                bak.display(),
                dest.display()
            );
            report.failures.push(format!(
                "备份文件 {} 缺失或不可恢复（保留现有 {}）",
                bak.display(),
                dest.display()
            ));
            continue;
        }
        match retry_io(10, Duration::from_millis(200), || {
            replace_file_atomic(bak, dest)
        }) {
            Ok(()) => report.restored.push(dest.clone()),
            Err(e) => {
                warn!(
                    "Failed restoring backup {} -> {}: {}",
                    bak.display(),
                    dest.display(),
                    e
                );
                if bak.is_file() && !is_reparse_point(bak).unwrap_or(true) {
                    report.unrecovered_backups.push(bak.clone());
                }
                report.failures.push(format!(
                    "恢复 {} -> {} 失败: {}",
                    bak.display(),
                    dest.display(),
                    e
                ));
            }
        }
    }
    report
}

fn finalize_rollback_with_marker_writer<FWrite>(
    created_new: &[PathBuf],
    backups: &[(PathBuf, PathBuf)],
    txn_lock: UpdateTxnLock,
    write_marker: FWrite,
) -> RollbackReport
where
    FWrite: FnMut(&Path, &str) -> std::io::Result<()>,
{
    let mut report = rollback_files(created_new, backups);
    // Persist retention markers for still-intact unrecovered backups BEFORE releasing the txn lock,
    // so any background cleanup sees either the active lock, RETAIN lock, or .keep marker with zero gap.
    let marker_errors =
        mark_unrecovered_backups_for_retention_with(&report.unrecovered_backups, write_marker);
    if marker_errors.is_empty() {
        txn_lock.release();
    } else {
        report.failures.extend(marker_errors);
        // Without a verified .keep marker, keep the lock file on disk with a RETAIN header
        // so background cleanup refuses to delete unrecovered backups even when stale_after elapses.
        txn_lock.mark_retained_and_close();
    }
    report
}

fn finalize_rollback(
    created_new: &[PathBuf],
    backups: &[(PathBuf, PathBuf)],
    txn_lock: UpdateTxnLock,
) -> RollbackReport {
    finalize_rollback_with_marker_writer(created_new, backups, txn_lock, |p, body| {
        fs::write(p, body)
    })
}

struct ReplacedFilesTxn {
    created_new: Vec<PathBuf>,
    backups: Vec<(PathBuf, PathBuf)>,
    txn_lock: UpdateTxnLock,
}

impl ReplacedFilesTxn {
    fn commit(self) {
        for (_, bak) in self.backups {
            let marker = backup_keep_marker_path(&bak);
            let _ = remove_file_with_retry(&marker, 2, Duration::from_millis(50));
            if remove_file_with_retry(&bak, 5, Duration::from_millis(150)).is_err() {
                schedule_delete_on_reboot(&bak);
            }
        }
        self.txn_lock.release();
    }

    fn rollback(self) -> RollbackReport {
        finalize_rollback(&self.created_new, &self.backups, self.txn_lock)
    }
}

#[derive(Debug)]
struct ReplaceStageError {
    cause: anyhow::Error,
    rollback: RollbackReport,
}

/// Replace allowlisted files from `private_stage_dir` into `canon_target` transactionally,
/// skipping byte-identical files and returning the backup transaction handle so callers
/// can commit backups only after the restarted backend is verified healthy.
fn replace_staged_files_with_hook<F>(
    canon_target: &Path,
    private_stage_dir: &Path,
    mut before_copy: F,
) -> std::result::Result<ReplacedFilesTxn, ReplaceStageError>
where
    F: FnMut(&str) -> Result<()>,
{
    if let Err(cause) = ensure_not_reparse_point(canon_target).and_then(|()| ensure_not_reparse_point(private_stage_dir)) {
        return Err(ReplaceStageError {
            cause,
            rollback: RollbackReport::default(),
        });
    }

    let mut backups: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut created_new: Vec<PathBuf> = Vec::new();
    let txn_tag = format!(
        "upd-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let txn_lock = match UpdateTxnLock::acquire(canon_target, &txn_tag) {
        Ok(lock) => lock,
        Err(cause) => {
            return Err(ReplaceStageError {
                cause,
                rollback: RollbackReport::default(),
            });
        }
    };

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
                let bak_path = canon_target.join(format!("{name}.{txn_tag}.bak"));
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
        let rollback = finalize_rollback(&created_new, &backups, txn_lock);
        return Err(ReplaceStageError {
            cause: err,
            rollback,
        });
    }

    Ok(ReplacedFilesTxn {
        created_new,
        backups,
        txn_lock,
    })
}

fn apply_update_with_restart<FReplace, FRestart, FBeforeRollback>(
    replace_fn: FReplace,
    mut restart_fn: FRestart,
    mut before_rollback_fn: FBeforeRollback,
) -> Result<()>
where
    FReplace: FnOnce() -> std::result::Result<ReplacedFilesTxn, ReplaceStageError>,
    FRestart: FnMut() -> Result<()>,
    FBeforeRollback: FnMut(),
{
    let txn = match replace_fn() {
        Ok(txn) => txn,
        Err(replace_err) => {
            warn!(
                "Update file replacement failed ({}); restarting previous backend...",
                replace_err.cause
            );
            let restart_res = restart_fn();
            if replace_err.rollback.is_complete() {
                match restart_res {
                    Ok(()) => bail!(
                        "更新文件替换失败，已自动回滚并恢复旧版本运行: {}",
                        replace_err.cause
                    ),
                    Err(rb_err) => bail!(
                        "更新文件替换失败（{}），已回滚旧文件但重启旧版本失败: {rb_err}",
                        replace_err.cause
                    ),
                }
            } else {
                let rb_failures = replace_err.rollback.failure_summary();
                match restart_res {
                    Ok(()) => bail!(
                        "更新文件替换失败（{}）；部分文件回滚失败（{}），安装目录可能处于混合版本状态（后台已启动，但并非完整旧版本）",
                        replace_err.cause,
                        rb_failures
                    ),
                    Err(rb_err) => bail!(
                        "更新文件替换失败（{}）；部分文件回滚失败（{}），且重启后台失败: {rb_err}",
                        replace_err.cause,
                        rb_failures
                    ),
                }
            }
        }
    };
    match restart_fn() {
        Ok(()) => {
            txn.commit();
            Ok(())
        }
        Err(restart_err) => {
            warn!(
                "New backend failed startup verification ({restart_err}); rolling back backups..."
            );
            before_rollback_fn();
            let rb_report = txn.rollback();
            let restart_res = restart_fn();
            if rb_report.is_complete() {
                match restart_res {
                    Ok(()) => bail!(
                        "新版本后台启动失败，已自动回滚并恢复旧版本运行: {restart_err}"
                    ),
                    Err(rb_err) => bail!(
                        "新版本后台启动失败（{restart_err}），已回滚旧文件但重启旧版本失败: {rb_err}"
                    ),
                }
            } else {
                let rb_failures = rb_report.failure_summary();
                match restart_res {
                    Ok(()) => bail!(
                        "新版本后台启动失败（{restart_err}）；部分文件回滚失败（{rb_failures}），安装目录可能处于混合版本状态（后台已启动，但并非完整旧版本）"
                    ),
                    Err(rb_err) => bail!(
                        "新版本后台启动失败（{restart_err}）；部分文件回滚失败（{rb_failures}），且重启后台失败: {rb_err}"
                    ),
                }
            }
        }
    }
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
        if let Err(err) = ensure_service_binary_path(&service, &expected_svc_exe) {
            drop(service);
            drop(manager);
            if let Err(disable_err) = crate::disable_existing_service_if_unsafe() {
                return Err(anyhow!(
                    "{err}; additionally failed disabling unsafe AntlaneService auto-start: {disable_err}"
                ));
            }
            return Err(err);
        }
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

    if snap.was_service_installed && !snap.was_service_running {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        match manager.open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG,
        ) {
            Ok(service) => {
                let expected_svc_exe = clean_target.join("antlane-service.exe");
                reconcile_stopped_service_registration(&service, &expected_svc_exe)?;
            }
            Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {}
            Err(e) => {
                return Err(anyhow!(
                    "Failed opening stopped AntlaneService before completing update: {e}"
                ));
            }
        }
    }

    if snap.was_standalone_daemon_running {
        let exe = clean_target.join("antlane-service.exe");
        info!("Relaunching standalone Antlane daemon: {}", exe.display());
        let mut child = std::process::Command::new(&exe)
            .arg("daemon")
            .current_dir(&clean_target)
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
            .spawn()
            .with_context(|| format!("Failed starting daemon {}", exe.display()))?;
        for _ in 0..40 {
            if ipc_ping_blocking() {
                info!("Standalone Antlane daemon restarted and IPC is ready.");
                return Ok(());
            }
            if let Some(status) = child.try_wait()? {
                bail!(
                    "Standalone Antlane daemon {} exited prematurely with status {}",
                    exe.display(),
                    status
                );
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        bail!(
            "Timed out waiting for standalone Antlane daemon {} IPC readiness.",
            exe.display()
        );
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

fn write_status_file_best_effort(target_file: Option<&Path>, content: &str) {
    let Some(path) = target_file else {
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
    let _ = file.write_all(content.as_bytes());
}

fn write_error_file_best_effort(error_file: Option<&Path>, msg: &str) {
    write_status_file_best_effort(error_file, msg);
}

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

fn str_to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn encode_reg_sz_bytes(value: &str) -> Vec<u8> {
    let wide = str_to_wide_null(value);
    let mut bytes = Vec::with_capacity(wide.len() * std::mem::size_of::<u16>());
    for unit in wide {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn decode_reg_sz_bytes(buf: &[u8]) -> String {
    let units: Vec<u16> = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn query_reg_string(hkey: HKEY, value_name: &str) -> Result<Option<String>> {
    let value_w = str_to_wide_null(value_name);
    let mut val_type: REG_VALUE_TYPE = 0;
    let mut size_bytes: u32 = 0;
    let res = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            std::ptr::null_mut(),
            &mut size_bytes,
        )
    };
    if res == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if res != ERROR_SUCCESS && res != ERROR_MORE_DATA {
        bail!("RegQueryValueExW({value_name}) size query failed (win32={res})");
    }
    if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
        return Ok(None);
    }
    let mut buf = vec![0u8; size_bytes as usize];
    let res2 = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            buf.as_mut_ptr(),
            &mut size_bytes,
        )
    };
    if res2 != ERROR_SUCCESS {
        bail!("RegQueryValueExW({value_name}) read failed (win32={res2})");
    }
    buf.truncate(size_bytes as usize);
    Ok(Some(decode_reg_sz_bytes(&buf)))
}

fn set_reg_string(hkey: HKEY, value_name: &str, value: &str) -> Result<()> {
    let value_w = str_to_wide_null(value_name);
    let bytes = encode_reg_sz_bytes(value);
    let res = unsafe {
        RegSetValueExW(
            hkey,
            value_w.as_ptr(),
            0,
            REG_SZ,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    if res != ERROR_SUCCESS {
        bail!("RegSetValueExW({value_name}) failed (win32={res})");
    }
    Ok(())
}

fn set_reg_dword(hkey: HKEY, value_name: &str, value: u32) -> Result<()> {
    let value_w = str_to_wide_null(value_name);
    let bytes = value.to_le_bytes();
    let res = unsafe {
        RegSetValueExW(
            hkey,
            value_w.as_ptr(),
            0,
            REG_DWORD,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    if res != ERROR_SUCCESS {
        bail!("RegSetValueExW({value_name}) failed (win32={res})");
    }
    Ok(())
}

fn compute_dir_size_kib(dir: &Path) -> u32 {
    let mut total_bytes: u64 = 0;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let is_installed_file = name.eq_ignore_ascii_case("uninstall.exe")
                || ALLOWED_UPDATE_FILES
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(name));
            if !is_installed_file {
                continue;
            }
            total_bytes = total_bytes.saturating_add(meta.len());
        }
    }
    (total_bytes.saturating_add(1023) / 1024).min(u32::MAX as u64) as u32
}

trait UninstallRegHandle {
    fn query_install_location(&self) -> Result<Option<String>>;
    fn write_version_and_size(&mut self, version: &str, size_kib: u32) -> Result<()>;
}

struct Win32UninstallRegHandle(RegKeyGuard);

impl UninstallRegHandle for Win32UninstallRegHandle {
    fn query_install_location(&self) -> Result<Option<String>> {
        query_reg_string(self.0 .0, "InstallLocation")
    }

    fn write_version_and_size(&mut self, version: &str, size_kib: u32) -> Result<()> {
        set_reg_string(self.0 .0, "DisplayVersion", version)?;
        set_reg_dword(self.0 .0, "EstimatedSize", size_kib)
    }
}

fn sync_uninstall_registry_with_handle<H: UninstallRegHandle>(
    handle: &mut H,
    target_dir: &Path,
    new_version: &str,
) -> Result<bool> {
    let Some(install_location) = handle.query_install_location()? else {
        return Ok(false);
    };
    let clean_target = strip_verbatim_prefix(target_dir);
    if normalize_path_key(Path::new(&install_location)) != normalize_path_key(&clean_target) {
        return Ok(false);
    }

    let size_kib = compute_dir_size_kib(&clean_target);
    handle.write_version_and_size(new_version, size_kib)?;
    Ok(true)
}

fn sync_uninstall_registry_in_key(
    root_hkey: HKEY,
    subkey: &str,
    target_dir: &Path,
    new_version: &str,
) -> Result<bool> {
    let subkey_w = str_to_wide_null(subkey);
    let mut raw_hkey: HKEY = std::ptr::null_mut();
    let open_res = unsafe {
        RegOpenKeyExW(
            root_hkey,
            subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            &mut raw_hkey,
        )
    };
    if open_res == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if open_res != ERROR_SUCCESS {
        bail!("RegOpenKeyExW({subkey}) failed (win32={open_res})");
    }
    let mut handle = Win32UninstallRegHandle(RegKeyGuard(raw_hkey));
    sync_uninstall_registry_with_handle(&mut handle, target_dir, new_version)
}

fn sync_uninstall_registry_after_update(target_dir: &Path, new_version: Option<&str>) {
    let Some(ver) = new_version else {
        return;
    };
    match sync_uninstall_registry_in_key(
        HKEY_LOCAL_MACHINE,
        UNINSTALL_REG_SUBKEY,
        target_dir,
        ver,
    ) {
        Ok(true) => info!("Synchronized Windows Uninstall registry DisplayVersion={ver}"),
        Ok(false) => {}
        Err(e) => warn!("Failed synchronizing Windows Uninstall registry: {e}"),
    }
}

pub fn run_apply_update(args: &[String]) -> Result<()> {
    let parsed = parse_args(args)?;
    let mut error_written = false;
    let res: Result<()> = (|| {
        let _mutation_guard = crate::single_instance::FileMutationGuard::try_acquire()?;
        let (canon_target, canon_stage) =
            validate_update_dirs(&parsed.target_dir, &parsed.stage_dir)?;
        let private_stage_dir = stage_to_private_admin_dir_at(
            &canon_stage,
            &private_stage_root(),
            &parsed.verify_sha256,
            true,
        )?;
        let _stage_guard = PrivateStageGuard(private_stage_dir.clone());
        // Signal the waiting GUI only after acquiring the shared mutation lock and securing staging.
        write_status_file_best_effort(parsed.ready_file.as_deref(), "READY\n");

        info!(
            "Applying Antlane update: stage={} -> private={} -> target={}",
            canon_stage.display(),
            private_stage_dir.display(),
            canon_target.display()
        );

        wait_for_gui_exit(&canon_target, parsed.wait_gui_pid)?;
        let backend_snap = stop_backend_gracefully(&canon_target)?;

        let outcome = apply_update_with_restart(
            || replace_staged_files_with_hook(&canon_target, &private_stage_dir, |_| Ok(())),
            || restart_backend_after_update(&canon_target, backend_snap),
            || {
                let _ = stop_backend_gracefully(&canon_target);
            },
        );
        if let Err(ref err) = outcome {
            warn!("Update transaction failed: {err}");
            write_error_file_best_effort(parsed.error_file.as_deref(), &err.to_string());
            error_written = true;
        } else {
            sync_uninstall_registry_after_update(&canon_target, parsed.new_version.as_deref());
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
    fn parse_service_binary_exe_strict_validates_quoted_and_unambiguous_paths() {
        assert_eq!(
            parse_service_binary_exe_strict(Path::new(
                r#""C:\Program Files\Antlane\antlane-service.exe" service"#
            ))
            .unwrap(),
            PathBuf::from(r"C:\Program Files\Antlane\antlane-service.exe")
        );
        assert_eq!(
            parse_service_binary_exe_strict(Path::new(
                r#""C:\Program Files\Antlane\antlane-service.exe""#
            ))
            .unwrap(),
            PathBuf::from(r"C:\Program Files\Antlane\antlane-service.exe")
        );
        assert_eq!(
            parse_service_binary_exe_strict(Path::new(r"C:\Antlane\antlane-service.exe service"))
                .unwrap(),
            PathBuf::from(r"C:\Antlane\antlane-service.exe")
        );
        assert_eq!(
            parse_service_binary_exe_strict(Path::new(r"C:\Antlane\antlane-service.exe"))
                .unwrap(),
            PathBuf::from(r"C:\Antlane\antlane-service.exe")
        );

        for bad in [
            r"C:\Program Files\Antlane\antlane-service.exe service",
            r"C:\Program Files\Antlane\antlane-service.exe",
            r#""C:\Program Files\Antlane\antlane-service.exe service"#,
            r#""C:\Program Files\Antlane\antlane-service.exe"service"#,
            r#""C:\Program" Files\Antlane\antlane-service.exe"#,
            r#" "C:\Program Files\Antlane\antlane-service.exe" service"#,
            r#""" service"#,
            r"C:\Antlane\antlane-service service",
            r#"C:\Antlane\"antlane-service.exe""#,
            "   ",
        ] {
            assert!(
                parse_service_binary_exe_strict(Path::new(bad)).is_err(),
                "expected strict parser to reject '{bad}'"
            );
        }
    }

    #[test]
    fn ensure_service_binary_path_propagates_errors_rewrites_ambiguous_paths_and_rechecks_scm() {
        use std::cell::{Cell, RefCell};
        use std::collections::VecDeque;
        use windows_service::service::{ServiceErrorControl, ServiceStartType, ServiceType};

        struct MockServiceConfigHandle {
            query_results: RefCell<VecDeque<Result<ServiceConfig>>>,
            change_result: RefCell<Option<Result<()>>>,
            changed_infos: RefCell<Vec<ServiceInfo>>,
            change_calls: Cell<usize>,
        }

        impl MockServiceConfigHandle {
            fn make_cfg(executable_path: &str) -> ServiceConfig {
                ServiceConfig {
                    service_type: ServiceType::OWN_PROCESS,
                    start_type: ServiceStartType::AutoStart,
                    error_control: ServiceErrorControl::Normal,
                    executable_path: PathBuf::from(executable_path),
                    load_order_group: None,
                    tag_id: 0,
                    dependencies: vec![],
                    account_name: None,
                    display_name: OsString::from("Antlane Service"),
                }
            }
        }

        impl ServiceConfigHandle for MockServiceConfigHandle {
            fn query_config(&self) -> Result<ServiceConfig> {
                self.query_results
                    .borrow_mut()
                    .pop_front()
                    .expect("unexpected query_config call")
            }

            fn change_config(&self, info: &ServiceInfo) -> Result<()> {
                self.change_calls.set(self.change_calls.get() + 1);
                self.changed_infos.borrow_mut().push(info.clone());
                self.change_result
                    .borrow_mut()
                    .take()
                    .unwrap_or(Ok(()))
            }
        }

        let expected = Path::new(r"C:\Program Files\Antlane\antlane-service.exe");

        // 1. Fails immediately when target binary validation fails without touching SCM.
        let mock_never_touched = MockServiceConfigHandle {
            query_results: RefCell::new(VecDeque::new()),
            change_result: RefCell::new(None),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        let err = ensure_service_binary_path_with(&mock_never_touched, expected, |_| {
            bail!("unsafe target binary")
        })
        .unwrap_err();
        assert!(err.to_string().contains("unsafe target binary"));
        assert_eq!(mock_never_touched.change_calls.get(), 0);

        // 2. Propagates initial query_config failure without calling change_config.
        let mock_initial_query_fail = MockServiceConfigHandle {
            query_results: RefCell::new(VecDeque::from([Err(anyhow!("scm read denied"))])),
            change_result: RefCell::new(None),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        let err = ensure_service_binary_path_with(&mock_initial_query_fail, expected, |_| Ok(()))
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("Failed querying AntlaneService configuration before restart"));
        assert_eq!(mock_initial_query_fail.change_calls.get(), 0);

        // 3. Propagates change_config failure.
        let mock_change_fail = MockServiceConfigHandle {
            query_results: RefCell::new(VecDeque::from([Ok(
                MockServiceConfigHandle::make_cfg(r#""C:\Old\antlane-service.exe" service"#),
            )])),
            change_result: RefCell::new(Some(Err(anyhow!("scm write failed")))),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        let err =
            ensure_service_binary_path_with(&mock_change_fail, expected, |_| Ok(())).unwrap_err();
        assert!(err
            .to_string()
            .contains("Failed updating AntlaneService binary path before restart"));
        assert_eq!(mock_change_fail.change_calls.get(), 1);

        // 4. Propagates post-write query_config failure.
        let mock_post_read_fail = MockServiceConfigHandle {
            query_results: RefCell::new(VecDeque::from([
                Ok(MockServiceConfigHandle::make_cfg(
                    r#""C:\Old\antlane-service.exe" service"#,
                )),
                Err(anyhow!("post-write query failed")),
            ])),
            change_result: RefCell::new(Some(Ok(()))),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        let err = ensure_service_binary_path_with(&mock_post_read_fail, expected, |_| Ok(()))
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("Failed re-reading AntlaneService configuration before restart"));

        // 5. Fails when post-write SCM still points to old path or ambiguous unquoted path.
        let mock_stale_after_write = MockServiceConfigHandle {
            query_results: RefCell::new(VecDeque::from([
                Ok(MockServiceConfigHandle::make_cfg(
                    r#""C:\Old\antlane-service.exe" service"#,
                )),
                Ok(MockServiceConfigHandle::make_cfg(
                    r#""C:\Old\antlane-service.exe" service"#,
                )),
            ])),
            change_result: RefCell::new(Some(Ok(()))),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        let err = ensure_service_binary_path_with(&mock_stale_after_write, expected, |_| Ok(()))
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("does not point to validated executable"));

        let mock_ambiguous_after_write = MockServiceConfigHandle {
            query_results: RefCell::new(VecDeque::from([
                Ok(MockServiceConfigHandle::make_cfg(
                    r#""C:\Old\antlane-service.exe" service"#,
                )),
                Ok(MockServiceConfigHandle::make_cfg(
                    r"C:\Program Files\Antlane\antlane-service.exe service",
                )),
            ])),
            change_result: RefCell::new(Some(Ok(()))),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        let err = ensure_service_binary_path_with(&mock_ambiguous_after_write, expected, |_| Ok(()))
            .unwrap_err();
        assert!(err.to_string().contains("invalid or ambiguous"));

        // 6. Rewrites an ambiguous unquoted ImagePath and succeeds once post-write re-read confirms.
        let mock_rewrites_ambiguous = MockServiceConfigHandle {
            query_results: RefCell::new(VecDeque::from([
                Ok(MockServiceConfigHandle::make_cfg(
                    r"C:\Program Files\Antlane\antlane-service.exe service",
                )),
                Ok(MockServiceConfigHandle::make_cfg(
                    r#""C:\Program Files\Antlane\antlane-service.exe" service"#,
                )),
            ])),
            change_result: RefCell::new(Some(Ok(()))),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        ensure_service_binary_path_with(&mock_rewrites_ambiguous, expected, |_| Ok(())).unwrap();
        assert_eq!(mock_rewrites_ambiguous.change_calls.get(), 1);
        let written = &mock_rewrites_ambiguous.changed_infos.borrow()[0];
        assert_eq!(written.executable_path, expected);
        assert_eq!(written.launch_arguments, vec![OsString::from("service")]);

        // 7. Skips change_config when already matching, but still re-reads SCM to verify.
        let mock_already_good = MockServiceConfigHandle {
            query_results: RefCell::new(VecDeque::from([
                Ok(MockServiceConfigHandle::make_cfg(
                    r#""C:\Program Files\Antlane\antlane-service.exe" service"#,
                )),
                Ok(MockServiceConfigHandle::make_cfg(
                    r#""C:\Program Files\Antlane\antlane-service.exe" service"#,
                )),
            ])),
            change_result: RefCell::new(None),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        ensure_service_binary_path_with(&mock_already_good, expected, |_| Ok(())).unwrap();
        assert_eq!(mock_already_good.change_calls.get(), 0);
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
        let txn = replace_staged_files_with_hook(&target, &stage, |name| {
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
        // Backups remain present with exclusive txn tag until commit() is called after backend startup verification
        assert_eq!(txn.backups.len(), 2);
        let bak_paths: Vec<PathBuf> = txn.backups.iter().map(|(_, bak)| bak.clone()).collect();
        for bak in &bak_paths {
            assert!(bak.is_file());
        }
        assert!(!target.join("antlane.exe.bak").exists());
        txn.commit();
        for bak in &bak_paths {
            assert!(!bak.exists());
        }

        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn apply_update_rolls_back_and_restarts_previous_when_new_backend_fails() {
        let target = make_temp_dir("restart_rb_target");
        let stage = make_temp_dir("restart_rb_stage");

        fs::write(target.join("antlane.exe"), b"old-gui").unwrap();
        fs::write(target.join("antlane-service.exe"), b"old-svc").unwrap();

        fs::write(stage.join("antlane.exe"), b"new-gui").unwrap();
        fs::write(stage.join("antlane-service.exe"), b"broken-new-svc").unwrap();
        fs::write(stage.join("README.md"), b"new-readme").unwrap();

        let mut attempts = 0usize;
        let mut rolled_back_hook = false;
        let res = apply_update_with_restart(
            || replace_staged_files_with_hook(&target, &stage, |_| Ok(())),
            || {
                attempts += 1;
                if attempts == 1 {
                    let has_txn_bak = fs::read_dir(&target)
                        .unwrap()
                        .flatten()
                        .any(|e| {
                            e.file_name()
                                .to_string_lossy()
                                .starts_with("antlane-service.exe.upd-")
                        });
                    assert!(has_txn_bak);
                    bail!("new service crashed on boot");
                }
                assert_eq!(
                    fs::read(target.join("antlane-service.exe")).unwrap(),
                    b"old-svc"
                );
                Ok(())
            },
            || {
                rolled_back_hook = true;
            },
        );

        assert!(res.is_err());
        assert!(rolled_back_hook);
        assert_eq!(attempts, 2);
        assert_eq!(fs::read(target.join("antlane.exe")).unwrap(), b"old-gui");
        assert_eq!(
            fs::read(target.join("antlane-service.exe")).unwrap(),
            b"old-svc"
        );
        assert!(!target.join("README.md").exists());
        let any_bak = fs::read_dir(&target)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().ends_with(".bak"));
        assert!(!any_bak);

        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn apply_update_restarts_previous_backend_when_replace_fails() {
        let target = make_temp_dir("replace_fail_restart_target");
        let stage = make_temp_dir("replace_fail_restart_stage");

        fs::write(target.join("antlane.exe"), b"old-gui").unwrap();
        fs::write(target.join("antlane-service.exe"), b"old-svc").unwrap();

        fs::write(stage.join("antlane.exe"), b"new-gui").unwrap();
        fs::write(stage.join("antlane-service.exe"), b"new-svc").unwrap();
        fs::write(stage.join("README.md"), b"new-readme").unwrap();

        let mut restart_calls = 0usize;
        let res = apply_update_with_restart(
            || {
                replace_staged_files_with_hook(&target, &stage, |name| {
                    if name == "antlane-service.exe" {
                        bail!("simulated replace failure");
                    }
                    Ok(())
                })
            },
            || {
                restart_calls += 1;
                assert_eq!(fs::read(target.join("antlane.exe")).unwrap(), b"old-gui");
                assert_eq!(
                    fs::read(target.join("antlane-service.exe")).unwrap(),
                    b"old-svc"
                );
                Ok(())
            },
            || {},
        );

        assert!(res.is_err());
        assert_eq!(restart_calls, 1);
        assert_eq!(fs::read(target.join("antlane.exe")).unwrap(), b"old-gui");
        assert_eq!(
            fs::read(target.join("antlane-service.exe")).unwrap(),
            b"old-svc"
        );
        assert!(!target.join("README.md").exists());
        let any_bak = fs::read_dir(&target)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().ends_with(".bak"));
        assert!(!any_bak);

        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn rollback_preserves_dest_when_backup_missing() {
        let target = make_temp_dir("rb_missing_bak");
        let dest = target.join("antlane.exe");
        let missing_bak = target.join("antlane.exe.upd-999-1.bak");
        fs::write(&dest, b"existing-binary").unwrap();

        let report = rollback_files(&[], &[(dest.clone(), missing_bak)]);
        assert!(!report.is_complete());
        assert_eq!(report.failures.len(), 1);
        assert_eq!(fs::read(&dest).unwrap(), b"existing-binary");

        let _ = fs::remove_dir_all(&target);
    }

    #[test]
    fn active_txn_protects_renamed_old_mtime_backups_from_cleanup() {
        let target = make_temp_dir("active_lock_old_mtime");
        let stage = make_temp_dir("active_lock_stage");

        let old_gui = target.join("antlane.exe");
        let old_svc = target.join("antlane-service.exe");
        fs::write(&old_gui, b"old-gui").unwrap();
        fs::write(&old_svc, b"old-svc").unwrap();

        // Simulate real installed binaries whose timestamps are 24 hours old;
        // Windows fs::rename preserves this old modified() timestamp on the backup file.
        let one_day_ago = SystemTime::now() - Duration::from_secs(86_400);
        fs::OpenOptions::new()
            .write(true)
            .open(&old_gui)
            .unwrap()
            .set_modified(one_day_ago)
            .unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&old_svc)
            .unwrap()
            .set_modified(one_day_ago)
            .unwrap();

        fs::write(stage.join("antlane.exe"), b"new-gui").unwrap();
        fs::write(stage.join("antlane-service.exe"), b"new-svc").unwrap();

        let txn = replace_staged_files_with_hook(&target, &stage, |_| Ok(())).unwrap();
        assert_eq!(txn.backups.len(), 2);
        for (_, bak) in &txn.backups {
            let age = SystemTime::now()
                .duration_since(fs::metadata(bak).unwrap().modified().unwrap())
                .unwrap_or(Duration::ZERO);
            assert!(age >= Duration::from_secs(80_000));
        }

        // While transaction lock is held, cleanup must NOT delete active backups even with stale_after=0
        cleanup_stale_backups_in_dir(&target, Duration::from_secs(600));
        cleanup_stale_backups_in_dir(&target, Duration::ZERO);
        for (_, bak) in &txn.backups {
            assert!(
                bak.is_file(),
                "active txn backup {} was prematurely removed",
                bak.display()
            );
        }

        // After releasing lock without commit (simulating process exit), orphaned 24h-old backups are cleaned
        let bak_paths: Vec<PathBuf> = txn.backups.iter().map(|(_, b)| b.clone()).collect();
        drop(txn);
        cleanup_stale_backups_in_dir(&target, Duration::from_secs(600));
        for bak in &bak_paths {
            assert!(!bak.exists());
        }

        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn apply_update_reports_partial_rollback_failure_separately_from_backend_restart() {
        let target = make_temp_dir("partial_rb_target");
        let stage = make_temp_dir("partial_rb_stage");

        fs::write(target.join("antlane.exe"), b"old-gui").unwrap();
        fs::write(target.join("antlane-service.exe"), b"old-svc").unwrap();

        fs::write(stage.join("antlane.exe"), b"new-gui").unwrap();
        fs::write(stage.join("antlane-service.exe"), b"broken-new-svc").unwrap();

        let mut attempts = 0usize;
        let res = apply_update_with_restart(
            || replace_staged_files_with_hook(&target, &stage, |_| Ok(())),
            || {
                attempts += 1;
                if attempts == 1 {
                    bail!("new service failed health check");
                }
                Ok(())
            },
            || {
                // Corrupt/remove only antlane.exe's backup so antlane-service.exe restores while antlane.exe does not.
                for entry in fs::read_dir(&target).unwrap().flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with("antlane.exe.upd-") && name.ends_with(".bak") {
                        fs::remove_file(entry.path()).unwrap();
                    }
                }
            },
        );

        let err_msg = res.unwrap_err().to_string();
        assert_eq!(attempts, 2);
        assert!(err_msg.contains("部分文件回滚失败"));
        assert!(err_msg.contains("混合版本"));
        assert!(err_msg.contains("antlane.exe"));
        assert!(!err_msg.contains("已自动回滚并恢复旧版本运行"));
        assert_eq!(
            fs::read(target.join("antlane-service.exe")).unwrap(),
            b"old-svc"
        );
        assert_eq!(fs::read(target.join("antlane.exe")).unwrap(), b"new-gui");

        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn partial_rollback_marks_unrecovered_backup_so_cleanup_preserves_it() {
        let target = make_temp_dir("keep_marker_rb_target");
        let stage = make_temp_dir("keep_marker_rb_stage");

        let old_gui = target.join("antlane.exe");
        let old_svc = target.join("antlane-service.exe");
        fs::write(&old_gui, b"old-gui").unwrap();
        fs::write(&old_svc, b"old-svc").unwrap();

        let one_day_ago = SystemTime::now() - Duration::from_secs(86_400);
        fs::OpenOptions::new()
            .write(true)
            .open(&old_gui)
            .unwrap()
            .set_modified(one_day_ago)
            .unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&old_svc)
            .unwrap()
            .set_modified(one_day_ago)
            .unwrap();

        fs::write(stage.join("antlane.exe"), b"new-gui").unwrap();
        fs::write(stage.join("antlane-service.exe"), b"broken-new-svc").unwrap();

        let mut held_lock: Option<File> = None;
        let mut attempts = 0usize;
        let res = apply_update_with_restart(
            || replace_staged_files_with_hook(&target, &stage, |_| Ok(())),
            || {
                attempts += 1;
                if attempts == 1 {
                    bail!("new service crashed");
                }
                Ok(())
            },
            || {
                // Exclusively lock target/antlane.exe so rollback cannot restore antlane.exe's backup.
                held_lock = Some(
                    OpenOptions::new()
                        .read(true)
                        .write(true)
                        .share_mode(0)
                        .open(&old_gui)
                        .unwrap(),
                );
            },
        );
        drop(held_lock);

        let err_msg = res.unwrap_err().to_string();
        assert!(err_msg.contains("部分文件回滚失败"));
        assert_eq!(fs::read(&old_svc).unwrap(), b"old-svc");
        assert_eq!(fs::read(&old_gui).unwrap(), b"new-gui");

        let preserved_bak = fs::read_dir(&target)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                let n = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                n.starts_with("antlane.exe.upd-") && n.ends_with(".bak")
            })
            .expect("unrecovered antlane.exe backup must remain on disk");
        let keep_marker = backup_keep_marker_path(&preserved_bak);
        assert!(keep_marker.is_file());
        assert_eq!(fs::read(&preserved_bak).unwrap(), b"old-gui");

        // Even after txn lock is released and mtime is 24h old, cleanup skips retained backups
        cleanup_stale_backups_in_dir(&target, Duration::from_secs(600));
        cleanup_stale_backups_in_dir(&target, Duration::ZERO);
        assert!(preserved_bak.is_file());
        assert!(keep_marker.is_file());

        // Once an operator removes the unrecovered backup after manual recovery, cleanup removes orphaned .keep
        fs::remove_file(&preserved_bak).unwrap();
        cleanup_stale_backups_in_dir(&target, Duration::from_secs(600));
        assert!(!keep_marker.exists());

        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn replace_failure_partial_rollback_marks_unrecovered_backup_for_retention() {
        let target = make_temp_dir("keep_marker_rep_target");
        let stage = make_temp_dir("keep_marker_rep_stage");

        let old_gui = target.join("antlane.exe");
        let old_svc = target.join("antlane-service.exe");
        fs::write(&old_gui, b"old-gui").unwrap();
        fs::write(&old_svc, b"old-svc").unwrap();

        let one_day_ago = SystemTime::now() - Duration::from_secs(86_400);
        fs::OpenOptions::new()
            .write(true)
            .open(&old_gui)
            .unwrap()
            .set_modified(one_day_ago)
            .unwrap();

        fs::write(stage.join("antlane.exe"), b"new-gui").unwrap();
        fs::write(stage.join("antlane-service.exe"), b"new-svc").unwrap();

        let mut held_lock: Option<File> = None;
        let Err(err) = replace_staged_files_with_hook(&target, &stage, |name| {
            if name == "antlane-service.exe" {
                // Simulate new antlane.exe being exclusively locked right before replacing antlane-service.exe fails.
                held_lock = Some(
                    OpenOptions::new()
                        .read(true)
                        .write(true)
                        .share_mode(0)
                        .open(&old_gui)
                        .unwrap(),
                );
                bail!("simulated failure after antlane.exe replaced");
            }
            Ok(())
        }) else {
            panic!("expected replace_staged_files_with_hook to fail");
        };
        drop(held_lock);

        assert!(!err.rollback.is_complete());
        assert_eq!(err.rollback.unrecovered_backups.len(), 1);
        let preserved_bak = &err.rollback.unrecovered_backups[0];
        let keep_marker = backup_keep_marker_path(preserved_bak);
        assert!(preserved_bak.is_file());
        assert!(keep_marker.is_file());
        assert_eq!(fs::read(preserved_bak).unwrap(), b"old-gui");

        cleanup_stale_backups_in_dir(&target, Duration::from_secs(600));
        cleanup_stale_backups_in_dir(&target, Duration::ZERO);
        assert!(preserved_bak.is_file());
        assert!(keep_marker.is_file());

        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn cleanup_stale_backups_respects_age_and_matches_txn_and_legacy_names() {
        let dir = make_temp_dir("cleanup_stale_bak");
        let legacy_bak = dir.join("antlane.exe.bak");
        let txn_bak = dir.join("antlane-service.exe.upd-123-456.bak");
        let unrelated = dir.join("custom.txt.bak");

        fs::write(&legacy_bak, b"old1").unwrap();
        fs::write(&txn_bak, b"old2").unwrap();
        fs::write(&unrelated, b"keep").unwrap();

        // Fresh backups must NOT be removed when stale_after is 600s
        cleanup_stale_backups_in_dir(&dir, Duration::from_secs(600));
        assert!(legacy_bak.exists());
        assert!(txn_bak.exists());
        assert!(unrelated.exists());

        // Stale backups matching ALLOWED_UPDATE_FILES are removed when age >= stale_after
        cleanup_stale_backups_in_dir(&dir, Duration::ZERO);
        assert!(!legacy_bak.exists());
        assert!(!txn_bak.exists());
        assert!(unrelated.exists());

        let _ = fs::remove_dir_all(&dir);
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

    #[test]
    fn cleanup_rechecks_keep_marker_after_txn_lock_releases() {
        let target = make_temp_dir("race_recheck_target");
        let stage = make_temp_dir("race_recheck_stage");

        let old_gui = target.join("antlane.exe");
        fs::write(&old_gui, b"old-gui").unwrap();
        let one_day_ago = SystemTime::now() - Duration::from_secs(86_400);
        fs::OpenOptions::new()
            .write(true)
            .open(&old_gui)
            .unwrap()
            .set_modified(one_day_ago)
            .unwrap();

        fs::write(stage.join("antlane.exe"), b"new-gui").unwrap();
        fs::write(stage.join("antlane-service.exe"), b"new-svc").unwrap();

        let txn = replace_staged_files_with_hook(&target, &stage, |_| Ok(())).unwrap();
        let bak_path = txn.backups[0].1.clone();
        let txn_lock_path = txn.txn_lock.path.clone();
        let mut txn_opt = Some(txn);

        // Interleaving: read_dir runs while .keep does NOT exist and txn_lock is held.
        // Inject .keep creation and txn_lock release INSIDE the per-backup lock probe itself,
        // so reversing check order (.keep before lock probe) fails deterministically.
        cleanup_stale_backups_in_dir_with_probe(&target, Duration::ZERO, |lock_path| {
            if lock_path == txn_lock_path {
                if let Some(active_txn) = txn_opt.take() {
                    let marker = backup_keep_marker_path(&bak_path);
                    fs::write(&marker, "keep\n").unwrap();
                    active_txn.txn_lock.release();
                }
            }
            is_lock_file_active(lock_path)
        });

        assert!(bak_path.is_file(), "backup must survive when .keep was written before lock release");
        assert!(backup_keep_marker_path(&bak_path).is_file());

        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn failed_keep_marker_write_retains_lock_and_protects_backup() {
        let target = make_temp_dir("retain_lock_target");
        let stage = make_temp_dir("retain_lock_stage");

        let old_gui = target.join("antlane.exe");
        let old_svc = target.join("antlane-service.exe");
        fs::write(&old_gui, b"old-gui").unwrap();
        fs::write(&old_svc, b"old-svc").unwrap();

        let one_day_ago = SystemTime::now() - Duration::from_secs(86_400);
        fs::OpenOptions::new()
            .write(true)
            .open(&old_gui)
            .unwrap()
            .set_modified(one_day_ago)
            .unwrap();

        fs::write(stage.join("antlane.exe"), b"new-gui").unwrap();
        fs::write(stage.join("antlane-service.exe"), b"new-svc").unwrap();

        let txn = replace_staged_files_with_hook(&target, &stage, |_| Ok(())).unwrap();
        let lock_path = txn.txn_lock.path.clone();
        let bak_gui = txn.backups[0].1.clone();

        // Hold antlane.exe exclusively so restoring antlane.exe fails while antlane-service.exe restores.
        let held = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&old_gui)
            .unwrap();
        let report = finalize_rollback_with_marker_writer(
            &txn.created_new,
            &txn.backups,
            txn.txn_lock,
            |_p, _body| Err(std::io::Error::other("simulated disk full")),
        );
        drop(held);

        assert!(!report.is_complete());
        assert!(report.failure_summary().contains("simulated disk full"));
        assert!(bak_gui.is_file());
        assert!(!backup_keep_marker_path(&bak_gui).exists());
        assert!(lock_path.is_file());
        assert!(fs::read(&lock_path).unwrap().starts_with(b"RETAIN"));

        // Cleanup must preserve both the backup and the RETAIN lock even with Duration::ZERO
        cleanup_stale_backups_in_dir(&target, Duration::from_secs(600));
        cleanup_stale_backups_in_dir(&target, Duration::ZERO);
        assert!(bak_gui.is_file());
        assert!(lock_path.is_file());

        // Once operator removes the backup manually, orphaned RETAIN lock is cleaned up
        fs::remove_file(&bak_gui).unwrap();
        cleanup_stale_backups_in_dir(&target, Duration::from_secs(600));
        assert!(!lock_path.exists());

        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&stage);
    }

    #[test]
    fn cleanup_handles_utf8_non_ascii_filenames_without_panicking() {
        let dir = make_temp_dir("utf8_filenames");
        let zh_txt = dir.join("使用说明.txt");
        let zh_md = dir.join("说明.md");
        let zh_keep = dir.join("中文.keep");
        let orphaned_keep = dir.join("antlane.exe.upd-1-2.bak.KEEP");

        fs::write(&zh_txt, b"docs").unwrap();
        fs::write(&zh_md, b"md").unwrap();
        fs::write(&zh_keep, b"custom").unwrap();
        fs::write(&orphaned_keep, b"orphaned").unwrap();

        assert_eq!(parse_keep_marker_backup_name("使用说明.txt"), None);
        assert_eq!(parse_keep_marker_backup_name("中文.keep"), None);
        assert_eq!(
            parse_keep_marker_backup_name("antlane.exe.upd-1-2.bak.KEEP"),
            Some("antlane.exe.upd-1-2.bak")
        );

        cleanup_stale_backups_in_dir(&dir, Duration::ZERO);
        assert!(zh_txt.is_file());
        assert!(zh_md.is_file());
        assert!(zh_keep.is_file());
        assert!(!orphaned_keep.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn incomplete_directory_scan_preserves_retained_lock() {
        let dir = make_temp_dir("incomplete_scan_retain");
        let lock_path = dir.join(".antlane-upd-123-456.lock");
        fs::write(&lock_path, b"RETAIN\n").unwrap();

        // Simulate a directory enumeration where the RETAIN lock was listed,
        // another entry failed enumeration (Err), so cleanup cannot confirm all backups are gone.
        cleanup_stale_backups_with_entries_and_probe(
            &dir,
            vec![
                Ok(lock_path.clone()),
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated read_dir entry failure",
                )),
            ],
            Duration::ZERO,
            is_lock_file_active,
        );
        assert!(
            lock_path.is_file(),
            "RETAIN lock must be preserved when directory enumeration is incomplete"
        );

        // Once the scan succeeds completely with no remaining backups, the orphaned RETAIN lock is cleaned.
        cleanup_stale_backups_in_dir(&dir, Duration::ZERO);
        assert!(!lock_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_args_validates_new_version() {
        let base = vec![
            "--target-dir".to_string(),
            r"C:\Antlane".to_string(),
            "--stage-dir".to_string(),
            r"C:\Temp\stage".to_string(),
        ];

        for (raw, expected) in [("0.2.0", "0.2.0"), ("v0.2.0-beta.3", "0.2.0-beta.3")] {
            let mut args = base.clone();
            args.push("--new-version".to_string());
            args.push(raw.to_string());
            let parsed = parse_args(&args).unwrap();
            assert_eq!(parsed.new_version.as_deref(), Some(expected));
        }

        for invalid in ["", "v", "../1.0", "bad version", "v_1.0"] {
            let mut args = base.clone();
            args.push("--new-version".to_string());
            args.push(invalid.to_string());
            assert!(parse_args(&args).is_err(), "expected error for {invalid}");
        }
    }

    #[test]
    fn sync_uninstall_registry_updates_matching_location_and_skips_mismatched_or_missing() {
        use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;

        struct MockUninstallRegHandle {
            install_location: Option<String>,
            display_version: String,
            estimated_size: u32,
        }

        impl UninstallRegHandle for MockUninstallRegHandle {
            fn query_install_location(&self) -> Result<Option<String>> {
                Ok(self.install_location.clone())
            }

            fn write_version_and_size(&mut self, version: &str, size_kib: u32) -> Result<()> {
                self.display_version = version.to_string();
                self.estimated_size = size_kib;
                Ok(())
            }
        }

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let missing_subkey = format!(
            r"Software\AntlaneTestMissingUninstall-{}-{}",
            std::process::id(),
            nonce
        );

        let dir = make_temp_dir("uninstall_reg_sync");
        fs::write(dir.join("antlane.exe"), vec![0u8; 4096]).unwrap();
        fs::write(dir.join("uninstall.exe"), vec![0u8; 2048]).unwrap();
        fs::write(
            dir.join("antlane-service.exe.upd-123-456.bak"),
            vec![0u8; 16384],
        )
        .unwrap();
        let sub = dir.join("subdir");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("ignored.bin"), vec![0u8; 8192]).unwrap();

        // Missing real Win32 key returns Ok(false) (portable install path)
        assert!(
            !sync_uninstall_registry_in_key(HKEY_CURRENT_USER, &missing_subkey, &dir, "0.2.0")
                .unwrap()
        );

        // UTF-16LE REG_SZ encode/decode roundtrip
        let encoded = encode_reg_sz_bytes("0.2.0-beta.3");
        assert_eq!(&encoded[encoded.len() - 2..], &[0, 0]);
        assert_eq!(decode_reg_sz_bytes(&encoded), "0.2.0-beta.3");

        // Missing InstallLocation must not modify DisplayVersion
        let mut missing_loc = MockUninstallRegHandle {
            install_location: None,
            display_version: "0.1.9".to_string(),
            estimated_size: 1,
        };
        assert!(!sync_uninstall_registry_with_handle(&mut missing_loc, &dir, "0.2.0").unwrap());
        assert_eq!(missing_loc.display_version, "0.1.9");
        assert_eq!(missing_loc.estimated_size, 1);

        // Mismatched InstallLocation must not modify DisplayVersion
        let mut mismatched = MockUninstallRegHandle {
            install_location: Some(dir.join("other").to_string_lossy().to_uppercase()),
            display_version: "0.1.9".to_string(),
            estimated_size: 1,
        };
        assert!(!sync_uninstall_registry_with_handle(&mut mismatched, &dir, "0.2.0").unwrap());
        assert_eq!(mismatched.display_version, "0.1.9");
        assert_eq!(mismatched.estimated_size, 1);

        // Matching InstallLocation (ignoring trailing slash, verbatim prefix, & case) updates DisplayVersion & EstimatedSize
        let matching_loc = format!(r"\\?\{}\", dir.to_string_lossy().to_uppercase());
        let mut matching = MockUninstallRegHandle {
            install_location: Some(matching_loc),
            display_version: "0.1.9".to_string(),
            estimated_size: 1,
        };
        assert!(sync_uninstall_registry_with_handle(&mut matching, &dir, "0.2.0").unwrap());
        assert_eq!(matching.display_version, "0.2.0");
        assert_eq!(matching.estimated_size, 6);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_args_and_status_file_write_ready_marker() {
        let dir = make_temp_dir("ready_marker");
        let ready = dir.join("nested").join("updater.ready");
        let args: Vec<String> = [
            "--target-dir",
            r"C:\Program Files\Antlane",
            "--stage-dir",
            r"C:\Users\u\AppData\Local\Antlane\stage",
            "--ready-file",
            &ready.to_string_lossy(),
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let parsed = parse_args(&args).unwrap();
        assert_eq!(parsed.ready_file.as_deref(), Some(ready.as_path()));

        write_status_file_best_effort(parsed.ready_file.as_deref(), "READY\n");
        assert_eq!(fs::read_to_string(&ready).unwrap(), "READY\n");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_stopped_service_registration_handles_disabled_unsafe_migration_and_disarm() {
        use std::cell::{Cell, RefCell};
        use std::collections::VecDeque;
        use windows_service::service::{ServiceErrorControl, ServiceType};

        struct MockStoppedService {
            query_results: RefCell<VecDeque<Result<ServiceConfig>>>,
            change_result: RefCell<Option<Result<()>>>,
            changed_infos: RefCell<Vec<ServiceInfo>>,
            change_calls: Cell<usize>,
        }

        impl MockStoppedService {
            fn make_cfg(executable_path: &str, start_type: ServiceStartType) -> ServiceConfig {
                ServiceConfig {
                    service_type: ServiceType::OWN_PROCESS,
                    start_type,
                    error_control: ServiceErrorControl::Normal,
                    executable_path: PathBuf::from(executable_path),
                    load_order_group: None,
                    tag_id: 0,
                    dependencies: vec![],
                    account_name: None,
                    display_name: OsString::from("Antlane Service"),
                }
            }
        }

        impl ServiceConfigHandle for MockStoppedService {
            fn query_config(&self) -> Result<ServiceConfig> {
                self.query_results
                    .borrow_mut()
                    .pop_front()
                    .expect("unexpected query_config call")
            }

            fn change_config(&self, info: &ServiceInfo) -> Result<()> {
                self.change_calls.set(self.change_calls.get() + 1);
                self.changed_infos.borrow_mut().push(info.clone());
                self.change_result
                    .borrow_mut()
                    .take()
                    .unwrap_or(Ok(()))
            }
        }

        let safe_target = Path::new(r"C:\Program Files\Antlane\antlane-service.exe");
        let unsafe_target = Path::new(r"C:\Users\alice\Antlane\antlane-service.exe");
        let is_safe_path = |p: &Path| {
            let s = p.to_string_lossy().to_ascii_lowercase();
            if s.starts_with(r"c:\program files\") {
                Ok(())
            } else {
                bail!("unsafe user-writable directory")
            }
        };

        // 1. Disabled service -> no-op even when existing and target paths are unsafe.
        let mock_disabled = MockStoppedService {
            query_results: RefCell::new(VecDeque::from([Ok(MockStoppedService::make_cfg(
                r#""C:\Users\alice\Old\antlane-service.exe" service"#,
                ServiceStartType::Disabled,
            ))])),
            change_result: RefCell::new(None),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        let mut disable_calls = 0usize;
        reconcile_stopped_service_registration_with(
            &mock_disabled,
            unsafe_target,
            is_safe_path,
            || {
                disable_calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(mock_disabled.change_calls.get(), 0);
        assert_eq!(disable_calls, 0);

        // 2. AutoStart unsafe/ambiguous stopped service + safe target -> migrates to quoted safe target without disabling.
        let mock_migrate = MockStoppedService {
            query_results: RefCell::new(VecDeque::from([
                Ok(MockStoppedService::make_cfg(
                    r"C:\Program Files\Antlane\antlane-service.exe service",
                    ServiceStartType::AutoStart,
                )),
                Ok(MockStoppedService::make_cfg(
                    r"C:\Program Files\Antlane\antlane-service.exe service",
                    ServiceStartType::AutoStart,
                )),
                Ok(MockStoppedService::make_cfg(
                    r#""C:\Program Files\Antlane\antlane-service.exe" service"#,
                    ServiceStartType::AutoStart,
                )),
            ])),
            change_result: RefCell::new(Some(Ok(()))),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        let mut disable_calls = 0usize;
        reconcile_stopped_service_registration_with(
            &mock_migrate,
            safe_target,
            is_safe_path,
            || {
                disable_calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(mock_migrate.change_calls.get(), 1);
        assert_eq!(disable_calls, 0);
        assert_eq!(mock_migrate.changed_infos.borrow()[0].executable_path, safe_target);

        // 3. AutoStart unsafe stopped service + safe target where change_config fails -> attempts disable and returns Err.
        let mock_migrate_fail = MockStoppedService {
            query_results: RefCell::new(VecDeque::from([
                Ok(MockStoppedService::make_cfg(
                    r#""C:\Users\alice\Old\antlane-service.exe" service"#,
                    ServiceStartType::AutoStart,
                )),
                Ok(MockStoppedService::make_cfg(
                    r#""C:\Users\alice\Old\antlane-service.exe" service"#,
                    ServiceStartType::AutoStart,
                )),
            ])),
            change_result: RefCell::new(Some(Err(anyhow!("scm write denied")))),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        let mut disable_calls = 0usize;
        let err = reconcile_stopped_service_registration_with(
            &mock_migrate_fail,
            safe_target,
            is_safe_path,
            || {
                disable_calls += 1;
                Err(anyhow!("disable also denied"))
            },
        )
        .unwrap_err();
        assert_eq!(disable_calls, 1);
        assert!(err.to_string().contains("Failed updating AntlaneService binary path"));
        assert!(err.to_string().contains("disable also denied"));

        // 4. AutoStart unsafe stopped service + unsafe portable target -> disables auto-start and re-reads Disabled.
        let mock_disarm_ok = MockStoppedService {
            query_results: RefCell::new(VecDeque::from([
                Ok(MockStoppedService::make_cfg(
                    r#""C:\Users\alice\Old\antlane-service.exe" service"#,
                    ServiceStartType::AutoStart,
                )),
                Ok(MockStoppedService::make_cfg(
                    r#""C:\Users\alice\Old\antlane-service.exe" service"#,
                    ServiceStartType::Disabled,
                )),
            ])),
            change_result: RefCell::new(None),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        let mut disable_calls = 0usize;
        reconcile_stopped_service_registration_with(
            &mock_disarm_ok,
            unsafe_target,
            is_safe_path,
            || {
                disable_calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(mock_disarm_ok.change_calls.get(), 0);
        assert_eq!(disable_calls, 1);

        // 5. AutoStart unsafe stopped service + unsafe target where disable fails or SCM remains AutoStart -> fails closed.
        let mock_disarm_fail = MockStoppedService {
            query_results: RefCell::new(VecDeque::from([Ok(MockStoppedService::make_cfg(
                r#""C:\Users\alice\Old\antlane-service.exe" service"#,
                ServiceStartType::AutoStart,
            ))])),
            change_result: RefCell::new(None),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        assert!(reconcile_stopped_service_registration_with(
            &mock_disarm_fail,
            unsafe_target,
            is_safe_path,
            || Err(anyhow!("scm lock failure")),
        )
        .is_err());

        let mock_disarm_not_persisted = MockStoppedService {
            query_results: RefCell::new(VecDeque::from([
                Ok(MockStoppedService::make_cfg(
                    r#""C:\Users\alice\Old\antlane-service.exe" service"#,
                    ServiceStartType::AutoStart,
                )),
                Ok(MockStoppedService::make_cfg(
                    r#""C:\Users\alice\Old\antlane-service.exe" service"#,
                    ServiceStartType::AutoStart,
                )),
            ])),
            change_result: RefCell::new(None),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        let err = reconcile_stopped_service_registration_with(
            &mock_disarm_not_persisted,
            unsafe_target,
            is_safe_path,
            || Ok(()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("instead of Disabled"));

        // 6. AutoStart safe stopped service + unsafe portable target -> preserves safe service untouched.
        let mock_safe_preserved = MockStoppedService {
            query_results: RefCell::new(VecDeque::from([Ok(MockStoppedService::make_cfg(
                r#""C:\Program Files\Antlane\antlane-service.exe" service"#,
                ServiceStartType::AutoStart,
            ))])),
            change_result: RefCell::new(None),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        let mut disable_calls = 0usize;
        reconcile_stopped_service_registration_with(
            &mock_safe_preserved,
            unsafe_target,
            is_safe_path,
            || {
                disable_calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(mock_safe_preserved.change_calls.get(), 0);
        assert_eq!(disable_calls, 0);

        // 7. Initial query_config failure -> propagates error.
        let mock_query_err = MockStoppedService {
            query_results: RefCell::new(VecDeque::from([Err(anyhow!("scm read error"))])),
            change_result: RefCell::new(None),
            changed_infos: RefCell::new(Vec::new()),
            change_calls: Cell::new(0),
        };
        assert!(reconcile_stopped_service_registration_with(
            &mock_query_err,
            safe_target,
            is_safe_path,
            || Ok(()),
        )
        .is_err());
    }
}
