use crate::args::{RunOptions, ShimAction, ShimAddOptions, ShimEditOptions, ShimPathSubAction};
use crate::spawn;
use antlane_common::{
    normalize_shim_name, validate_shim_config, DiscoveredCliTool, PendingOrphanCleanup,
    ShimCommandCandidate, ShimConfig, ShimDiagnosticIssue, ShimDoctorReport, ShimIssueSeverity,
    ShimManifest, ShimPathStatus, ShimSaveInput, ShimSnapshot, MAX_SHIM_CHAIN_DEPTH,
    SHIM_CHAIN_ENV, SHIM_DEBUG_ENV, SHIM_MANIFEST_SCHEMA_VERSION,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    LockFileEx, MoveFileExW, UnlockFileEx, LOCKFILE_EXCLUSIVE_LOCK, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE,
    REG_SZ,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};

pub const SHIMS_MANIFEST_FILE: &str = "shims.json";
pub const SHIMS_LOCK_FILE: &str = "shims.lock";
const ENV_SUBKEY_USER: &str = "Environment";
const ENV_SUBKEY_SYSTEM: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// Common AI CLI / developer runner tools scanned by quick-discovery.
const KNOWN_AI_CLI_TOOLS: &[(&str, &str)] = &[
    ("claude", "Claude Code"),
    ("codex", "OpenAI Codex CLI"),
    ("gemini", "Gemini CLI"),
    ("aider", "Aider"),
    ("opencode", "OpenCode"),
    ("goose", "Goose"),
    ("uvx", "uvx (MCP Runner)"),
    ("npx", "npx (MCP Runner)"),
    ("qwen", "Qwen Code"),
    ("copilot", "GitHub Copilot CLI"),
    ("kiro", "Kiro CLI"),
    ("cline", "Cline CLI"),
    ("cursor-agent", "Cursor Agent"),
    ("amp", "Amp CLI"),
    ("droid", "Droid CLI"),
    ("uv", "uv"),
    ("npm", "npm"),
    ("pnpm", "pnpm"),
];

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn default_shims_dir() -> PathBuf {
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let p = PathBuf::from(local);
        if !p.as_os_str().is_empty() {
            return p.join("Antlane").join("shims");
        }
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let p = PathBuf::from(profile);
        if !p.as_os_str().is_empty() {
            return p.join("AppData").join("Local").join("Antlane").join("shims");
        }
    }
    PathBuf::from(r"C:\Antlane\shims")
}

pub fn shim_manifest_path(shims_dir: &Path) -> PathBuf {
    shims_dir.join(SHIMS_MANIFEST_FILE)
}

pub fn shim_binary_path(shims_dir: &Path, name: &str) -> PathBuf {
    shims_dir.join(format!("{name}.exe"))
}

pub fn normalize_win_path_key(raw: &str) -> String {
    let stripped = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
        .unwrap_or(raw);
    stripped
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

pub fn paths_equal_win(a: &Path, b: &Path) -> bool {
    let ka = normalize_win_path_key(&a.to_string_lossy());
    let kb = normalize_win_path_key(&b.to_string_lossy());
    !ka.is_empty() && ka == kb
}

pub fn is_shim_debug_enabled() -> bool {
    std::env::var(SHIM_DEBUG_ENV)
        .map(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
        })
        .unwrap_or(false)
}

fn debug_log(stem: &str, msg: &str) {
    if is_shim_debug_enabled() {
        eprintln!("[antlane shim:{stem}] {msg}");
    }
}

// ---------- Anti-recursion chain helpers ----------

pub fn parse_shim_chain(raw: &str) -> Vec<(String, String)> {
    raw.split('|')
        .filter_map(|entry| {
            let entry = entry.trim();
            if entry.is_empty() {
                return None;
            }
            let (stem, target) = entry.split_once('=')?;
            let stem_n = stem.trim().to_ascii_lowercase();
            let target_n = normalize_win_path_key(target);
            if stem_n.is_empty() || target_n.is_empty() {
                return None;
            }
            Some((stem_n, target_n))
        })
        .collect()
}

pub fn format_shim_chain(entries: &[(String, String)]) -> String {
    entries
        .iter()
        .map(|(stem, target)| format!("{stem}={target}"))
        .collect::<Vec<_>>()
        .join("|")
}

pub fn check_and_extend_shim_chain(
    existing: &str,
    stem: &str,
    resolved_target: &str,
) -> Result<String, String> {
    let mut entries = parse_shim_chain(existing);
    if entries.len() >= MAX_SHIM_CHAIN_DEPTH {
        return Err(format!(
            "检测到垫片递归调用深度超过上限 ({MAX_SHIM_CHAIN_DEPTH})：当前链为 '{existing}'，中止执行 '{stem}' -> '{resolved_target}'"
        ));
    }
    let stem_n = stem.trim().to_ascii_lowercase();
    let target_n = normalize_win_path_key(resolved_target);
    if entries
        .iter()
        .any(|(s, t)| s == &stem_n && t == &target_n)
    {
        return Err(format!(
            "检测到垫片循环递归：('{stem_n}' -> '{resolved_target}') 已存在于调用链 '{existing}' 中"
        ));
    }
    entries.push((stem_n, target_n));
    Ok(format_shim_chain(&entries))
}

// ---------- PATH string manipulation helpers (pure, testable) ----------

pub fn split_path_entries(raw: &str) -> Vec<String> {
    raw.split(';')
        .map(|s| s.trim().trim_matches('"').trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn join_path_entries(entries: &[String]) -> String {
    entries.join(";")
}

pub fn find_path_entry_position(raw: &str, dir: &str) -> Option<usize> {
    let target_key = normalize_win_path_key(dir);
    if target_key.is_empty() {
        return None;
    }
    split_path_entries(raw)
        .iter()
        .position(|e| normalize_win_path_key(e) == target_key)
}

/// Prepends `dir` to a semicolon-delimited PATH string, deduplicating any existing matching entry.
/// Returns `(new_path, changed)`.
pub fn prepend_path_entry(raw: &str, dir: &str) -> (String, bool) {
    let target_clean = dir.trim().trim_matches('"').trim_end_matches('\\');
    let target_key = normalize_win_path_key(target_clean);
    let existing = split_path_entries(raw);

    let mut filtered: Vec<String> = Vec::with_capacity(existing.len() + 1);
    filtered.push(target_clean.to_string());
    for entry in &existing {
        if normalize_win_path_key(entry) != target_key {
            filtered.push(entry.clone());
        }
    }
    let next = join_path_entries(&filtered);
    let changed = existing
        .first()
        .map(|f| normalize_win_path_key(f) != target_key)
        .unwrap_or(true)
        || existing
            .iter()
            .filter(|e| normalize_win_path_key(e) == target_key)
            .count()
            != 1;
    (next, changed)
}

/// Removes all occurrences of `dir` from a semicolon-delimited PATH string.
/// Returns `(new_path, changed)`.
pub fn remove_path_entry(raw: &str, dir: &str) -> (String, bool) {
    let target_key = normalize_win_path_key(dir);
    let existing = split_path_entries(raw);
    let filtered: Vec<String> = existing
        .iter()
        .filter(|e| normalize_win_path_key(e) != target_key)
        .cloned()
        .collect();
    let changed = filtered.len() != existing.len();
    (join_path_entries(&filtered), changed)
}

// ---------- Environment variable expansion & Windows Registry PATH ----------

pub fn expand_env_vars(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    let wide: Vec<u16> = OsStr::new(raw)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let needed = unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), std::ptr::null_mut(), 0) };
    if needed == 0 {
        return raw.to_string();
    }
    let mut buf = vec![0u16; needed as usize];
    let written =
        unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if written == 0 {
        return raw.to_string();
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..len]).to_string_lossy().to_string()
}

fn read_registry_path_value(root: HKEY, subkey: &str) -> Result<Option<(String, u32)>, String> {
    let subkey_w: Vec<u16> = OsStr::new(subkey)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let val_w: Vec<u16> = OsStr::new("Path")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut hkey: HKEY = std::ptr::null_mut();
    let open_rc = unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if open_rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if open_rc != 0 {
        return Err(format!(
            "读取注册表环境变量失败 (subkey={subkey}, win32={open_rc})"
        ));
    }

    let mut value_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if q1 == ERROR_FILE_NOT_FOUND {
        unsafe {
            RegCloseKey(hkey);
        }
        return Ok(None);
    }
    if q1 != 0 {
        unsafe {
            RegCloseKey(hkey);
        }
        return Err(format!("查询注册表 Path 长度失败 (win32={q1})"));
    }

    let u16_len = (byte_len as usize).div_ceil(2).max(1);
    let mut buf = vec![0u16; u16_len];
    let mut actual_bytes = (buf.len() * 2) as u32;
    let q2 = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            buf.as_mut_ptr() as *mut u8,
            &mut actual_bytes,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if q2 != 0 {
        return Err(format!("读取注册表 Path 值失败 (win32={q2})"));
    }
    let valid_u16s = (actual_bytes as usize) / 2;
    let slice = &buf[..valid_u16s.min(buf.len())];
    let trimmed_len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let text = OsString::from_wide(&slice[..trimmed_len])
        .to_string_lossy()
        .to_string();
    Ok(Some((text, value_type)))
}

fn write_hkcu_path_value(new_path: &str, value_type: u32) -> Result<(), String> {
    let subkey_w: Vec<u16> = OsStr::new(ENV_SUBKEY_USER)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let val_w: Vec<u16> = OsStr::new("Path")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut hkey: HKEY = std::ptr::null_mut();
    let mut disp: u32 = 0;
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_SET_VALUE,
            std::ptr::null(),
            &mut hkey,
            &mut disp,
        )
    };
    if rc != 0 {
        return Err(format!("打开 HKCU\\Environment 注册表项失败 (win32={rc})"));
    }

    let wide: Vec<u16> = OsStr::new(new_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let byte_len = (wide.len() * 2) as u32;
    let reg_type = if value_type == REG_SZ || value_type == REG_EXPAND_SZ {
        value_type
    } else {
        REG_EXPAND_SZ
    };
    let set_rc = unsafe {
        RegSetValueExW(
            hkey,
            val_w.as_ptr(),
            0,
            reg_type,
            wide.as_ptr() as *const u8,
            byte_len,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if set_rc != 0 {
        return Err(format!("写入 HKCU\\Environment\\Path 失败 (win32={set_rc})"));
    }
    broadcast_environment_change();
    Ok(())
}

pub fn broadcast_environment_change() {
    let env_w: Vec<u16> = OsStr::new("Environment")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut result: usize = 0;
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_w.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            3000,
            &mut result,
        );
    }
}

pub fn read_hkcu_path_raw() -> Result<String, String> {
    Ok(read_registry_path_value(HKEY_CURRENT_USER, ENV_SUBKEY_USER)?
        .map(|(v, _)| v)
        .unwrap_or_default())
}

pub fn read_hklm_path_raw() -> Result<String, String> {
    Ok(
        read_registry_path_value(HKEY_LOCAL_MACHINE, ENV_SUBKEY_SYSTEM)?
            .map(|(v, _)| v)
            .unwrap_or_default(),
    )
}

fn expanded_dirs_from_raw(raw: &str) -> Vec<PathBuf> {
    split_path_entries(raw)
        .into_iter()
        .map(|e| PathBuf::from(expand_env_vars(&e)))
        .collect()
}

pub fn set_shims_path_enabled_for_dir(shims_dir: &Path, enabled: bool) -> Result<ShimPathStatus, String> {
    if enabled {
        fs::create_dir_all(shims_dir).map_err(|e| {
            format!(
                "创建垫片目录 '{}' 失败: {e}",
                shims_dir.display()
            )
        })?;
    }
    let existing = read_registry_path_value(HKEY_CURRENT_USER, ENV_SUBKEY_USER)?;
    let (raw, reg_type) = existing.unwrap_or_else(|| (String::new(), REG_EXPAND_SZ));
    let dir_str = shims_dir.to_string_lossy().to_string();
    let (next, changed) = if enabled {
        prepend_path_entry(&raw, &dir_str)
    } else {
        remove_path_entry(&raw, &dir_str)
    };
    if changed {
        write_hkcu_path_value(&next, reg_type)?;
    }
    let manifest = load_manifest_from(shims_dir).unwrap_or_default();
    Ok(compute_path_status(shims_dir, &manifest))
}

pub fn set_shims_path_enabled(enabled: bool) -> Result<ShimPathStatus, String> {
    set_shims_path_enabled_for_dir(&default_shims_dir(), enabled)
}

// ---------- Manifest storage & binary management ----------

pub fn load_manifest_from(shims_dir: &Path) -> Result<ShimManifest, String> {
    let path = shim_manifest_path(shims_dir);
    if !path.is_file() {
        return Ok(ShimManifest {
            schema_version: SHIM_MANIFEST_SCHEMA_VERSION,
            cli_version: env!("CARGO_PKG_VERSION").to_string(),
            cli_sha256: None,
            shims: Vec::new(),
            pending_orphan_cleanups: Vec::new(),
        });
    }
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("读取垫片清单 '{}' 失败: {e}", path.display()))?;
    let manifest: ShimManifest = serde_json::from_str(&text)
        .map_err(|e| format!("解析垫片清单 '{}' 失败: {e}", path.display()))?;
    Ok(manifest)
}

pub fn save_manifest_to(shims_dir: &Path, manifest: &ShimManifest) -> Result<(), String> {
    fs::create_dir_all(shims_dir)
        .map_err(|e| format!("创建垫片目录 '{}' 失败: {e}", shims_dir.display()))?;
    let target = shim_manifest_path(shims_dir);
    let tmp = shims_dir.join(format!(
        ".shims.json.tmp.{}.{}",
        std::process::id(),
        now_ms()
    ));
    let json = serde_json::to_string_pretty(manifest)
        .map_err(|e| format!("序列化垫片清单失败: {e}"))?;
    {
        let mut f = fs::File::create(&tmp)
            .map_err(|e| format!("创建临时清单文件 '{}' 失败: {e}", tmp.display()))?;
        f.write_all(json.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("写入临时清单文件 '{}' 失败: {e}", tmp.display())
            })?;
    }
    replace_file_with_retry(&tmp, &target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("原子更新垫片清单 '{}' 失败: {e}", target.display())
    })
}

struct ManifestLockGuard {
    file: fs::File,
}

impl ManifestLockGuard {
    fn acquire(shims_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(shims_dir)
            .map_err(|e| format!("创建垫片目录 '{}' 失败: {e}", shims_dir.display()))?;
        let lock_path = shims_dir.join(SHIMS_LOCK_FILE);
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("打开垫片锁文件 '{}' 失败: {e}", lock_path.display()))?;

        use std::os::windows::io::AsRawHandle;
        let handle = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            LockFileEx(
                handle,
                LOCKFILE_EXCLUSIVE_LOCK,
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        };
        if ok == 0 {
            return Err(format!(
                "获取垫片清单排他锁 '{}' 失败: {}",
                lock_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { file })
    }
}

impl Drop for ManifestLockGuard {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle;
        let handle = self.file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        unsafe {
            let _ = UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut overlapped);
        }
    }
}

fn remove_file_with_retry(path: &Path) -> Result<(), std::io::Error> {
    let delays_ms = [0u64, 30, 80, 160];
    let mut last_err = None;
    for delay in delays_ms {
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                let raw = e.raw_os_error().unwrap_or(0) as u32;
                last_err = Some(e);
                if raw != ERROR_SHARING_VIOLATION
                    && raw != ERROR_LOCK_VIOLATION
                    && raw != ERROR_ACCESS_DENIED
                {
                    break;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("remove_file failed")))
}

fn find_orphan_shim_binaries(shims_dir: &Path, manifest: &ShimManifest) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(shims_dir) else {
        return Vec::new();
    };
    let mut orphans = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_exe = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
        if !is_exe {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let stem_lower = stem.to_ascii_lowercase();
        if manifest.find(&stem_lower).is_none() {
            orphans.push(path);
        }
    }
    orphans.sort();
    orphans
}

fn replace_file_with_retry(src: &Path, dest: &Path) -> Result<(), std::io::Error> {
    let src_w: Vec<u16> = src
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dest_w: Vec<u16> = dest
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let delays_ms = [0u64, 40, 100, 220, 400];
    let mut last_err = None;
    for delay in delays_ms {
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dest_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error().unwrap_or(0) as u32;
        last_err = Some(err);
        if raw != ERROR_SHARING_VIOLATION && raw != ERROR_LOCK_VIOLATION && raw != ERROR_ACCESS_DENIED
        {
            break;
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("MoveFileExW failed")))
}

pub fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let bytes =
        fs::read(path).map_err(|e| format!("读取文件 '{}' 失败: {e}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

pub fn locate_cli_source_binary() -> Option<PathBuf> {
    if let Ok(cur_exe) = std::env::current_exe() {
        if let Some(dir) = cur_exe.parent() {
            let sibling_com = dir.join("antlane.com");
            if sibling_com.is_file() {
                return Some(sibling_com);
            }
            if cur_exe
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("antlane.com"))
                && cur_exe.is_file()
            {
                return Some(cur_exe);
            }
            let dev_cli = dir.join("antlane-cli.exe");
            if dev_cli.is_file() {
                return Some(dev_cli);
            }
            // When running inside `src-tauri` dev binary or tests, check parent target dir.
            if let Some(parent) = dir.parent() {
                let nested_com = parent.join("antlane.com");
                if nested_com.is_file() {
                    return Some(nested_com);
                }
                let nested_dev = parent.join("antlane-cli.exe");
                if nested_dev.is_file() {
                    return Some(nested_dev);
                }
            }
        }
    }
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        let p = PathBuf::from(pf).join("Antlane").join("antlane.com");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let p = PathBuf::from(local)
            .join("Programs")
            .join("Antlane")
            .join("antlane.com");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn copy_shim_binary(source: &Path, dest: &Path, source_sha256: Option<&str>) -> Result<bool, String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建垫片目录 '{}' 失败: {e}", parent.display()))?;
    }
    if dest.is_file() {
        if let Some(expected_hash) = source_sha256 {
            if let Ok(existing_hash) = compute_file_sha256(dest) {
                if existing_hash.eq_ignore_ascii_case(expected_hash) {
                    return Ok(false);
                }
            }
        }
    }
    let tmp = dest.with_extension(format!("exe.tmp.{}.{}", std::process::id(), now_ms()));
    let delays_ms = [0u64, 50, 120, 250];
    let mut last_err = None;
    for delay in delays_ms {
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
        match fs::copy(source, &tmp) {
            Ok(_) => {
                match replace_file_with_retry(&tmp, dest) {
                    Ok(()) => return Ok(true),
                    Err(e) => {
                        let _ = fs::remove_file(&tmp);
                        last_err = Some(e);
                    }
                }
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    Err(format!(
        "复制垫片可执行文件 '{}' -> '{}' 失败: {}",
        source.display(),
        dest.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    ))
}

fn find_command_in_dirs(
    cmd: &str,
    dirs: &[PathBuf],
    exclude_dirs: &[PathBuf],
) -> Option<spawn::ResolvedCommand> {
    let pathext = spawn::pathext_extensions();
    let has_ext = Path::new(cmd).extension().is_some();
    let excluded_keys: Vec<String> = exclude_dirs
        .iter()
        .map(|d| normalize_win_path_key(&d.to_string_lossy()))
        .collect();
    for dir in dirs {
        let key = normalize_win_path_key(&dir.to_string_lossy());
        if key.is_empty() || excluded_keys.iter().any(|e| e == &key) {
            continue;
        }
        if let Some(found) = spawn::try_resolve_in_dir(dir, OsStr::new(cmd), has_ext, &pathext) {
            return Some(found);
        }
    }
    None
}

fn compute_path_status_with_sources(
    shims_dir: &Path,
    manifest: &ShimManifest,
    hkcu_raw: &str,
    hklm_raw: &str,
    process_path_raw: &str,
) -> ShimPathStatus {
    let shims_dir_str = shims_dir.to_string_lossy().to_string();
    let hkcu_pos = find_path_entry_position(hkcu_raw, &shims_dir_str);
    let process_pos = find_path_entry_position(process_path_raw, &shims_dir_str);
    let system_dirs = expanded_dirs_from_raw(hklm_raw);
    let exclude = vec![shims_dir.to_path_buf()];

    let mut shadowed = Vec::new();
    for shim in &manifest.shims {
        if find_command_in_dirs(&shim.name, &system_dirs, &exclude).is_some() {
            shadowed.push(shim.name.clone());
        }
    }

    ShimPathStatus {
        shims_dir: shims_dir_str,
        hkcu_enabled: hkcu_pos.is_some(),
        effective_in_process_path: process_pos.is_some(),
        shims_dir_exists: shims_dir.is_dir(),
        hkcu_position: hkcu_pos,
        shadowed_by_system_path_shims: shadowed,
    }
}

pub fn compute_path_status(shims_dir: &Path, manifest: &ShimManifest) -> ShimPathStatus {
    let hkcu_raw = read_hkcu_path_raw().unwrap_or_default();
    let hklm_raw = read_hklm_path_raw().unwrap_or_default();
    let proc_raw = std::env::var("PATH").unwrap_or_default();
    compute_path_status_with_sources(shims_dir, manifest, &hkcu_raw, &hklm_raw, &proc_raw)
}

// ---------- Discovery & target candidate resolution ----------

pub fn discover_ai_cli_tools_in_paths(
    user_dirs: &[PathBuf],
    system_dirs: &[PathBuf],
    process_dirs: &[PathBuf],
    shims_dir: &Path,
    manifest: &ShimManifest,
) -> Vec<DiscoveredCliTool> {
    let exclude = vec![shims_dir.to_path_buf()];
    let mut results = Vec::new();
    let mut combined_dirs: Vec<PathBuf> = Vec::new();
    for d in user_dirs.iter().chain(system_dirs.iter()).chain(process_dirs.iter()) {
        let key = normalize_win_path_key(&d.to_string_lossy());
        if key.is_empty() {
            continue;
        }
        if !combined_dirs
            .iter()
            .any(|existing| normalize_win_path_key(&existing.to_string_lossy()) == key)
        {
            combined_dirs.push(d.clone());
        }
    }

    for &(stem, display_name) in KNOWN_AI_CLI_TOOLS {
        let Some(found) = find_command_in_dirs(stem, &combined_dirs, &exclude) else {
            continue;
        };
        let cmd_path = found.display_path().to_path_buf();
        let ext = cmd_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_default();
        let sys_hit = find_command_in_dirs(stem, system_dirs, &exclude)
            .map(|r| r.display_path().to_string_lossy().to_string());
        let already_shimmed = manifest.find(stem).is_some();

        results.push(DiscoveredCliTool {
            name: stem.to_string(),
            display_name: display_name.to_string(),
            command_path: cmd_path.to_string_lossy().to_string(),
            extension: ext,
            is_batch: found.is_batch(),
            shadowed_by_system_path: sys_hit.is_some(),
            system_path_hit: sys_hit,
            already_shimmed,
        });
    }
    results
}

pub fn discover_ai_cli_tools(shims_dir: &Path, manifest: &ShimManifest) -> Vec<DiscoveredCliTool> {
    let user_dirs = expanded_dirs_from_raw(&read_hkcu_path_raw().unwrap_or_default());
    let system_dirs = expanded_dirs_from_raw(&read_hklm_path_raw().unwrap_or_default());
    let process_dirs = expanded_dirs_from_raw(&std::env::var("PATH").unwrap_or_default());
    discover_ai_cli_tools_in_paths(&user_dirs, &system_dirs, &process_dirs, shims_dir, manifest)
}

pub fn resolve_command_candidates_for_dir(
    query: &str,
    shims_dir: &Path,
) -> Vec<ShimCommandCandidate> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let exclude = vec![shims_dir.to_path_buf()];
    let pathext = spawn::pathext_extensions();
    let user_dirs = expanded_dirs_from_raw(&read_hkcu_path_raw().unwrap_or_default());
    let system_dirs = expanded_dirs_from_raw(&read_hklm_path_raw().unwrap_or_default());
    let process_dirs = expanded_dirs_from_raw(&std::env::var("PATH").unwrap_or_default());
    let stem_for_shadow = Path::new(trimmed)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(trimmed);
    let shadowed_by_system =
        find_command_in_dirs(stem_for_shadow, &system_dirs, &exclude).is_some();

    let mut seen = Vec::<String>::new();
    let mut out = Vec::<ShimCommandCandidate>::new();
    let mut push_unique = |path: PathBuf, source: &str, is_batch: bool, shadowed: bool| {
        let key = normalize_win_path_key(&path.to_string_lossy());
        if key.is_empty() || seen.iter().any(|s| s == &key) {
            return;
        }
        if path.parent().is_some_and(|p| paths_equal_win(p, shims_dir)) {
            return;
        }
        seen.push(key);
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_default();
        out.push(ShimCommandCandidate {
            command_path: path.to_string_lossy().to_string(),
            extension: ext,
            is_batch,
            source: source.to_string(),
            shadowed_by_system_path: shadowed,
        });
    };

    if trimmed.contains('\\') || trimmed.contains('/') || trimmed.contains(':') {
        if let Ok(found) = spawn::resolve_command_excluding_dirs(OsStr::new(trimmed), None, &exclude) {
            push_unique(
                found.display_path().to_path_buf(),
                "explicit",
                found.is_batch(),
                shadowed_by_system,
            );
        }
        return out;
    }

    let has_ext = Path::new(trimmed).extension().is_some();
    for (dirs, label) in [
        (&user_dirs, "user_path"),
        (&system_dirs, "system_path"),
        (&process_dirs, "process_path"),
    ] {
        for dir in dirs {
            if paths_equal_win(dir, shims_dir) {
                continue;
            }
            if let Some(found) = spawn::try_resolve_in_dir(dir, OsStr::new(trimmed), has_ext, &pathext)
            {
                push_unique(
                    found.display_path().to_path_buf(),
                    label,
                    found.is_batch(),
                    shadowed_by_system,
                );
            }
        }
    }
    out
}

pub fn resolve_command_candidates(query: &str) -> Vec<ShimCommandCandidate> {
    resolve_command_candidates_for_dir(query, &default_shims_dir())
}

// ---------- CRUD & Sync & Doctor ----------

pub fn save_shim_in_dir(
    shims_dir: &Path,
    input: ShimSaveInput,
    source_binary_override: Option<&Path>,
) -> Result<ShimManifest, String> {
    save_shim_in_dir_with_saver(shims_dir, input, source_binary_override, save_manifest_to)
}

fn save_shim_in_dir_with_saver(
    shims_dir: &Path,
    input: ShimSaveInput,
    source_binary_override: Option<&Path>,
    mut save_manifest: impl FnMut(&Path, &ShimManifest) -> Result<(), String>,
) -> Result<ShimManifest, String> {
    let mut cfg = input.config;
    cfg.name = normalize_shim_name(&cfg.name)?;

    if cfg.target_command.trim().is_empty() && input.auto_detect_target {
        let candidates = resolve_command_candidates_for_dir(&cfg.name, shims_dir);
        if let Some(first) = candidates.first() {
            cfg.target_command = first.command_path.clone();
        } else {
            return Err(format!(
                "未能自动检测到命令 '{}'，请手动填写目标可执行文件路径",
                cfg.name
            ));
        }
    }
    cfg = cfg.normalized()?;

    // Validate and locate source CLI binary BEFORE mutating any files or manifest.
    let source = source_binary_override
        .map(PathBuf::from)
        .or_else(locate_cli_source_binary)
        .ok_or_else(|| {
            "找不到用于生成垫片的 antlane.com（或开发模式下的 antlane-cli.exe）".to_string()
        })?;
    if !source.is_file() {
        return Err(format!(
            "源 CLI 二进制 '{}' 不存在",
            source.display()
        ));
    }
    let source_sha = compute_file_sha256(&source)?;

    let _lock = ManifestLockGuard::acquire(shims_dir)?;
    let mut manifest = load_manifest_from(shims_dir)?;
    let prev_manifest = manifest.clone();
    let now = now_ms();

    let orig_name_norm = input
        .original_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut old_exe_to_remove: Option<PathBuf> = None;

    match orig_name_norm {
        Some(ref orig) => {
            // Explicit Edit mode: original shim must exist.
            let Some((existing_created_at, existing_updated_at)) = manifest
                .find(orig)
                .map(|s| (s.created_at_ms, s.updated_at_ms))
            else {
                return Err(format!("未找到要编辑的垫片 '{orig}'"));
            };
            if let Some(expected_ts) = input.expected_updated_at_ms {
                if existing_updated_at != expected_ts {
                    return Err(format!(
                        "垫片 '{orig}' 已被其他进程修改（预期时间戳 {expected_ts}，实际 {existing_updated_at}），请刷新后重试"
                    ));
                }
            }
            cfg.created_at_ms = if existing_created_at > 0 {
                existing_created_at
            } else {
                now
            };
            cfg.updated_at_ms = now;

            if orig != &cfg.name {
                if manifest.find(&cfg.name).is_some() {
                    return Err(format!("垫片 '{}' 已存在", cfg.name));
                }
                manifest.shims.retain(|s| !s.name.eq_ignore_ascii_case(orig));
                manifest.shims.push(cfg.clone());
                old_exe_to_remove = Some(shim_binary_path(shims_dir, orig));
            } else if let Some(slot) = manifest.find_mut(&cfg.name) {
                *slot = cfg.clone();
            }
        }
        None => {
            if let Some(existing) = manifest.find_mut(&cfg.name) {
                if !input.overwrite {
                    return Err(format!(
                        "垫片 '{}' 已存在；请改用编辑模式，或在命令行中添加 --force 覆盖",
                        cfg.name
                    ));
                }
                // Explicit UpsertOverwrite mode (--force)
                cfg.created_at_ms = if existing.created_at_ms > 0 {
                    existing.created_at_ms
                } else {
                    now
                };
                cfg.updated_at_ms = now;
                *existing = cfg.clone();
            } else {
                // Create new shim
                cfg.created_at_ms = now;
                cfg.updated_at_ms = now;
                manifest.shims.push(cfg.clone());
            }
        }
    }
    manifest.shims.sort_by(|a, b| a.name.cmp(&b.name));

    // Stage/write <new>.exe BEFORE saving shims.json or deleting old_exe.
    let new_exe = shim_binary_path(shims_dir, &cfg.name);
    let new_exe_existed = new_exe.is_file();
    copy_shim_binary(&source, &new_exe, Some(&source_sha))?;

    if manifest.cli_sha256.is_none() {
        manifest.cli_sha256 = Some(source_sha);
    }
    manifest.schema_version = SHIM_MANIFEST_SCHEMA_VERSION;
    manifest.cli_version = env!("CARGO_PKG_VERSION").to_string();

    if let Err(err) = save_manifest(shims_dir, &manifest) {
        // Roll back newly created executable if manifest save failed.
        if !new_exe_existed {
            let _ = fs::remove_file(&new_exe);
        }
        return Err(err);
    }

    // Only clean up old_exe after shims.json has been atomically committed.
    if let Some(old_exe) = old_exe_to_remove {
        if old_exe.is_file() {
            if let Err(e) = remove_file_with_retry(&old_exe) {
                match save_manifest(shims_dir, &prev_manifest) {
                    Ok(()) => {
                        if !new_exe_existed {
                            if let Err(ne) = remove_file_with_retry(&new_exe) {
                                return Err(format!(
                                    "重命名时清理旧垫片文件 '{}' 失败（可能正被占用）: {e}；已将清单回滚至原配置，但清理新二进制文件 '{}' 失败: {ne}（部分回滚）",
                                    old_exe.display(),
                                    new_exe.display()
                                ));
                            }
                            return Err(format!(
                                "重命名时清理旧垫片文件 '{}' 失败（可能正被占用）: {e}；已回滚清单并移除新二进制文件",
                                old_exe.display()
                            ));
                        }
                        return Err(format!(
                            "重命名时清理旧垫片文件 '{}' 失败（可能正被占用）: {e}；已回滚清单",
                            old_exe.display()
                        ));
                    }
                    Err(re) => {
                        // Do NOT delete new_exe when manifest restore failed, so the committed
                        // manifest referencing new_exe stays usable.
                        return Err(format!(
                            "重命名时清理旧垫片文件 '{}' 失败 ({e})，且回滚清单失败 ({re})；已保留新二进制文件 '{}' 以维持当前清单可用",
                            old_exe.display(),
                            new_exe.display()
                        ));
                    }
                }
            }
        }
    }

    Ok(manifest)
}

pub fn edit_shim_in_dir(
    shims_dir: &Path,
    opts: &ShimEditOptions,
    source_binary_override: Option<&Path>,
) -> Result<ShimManifest, String> {
    let norm = normalize_shim_name(&opts.name)?;
    let source = source_binary_override
        .map(PathBuf::from)
        .or_else(locate_cli_source_binary)
        .ok_or_else(|| {
            "找不到用于生成垫片的 antlane.com（或开发模式下的 antlane-cli.exe）".to_string()
        })?;
    if !source.is_file() {
        return Err(format!("源 CLI 二进制 '{}' 不存在", source.display()));
    }
    let source_sha = compute_file_sha256(&source)?;

    let _lock = ManifestLockGuard::acquire(shims_dir)?;
    let mut manifest = load_manifest_from(shims_dir)?;
    let Some(existing) = manifest.find(&norm).cloned() else {
        return Err(format!("未找到垫片 '{norm}'。"));
    };

    let mut cfg = existing;
    if let Some(ref cmd) = opts.command {
        cfg.target_command = cmd.clone();
    }
    if opts.clear_route {
        cfg.mihomo_target = None;
        cfg.proxy_selector = None;
    }
    if let Some(ref t) = opts.target {
        cfg.mihomo_target = Some(t.clone());
        cfg.proxy_selector = None;
    }
    if let Some(ref p) = opts.proxy {
        cfg.proxy_selector = Some(p.clone());
        cfg.mihomo_target = None;
    }
    if let Some(v) = opts.fail_closed {
        cfg.fail_closed = v;
    }
    if let Some(v) = opts.include_children {
        cfg.include_children = v;
    }
    if let Some(v) = opts.allow_quic {
        cfg.allow_quic = v;
    }
    if let Some(v) = opts.bypass_tailscale {
        cfg.bypass_tailscale = v;
    }
    if let Some(v) = opts.bypass_lan {
        cfg.bypass_lan_direct = v;
    }
    if opts.clear_cwd {
        cfg.cwd = None;
    } else if let Some(ref cwd) = opts.cwd {
        cfg.cwd = Some(cwd.to_string_lossy().to_string());
    }
    if let Some(ref extra) = opts.extra_args {
        cfg.extra_args = extra.clone();
    }

    cfg = cfg.normalized()?;
    cfg.updated_at_ms = now_ms();

    let exe_path = shim_binary_path(shims_dir, &cfg.name);
    let exe_existed = exe_path.is_file();
    copy_shim_binary(&source, &exe_path, Some(&source_sha))?;

    if let Some(slot) = manifest.find_mut(&norm) {
        *slot = cfg;
    }
    if manifest.cli_sha256.is_none() {
        manifest.cli_sha256 = Some(source_sha);
    }
    manifest.schema_version = SHIM_MANIFEST_SCHEMA_VERSION;
    manifest.cli_version = env!("CARGO_PKG_VERSION").to_string();

    if let Err(err) = save_manifest_to(shims_dir, &manifest) {
        if !exe_existed {
            let _ = remove_file_with_retry(&exe_path);
        }
        return Err(err);
    }

    Ok(manifest)
}

pub fn toggle_shim_in_dir(
    shims_dir: &Path,
    name: &str,
    enabled: bool,
) -> Result<ShimManifest, String> {
    let norm = normalize_shim_name(name)?;
    let _lock = ManifestLockGuard::acquire(shims_dir)?;
    let mut manifest = load_manifest_from(shims_dir)?;
    let Some(entry) = manifest.find_mut(&norm) else {
        return Err(format!("未找到垫片 '{norm}'"));
    };
    entry.enabled = enabled;
    entry.updated_at_ms = now_ms();
    save_manifest_to(shims_dir, &manifest)?;
    Ok(manifest)
}

pub fn delete_shim_in_dir(shims_dir: &Path, name: &str) -> Result<ShimManifest, String> {
    let norm = name.trim().to_ascii_lowercase();
    let _lock = ManifestLockGuard::acquire(shims_dir)?;
    let mut manifest = load_manifest_from(shims_dir)?;
    let prev_manifest = manifest.clone();
    let before = manifest.shims.len();
    manifest.shims.retain(|s| !s.name.eq_ignore_ascii_case(&norm));
    if manifest.shims.len() == before {
        return Err(format!("未找到垫片 '{norm}'"));
    }
    save_manifest_to(shims_dir, &manifest)?;
    let exe_path = shim_binary_path(shims_dir, &norm);
    if exe_path.is_file() {
        if let Err(e) = remove_file_with_retry(&exe_path) {
            let rollback_res = save_manifest_to(shims_dir, &prev_manifest);
            if let Err(re) = rollback_res {
                return Err(format!(
                    "删除垫片可执行文件 '{}' 失败 ({e})，且回滚清单失败 ({re})",
                    exe_path.display()
                ));
            }
            return Err(format!(
                "无法删除垫片可执行文件 '{}'（可能正被占用）: {e}；已回滚清单，请关闭相关进程后重试",
                exe_path.display()
            ));
        }
    }
    Ok(manifest)
}

fn is_verified_antlane_orphan(
    stem_lower: &str,
    hash: &str,
    source_sha: Option<&str>,
    prev_cli_sha: Option<&str>,
    pending_cleanups: &[PendingOrphanCleanup],
) -> bool {
    source_sha.is_some_and(|s| hash.eq_ignore_ascii_case(s))
        || prev_cli_sha.is_some_and(|p| hash.eq_ignore_ascii_case(p))
        || pending_cleanups
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(stem_lower) && p.matches_hash(hash))
}

fn collect_expected_hashes_for_orphan(
    stem_lower: &str,
    source_sha: &str,
    prev_cli_sha: Option<&str>,
    prior_pending: &[PendingOrphanCleanup],
) -> Vec<String> {
    let mut out = Vec::<String>::new();
    let mut push_unique = |h: &str| {
        let trimmed = h.trim();
        if trimmed.is_empty() {
            return;
        }
        if !out.iter().any(|existing| existing.eq_ignore_ascii_case(trimmed)) {
            out.push(trimmed.to_ascii_lowercase());
        }
    };
    if let Some(prev) = prev_cli_sha {
        push_unique(prev);
    }
    push_unique(source_sha);
    for p in prior_pending {
        if p.name.eq_ignore_ascii_case(stem_lower) {
            for h in p.all_expected_hashes() {
                push_unique(h);
            }
        }
    }
    out
}

fn upsert_pending_orphan(list: &mut Vec<PendingOrphanCleanup>, entry: PendingOrphanCleanup) {
    let lower = entry.name.to_ascii_lowercase();
    list.retain(|p| !p.name.eq_ignore_ascii_case(&lower));
    list.push(entry);
}

pub fn sync_shims_in_dir(
    shims_dir: &Path,
    source_binary_override: Option<&Path>,
) -> Result<(ShimManifest, usize), String> {
    let source = source_binary_override
        .map(PathBuf::from)
        .or_else(locate_cli_source_binary)
        .ok_or_else(|| {
            "找不到用于同步的 antlane.com（或开发模式下的 antlane-cli.exe）".to_string()
        })?;
    let source_sha = compute_file_sha256(&source)?;
    let _lock = ManifestLockGuard::acquire(shims_dir)?;
    let manifest_existed = shim_manifest_path(shims_dir).is_file();
    let mut manifest = load_manifest_from(shims_dir)?;
    let prev_cli_sha = manifest.cli_sha256.clone();
    let mut updated_count = 0usize;

    for shim in &manifest.shims {
        let dest = shim_binary_path(shims_dir, &shim.name);
        if copy_shim_binary(&source, &dest, Some(&source_sha))? {
            updated_count += 1;
        }
    }

    // Prune stale pending cleanup entries whose binary is already gone or re-added to shims.
    let active_shims = &manifest.shims;
    manifest.pending_orphan_cleanups.retain(|entry| {
        let lower = entry.name.trim().to_ascii_lowercase();
        !active_shims.iter().any(|s| s.name.eq_ignore_ascii_case(&lower))
            && shim_binary_path(shims_dir, &lower).is_file()
    });

    // ONLY auto-delete unreferenced *.exe when shims.json existed on disk AND the file's
    // SHA-256 matches source_sha, prev_cli_sha, or a persisted pending_orphan_cleanups entry.
    // If an orphan cannot be read due to an exclusive lock (FileShare.None / error 32),
    // persist a `verified: false` candidate-hash entry so retries after unlock can verify it.
    let mut locked_orphans = Vec::new();
    if manifest_existed {
        let prior_pending = manifest.pending_orphan_cleanups.clone();
        for orphan in find_orphan_shim_binaries(shims_dir, &manifest) {
            let Some(stem_lower) = orphan
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
            else {
                continue;
            };
            match compute_file_sha256(&orphan) {
                Ok(hash) => {
                    if !is_verified_antlane_orphan(
                        &stem_lower,
                        &hash,
                        Some(&source_sha),
                        prev_cli_sha.as_deref(),
                        &prior_pending,
                    ) {
                        // Hash mismatch: drop any prior pending entry for stem and never delete.
                        manifest
                            .pending_orphan_cleanups
                            .retain(|p| !p.name.eq_ignore_ascii_case(&stem_lower));
                        continue;
                    }
                    match remove_file_with_retry(&orphan) {
                        Ok(()) => {
                            manifest
                                .pending_orphan_cleanups
                                .retain(|p| !p.name.eq_ignore_ascii_case(&stem_lower));
                        }
                        Err(e) => {
                            upsert_pending_orphan(
                                &mut manifest.pending_orphan_cleanups,
                                PendingOrphanCleanup {
                                    name: stem_lower,
                                    sha256: hash,
                                    extra_expected_sha256s: Vec::new(),
                                    verified: true,
                                },
                            );
                            locked_orphans.push(format!("{} ({e})", orphan.display()));
                        }
                    }
                }
                Err(read_err) => {
                    let candidates = collect_expected_hashes_for_orphan(
                        &stem_lower,
                        &source_sha,
                        prev_cli_sha.as_deref(),
                        &prior_pending,
                    );
                    if let Some((first, rest)) = candidates.split_first() {
                        upsert_pending_orphan(
                            &mut manifest.pending_orphan_cleanups,
                            PendingOrphanCleanup {
                                name: stem_lower,
                                sha256: first.clone(),
                                extra_expected_sha256s: rest.to_vec(),
                                verified: false,
                            },
                        );
                        locked_orphans.push(format!("{} (读取被锁定: {read_err})", orphan.display()));
                    }
                }
            }
        }
    }

    manifest
        .pending_orphan_cleanups
        .sort_by(|a, b| a.name.cmp(&b.name).then(a.sha256.cmp(&b.sha256)));
    manifest.schema_version = SHIM_MANIFEST_SCHEMA_VERSION;
    manifest.cli_version = env!("CARGO_PKG_VERSION").to_string();
    manifest.cli_sha256 = Some(source_sha);
    save_manifest_to(shims_dir, &manifest)?;

    if !locked_orphans.is_empty() {
        return Err(format!(
            "已同步有效垫片并记录待清理列表，但以下孤立二进制文件当前被占用: {}",
            locked_orphans.join("; ")
        ));
    }

    Ok((manifest, updated_count))
}

pub fn build_doctor_report_in_dir(
    shims_dir: &Path,
    manifest: &ShimManifest,
    source_binary_override: Option<&Path>,
    hkcu_raw: &str,
    hklm_raw: &str,
    process_path_raw: &str,
) -> ShimDoctorReport {
    let path_status =
        compute_path_status_with_sources(shims_dir, manifest, hkcu_raw, hklm_raw, process_path_raw);
    let source = source_binary_override
        .map(PathBuf::from)
        .or_else(locate_cli_source_binary);
    let source_sha = source.as_ref().and_then(|p| compute_file_sha256(p).ok());
    let exclude = vec![shims_dir.to_path_buf()];

    let mut issues = Vec::new();
    let mut outdated_shims = Vec::new();
    let mut missing_binary_shims = Vec::new();
    let mut missing_target_shims = Vec::new();
    let mut shadowed_shims = Vec::new();
    let mut resolved_targets = HashMap::new();

    if !path_status.hkcu_enabled {
        issues.push(ShimDiagnosticIssue {
            severity: ShimIssueSeverity::Warning,
            code: "path_not_enabled".to_string(),
            shim_name: None,
            message: "垫片目录尚未加入用户 PATH (HKCU\\Environment\\Path)".to_string(),
            detail: Some(path_status.shims_dir.clone()),
        });
    } else if path_status.hkcu_position.is_some_and(|p| p > 0) {
        issues.push(ShimDiagnosticIssue {
            severity: ShimIssueSeverity::Info,
            code: "path_not_first".to_string(),
            shim_name: None,
            message: "垫片目录不在用户 PATH 最前面，可能被其他用户目录遮蔽".to_string(),
            detail: Some(format!("当前位置索引: {}", path_status.hkcu_position.unwrap())),
        });
    }

    if source.is_none() {
        issues.push(ShimDiagnosticIssue {
            severity: ShimIssueSeverity::Error,
            code: "cli_source_missing".to_string(),
            shim_name: None,
            message: "未找到源程序 antlane.com（或开发模式下的 antlane-cli.exe）".to_string(),
            detail: None,
        });
    }

    for shim in &manifest.shims {
        if path_status
            .shadowed_by_system_path_shims
            .iter()
            .any(|s| s == &shim.name)
        {
            shadowed_shims.push(shim.name.clone());
            issues.push(ShimDiagnosticIssue {
                severity: ShimIssueSeverity::Warning,
                code: "system_path_shadow".to_string(),
                shim_name: Some(shim.name.clone()),
                message: format!(
                    "系统 PATH (HKLM) 中存在同名命令 '{}'，在 Windows PATH 解析中会优先于用户垫片目录执行",
                    shim.name
                ),
                detail: None,
            });
        }

        let bin_path = shim_binary_path(shims_dir, &shim.name);
        if !bin_path.is_file() {
            missing_binary_shims.push(shim.name.clone());
            issues.push(ShimDiagnosticIssue {
                severity: ShimIssueSeverity::Error,
                code: "shim_binary_missing".to_string(),
                shim_name: Some(shim.name.clone()),
                message: format!("垫片可执行文件缺失: {}", bin_path.display()),
                detail: Some("运行 `antlane shim sync` 可重新生成".to_string()),
            });
        } else if let Some(ref expected_sha) = source_sha {
            match compute_file_sha256(&bin_path) {
                Ok(actual_sha) if !actual_sha.eq_ignore_ascii_case(expected_sha) => {
                    outdated_shims.push(shim.name.clone());
                    issues.push(ShimDiagnosticIssue {
                        severity: ShimIssueSeverity::Warning,
                        code: "shim_binary_outdated".to_string(),
                        shim_name: Some(shim.name.clone()),
                        message: format!(
                            "垫片 '{}' 的二进制与当前 Antlane CLI 版本不一致，建议同步",
                            shim.name
                        ),
                        detail: Some(format!("actual={} expected={}", &actual_sha[..actual_sha.len().min(12)], &expected_sha[..expected_sha.len().min(12)])),
                    });
                }
                Err(e) => {
                    issues.push(ShimDiagnosticIssue {
                        severity: ShimIssueSeverity::Warning,
                        code: "shim_binary_unreadable".to_string(),
                        shim_name: Some(shim.name.clone()),
                        message: format!("无法校验垫片 '{}' 的哈希: {e}", shim.name),
                        detail: None,
                    });
                }
                _ => {}
            }
        }

        let resolved = spawn::resolve_command_excluding_dirs(
            OsStr::new(&shim.target_command),
            shim.cwd.as_deref().map(Path::new),
            &exclude,
        );
        match resolved {
            Ok(cmd) => {
                resolved_targets.insert(
                    shim.name.clone(),
                    Some(cmd.display_path().to_string_lossy().to_string()),
                );
            }
            Err(e) => {
                resolved_targets.insert(shim.name.clone(), None);
                missing_target_shims.push(shim.name.clone());
                issues.push(ShimDiagnosticIssue {
                    severity: ShimIssueSeverity::Error,
                    code: "target_missing".to_string(),
                    shim_name: Some(shim.name.clone()),
                    message: format!(
                        "垫片 '{}' 的目标命令 '{}' 无法解析",
                        shim.name, shim.target_command
                    ),
                    detail: Some(e.message().to_string()),
                });
            }
        }
    }

    for orphan in find_orphan_shim_binaries(shims_dir, manifest) {
        let stem = orphan
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase());
        let pending_hit = stem.as_deref().is_some_and(|stem_lower| {
            manifest
                .pending_orphan_cleanups
                .iter()
                .any(|p| p.name.eq_ignore_ascii_case(stem_lower))
        });
        match compute_file_sha256(&orphan) {
            Ok(h) => {
                let is_antlane_owned = stem.as_deref().is_some_and(|stem_lower| {
                    is_verified_antlane_orphan(
                        stem_lower,
                        &h,
                        source_sha.as_deref(),
                        manifest.cli_sha256.as_deref(),
                        &manifest.pending_orphan_cleanups,
                    )
                });
                if is_antlane_owned {
                    issues.push(ShimDiagnosticIssue {
                        severity: ShimIssueSeverity::Warning,
                        code: "orphan_binary".to_string(),
                        shim_name: stem,
                        message: format!(
                            "发现未在清单中登记的 Antlane 孤立垫片二进制: {}",
                            orphan.display()
                        ),
                        detail: Some("运行 `antlane shim sync` 可尝试清理".to_string()),
                    });
                } else {
                    issues.push(ShimDiagnosticIssue {
                        severity: ShimIssueSeverity::Warning,
                        code: "unverified_binary".to_string(),
                        shim_name: stem,
                        message: format!(
                            "发现未在清单中登记且哈希不匹配的第三方/未知可执行文件: {}",
                            orphan.display()
                        ),
                        detail: Some(
                            "`antlane shim sync` 不会自动删除此文件，请手动确认是否保留"
                                .to_string(),
                        ),
                    });
                }
            }
            Err(read_err) => {
                if pending_hit {
                    issues.push(ShimDiagnosticIssue {
                        severity: ShimIssueSeverity::Warning,
                        code: "orphan_binary".to_string(),
                        shim_name: stem,
                        message: format!(
                            "发现待校验清理的孤立垫片二进制（当前被锁定无法读取）: {}",
                            orphan.display()
                        ),
                        detail: Some(format!(
                            "解除占用后运行 `antlane shim sync` 将校验哈希并清理 ({read_err})"
                        )),
                    });
                } else {
                    issues.push(ShimDiagnosticIssue {
                        severity: ShimIssueSeverity::Warning,
                        code: "unverified_binary".to_string(),
                        shim_name: stem,
                        message: format!(
                            "发现未在清单中登记且当前无法读取的可执行文件: {}",
                            orphan.display()
                        ),
                        detail: Some(read_err),
                    });
                }
            }
        }
    }

    let healthy = issues
        .iter()
        .all(|i| !matches!(i.severity, ShimIssueSeverity::Error | ShimIssueSeverity::Warning));

    ShimDoctorReport {
        shims_dir: shims_dir.to_string_lossy().to_string(),
        cli_source_path: source.map(|p| p.to_string_lossy().to_string()),
        cli_source_sha256: source_sha,
        cli_source_version: env!("CARGO_PKG_VERSION").to_string(),
        path_status,
        healthy,
        outdated_shims,
        missing_binary_shims,
        missing_target_shims,
        shadowed_shims,
        resolved_targets,
        issues,
    }
}

pub fn run_doctor(shims_dir: &Path) -> Result<ShimDoctorReport, String> {
    let manifest = load_manifest_from(shims_dir)?;
    let hkcu_raw = read_hkcu_path_raw().unwrap_or_default();
    let hklm_raw = read_hklm_path_raw().unwrap_or_default();
    let proc_raw = std::env::var("PATH").unwrap_or_default();
    Ok(build_doctor_report_in_dir(
        shims_dir, &manifest, None, &hkcu_raw, &hklm_raw, &proc_raw,
    ))
}

pub fn get_shims_snapshot() -> Result<ShimSnapshot, String> {
    let shims_dir = default_shims_dir();
    let manifest = load_manifest_from(&shims_dir)?;
    let hkcu_raw = read_hkcu_path_raw().unwrap_or_default();
    let hklm_raw = read_hklm_path_raw().unwrap_or_default();
    let proc_raw = std::env::var("PATH").unwrap_or_default();
    let doctor = build_doctor_report_in_dir(&shims_dir, &manifest, None, &hkcu_raw, &hklm_raw, &proc_raw);
    let user_dirs = expanded_dirs_from_raw(&hkcu_raw);
    let system_dirs = expanded_dirs_from_raw(&hklm_raw);
    let process_dirs = expanded_dirs_from_raw(&proc_raw);
    let discovered_tools =
        discover_ai_cli_tools_in_paths(&user_dirs, &system_dirs, &process_dirs, &shims_dir, &manifest);
    let path_status = doctor.path_status.clone();
    Ok(ShimSnapshot {
        manifest,
        path_status,
        doctor,
        discovered_tools,
    })
}

// ---------- Self-identifying shim dispatch ----------

/// Checks if the current executable was invoked as a command shim inside `%LOCALAPPDATA%\Antlane\shims\`.
/// Returns `Some(exit_code)` if shim mode handled the invocation, or `None` for normal CLI execution.
pub fn try_dispatch_self_shim() -> Option<i32> {
    let cur_exe = std::env::current_exe().ok()?;
    let parent = cur_exe.parent()?;
    let shims_dir = default_shims_dir();
    if !paths_equal_win(parent, &shims_dir) {
        return None;
    }
    let stem = cur_exe.file_stem()?.to_str()?.trim().to_ascii_lowercase();
    if stem.is_empty() || stem == "antlane" || stem == "antlane-cli" {
        return None;
    }
    let user_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    Some(execute_self_shim(&shims_dir, &stem, &user_args))
}

fn execute_self_shim(shims_dir: &Path, stem: &str, user_args: &[OsString]) -> i32 {
    let manifest = match load_manifest_from(shims_dir) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("antlane shim ({stem}): {e}");
            return 125;
        }
    };
    let Some(cfg) = manifest.find(stem).cloned() else {
        eprintln!(
            "antlane shim ({stem}): 在 '{}' 中未找到垫片配置",
            shim_manifest_path(shims_dir).display()
        );
        return 127;
    };
    if let Err(e) = validate_shim_config(&cfg) {
        eprintln!("antlane shim ({stem}): 配置无效: {e}");
        return 125;
    }

    let exclude = vec![shims_dir.to_path_buf()];
    let cwd_opt = cfg.cwd.as_deref().map(Path::new);
    let resolved = match spawn::resolve_command_excluding_dirs(
        OsStr::new(&cfg.target_command),
        cwd_opt,
        &exclude,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("antlane shim ({stem}): {}", e.message());
            return e.exit_code();
        }
    };
    let resolved_path_str = resolved.display_path().to_string_lossy().to_string();

    // Anti-recursion guard
    let existing_chain = std::env::var(SHIM_CHAIN_ENV).unwrap_or_default();
    let next_chain = match check_and_extend_shim_chain(&existing_chain, stem, &resolved_path_str) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("antlane shim ({stem}): {e}");
            return 126;
        }
    };
    std::env::set_var(SHIM_CHAIN_ENV, &next_chain);

    debug_log(
        stem,
        &format!(
            "enabled={} target='{}' chain='{}'",
            cfg.enabled, resolved_path_str, next_chain
        ),
    );

    let mut merged_args: Vec<OsString> = Vec::with_capacity(cfg.extra_args.len() + user_args.len());
    for a in &cfg.extra_args {
        merged_args.push(OsString::from(a));
    }
    merged_args.extend(user_args.iter().cloned());

    // Disabled = transparent passthrough without touching Antlane service or proxy.
    if !cfg.enabled {
        debug_log(stem, "passthrough mode (disabled)");
        return match spawn::spawn_passthrough(&resolved, &merged_args, cwd_opt) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("antlane shim ({stem}): {}", e.message());
                e.exit_code()
            }
        };
    }

    // Enabled = quiet `antlane run` execution (zero stdout output!).
    let opts = RunOptions {
        target: cfg.mihomo_target.clone(),
        proxy: cfg.proxy_selector.clone(),
        include_children: cfg.include_children,
        detach: false,
        wait_children: false,
        fail_closed: cfg.fail_closed,
        allow_quic: cfg.allow_quic,
        bypass_tailscale: cfg.bypass_tailscale,
        bypass_lan: cfg.bypass_lan_direct,
        cwd: cfg.cwd.as_deref().map(PathBuf::from),
        verbose: is_shim_debug_enabled(),
        quiet: true,
        dry_run: false,
        show_args: false,
        shim_name: Some(stem.to_string()),
        command: OsString::from(&resolved_path_str),
        command_args: merged_args,
    };

    crate::execute_run(opts)
}

// ---------- CLI Subcommand Executor ----------

pub fn execute_shim_action(action: ShimAction) -> i32 {
    let shims_dir = default_shims_dir();
    match action {
        ShimAction::Help => {
            println!("{}", crate::args::shim_help_text());
            0
        }
        ShimAction::Add(opts) => execute_shim_add(&shims_dir, opts),
        ShimAction::Edit(opts) => execute_shim_edit(&shims_dir, opts),
        ShimAction::Enable { name } => match toggle_shim_in_dir(&shims_dir, &name, true) {
            Ok(_) => {
                println!("已启用垫片 '{name}'（通过 Antlane 代理运行）。");
                0
            }
            Err(e) => {
                eprintln!("antlane shim enable: {e}");
                1
            }
        },
        ShimAction::Disable { name } => match toggle_shim_in_dir(&shims_dir, &name, false) {
            Ok(_) => {
                println!("已停用垫片 '{name}'（当前处于直通模式，不经过 Antlane）。");
                0
            }
            Err(e) => {
                eprintln!("antlane shim disable: {e}");
                1
            }
        },
        ShimAction::Remove { name } => match delete_shim_in_dir(&shims_dir, &name) {
            Ok(_) => {
                println!("已移除垫片 '{name}'。");
                0
            }
            Err(e) => {
                eprintln!("antlane shim remove: {e}");
                1
            }
        },
        ShimAction::List { json } => execute_shim_list(&shims_dir, json),
        ShimAction::Path { action } => execute_shim_path(&shims_dir, action),
        ShimAction::Sync => match sync_shims_in_dir(&shims_dir, None) {
            Ok((manifest, updated)) => {
                println!(
                    "已同步垫片目录 '{}'：共 {} 个垫片，更新 {} 个二进制 (CLI v{})。",
                    shims_dir.display(),
                    manifest.shims.len(),
                    updated,
                    manifest.cli_version
                );
                0
            }
            Err(e) => {
                eprintln!("antlane shim sync: {e}");
                1
            }
        },
        ShimAction::Doctor { json } => execute_shim_doctor(&shims_dir, json),
    }
}

fn execute_shim_add(shims_dir: &Path, opts: ShimAddOptions) -> i32 {
    let norm = match normalize_shim_name(&opts.name) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("antlane shim add: {e}");
            return 2;
        }
    };
    let manifest = load_manifest_from(shims_dir).unwrap_or_default();
    if manifest.find(&norm).is_some() && !opts.force {
        eprintln!(
            "antlane shim add: 垫片 '{norm}' 已存在（使用 `antlane shim edit {norm}` 修改或添加 --force 覆盖）。"
        );
        return 1;
    }

    let auto_detect = opts.command.is_none();
    let cfg = ShimConfig {
        name: norm.clone(),
        enabled: true,
        target_command: opts.command.unwrap_or_default(),
        mihomo_target: opts.target,
        proxy_selector: opts.proxy,
        fail_closed: opts.fail_closed,
        include_children: opts.include_children,
        allow_quic: opts.allow_quic,
        bypass_tailscale: opts.bypass_tailscale,
        bypass_lan_direct: opts.bypass_lan,
        extra_args: opts.extra_args,
        cwd: opts.cwd.map(|p| p.to_string_lossy().to_string()),
        created_at_ms: 0,
        updated_at_ms: 0,
    };

    match save_shim_in_dir(
        shims_dir,
        ShimSaveInput {
            original_name: None,
            overwrite: opts.force,
            expected_updated_at_ms: None,
            config: cfg,
            auto_detect_target: auto_detect,
        },
        None,
    ) {
        Ok(m) => {
            let saved = m.find(&norm).expect("just saved");
            println!(
                "已创建垫片 '{}' -> '{}' ({})",
                saved.name,
                saved.target_command,
                shim_binary_path(shims_dir, &saved.name).display()
            );
            let path_status = compute_path_status(shims_dir, &m);
            if !path_status.hkcu_enabled {
                eprintln!(
                    "提示：垫片目录尚未加入用户 PATH，运行 `antlane shim path enable` 后即可直接调用 '{norm}'。"
                );
            }
            if path_status
                .shadowed_by_system_path_shims
                .iter()
                .any(|s| s == &norm)
            {
                eprintln!(
                    "警告：系统 PATH (HKLM) 中存在同名命令 '{norm}'，可能会遮蔽此用户垫片。"
                );
            }
            0
        }
        Err(e) => {
            eprintln!("antlane shim add: {e}");
            1
        }
    }
}

fn execute_shim_edit(shims_dir: &Path, opts: ShimEditOptions) -> i32 {
    match edit_shim_in_dir(shims_dir, &opts, None) {
        Ok(_) => {
            println!("已更新垫片 '{}'。", opts.name.trim().to_ascii_lowercase());
            0
        }
        Err(e) => {
            eprintln!("antlane shim edit: {e}");
            1
        }
    }
}

fn execute_shim_list(shims_dir: &Path, json: bool) -> i32 {
    let manifest = match load_manifest_from(shims_dir) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("antlane shim list: {e}");
            return 1;
        }
    };
    if json {
        match serde_json::to_string_pretty(&manifest) {
            Ok(out) => {
                println!("{out}");
                return 0;
            }
            Err(e) => {
                eprintln!("antlane shim list: {e}");
                return 1;
            }
        }
    }
    if manifest.shims.is_empty() {
        println!(
            "当前没有已配置的 CLI 垫片（目录: {}）。\n使用 `antlane shim add <命令名>` 创建。",
            shims_dir.display()
        );
        return 0;
    }
    let path_status = compute_path_status(shims_dir, &manifest);
    println!(
        "CLI 垫片列表（共 {} 个，目录: {}，用户 PATH: {}）:",
        manifest.shims.len(),
        shims_dir.display(),
        if path_status.hkcu_enabled {
            "已启用"
        } else {
            "未启用"
        }
    );
    for s in &manifest.shims {
        let state = if s.enabled { "启用" } else { "直通" };
        let route = if let Some(ref t) = s.mihomo_target {
            format!("target={t}")
        } else if let Some(ref p) = s.proxy_selector {
            format!("proxy={p}")
        } else {
            "默认分流".to_string()
        };
        let mut flags = Vec::new();
        if s.fail_closed {
            flags.push("strict");
        }
        if !s.include_children {
            flags.push("no-children");
        }
        if s.allow_quic {
            flags.push("quic");
        }
        if s.bypass_tailscale {
            flags.push("bypass-ts");
        }
        if s.bypass_lan_direct {
            flags.push("bypass-lan");
        }
        let flag_str = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join(","))
        };
        let shadow_str = if path_status
            .shadowed_by_system_path_shims
            .iter()
            .any(|n| n == &s.name)
        {
            " [系统PATH遮蔽]"
        } else {
            ""
        };
        println!(
            "  [{state}] {} -> {} | {route}{flag_str}{shadow_str}",
            s.name, s.target_command
        );
    }
    0
}

fn execute_shim_path(shims_dir: &Path, action: ShimPathSubAction) -> i32 {
    match action {
        ShimPathSubAction::Status => {
            let manifest = load_manifest_from(shims_dir).unwrap_or_default();
            let status = compute_path_status(shims_dir, &manifest);
            println!("垫片目录: {}", status.shims_dir);
            println!(
                "目录存在: {}",
                if status.shims_dir_exists { "是" } else { "否" }
            );
            println!(
                "用户 PATH (HKCU): {}",
                if status.hkcu_enabled {
                    format!(
                        "已启用（位置 #{}）",
                        status.hkcu_position.unwrap_or(0)
                    )
                } else {
                    "未启用".to_string()
                }
            );
            println!(
                "当前终端 PATH 生效: {}",
                if status.effective_in_process_path {
                    "是"
                } else {
                    "否（启用后新开终端生效）"
                }
            );
            if !status.shadowed_by_system_path_shims.is_empty() {
                println!(
                    "被系统 PATH 遮蔽的垫片: {}",
                    status.shadowed_by_system_path_shims.join(", ")
                );
            }
            0
        }
        ShimPathSubAction::Enable => match set_shims_path_enabled_for_dir(shims_dir, true) {
            Ok(status) => {
                println!(
                    "已将 '{}' 添加至用户 PATH 最前面（新打开的终端将自动生效）。",
                    status.shims_dir
                );
                0
            }
            Err(e) => {
                eprintln!("antlane shim path enable: {e}");
                1
            }
        },
        ShimPathSubAction::Disable => match set_shims_path_enabled_for_dir(shims_dir, false) {
            Ok(status) => {
                println!(
                    "已从用户 PATH 中移除 '{}'（新打开的终端将自动生效）。",
                    status.shims_dir
                );
                0
            }
            Err(e) => {
                eprintln!("antlane shim path disable: {e}");
                1
            }
        },
    }
}

fn execute_shim_doctor(shims_dir: &Path, json: bool) -> i32 {
    let report = match run_doctor(shims_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("antlane shim doctor: {e}");
            return 1;
        }
    };
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(out) => {
                println!("{out}");
                return if report.healthy { 0 } else { 1 };
            }
            Err(e) => {
                eprintln!("antlane shim doctor: {e}");
                return 1;
            }
        }
    }
    println!("Antlane CLI 垫片体检报告");
    println!("  垫片目录:     {}", report.shims_dir);
    println!(
        "  源 CLI 程序:  {}",
        report.cli_source_path.as_deref().unwrap_or("(未找到)")
    );
    println!(
        "  用户 PATH:    {}",
        if report.path_status.hkcu_enabled {
            "已启用"
        } else {
            "未启用"
        }
    );
    if report.issues.is_empty() {
        println!("  状态:         健康（未发现问题）");
        0
    } else {
        println!("  发现 {} 个问题:", report.issues.len());
        for issue in &report.issues {
            let sev = match issue.severity {
                ShimIssueSeverity::Error => "ERROR",
                ShimIssueSeverity::Warning => "WARN ",
                ShimIssueSeverity::Info => "INFO ",
            };
            let target = issue
                .shim_name
                .as_deref()
                .map(|n| format!("[{n}] "))
                .unwrap_or_default();
            println!("    [{sev}] {target}{}", issue.message);
            if let Some(ref d) = issue.detail {
                println!("            {d}");
            }
        }
        if report.healthy { 0 } else { 1 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "antlane-shim-test-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn anti_recursion_chain_detects_duplicates_and_max_depth() {
        let c1 = check_and_extend_shim_chain("", "claude", r"C:\bin\claude.exe").unwrap();
        assert_eq!(c1, r"claude=c:\bin\claude.exe");

        // Same (stem, target) rejected case-insensitively with trailing slash / slash diff
        let dup = check_and_extend_shim_chain(&c1, "CLAUDE", "c:/bin/claude.exe");
        assert!(dup.is_err());

        // Different stem or target allowed up to depth 4
        let c2 = check_and_extend_shim_chain(&c1, "npx", r"C:\node\npx.cmd").unwrap();
        let c3 = check_and_extend_shim_chain(&c2, "node", r"C:\node\node.exe").unwrap();
        let c4 = check_and_extend_shim_chain(&c3, "uvx", r"C:\uv\uvx.exe").unwrap();
        assert_eq!(parse_shim_chain(&c4).len(), MAX_SHIM_CHAIN_DEPTH);

        // Depth 5 rejected
        let c5 = check_and_extend_shim_chain(&c4, "python", r"C:\py\python.exe");
        assert!(c5.is_err());
    }

    #[test]
    fn path_helpers_prepend_dedupe_and_remove_cleanly() {
        let raw = r"C:\Windows\System32;C:\Users\dev\.local\bin;C:\Antlane\shims\";
        let target = r"C:\antlane\shims";

        assert_eq!(find_path_entry_position(raw, target), Some(2));
        let (prepended, changed) = prepend_path_entry(raw, target);
        assert!(changed);
        assert_eq!(
            prepended,
            r"C:\antlane\shims;C:\Windows\System32;C:\Users\dev\.local\bin"
        );
        // Second prepend is idempotent
        let (again, changed2) = prepend_path_entry(&prepended, target);
        assert!(!changed2);
        assert_eq!(again, prepended);

        let (removed, rm_changed) = remove_path_entry(&prepended, r"C:\ANTLANE\SHIMS\");
        assert!(rm_changed);
        assert_eq!(removed, r"C:\Windows\System32;C:\Users\dev\.local\bin");
        let (removed2, rm_changed2) = remove_path_entry(&removed, target);
        assert!(!rm_changed2);
        assert_eq!(removed2, removed);
    }

    #[test]
    fn manifest_crud_sync_and_doctor_work_in_temp_dir() {
        let root = make_temp_dir("crud");
        let shims_dir = root.join("shims");
        let tool_dir = root.join("tools");
        let sys_dir = root.join("sys");
        fs::create_dir_all(&tool_dir).unwrap();
        fs::create_dir_all(&sys_dir).unwrap();

        let fake_cli_v1 = root.join("antlane-v1.com");
        let fake_cli_v2 = root.join("antlane-v2.com");
        fs::write(&fake_cli_v1, b"fake-cli-binary-v1").unwrap();
        fs::write(&fake_cli_v2, b"fake-cli-binary-v2").unwrap();

        let fake_claude = tool_dir.join("claude.exe");
        fs::write(&fake_claude, b"fake-claude").unwrap();
        let fake_sys_claude = sys_dir.join("claude.exe");
        fs::write(&fake_sys_claude, b"fake-sys-claude").unwrap();

        // Save
        let cfg = ShimConfig {
            name: "Claude".to_string(),
            enabled: true,
            target_command: fake_claude.to_string_lossy().to_string(),
            mihomo_target: Some("Japan".to_string()),
            proxy_selector: None,
            fail_closed: true,
            include_children: true,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: true,
            extra_args: vec!["--flag".to_string()],
            cwd: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        };
        let manifest = save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: None,
                overwrite: false,
                expected_updated_at_ms: None,
                config: cfg,
                auto_detect_target: false,
            },
            Some(&fake_cli_v1),
        )
        .unwrap();
        assert_eq!(manifest.shims.len(), 1);
        assert_eq!(manifest.shims[0].name, "claude");
        assert!(shim_binary_path(&shims_dir, "claude").is_file());

        // Doctor detects HKLM shadow & outdated binary against v2
        let doctor = build_doctor_report_in_dir(
            &shims_dir,
            &manifest,
            Some(&fake_cli_v2),
            &shims_dir.to_string_lossy(),
            &sys_dir.to_string_lossy(),
            &shims_dir.to_string_lossy(),
        );
        assert!(!doctor.healthy);
        assert_eq!(doctor.shadowed_shims, vec!["claude"]);
        assert_eq!(doctor.outdated_shims, vec!["claude"]);
        assert!(doctor.missing_target_shims.is_empty());

        // Sync updates binary to v2
        let (synced, updated) = sync_shims_in_dir(&shims_dir, Some(&fake_cli_v2)).unwrap();
        assert_eq!(updated, 1);
        let doctor2 = build_doctor_report_in_dir(
            &shims_dir,
            &synced,
            Some(&fake_cli_v2),
            &shims_dir.to_string_lossy(),
            "",
            &shims_dir.to_string_lossy(),
        );
        assert!(doctor2.healthy);
        assert!(doctor2.outdated_shims.is_empty());

        // Toggle & Delete
        let disabled = toggle_shim_in_dir(&shims_dir, "claude", false).unwrap();
        assert!(!disabled.shims[0].enabled);

        let deleted = delete_shim_in_dir(&shims_dir, "claude").unwrap();
        assert!(deleted.shims.is_empty());
        assert!(!shim_binary_path(&shims_dir, "claude").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_command_excluding_dirs_skips_shims_dir() {
        let root = make_temp_dir("exclude");
        let shims_dir = root.join("shims");
        fs::create_dir_all(&shims_dir).unwrap();
        let shimmed_exe = shims_dir.join("mytool.exe");
        fs::write(&shimmed_exe, b"shim").unwrap();

        let err = spawn::resolve_command_excluding_dirs(
            OsStr::new(&shimmed_exe),
            None,
            &[shims_dir.clone()],
        );
        assert!(err.is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn save_modes_enforce_no_silent_overwrite_and_atomic_rename_rollback() {
        let root = make_temp_dir("save-modes");
        let shims_dir = root.join("shims");
        let tool_dir = root.join("tools");
        fs::create_dir_all(&tool_dir).unwrap();

        let fake_cli = root.join("antlane.com");
        fs::write(&fake_cli, b"fake-cli-v1").unwrap();
        let missing_cli = root.join("does-not-exist.com");
        let tool_a = tool_dir.join("alpha.exe");
        let tool_b = tool_dir.join("beta.exe");
        fs::write(&tool_a, b"a").unwrap();
        fs::write(&tool_b, b"b").unwrap();

        let make_cfg = |name: &str, target: &Path, mihomo_target: Option<&str>| ShimConfig {
            name: name.to_string(),
            enabled: true,
            target_command: target.to_string_lossy().to_string(),
            mihomo_target: mihomo_target.map(str::to_string),
            proxy_selector: None,
            fail_closed: false,
            include_children: true,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            extra_args: vec![],
            cwd: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        };

        // 1. Initial create succeeds
        let m1 = save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: None,
                overwrite: false,
                expected_updated_at_ms: None,
                config: make_cfg("alpha", &tool_a, Some("JP")),
                auto_detect_target: false,
            },
            Some(&fake_cli),
        )
        .unwrap();
        let orig_created = m1.find("alpha").unwrap().created_at_ms;
        assert!(shim_binary_path(&shims_dir, "alpha").is_file());

        // 2. Create without overwrite rejects duplicate
        let dup_err = save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: None,
                overwrite: false,
                expected_updated_at_ms: None,
                config: make_cfg("alpha", &tool_a, Some("US")),
                auto_detect_target: false,
            },
            Some(&fake_cli),
        );
        assert!(dup_err.is_err());
        assert_eq!(
            load_manifest_from(&shims_dir)
                .unwrap()
                .find("alpha")
                .unwrap()
                .mihomo_target
                .as_deref(),
            Some("JP")
        );

        // 3. UpsertOverwrite (--force) succeeds and preserves created_at_ms
        let m2 = save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: None,
                overwrite: true,
                expected_updated_at_ms: None,
                config: make_cfg("alpha", &tool_a, Some("SG")),
                auto_detect_target: false,
            },
            Some(&fake_cli),
        )
        .unwrap();
        assert_eq!(m2.find("alpha").unwrap().mihomo_target.as_deref(), Some("SG"));
        assert_eq!(m2.find("alpha").unwrap().created_at_ms, orig_created);

        // 4. Edit on non-existent original rejects
        let missing_edit = save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: Some("ghost".to_string()),
                overwrite: false,
                expected_updated_at_ms: None,
                config: make_cfg("ghost", &tool_a, None),
                auto_detect_target: false,
            },
            Some(&fake_cli),
        );
        assert!(missing_edit.is_err());

        // 5. Rename failure with missing source binary keeps old_exe and old manifest intact
        let bad_rename = save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: Some("alpha".to_string()),
                overwrite: false,
                expected_updated_at_ms: None,
                config: make_cfg("alpha2", &tool_a, Some("SG")),
                auto_detect_target: false,
            },
            Some(&missing_cli),
        );
        assert!(bad_rename.is_err());
        assert!(shim_binary_path(&shims_dir, "alpha").is_file());
        assert!(!shim_binary_path(&shims_dir, "alpha2").exists());
        assert!(load_manifest_from(&shims_dir).unwrap().find("alpha").is_some());

        // 6. Rename failure when manifest save fails rolls back new_exe and preserves old_exe
        let failed_save = save_shim_in_dir_with_saver(
            &shims_dir,
            ShimSaveInput {
                original_name: Some("alpha".to_string()),
                overwrite: false,
                expected_updated_at_ms: None,
                config: make_cfg("alpha-rolled", &tool_a, Some("SG")),
                auto_detect_target: false,
            },
            Some(&fake_cli),
            |_dir, _m| Err("simulated manifest write failure".to_string()),
        );
        assert!(failed_save.is_err());
        assert!(
            !shim_binary_path(&shims_dir, "alpha-rolled").exists(),
            "newly created exe must be rolled back on manifest save failure"
        );
        assert!(shim_binary_path(&shims_dir, "alpha").is_file());
        assert!(load_manifest_from(&shims_dir).unwrap().find("alpha").is_some());

        // 7. Rename success cleans up old_exe and preserves created_at_ms
        let m3 = save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: Some("alpha".to_string()),
                overwrite: false,
                expected_updated_at_ms: None,
                config: make_cfg("alpha-new", &tool_a, Some("SG")),
                auto_detect_target: false,
            },
            Some(&fake_cli),
        )
        .unwrap();
        assert!(!shim_binary_path(&shims_dir, "alpha").exists());
        assert!(shim_binary_path(&shims_dir, "alpha-new").is_file());
        assert!(m3.find("alpha").is_none());
        assert_eq!(m3.find("alpha-new").unwrap().created_at_ms, orig_created);

        // 8. Rename onto existing shim name is rejected
        save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: None,
                overwrite: false,
                expected_updated_at_ms: None,
                config: make_cfg("beta", &tool_b, None),
                auto_detect_target: false,
            },
            Some(&fake_cli),
        )
        .unwrap();
        let collide = save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: Some("alpha-new".to_string()),
                overwrite: false,
                expected_updated_at_ms: None,
                config: make_cfg("beta", &tool_a, None),
                auto_detect_target: false,
            },
            Some(&fake_cli),
        );
        assert!(collide.is_err());
        assert!(shim_binary_path(&shims_dir, "alpha-new").is_file());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn atomic_replace_preserves_dest_on_failure_and_lock_serializes_concurrent_saves() {
        let root = make_temp_dir("atomic-lock");
        let dest = root.join("target.bin");
        let missing_src = root.join("missing.bin");
        fs::write(&dest, b"original-contents").unwrap();

        let err = replace_file_with_retry(&missing_src, &dest);
        assert!(err.is_err());
        assert_eq!(fs::read(&dest).unwrap(), b"original-contents");

        // Concurrent saves under ManifestLockGuard must not lose any entry
        let shims_dir = root.join("shims");
        let fake_cli = root.join("antlane.com");
        fs::write(&fake_cli, b"cli-bin").unwrap();
        let tool_exe = root.join("tool.exe");
        fs::write(&tool_exe, b"tool-bin").unwrap();

        let mut handles = Vec::new();
        for idx in 0..8 {
            let s_dir = shims_dir.clone();
            let cli = fake_cli.clone();
            let tool = tool_exe.clone();
            handles.push(std::thread::spawn(move || {
                save_shim_in_dir(
                    &s_dir,
                    ShimSaveInput {
                        original_name: None,
                        overwrite: false,
                expected_updated_at_ms: None,
                        config: ShimConfig {
                            name: format!("tool-{idx}"),
                            enabled: true,
                            target_command: tool.to_string_lossy().to_string(),
                            mihomo_target: None,
                            proxy_selector: None,
                            fail_closed: false,
                            include_children: true,
                            allow_quic: false,
                            bypass_tailscale: false,
                            bypass_lan_direct: false,
                            extra_args: vec![],
                            cwd: None,
                            created_at_ms: 0,
                            updated_at_ms: 0,
                        },
                        auto_detect_target: false,
                    },
                    Some(&cli),
                )
                .unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let final_manifest = load_manifest_from(&shims_dir).unwrap();
        assert_eq!(final_manifest.shims.len(), 8);
        for idx in 0..8 {
            assert!(final_manifest.find(&format!("tool-{idx}")).is_some());
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_shim_edits_preserve_both_patches_and_reject_stale_timestamp() {
        let root = make_temp_dir("concurrent-edit");
        let shims_dir = root.join("shims");
        let fake_cli = root.join("antlane.com");
        fs::write(&fake_cli, b"cli-bin").unwrap();
        let tool_exe = root.join("reviewtool.exe");
        fs::write(&tool_exe, b"tool-bin").unwrap();

        let created = save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: None,
                overwrite: false,
                expected_updated_at_ms: None,
                config: ShimConfig {
                    name: "reviewtool".to_string(),
                    enabled: true,
                    target_command: tool_exe.to_string_lossy().to_string(),
                    mihomo_target: None,
                    proxy_selector: None,
                    fail_closed: false,
                    include_children: true,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                    extra_args: vec![],
                    cwd: None,
                    created_at_ms: 0,
                    updated_at_ms: 0,
                },
                auto_detect_target: false,
            },
            Some(&fake_cli),
        )
        .unwrap();
        let initial_ts = created.find("reviewtool").unwrap().updated_at_ms;

        // Concurrent disjoint patches must BOTH survive under ManifestLockGuard
        let d1 = shims_dir.clone();
        let c1 = fake_cli.clone();
        let t1 = std::thread::spawn(move || {
            edit_shim_in_dir(
                &d1,
                &ShimEditOptions {
                    name: "reviewtool".to_string(),
                    command: None,
                    target: None,
                    proxy: None,
                    clear_route: false,
                    fail_closed: Some(true),
                    include_children: None,
                    allow_quic: None,
                    bypass_tailscale: None,
                    bypass_lan: None,
                    cwd: None,
                    clear_cwd: false,
                    extra_args: None,
                },
                Some(&c1),
            )
            .unwrap();
        });
        let d2 = shims_dir.clone();
        let c2 = fake_cli.clone();
        let t2 = std::thread::spawn(move || {
            edit_shim_in_dir(
                &d2,
                &ShimEditOptions {
                    name: "reviewtool".to_string(),
                    command: None,
                    target: None,
                    proxy: None,
                    clear_route: false,
                    fail_closed: None,
                    include_children: None,
                    allow_quic: Some(true),
                    bypass_tailscale: None,
                    bypass_lan: None,
                    cwd: None,
                    clear_cwd: false,
                    extra_args: None,
                },
                Some(&c2),
            )
            .unwrap();
        });
        t1.join().unwrap();
        t2.join().unwrap();

        let merged = load_manifest_from(&shims_dir).unwrap();
        let rt = merged.find("reviewtool").unwrap();
        assert!(rt.fail_closed, "fail_closed patch must survive concurrent edit");
        assert!(rt.allow_quic, "allow_quic patch must survive concurrent edit");

        // Stale expected_updated_at_ms must be rejected
        let stale_ts = initial_ts.saturating_sub(1);
        let conflict = save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: Some("reviewtool".to_string()),
                overwrite: false,
                expected_updated_at_ms: Some(stale_ts),
                config: rt.clone(),
                auto_detect_target: false,
            },
            Some(&fake_cli),
        );
        assert!(conflict.is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn locked_exe_rolls_back_delete_and_rename_and_doctor_flags_orphans() {
        use std::os::windows::fs::OpenOptionsExt;

        let root = make_temp_dir("locked-exe");
        let shims_dir = root.join("shims");
        let fake_cli = root.join("antlane.com");
        fs::write(&fake_cli, b"cli-bin").unwrap();
        let tool_exe = root.join("busytool.exe");
        fs::write(&tool_exe, b"tool-bin").unwrap();

        save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: None,
                overwrite: false,
                expected_updated_at_ms: None,
                config: ShimConfig {
                    name: "busytool".to_string(),
                    enabled: true,
                    target_command: tool_exe.to_string_lossy().to_string(),
                    mihomo_target: Some("JP".to_string()),
                    proxy_selector: None,
                    fail_closed: false,
                    include_children: true,
                    allow_quic: false,
                    bypass_tailscale: false,
                    bypass_lan_direct: false,
                    extra_args: vec![],
                    cwd: None,
                    created_at_ms: 0,
                    updated_at_ms: 0,
                },
                auto_detect_target: false,
            },
            Some(&fake_cli),
        )
        .unwrap();

        let busy_bin = shim_binary_path(&shims_dir, "busytool");
        // Hold exclusive handle (share_mode = 0) so delete fails with ERROR_SHARING_VIOLATION (32)
        {
            let _lock_handle = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&busy_bin)
                .unwrap();

            // Delete must fail and roll back shims.json
            let del_err = delete_shim_in_dir(&shims_dir, "busytool");
            assert!(del_err.is_err());
            assert!(load_manifest_from(&shims_dir).unwrap().find("busytool").is_some());
            assert!(busy_bin.is_file());

            // Rename must fail, roll back shims.json, and remove <new>.exe
            let rename_err = save_shim_in_dir(
                &shims_dir,
                ShimSaveInput {
                    original_name: Some("busytool".to_string()),
                    overwrite: false,
                    expected_updated_at_ms: None,
                    config: ShimConfig {
                        name: "busytool-new".to_string(),
                        enabled: true,
                        target_command: tool_exe.to_string_lossy().to_string(),
                        mihomo_target: Some("JP".to_string()),
                        proxy_selector: None,
                        fail_closed: false,
                        include_children: true,
                        allow_quic: false,
                        bypass_tailscale: false,
                        bypass_lan_direct: false,
                        extra_args: vec![],
                        cwd: None,
                        created_at_ms: 0,
                        updated_at_ms: 0,
                    },
                    auto_detect_target: false,
                },
                Some(&fake_cli),
            );
            assert!(rename_err.is_err());
            assert!(load_manifest_from(&shims_dir).unwrap().find("busytool").is_some());
            assert!(load_manifest_from(&shims_dir).unwrap().find("busytool-new").is_none());
            assert!(!shim_binary_path(&shims_dir, "busytool-new").exists());
        }

        // After releasing lock handle, delete retry succeeds cleanly
        delete_shim_in_dir(&shims_dir, "busytool").unwrap();
        assert!(load_manifest_from(&shims_dir).unwrap().find("busytool").is_none());
        assert!(!busy_bin.exists());

        // Doctor distinguishes Antlane-owned orphan binary vs unverified third-party exe;
        // sync ONLY cleans verified Antlane-owned orphans when shims.json exists.
        let orphan_exe = shim_binary_path(&shims_dir, "orphan");
        let third_party_exe = shim_binary_path(&shims_dir, "unrelated-tool");
        fs::write(&orphan_exe, b"cli-bin").unwrap(); // matches source_sha
        fs::write(&third_party_exe, b"third-party-binary").unwrap();
        let manifest = load_manifest_from(&shims_dir).unwrap();
        let report = build_doctor_report_in_dir(
            &shims_dir,
            &manifest,
            Some(&fake_cli),
            &shims_dir.to_string_lossy(),
            "",
            &shims_dir.to_string_lossy(),
        );
        assert!(
            report.issues.iter().any(|i| i.code == "orphan_binary" && i.shim_name.as_deref() == Some("orphan")),
            "doctor must report orphan_binary warning for Antlane-owned orphan"
        );
        assert!(
            report.issues.iter().any(|i| i.code == "unverified_binary" && i.shim_name.as_deref() == Some("unrelated-tool")),
            "doctor must report unverified_binary warning for third-party exe"
        );
        sync_shims_in_dir(&shims_dir, Some(&fake_cli)).unwrap();
        assert!(!orphan_exe.exists(), "sync must remove verified Antlane-owned orphan binary");
        assert!(third_party_exe.exists(), "sync must NEVER delete unverified third-party exe");

        // Also test missing shims.json: even a matching binary must NOT be auto-deleted by sync
        let no_manifest_dir = root.join("shims-no-manifest");
        fs::create_dir_all(&no_manifest_dir).unwrap();
        let matching_exe = shim_binary_path(&no_manifest_dir, "orphan-no-manifest");
        fs::write(&matching_exe, b"cli-bin").unwrap();
        sync_shims_in_dir(&no_manifest_dir, Some(&fake_cli)).unwrap();
        assert!(
            matching_exe.exists(),
            "sync must NEVER delete any exe when shims.json did not exist beforehand"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rename_rollback_respects_manifest_restore_result() {
        use std::os::windows::fs::OpenOptionsExt;

        let root = make_temp_dir("rename-rollback-order");
        let shims_dir = root.join("shims");
        let fake_cli = root.join("antlane.com");
        fs::write(&fake_cli, b"cli-bin").unwrap();
        let tool_exe = root.join("app.exe");
        fs::write(&tool_exe, b"tool-bin").unwrap();

        let make_cfg = |name: &str| ShimConfig {
            name: name.to_string(),
            enabled: true,
            target_command: tool_exe.to_string_lossy().to_string(),
            mihomo_target: Some("JP".to_string()),
            proxy_selector: None,
            fail_closed: false,
            include_children: true,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            extra_args: vec![],
            cwd: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        };

        // Case 1: old_exe locked AND manifest rollback fails -> new_exe MUST remain intact
        save_shim_in_dir(
            &shims_dir,
            ShimSaveInput {
                original_name: None,
                overwrite: false,
                expected_updated_at_ms: None,
                config: make_cfg("orig"),
                auto_detect_target: false,
            },
            Some(&fake_cli),
        )
        .unwrap();

        let orig_bin = shim_binary_path(&shims_dir, "orig");
        let new_bin = shim_binary_path(&shims_dir, "renamed-kept");
        {
            let _orig_lock = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&orig_bin)
                .unwrap();
            let mut calls = 0usize;
            let err = save_shim_in_dir_with_saver(
                &shims_dir,
                ShimSaveInput {
                    original_name: Some("orig".to_string()),
                    overwrite: false,
                    expected_updated_at_ms: None,
                    config: make_cfg("renamed-kept"),
                    auto_detect_target: false,
                },
                Some(&fake_cli),
                |dir, m| {
                    calls += 1;
                    if calls == 1 {
                        save_manifest_to(dir, m)
                    } else {
                        Err("simulated rollback write failure".to_string())
                    }
                },
            )
            .unwrap_err();
            assert!(err.contains("已保留新二进制文件"));
            assert!(new_bin.is_file(), "new_exe must stay when manifest rollback fails");
            assert!(
                load_manifest_from(&shims_dir)
                    .unwrap()
                    .find("renamed-kept")
                    .is_some(),
                "committed manifest must still reference renamed-kept"
            );
        }

        // Case 2: old_exe locked AND manifest rollback succeeds AND new_exe locked -> partial rollback error
        let shims_dir2 = root.join("shims2");
        save_shim_in_dir(
            &shims_dir2,
            ShimSaveInput {
                original_name: None,
                overwrite: false,
                expected_updated_at_ms: None,
                config: make_cfg("orig2"),
                auto_detect_target: false,
            },
            Some(&fake_cli),
        )
        .unwrap();
        let orig2_bin = shim_binary_path(&shims_dir2, "orig2");
        let new2_bin = shim_binary_path(&shims_dir2, "renamed-partial");
        {
            let _orig2_lock = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&orig2_bin)
                .unwrap();

            let mut new_lock_guard: Option<fs::File> = None;
            let err = save_shim_in_dir_with_saver(
                &shims_dir2,
                ShimSaveInput {
                    original_name: Some("orig2".to_string()),
                    overwrite: false,
                    expected_updated_at_ms: None,
                    config: make_cfg("renamed-partial"),
                    auto_detect_target: false,
                },
                Some(&fake_cli),
                |dir, m| {
                    // Right after committing new manifest, lock new2_bin before old_exe deletion fails
                    if new_lock_guard.is_none() && new2_bin.is_file() {
                        new_lock_guard = Some(
                            fs::OpenOptions::new()
                                .read(true)
                                .write(true)
                                .share_mode(0)
                                .open(&new2_bin)
                                .unwrap(),
                        );
                    }
                    save_manifest_to(dir, m)
                },
            )
            .unwrap_err();
            assert!(
                err.contains("部分回滚"),
                "expected partial rollback message, got: {err}"
            );
            assert!(
                load_manifest_from(&shims_dir2).unwrap().find("orig2").is_some(),
                "manifest must be restored to orig2"
            );
            assert!(new2_bin.is_file(), "locked new2_bin still exists");
            drop(new_lock_guard);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_persists_pending_orphan_cleanup_across_version_upgrade_and_retry() {
        use std::os::windows::fs::OpenOptionsExt;

        let root = make_temp_dir("pending-orphan");
        let shims_dir = root.join("shims");
        fs::create_dir_all(&shims_dir).unwrap();

        let old_cli = root.join("antlane-old.com");
        let new_cli = root.join("antlane-new.com");
        fs::write(&old_cli, b"antlane-cli-v1").unwrap();
        fs::write(&new_cli, b"antlane-cli-v2").unwrap();
        let old_sha = compute_file_sha256(&old_cli).unwrap();
        let new_sha = compute_file_sha256(&new_cli).unwrap();

        // Manifest tracks old_sha, shims_dir has locked old.exe (matching old_sha) + unrelated-tool.exe
        let initial_manifest = ShimManifest {
            schema_version: SHIM_MANIFEST_SCHEMA_VERSION,
            cli_version: "1.0.0".to_string(),
            cli_sha256: Some(old_sha.clone()),
            shims: Vec::new(),
            pending_orphan_cleanups: Vec::new(),
        };
        save_manifest_to(&shims_dir, &initial_manifest).unwrap();

        let old_orphan = shim_binary_path(&shims_dir, "oldtool");
        let third_party = shim_binary_path(&shims_dir, "unrelated-tool");
        fs::write(&old_orphan, b"antlane-cli-v1").unwrap();
        fs::write(&third_party, b"third-party-exe").unwrap();

        // First sync with NEW binary while oldtool.exe is held open with FILE_SHARE_READ (1)
        // (matching a running Windows executable: readable for SHA-256 verification, undeletable)
        {
            let _lock_handle = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(1)
                .open(&old_orphan)
                .unwrap();

            let err = sync_shims_in_dir(&shims_dir, Some(&new_cli)).unwrap_err();
            assert!(err.contains("oldtool"));
        }

        // Manifest updated cli_sha256 to new_sha AND persisted pending_orphan_cleanups for oldtool
        let mid_manifest = load_manifest_from(&shims_dir).unwrap();
        assert_eq!(mid_manifest.cli_sha256.as_deref(), Some(new_sha.as_str()));
        assert_eq!(
            mid_manifest.pending_orphan_cleanups,
            vec![PendingOrphanCleanup {
                name: "oldtool".to_string(),
                sha256: old_sha,
                extra_expected_sha256s: Vec::new(),
                verified: true,
            }]
        );
        assert!(third_party.is_file());

        // Doctor classifies oldtool.exe as orphan_binary and unrelated-tool.exe as unverified_binary
        let report = build_doctor_report_in_dir(
            &shims_dir,
            &mid_manifest,
            Some(&new_cli),
            &shims_dir.to_string_lossy(),
            "",
            &shims_dir.to_string_lossy(),
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "orphan_binary" && i.shim_name.as_deref() == Some("oldtool")),
            "expected oldtool to be classified as orphan_binary via pending_orphan_cleanups"
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "unverified_binary" && i.shim_name.as_deref() == Some("unrelated-tool")),
            "expected unrelated-tool to stay unverified_binary"
        );

        // Second sync after unlocking oldtool.exe cleans it up and clears pending_orphan_cleanups
        let (final_manifest, _) = sync_shims_in_dir(&shims_dir, Some(&new_cli)).unwrap();
        assert!(!old_orphan.exists(), "oldtool.exe must be deleted on retry sync");
        assert!(final_manifest.pending_orphan_cleanups.is_empty());
        assert!(third_party.is_file(), "unrelated-tool.exe must remain untouched");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_locked_orphan_and_third_party_exe_are_verified_after_unlock() {
        use std::os::windows::fs::OpenOptionsExt;

        let root = make_temp_dir("read-locked-orphan");
        let shims_dir = root.join("shims");
        fs::create_dir_all(&shims_dir).unwrap();

        let old_cli = root.join("antlane-old.com");
        let new_cli = root.join("antlane-new.com");
        fs::write(&old_cli, b"antlane-cli-v1").unwrap();
        fs::write(&new_cli, b"antlane-cli-v2").unwrap();
        let old_sha = compute_file_sha256(&old_cli).unwrap();
        let new_sha = compute_file_sha256(&new_cli).unwrap();

        // Case 1: old-version orphan locked with share_mode(0) (FileShare.None)
        let initial_manifest = ShimManifest {
            schema_version: SHIM_MANIFEST_SCHEMA_VERSION,
            cli_version: "1.0.0".to_string(),
            cli_sha256: Some(old_sha.clone()),
            shims: Vec::new(),
            pending_orphan_cleanups: Vec::new(),
        };
        save_manifest_to(&shims_dir, &initial_manifest).unwrap();

        let old_orphan = shim_binary_path(&shims_dir, "oldtool");
        fs::write(&old_orphan, b"antlane-cli-v1").unwrap();

        {
            let _lock_handle = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&old_orphan)
                .unwrap();

            let err = sync_shims_in_dir(&shims_dir, Some(&new_cli)).unwrap_err();
            assert!(err.contains("oldtool"));

            let mid_manifest = load_manifest_from(&shims_dir).unwrap();
            assert_eq!(mid_manifest.cli_sha256.as_deref(), Some(new_sha.as_str()));
            let entry = mid_manifest
                .pending_orphan_cleanups
                .iter()
                .find(|p| p.name == "oldtool")
                .expect("oldtool must be recorded in pending_orphan_cleanups");
            assert!(!entry.verified, "read-locked orphan must be marked verified: false");
            assert!(entry.matches_hash(&old_sha));

            let report = build_doctor_report_in_dir(
                &shims_dir,
                &mid_manifest,
                Some(&new_cli),
                &shims_dir.to_string_lossy(),
                "",
                &shims_dir.to_string_lossy(),
            );
            assert!(
                report
                    .issues
                    .iter()
                    .any(|i| i.code == "orphan_binary" && i.shim_name.as_deref() == Some("oldtool")),
                "doctor must flag read-locked pending orphan as orphan_binary"
            );
        }

        // After unlock, second sync verifies old_sha, deletes oldtool.exe, and clears pending
        let (after_old, _) = sync_shims_in_dir(&shims_dir, Some(&new_cli)).unwrap();
        assert!(!old_orphan.exists(), "verified oldtool.exe must be deleted after unlock");
        assert!(after_old.pending_orphan_cleanups.is_empty());

        // Case 2: third-party unrelated-tool.exe locked with share_mode(0)
        let third_party = shim_binary_path(&shims_dir, "unrelated-tool");
        fs::write(&third_party, b"third-party-exe").unwrap();
        {
            let _lock_handle = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&third_party)
                .unwrap();

            let err = sync_shims_in_dir(&shims_dir, Some(&new_cli)).unwrap_err();
            assert!(err.contains("unrelated-tool"));

            let mid_manifest = load_manifest_from(&shims_dir).unwrap();
            let entry = mid_manifest
                .pending_orphan_cleanups
                .iter()
                .find(|p| p.name == "unrelated-tool")
                .expect("read-locked unrelated-tool must be tracked as unverified pending");
            assert!(!entry.verified);
        }

        // After unlock, second sync hashes, sees mismatch, KEEPS third-party exe, clears pending
        let (after_tp, _) = sync_shims_in_dir(&shims_dir, Some(&new_cli)).unwrap();
        assert!(third_party.is_file(), "unrelated-tool.exe must be preserved intact");
        assert!(
            after_tp.pending_orphan_cleanups.is_empty(),
            "unverified pending entry for mismatched third-party exe must be cleared"
        );
        let report_tp = build_doctor_report_in_dir(
            &shims_dir,
            &after_tp,
            Some(&new_cli),
            &shims_dir.to_string_lossy(),
            "",
            &shims_dir.to_string_lossy(),
        );
        assert!(
            report_tp.issues.iter().any(|i| {
                i.code == "unverified_binary" && i.shim_name.as_deref() == Some("unrelated-tool")
            }),
            "doctor must classify mismatched unrelated-tool.exe as unverified_binary"
        );

        // Case 3: verified pending entry replaced by third-party bytes before retry sync
        let replaced_bin = shim_binary_path(&shims_dir, "replaced-orphan");
        fs::write(&replaced_bin, b"antlane-cli-v2").unwrap(); // matches new_sha
        {
            let _lock_handle = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(1)
                .open(&replaced_bin)
                .unwrap();

            let err = sync_shims_in_dir(&shims_dir, Some(&new_cli)).unwrap_err();
            assert!(err.contains("replaced-orphan"));
            let mid = load_manifest_from(&shims_dir).unwrap();
            let entry = mid
                .pending_orphan_cleanups
                .iter()
                .find(|p| p.name == "replaced-orphan")
                .expect("verified pending entry must be persisted");
            assert!(entry.verified);
        }
        // Unlock and replace with non-matching third-party bytes
        fs::write(&replaced_bin, b"different-third-party-binary").unwrap();
        let (after_replaced, _) = sync_shims_in_dir(&shims_dir, Some(&new_cli)).unwrap();
        assert!(
            replaced_bin.is_file(),
            "replaced third-party exe must be preserved intact"
        );
        assert!(
            after_replaced.pending_orphan_cleanups.is_empty(),
            "stale verified pending entry must be cleared after hash mismatch"
        );
        let report_replaced = build_doctor_report_in_dir(
            &shims_dir,
            &after_replaced,
            Some(&new_cli),
            &shims_dir.to_string_lossy(),
            "",
            &shims_dir.to_string_lossy(),
        );
        assert!(
            report_replaced.issues.iter().any(|i| {
                i.code == "unverified_binary" && i.shim_name.as_deref() == Some("replaced-orphan")
            }),
            "doctor must classify replaced-orphan.exe as unverified_binary"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
