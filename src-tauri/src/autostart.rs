use std::path::Path;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE,
    REG_SZ, REG_VALUE_TYPE,
};

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "Antlane";
pub const AUTOSTART_ARG: &str = "--autostart";

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn encode_reg_sz_bytes(value: &str) -> Vec<u8> {
    let wide = to_wide_null(value);
    let mut bytes = Vec::with_capacity(wide.len() * std::mem::size_of::<u16>());
    for unit in wide {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn decode_reg_sz_bytes(buf: &[u8]) -> String {
    let units: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn extract_exe_from_command(cmd: &str) -> Option<&str> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        let inner = rest[..end].trim();
        if inner.is_empty() {
            None
        } else {
            Some(inner)
        }
    } else {
        trimmed.split_whitespace().next()
    }
}

fn normalize_windows_path(raw: &str) -> String {
    let normalized = raw.trim().replace('/', "\\");
    let stripped = normalized
        .strip_prefix(r"\\?\")
        .unwrap_or(&normalized);
    stripped.to_ascii_lowercase()
}

fn registered_command_matches_exe(raw_cmd: &str, current_exe: &Path) -> bool {
    let Some(cmd_exe) = extract_exe_from_command(raw_cmd) else {
        return false;
    };
    let current_str = current_exe.to_string_lossy();
    normalize_windows_path(cmd_exe) == normalize_windows_path(&current_str)
}

pub fn build_autostart_command(exe_path: &Path) -> String {
    format!("\"{}\" {}", exe_path.display(), AUTOSTART_ARG)
}

pub fn is_launched_with_autostart() -> bool {
    std::env::args().any(|arg| arg == AUTOSTART_ARG)
}

pub fn is_autostart_enabled() -> Result<bool, String> {
    let exe_path = std::env::current_exe().map_err(|e| format!("Failed resolving exe path: {e}"))?;
    is_autostart_enabled_in_key(RUN_SUBKEY, VALUE_NAME, &exe_path)
}

pub fn set_autostart_enabled(enabled: bool) -> Result<bool, String> {
    let exe_path = std::env::current_exe().map_err(|e| format!("Failed resolving exe path: {e}"))?;
    set_autostart_enabled_in_key(RUN_SUBKEY, VALUE_NAME, enabled, &exe_path)
}

fn is_autostart_enabled_in_key(
    subkey: &str,
    value_name: &str,
    current_exe: &Path,
) -> Result<bool, String> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let mut hkey: HKEY = std::ptr::null_mut();

    let open_res = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if open_res == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if open_res != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW failed with code {open_res}"));
    }

    struct KeyGuard(HKEY);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }
    let _guard = KeyGuard(hkey);

    let mut reg_type: REG_VALUE_TYPE = 0;
    let mut size: u32 = 0;
    let query_res = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if query_res == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if query_res != ERROR_SUCCESS && query_res != ERROR_MORE_DATA {
        return Err(format!("RegQueryValueExW failed with code {query_res}"));
    }
    if (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) || size < 2 {
        return Ok(false);
    }

    let mut buf = vec![0u8; size as usize];
    let mut actual_size = size;
    let read_res = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            buf.as_mut_ptr(),
            &mut actual_size,
        )
    };
    if read_res != ERROR_SUCCESS {
        return Err(format!("RegQueryValueExW read failed with code {read_res}"));
    }

    let valid_len = (actual_size as usize).min(buf.len());
    let val = decode_reg_sz_bytes(&buf[..valid_len]);
    Ok(registered_command_matches_exe(&val, current_exe))
}

fn set_autostart_enabled_in_key(
    subkey: &str,
    value_name: &str,
    enabled: bool,
    exe_path: &Path,
) -> Result<bool, String> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);

    struct KeyGuard(HKEY);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    if enabled {
        let mut hkey: HKEY = std::ptr::null_mut();
        let create_res = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if create_res != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW failed with code {create_res}"));
        }
        let _guard = KeyGuard(hkey);

        let cmd = build_autostart_command(exe_path);
        let cmd_bytes = encode_reg_sz_bytes(&cmd);
        let set_res = unsafe {
            RegSetValueExW(
                hkey,
                value_w.as_ptr(),
                0,
                REG_SZ,
                cmd_bytes.as_ptr(),
                cmd_bytes.len() as u32,
            )
        };
        if set_res != ERROR_SUCCESS {
            return Err(format!("RegSetValueExW failed with code {set_res}"));
        }
        Ok(true)
    } else {
        let mut hkey: HKEY = std::ptr::null_mut();
        let open_res = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if open_res == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if open_res != ERROR_SUCCESS {
            return Err(format!("RegOpenKeyExW failed with code {open_res}"));
        }
        let _guard = KeyGuard(hkey);

        let del_res = unsafe { RegDeleteValueW(hkey, value_w.as_ptr()) };
        if del_res != ERROR_SUCCESS && del_res != ERROR_FILE_NOT_FOUND {
            return Err(format!("RegDeleteValueW failed with code {del_res}"));
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn build_autostart_command_quotes_path_with_spaces() {
        let p = PathBuf::from(r"C:\Program Files\Antlane\antlane.exe");
        assert_eq!(
            build_autostart_command(&p),
            r#""C:\Program Files\Antlane\antlane.exe" --autostart"#
        );
    }

    #[test]
    fn reg_sz_utf16_encode_decode_roundtrip_handles_unicode_and_spaces() {
        let cmd = r#""D:\工具\Antlane\antlane.exe" --autostart"#;
        let encoded = encode_reg_sz_bytes(cmd);
        assert!(encoded.len() >= 2);
        assert_eq!(&encoded[encoded.len() - 2..], &[0, 0]);
        assert_eq!(decode_reg_sz_bytes(&encoded), cmd);

        let empty_encoded = encode_reg_sz_bytes("");
        assert_eq!(empty_encoded, vec![0, 0]);
        assert_eq!(decode_reg_sz_bytes(&empty_encoded), "");
    }

    #[test]
    fn registered_command_matches_current_exe_and_rejects_stale_paths() {
        let current = PathBuf::from(r"C:\Program Files\Antlane\antlane.exe");
        assert!(registered_command_matches_exe(
            r#""c:\program files\antlane\antlane.exe" --autostart"#,
            &current
        ));
        assert!(registered_command_matches_exe(
            r#""\\?\C:\Program Files\Antlane\antlane.exe" --autostart"#,
            &current
        ));
        assert!(registered_command_matches_exe(
            r"D:\Antlane\antlane.exe --autostart",
            Path::new(r"D:\Antlane\antlane.exe")
        ));
        assert!(!registered_command_matches_exe(
            r#""D:\OldBuild\antlane.exe" --autostart"#,
            &current
        ));
        assert!(!registered_command_matches_exe("", &current));
    }

    #[test]
    fn missing_registry_subkey_reports_disabled() {
        let test_subkey = format!(r"Software\AntlaneNonexistentTestKey_{}", std::process::id());
        let exe = PathBuf::from(r"C:\Program Files\Antlane\antlane.exe");
        assert!(!is_autostart_enabled_in_key(&test_subkey, VALUE_NAME, &exe).unwrap());
    }
}
