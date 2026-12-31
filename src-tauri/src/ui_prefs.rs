use crate::tray::AppLocale;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use tauri::Manager;
use uuid::Uuid;

pub const DEFAULT_WINDOW_WIDTH: u32 = 1120;
pub const DEFAULT_WINDOW_HEIGHT: u32 = 740;
pub const MIN_WINDOW_WIDTH: u32 = 900;
pub const MIN_WINDOW_HEIGHT: u32 = 580;

pub const MICA_INIT_SCRIPT: &str = r#"window.__ANTLANE_MICA__ = true;
if (document.documentElement) {
  document.documentElement.dataset.mica = "on";
} else {
  document.addEventListener("DOMContentLoaded", function () {
    if (document.documentElement) document.documentElement.dataset.mica = "on";
  }, { once: true });
}"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedWindowBounds {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub maximized: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

pub const DEFAULT_THEME_PALETTE: &str = "default";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopUiPrefs {
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub theme_mode: Option<String>,
    #[serde(default)]
    pub theme_palette: Option<String>,
    #[serde(default)]
    pub window_bounds: Option<SavedWindowBounds>,
    #[serde(default)]
    pub lightweight_mode: Option<bool>,
    #[serde(default)]
    pub desktop_notifications_enabled: Option<bool>,
}

pub fn normalize_theme_mode(mode: &str) -> &'static str {
    match mode.trim() {
        "light" => "light",
        "dark" => "dark",
        _ => "system",
    }
}

pub fn normalize_theme_palette_owned(palette: &str) -> String {
    let trimmed = palette.trim();
    if trimmed != DEFAULT_THEME_PALETTE && crate::themes::is_builtin_palette(trimmed) {
        trimmed.to_string()
    } else if crate::themes::custom_theme_slug(trimmed).is_some() {
        trimmed.to_string()
    } else {
        DEFAULT_THEME_PALETTE.to_string()
    }
}

pub fn resolve_effective_palette_in_dir(palette: &str, themes_dir: Option<&Path>) -> String {
    let normalized = normalize_theme_palette_owned(palette);
    if let Some(slug) = crate::themes::custom_theme_slug(&normalized) {
        let Some(dir) = themes_dir else {
            return DEFAULT_THEME_PALETTE.to_string();
        };
        match crate::themes::load_custom_theme_by_slug_detailed(dir, slug) {
            Ok(_) => return normalized,
            Err(crate::themes::ThemeLoadError::Io(_)) => return normalized,
            Err(
                crate::themes::ThemeLoadError::NotFound
                | crate::themes::ThemeLoadError::Invalid(_),
            ) => return DEFAULT_THEME_PALETTE.to_string(),
        }
    }
    normalized
}

pub fn prefs_path(app: &tauri::AppHandle) -> Option<PathBuf> {
    app.path()
        .app_local_data_dir()
        .ok()
        .map(|dir| dir.join("ui-prefs.json"))
}

pub fn load_prefs_from_path(path: &Path) -> DesktopUiPrefs {
    let Ok(raw) = fs::read_to_string(path) else {
        return DesktopUiPrefs::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_prefs_to_path(path: &Path, prefs: &DesktopUiPrefs) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(prefs).map_err(std::io::Error::other)?;
    let tmp_name = format!(
        "{}.{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("ui-prefs.json"),
        Uuid::new_v4().simple()
    );
    let tmp_path = path.with_file_name(tmp_name);
    if let Err(err) = fs::write(&tmp_path, json.as_bytes()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if fs::rename(&tmp_path, path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        fs::write(path, json.as_bytes())?;
    }
    Ok(())
}

pub fn load_prefs(app: &tauri::AppHandle) -> DesktopUiPrefs {
    let Some(path) = prefs_path(app) else {
        return DesktopUiPrefs::default();
    };
    load_prefs_from_path(&path)
}

pub fn try_save_prefs(app: &tauri::AppHandle, prefs: &DesktopUiPrefs) -> Result<(), String> {
    let Some(path) = prefs_path(app) else {
        let msg = "无法解析界面偏好配置文件路径".to_string();
        crate::app_log::warn(&format!("Failed persisting ui-prefs.json: {msg}"));
        return Err(msg);
    };
    save_prefs_to_path(&path, prefs).map_err(|err| {
        let msg = format!("保存界面偏好文件 ui-prefs.json 失败: {err}");
        crate::app_log::warn(&msg);
        msg
    })
}

pub fn save_prefs(app: &tauri::AppHandle, prefs: &DesktopUiPrefs) -> bool {
    try_save_prefs(app, prefs).is_ok()
}

#[cfg(target_os = "windows")]
mod win_reg {
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, REG_VALUE_TYPE,
    };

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

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_hkcu_value(subkey: &str, value_name: &str) -> Option<(REG_VALUE_TYPE, Vec<u8>)> {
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
        if open_res != ERROR_SUCCESS || hkey.is_null() {
            return None;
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
        if (query_res != ERROR_SUCCESS && query_res != ERROR_MORE_DATA) || size == 0 {
            return None;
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
            return None;
        }
        buf.truncate((actual_size as usize).min(buf.len()));
        Some((reg_type, buf))
    }

    fn decode_first_utf16_string(buf: &[u8]) -> Option<String> {
        let units: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        for part in units.split(|&u| u == 0) {
            let s = String::from_utf16_lossy(part).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
        None
    }

    pub fn detect_ui_locale_tag() -> Option<String> {
        if let Some((reg_type, buf)) =
            read_hkcu_value(r"Control Panel\Desktop", "PreferredUILanguages")
        {
            if reg_type == REG_MULTI_SZ || reg_type == REG_SZ {
                if let Some(tag) = decode_first_utf16_string(&buf) {
                    return Some(tag);
                }
            }
        }
        if let Some((reg_type, buf)) =
            read_hkcu_value(r"Control Panel\International", "LocaleName")
        {
            if reg_type == REG_SZ || reg_type == REG_EXPAND_SZ {
                if let Some(tag) = decode_first_utf16_string(&buf) {
                    return Some(tag);
                }
            }
        }
        None
    }

    pub fn detect_apps_use_light_theme() -> bool {
        let Some((reg_type, buf)) = read_hkcu_value(
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "AppsUseLightTheme",
        ) else {
            return false;
        };
        if reg_type != REG_DWORD || buf.len() < 4 {
            return false;
        }
        u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) != 0
    }
}

#[cfg(target_os = "windows")]
mod win_ver {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;

    pub fn detect_os_version() -> Option<(u32, u32)> {
        type RtlGetVersionFn = unsafe extern "system" fn(*mut OSVERSIONINFOW) -> i32;

        unsafe {
            let module = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
            if module.is_null() {
                return None;
            }
            let proc = GetProcAddress(module, b"RtlGetVersion\0".as_ptr())?;
            let rtl_get_version: RtlGetVersionFn = std::mem::transmute(proc);
            let mut info: OSVERSIONINFOW = std::mem::zeroed();
            info.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOW>() as u32;
            if rtl_get_version(&mut info) == 0 {
                Some((info.dwMajorVersion, info.dwBuildNumber))
            } else {
                None
            }
        }
    }
}

pub fn supports_mica_for_version(major: u32, build: u32) -> bool {
    major > 10 || (major == 10 && build >= 22_000)
}

pub fn supports_windows_mica() -> bool {
    use std::sync::OnceLock;
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        #[cfg(target_os = "windows")]
        {
            win_ver::detect_os_version()
                .is_some_and(|(major, build)| supports_mica_for_version(major, build))
        }
        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    })
}

pub fn mica_effects_for_is_light(is_light: bool) -> tauri::utils::config::WindowEffectsConfig {
    let effect = if is_light {
        tauri::window::Effect::MicaLight
    } else {
        tauri::window::Effect::MicaDark
    };
    tauri::window::EffectsBuilder::new().effect(effect).build()
}

pub fn resolve_mica_effects(theme_mode: &str) -> tauri::utils::config::WindowEffectsConfig {
    mica_effects_for_is_light(resolve_effective_is_light(theme_mode))
}

pub fn detect_windows_ui_locale() -> AppLocale {
    #[cfg(target_os = "windows")]
    {
        if let Some(tag) = win_reg::detect_ui_locale_tag() {
            return AppLocale::from_tag(&tag);
        }
    }
    AppLocale::En
}

pub fn detect_windows_apps_use_light_theme() -> bool {
    #[cfg(target_os = "windows")]
    {
        win_reg::detect_apps_use_light_theme()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

pub fn resolve_effective_is_light(theme_mode: &str) -> bool {
    match normalize_theme_mode(theme_mode) {
        "light" => true,
        "dark" => false,
        _ => detect_windows_apps_use_light_theme(),
    }
}

pub fn resolve_tauri_theme(theme_mode: &str) -> Option<tauri::Theme> {
    match normalize_theme_mode(theme_mode) {
        "light" => Some(tauri::Theme::Light),
        "dark" => Some(tauri::Theme::Dark),
        _ => None,
    }
}

pub fn background_color_for_is_light(is_light: bool) -> tauri::window::Color {
    if is_light {
        tauri::window::Color(0xF7, 0xF9, 0xF8, 0xFF)
    } else {
        tauri::window::Color(0x15, 0x18, 0x16, 0xFF)
    }
}

#[cfg(test)]
pub fn background_color_for_palette_and_is_light(
    palette: &str,
    is_light: bool,
) -> tauri::window::Color {
    background_color_for_palette_and_is_light_in_dir(palette, is_light, None)
}

pub fn background_color_for_palette_and_is_light_in_dir(
    palette: &str,
    is_light: bool,
    themes_dir: Option<&Path>,
) -> tauri::window::Color {
    let normalized = normalize_theme_palette_owned(palette);
    match (normalized.as_str(), is_light) {
        ("atelier", true) => tauri::window::Color(0xE9, 0xEE, 0xEB, 0xFF),
        ("atelier", false) => tauri::window::Color(0x0E, 0x0F, 0x12, 0xFF),
        ("spring", true) => tauri::window::Color(0xF6, 0xE6, 0xDA, 0xFF),
        ("spring", false) => tauri::window::Color(0x14, 0x0C, 0x0B, 0xFF),
        ("eve", true) => tauri::window::Color(0xE9, 0xED, 0xF7, 0xFF),
        ("eve", false) => tauri::window::Color(0x08, 0x0C, 0x1C, 0xFF),
        (id, light) => {
            if let (Some(dir), Some(slug)) = (themes_dir, crate::themes::custom_theme_slug(id)) {
                if let Some(color) = crate::themes::background_color_for_custom_theme(dir, slug, light)
                {
                    return color;
                }
            }
            background_color_for_is_light(light)
        }
    }
}

#[cfg(test)]
pub fn resolve_background_color_for_palette(
    theme_mode: &str,
    theme_palette: &str,
) -> tauri::window::Color {
    resolve_background_color_for_palette_in_dir(theme_mode, theme_palette, None)
}

pub fn resolve_background_color_for_palette_in_dir(
    theme_mode: &str,
    theme_palette: &str,
    themes_dir: Option<&Path>,
) -> tauri::window::Color {
    background_color_for_palette_and_is_light_in_dir(
        theme_palette,
        resolve_effective_is_light(theme_mode),
        themes_dir,
    )
}

fn to_safe_js_string(value: &str) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace("</", "<\\/")
}

pub fn build_window_init_script_with_themes_dir(
    use_mica: bool,
    theme_palette: &str,
    themes_dir: Option<&Path>,
) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if use_mica {
        parts.push(MICA_INIT_SCRIPT.to_string());
    }
    let normalized = normalize_theme_palette_owned(theme_palette);
    if normalized != DEFAULT_THEME_PALETTE && crate::themes::is_builtin_palette(&normalized) {
        // Built-in ids come from a static allow-list, but still go through the
        // JSON encoder so nothing user-controlled is ever spliced in raw.
        parts.push(format!(
            "window.__ANTLANE_PALETTE__ = {};",
            to_safe_js_string(&normalized)
        ));
    } else if let (Some(dir), Some(slug)) =
        (themes_dir, crate::themes::custom_theme_slug(&normalized))
    {
        match crate::themes::load_custom_theme_by_slug_detailed(dir, slug) {
            Ok(theme) => {
                let has_texture = theme.manifest.texture.is_some();
                parts.push(format!(
                    "window.__ANTLANE_PALETTE__ = {};",
                    to_safe_js_string(&normalized)
                ));
                parts.push(format!(
                    "window.__ANTLANE_CUSTOM_THEME_CSS__ = {};",
                    to_safe_js_string(&theme.css)
                ));
                parts.push(format!(
                    "window.__ANTLANE_CUSTOM_THEME_HAS_TEXTURE__ = {};",
                    if has_texture { "true" } else { "false" }
                ));
            }
            Err(crate::themes::ThemeLoadError::Io(_)) => {
                parts.push(format!(
                    "window.__ANTLANE_PALETTE__ = {};",
                    to_safe_js_string(&normalized)
                ));
            }
            Err(
                crate::themes::ThemeLoadError::NotFound
                | crate::themes::ThemeLoadError::Invalid(_),
            ) => {
                parts.push(r#"window.__ANTLANE_PALETTE__ = "default";"#.to_string());
                parts.push("window.__ANTLANE_PALETTE_FALLBACK__ = true;".to_string());
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

#[cfg(test)]
pub fn build_window_init_script(use_mica: bool, theme_palette: &str) -> Option<String> {
    build_window_init_script_with_themes_dir(use_mica, theme_palette, None)
}

pub fn validate_bounds_on_monitors(
    bounds: SavedWindowBounds,
    monitors: &[MonitorRect],
) -> Option<SavedWindowBounds> {
    if bounds.x <= -30_000 || bounds.y <= -30_000 || bounds.width < 320 || bounds.height < 240 {
        return None;
    }

    let clamped = SavedWindowBounds {
        x: bounds.x,
        y: bounds.y,
        width: bounds.width.clamp(MIN_WINDOW_WIDTH, 16_384),
        height: bounds.height.clamp(MIN_WINDOW_HEIGHT, 16_384),
        maximized: bounds.maximized,
    };

    let bx1 = clamped.x as i64;
    let by1 = clamped.y as i64;
    let bx2 = bx1 + clamped.width as i64;
    let by2 = by1 + clamped.height as i64;

    let visible_on_any = monitors.iter().any(|mon| {
        if mon.width == 0 || mon.height == 0 {
            return false;
        }
        let mx1 = mon.x as i64;
        let my1 = mon.y as i64;
        let mx2 = mx1 + mon.width as i64;
        let my2 = my1 + mon.height as i64;

        let overlap_w = (bx2.min(mx2) - bx1.max(mx1)).max(0);
        let overlap_h = (by2.min(my2) - by1.max(my1)).max(0);
        overlap_w >= 120 && overlap_h >= 60 && by1 >= my1 - 20 && by1 <= my2 - 40
    });

    if visible_on_any {
        Some(clamped)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "antlane_ui_prefs_test_{}_{}_{}.json",
            std::process::id(),
            nonce,
            name
        ))
    }

    #[test]
    fn prefs_roundtrip_and_missing_or_corrupt_fallback() {
        let missing = unique_temp_path("missing");
        assert_eq!(load_prefs_from_path(&missing), DesktopUiPrefs::default());

        let path = unique_temp_path("roundtrip");
        let prefs = DesktopUiPrefs {
            locale: Some("zh-CN".to_string()),
            theme_mode: Some("dark".to_string()),
            theme_palette: Some("atelier".to_string()),
            window_bounds: Some(SavedWindowBounds {
                x: 120,
                y: 80,
                width: 1280,
                height: 820,
                maximized: true,
            }),
            lightweight_mode: Some(false),
            desktop_notifications_enabled: Some(true),
        };
        save_prefs_to_path(&path, &prefs).unwrap();
        assert_eq!(load_prefs_from_path(&path), prefs);

        fs::write(&path, r#"{"locale":"en","theme_mode":"light"}"#).unwrap();
        let legacy = load_prefs_from_path(&path);
        assert_eq!(legacy.locale.as_deref(), Some("en"));
        assert_eq!(legacy.theme_palette, None);
        assert_eq!(legacy.lightweight_mode, None);

        fs::write(&path, "{not valid json").unwrap();
        assert_eq!(load_prefs_from_path(&path), DesktopUiPrefs::default());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn validate_bounds_accepts_primary_and_secondary_monitors_and_rejects_offscreen_or_minimized() {
        let monitors = vec![
            MonitorRect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            },
            MonitorRect {
                x: -1920,
                y: 0,
                width: 1920,
                height: 1080,
            },
        ];

        let ok_primary = SavedWindowBounds {
            x: 100,
            y: 100,
            width: 1120,
            height: 740,
            maximized: false,
        };
        assert_eq!(
            validate_bounds_on_monitors(ok_primary, &monitors),
            Some(ok_primary)
        );

        let ok_secondary = SavedWindowBounds {
            x: -1600,
            y: 120,
            width: 1200,
            height: 760,
            maximized: true,
        };
        assert_eq!(
            validate_bounds_on_monitors(ok_secondary, &monitors),
            Some(ok_secondary)
        );

        // Smaller than minimum gets clamped up
        let small_valid = SavedWindowBounds {
            x: 200,
            y: 200,
            width: 400,
            height: 300,
            maximized: false,
        };
        assert_eq!(
            validate_bounds_on_monitors(small_valid, &monitors),
            Some(SavedWindowBounds {
                x: 200,
                y: 200,
                width: MIN_WINDOW_WIDTH,
                height: MIN_WINDOW_HEIGHT,
                maximized: false,
            })
        );

        // Windows minimized sentinel coordinates (-32000, -32000)
        let minimized = SavedWindowBounds {
            x: -32000,
            y: -32000,
            width: 1120,
            height: 740,
            maximized: false,
        };
        assert_eq!(validate_bounds_on_monitors(minimized, &monitors), None);

        // Disconnected monitor off-screen right
        let offscreen = SavedWindowBounds {
            x: 3000,
            y: 200,
            width: 1120,
            height: 740,
            maximized: false,
        };
        assert_eq!(validate_bounds_on_monitors(offscreen, &monitors), None);

        // Titlebar pushed above monitor top
        let above_top = SavedWindowBounds {
            x: 100,
            y: -150,
            width: 1120,
            height: 740,
            maximized: false,
        };
        assert_eq!(validate_bounds_on_monitors(above_top, &monitors), None);
    }

    #[test]
    fn resolve_theme_and_background_color_match_modes() {
        assert_eq!(resolve_tauri_theme("light"), Some(tauri::Theme::Light));
        assert_eq!(resolve_tauri_theme("dark"), Some(tauri::Theme::Dark));
        assert_eq!(resolve_tauri_theme("system"), None);
        assert_eq!(resolve_tauri_theme("unknown"), None);

        assert_eq!(
            resolve_background_color_for_palette("light", DEFAULT_THEME_PALETTE),
            tauri::window::Color(0xF7, 0xF9, 0xF8, 0xFF)
        );
        assert_eq!(
            resolve_background_color_for_palette("dark", DEFAULT_THEME_PALETTE),
            tauri::window::Color(0x15, 0x18, 0x16, 0xFF)
        );
    }

    #[test]
    fn supports_mica_for_version_matches_windows_11_boundary() {
        assert!(!supports_mica_for_version(6, 7601));
        assert!(!supports_mica_for_version(10, 17763));
        assert!(!supports_mica_for_version(10, 19045));
        assert!(!supports_mica_for_version(10, 21999));
        assert!(supports_mica_for_version(10, 22000));
        assert!(supports_mica_for_version(10, 22621));
        assert!(supports_mica_for_version(10, 26100));
        assert!(supports_mica_for_version(10, 26300));
        assert!(supports_mica_for_version(11, 0));
    }

    #[test]
    fn resolve_mica_effects_matches_light_and_dark_modes() {
        assert_eq!(
            resolve_mica_effects("light").effects,
            vec![tauri::window::Effect::MicaLight]
        );
        assert_eq!(
            resolve_mica_effects("dark").effects,
            vec![tauri::window::Effect::MicaDark]
        );
    }

    #[test]
    fn normalize_palette_background_and_init_script() {
        assert_eq!(normalize_theme_palette_owned("atelier"), "atelier");
        assert_eq!(normalize_theme_palette_owned(" atelier "), "atelier");
        assert_eq!(normalize_theme_palette_owned("spring"), "spring");
        assert_eq!(normalize_theme_palette_owned(" eve "), "eve");
        assert_eq!(normalize_theme_palette_owned("Spring"), "default");
        assert_eq!(
            normalize_theme_palette_owned("custom:spring"),
            "custom:spring"
        );
        assert_eq!(normalize_theme_palette_owned("default"), "default");
        assert_eq!(
            normalize_theme_palette_owned("custom:nord-frost"),
            "custom:nord-frost"
        );
        assert_eq!(normalize_theme_palette_owned("custom:default"), "default");
        assert_eq!(normalize_theme_palette_owned("custom:../evil"), "default");
        assert_eq!(normalize_theme_palette_owned("unknown"), "default");

        assert_eq!(
            background_color_for_palette_and_is_light("default", true),
            tauri::window::Color(0xF7, 0xF9, 0xF8, 0xFF)
        );
        assert_eq!(
            background_color_for_palette_and_is_light("default", false),
            tauri::window::Color(0x15, 0x18, 0x16, 0xFF)
        );
        assert_eq!(
            background_color_for_palette_and_is_light("atelier", true),
            tauri::window::Color(0xE9, 0xEE, 0xEB, 0xFF)
        );
        assert_eq!(
            background_color_for_palette_and_is_light("atelier", false),
            tauri::window::Color(0x0E, 0x0F, 0x12, 0xFF)
        );
        assert_eq!(
            resolve_background_color_for_palette("dark", "atelier"),
            tauri::window::Color(0x0E, 0x0F, 0x12, 0xFF)
        );
        assert_eq!(
            background_color_for_palette_and_is_light("spring", true),
            tauri::window::Color(0xF6, 0xE6, 0xDA, 0xFF)
        );
        assert_eq!(
            background_color_for_palette_and_is_light("spring", false),
            tauri::window::Color(0x14, 0x0C, 0x0B, 0xFF)
        );
        assert_eq!(
            background_color_for_palette_and_is_light("eve", true),
            tauri::window::Color(0xE9, 0xED, 0xF7, 0xFF)
        );
        assert_eq!(
            resolve_background_color_for_palette("dark", "eve"),
            tauri::window::Color(0x08, 0x0C, 0x1C, 0xFF)
        );
        assert_eq!(
            build_window_init_script(false, "spring").as_deref(),
            Some(r#"window.__ANTLANE_PALETTE__ = "spring";"#)
        );
        assert_eq!(
            build_window_init_script(false, " eve ").as_deref(),
            Some(r#"window.__ANTLANE_PALETTE__ = "eve";"#)
        );

        assert_eq!(build_window_init_script(false, "default"), None);
        assert_eq!(
            build_window_init_script(false, "atelier").as_deref(),
            Some(r#"window.__ANTLANE_PALETTE__ = "atelier";"#)
        );
        assert_eq!(
            build_window_init_script(true, "default").as_deref(),
            Some(MICA_INIT_SCRIPT)
        );
        let both = build_window_init_script(true, "atelier").unwrap();
        assert!(both.contains(MICA_INIT_SCRIPT));
        assert!(both.contains(r#"window.__ANTLANE_PALETTE__ = "atelier";"#));
        // Arbitrary input must never be interpolated into init script
        assert_eq!(build_window_init_script(false, "evil\");alert(1)//"), None);

        // Custom theme init script & background resolution
        let dir = std::env::temp_dir().join(format!(
            "antlane_ui_prefs_themes_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let theme_json = serde_json::json!({
            "schema_version": 1,
            "id": "nord-frost",
            "name": "Nord Frost",
            "dark": { "colors": { "shell_bg": "#2e3440", "pane_bg": "#242933" } },
            "light": { "colors": { "pane_bg": "#eceff4" } }
        })
        .to_string();
        crate::themes::import_custom_theme_in_dir(&dir, &theme_json).unwrap();

        assert_eq!(
            resolve_effective_palette_in_dir("custom:nord-frost", Some(&dir)),
            "custom:nord-frost"
        );
        assert_eq!(
            resolve_effective_palette_in_dir("custom:missing-theme", Some(&dir)),
            "default"
        );
        assert_eq!(
            background_color_for_palette_and_is_light_in_dir(
                "custom:nord-frost",
                false,
                Some(&dir)
            ),
            tauri::window::Color(0x2E, 0x34, 0x40, 0xFF)
        );
        assert_eq!(
            background_color_for_palette_and_is_light_in_dir(
                "custom:nord-frost",
                true,
                Some(&dir)
            ),
            tauri::window::Color(0xEC, 0xEF, 0xF4, 0xFF)
        );

        let script = build_window_init_script_with_themes_dir(
            false,
            "custom:nord-frost",
            Some(&dir),
        )
        .expect("custom theme init script");
        assert!(script.contains(r#"window.__ANTLANE_PALETTE__ = "custom:nord-frost";"#));
        assert!(script.contains("window.__ANTLANE_CUSTOM_THEME_CSS__ = "));
        assert!(script.contains("window.__ANTLANE_CUSTOM_THEME_HAS_TEXTURE__ = false;"));
        let fallback_script =
            build_window_init_script_with_themes_dir(false, "custom:missing", Some(&dir))
                .expect("missing custom theme must signal fallback in init script");
        assert!(fallback_script.contains(r#"window.__ANTLANE_PALETTE__ = "default";"#));
        assert!(fallback_script.contains("window.__ANTLANE_PALETTE_FALLBACK__ = true;"));

        // Corrupt JSON must also fall back and signal native fallback
        let corrupt_path = dir.join("corrupt-theme.json");
        fs::write(&corrupt_path, "{broken json").unwrap();
        assert_eq!(
            resolve_effective_palette_in_dir("custom:corrupt-theme", Some(&dir)),
            "default"
        );
        let corrupt_script =
            build_window_init_script_with_themes_dir(false, "custom:corrupt-theme", Some(&dir))
                .expect("corrupt custom theme must signal fallback");
        assert!(corrupt_script.contains("window.__ANTLANE_PALETTE_FALLBACK__ = true;"));

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let locked_path = dir.join("nord-frost.json");
            let _lock = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&locked_path)
                .unwrap();
            assert_eq!(
                resolve_effective_palette_in_dir("custom:nord-frost", Some(&dir)),
                "custom:nord-frost"
            );
            let locked_script =
                build_window_init_script_with_themes_dir(false, "custom:nord-frost", Some(&dir))
                    .expect("locked custom theme must preserve palette");
            assert!(locked_script.contains(r#"window.__ANTLANE_PALETTE__ = "custom:nord-frost";"#));
            assert!(!locked_script.contains("__ANTLANE_PALETTE_FALLBACK__"));
            drop(_lock);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
