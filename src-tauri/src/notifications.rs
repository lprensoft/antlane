use crate::tray::AppLocale;
use antlane_common::{ExitGuardAlertEvent, ExitGuardAlertKind};
use std::path::PathBuf;
use std::sync::OnceLock;

pub const ANTLANE_AUMID: &str = "Antlane";
const BUNDLED_TOAST_ICON_PNG: &[u8] = include_bytes!("../icons/128x128.png");

/// Escapes untrusted text for safe insertion into Windows Toast XML `<text>` nodes.
/// Strips ASCII control characters (except `\t`, `\n`, `\r`) that are illegal in XML 1.0.
pub fn escape_xml_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(ch),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Builds a standard Windows 10/11 `ToastGeneric` XML document with XML-escaped title & body.
pub fn build_toast_xml(title: &str, body: &str) -> String {
    let escaped_title = escape_xml_text(title.trim());
    let escaped_body = escape_xml_text(body.trim());
    format!(
        r#"<toast><visual><binding template="ToastGeneric"><text>{escaped_title}</text><text>{escaped_body}</text></binding></visual></toast>"#
    )
}

/// Formats a localized `(title, body)` pair for an Exit Guard alert event.
pub fn format_exit_guard_alert_toast(
    locale: AppLocale,
    ev: &ExitGuardAlertEvent,
) -> (String, String) {
    let rule_name = ev.rule_name.trim();
    let rule_label = if rule_name.is_empty() {
        "Rule"
    } else {
        rule_name
    };
    let reason = ev.reason.trim();
    let fallback = ev
        .fallback_target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match (locale, ev.kind) {
        (AppLocale::ZhCn, ExitGuardAlertKind::TrippedBlock) => (
            format!("Antlane 出口风控已熔断 · {rule_label}"),
            if reason.is_empty() {
                "出口不再满足合规策略，已阻断该应用连接。".to_string()
            } else {
                format!("{reason}（已阻断连接）")
            },
        ),
        (AppLocale::ZhCn, ExitGuardAlertKind::FailoverActive) => (
            format!("Antlane 已自动切换备用出口 · {rule_label}"),
            match fallback {
                Some(fb) if !reason.is_empty() => format!("{reason}；已切换至备用出口「{fb}」"),
                Some(fb) => format!("主出口异常，已切换至备用出口「{fb}」"),
                None => reason.to_string(),
            },
        ),
        (AppLocale::ZhCn, ExitGuardAlertKind::Alert) => (
            format!("Antlane 出口风控告警 · {rule_label}"),
            reason.to_string(),
        ),
        (AppLocale::ZhCn, ExitGuardAlertKind::Recovered) => (
            format!("Antlane 出口守护已恢复 · {rule_label}"),
            if reason.is_empty() {
                "出口校验已恢复正常。".to_string()
            } else {
                reason.to_string()
            },
        ),

        (AppLocale::ZhTw, ExitGuardAlertKind::TrippedBlock) => (
            format!("Antlane 出口風控已熔斷 · {rule_label}"),
            if reason.is_empty() {
                "出口不再符合合規策略，已阻斷該應用程式連線。".to_string()
            } else {
                format!("{reason}（已阻斷連線）")
            },
        ),
        (AppLocale::ZhTw, ExitGuardAlertKind::FailoverActive) => (
            format!("Antlane 已自動切換備用出口 · {rule_label}"),
            match fallback {
                Some(fb) if !reason.is_empty() => format!("{reason}；已切換至備用出口「{fb}」"),
                Some(fb) => format!("主出口異常，已切換至備用出口「{fb}」"),
                None => reason.to_string(),
            },
        ),
        (AppLocale::ZhTw, ExitGuardAlertKind::Alert) => (
            format!("Antlane 出口風控告警 · {rule_label}"),
            reason.to_string(),
        ),
        (AppLocale::ZhTw, ExitGuardAlertKind::Recovered) => (
            format!("Antlane 出口守護已恢復 · {rule_label}"),
            if reason.is_empty() {
                "出口校驗已恢復正常。".to_string()
            } else {
                reason.to_string()
            },
        ),

        (AppLocale::En, ExitGuardAlertKind::TrippedBlock) => (
            format!("Antlane Exit Guard Tripped · {rule_label}"),
            if reason.is_empty() {
                "Exit no longer meets policy; traffic is blocked.".to_string()
            } else {
                format!("{reason} (traffic blocked)")
            },
        ),
        (AppLocale::En, ExitGuardAlertKind::FailoverActive) => (
            format!("Antlane Failover Active · {rule_label}"),
            match fallback {
                Some(fb) if !reason.is_empty() => format!("{reason}; switched to fallback \"{fb}\""),
                Some(fb) => format!("Switched to fallback exit \"{fb}\""),
                None => reason.to_string(),
            },
        ),
        (AppLocale::En, ExitGuardAlertKind::Alert) => (
            format!("Antlane Exit Guard Alert · {rule_label}"),
            reason.to_string(),
        ),
        (AppLocale::En, ExitGuardAlertKind::Recovered) => (
            format!("Antlane Exit Guard Recovered · {rule_label}"),
            if reason.is_empty() {
                "Exit check passed; primary lane restored.".to_string()
            } else {
                reason.to_string()
            },
        ),

        (AppLocale::Ru, ExitGuardAlertKind::TrippedBlock) => (
            format!("Antlane: блокировка выхода · {rule_label}"),
            if reason.is_empty() {
                "Выход нарушает политику; трафик заблокирован.".to_string()
            } else {
                format!("{reason} (трафик заблокирован)")
            },
        ),
        (AppLocale::Ru, ExitGuardAlertKind::FailoverActive) => (
            format!("Antlane: переключение на резерв · {rule_label}"),
            match fallback {
                Some(fb) if !reason.is_empty() => format!("{reason}; резервный выход «{fb}»"),
                Some(fb) => format!("Переключено на резервный выход «{fb}»"),
                None => reason.to_string(),
            },
        ),
        (AppLocale::Ru, ExitGuardAlertKind::Alert) => (
            format!("Antlane: предупреждение Exit Guard · {rule_label}"),
            reason.to_string(),
        ),
        (AppLocale::Ru, ExitGuardAlertKind::Recovered) => (
            format!("Antlane: выход восстановлен · {rule_label}"),
            if reason.is_empty() {
                "Проверка выхода успешна; основной канал восстановлен.".to_string()
            } else {
                reason.to_string()
            },
        ),
    }
}

/// Formats a localized `(title, body)` pair for the Settings test notification button.
pub fn format_test_notification_toast(locale: AppLocale) -> (String, String) {
    match locale {
        AppLocale::ZhCn => (
            "Antlane 桌面通知已就绪".to_string(),
            "当 AI 出口风控守护触发告警、自动切备或熔断阻断时，系统将在此提示您。".to_string(),
        ),
        AppLocale::ZhTw => (
            "Antlane 桌面通知已就緒".to_string(),
            "當 AI 出口風控守護觸發告警、自動切備或熔斷阻斷時，系統將在此提示您。".to_string(),
        ),
        AppLocale::En => (
            "Antlane Desktop Notifications Ready".to_string(),
            "You will be notified here when Exit Guard triggers an alert, failover, or block."
                .to_string(),
        ),
        AppLocale::Ru => (
            "Уведомления Antlane готовы".to_string(),
            "Здесь будут отображаться оповещения Exit Guard при тревоге, переключении или блокировке."
                .to_string(),
        ),
    }
}

fn ensure_local_toast_icon_path() -> Option<PathBuf> {
    let base_dir = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|d| d.join("Antlane"))
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        })?;
    let _ = std::fs::create_dir_all(&base_dir);
    let icon_path = base_dir.join("toast-icon.png");
    let needs_write = match std::fs::metadata(&icon_path) {
        Ok(m) => m.len() != BUNDLED_TOAST_ICON_PNG.len() as u64,
        Err(_) => true,
    };
    if needs_write {
        let _ = std::fs::write(&icon_path, BUNDLED_TOAST_ICON_PNG);
    }
    if icon_path.exists() {
        Some(icon_path)
    } else {
        None
    }
}

#[cfg(target_os = "windows")]
mod win_toast {
    use super::*;
    use windows::core::HSTRING;
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
    use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    static AUMID_INITIALIZED: OnceLock<()> = OnceLock::new();

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn write_hkcu_reg_sz(subkey: &str, name: &str, value: &str) {
        let subkey_w = to_wide_null(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        let res = unsafe {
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
        if res != ERROR_SUCCESS || hkey.is_null() {
            return;
        }
        let name_w = to_wide_null(name);
        let val_w = to_wide_null(value);
        let byte_len = (val_w.len() * std::mem::size_of::<u16>()) as u32;
        unsafe {
            let _ = RegSetValueExW(
                hkey,
                name_w.as_ptr(),
                0,
                REG_SZ,
                val_w.as_ptr() as *const u8,
                byte_len,
            );
            RegCloseKey(hkey);
        }
    }

    pub fn ensure_aumid_registered() {
        AUMID_INITIALIZED.get_or_init(|| {
            let aumid_w = HSTRING::from(ANTLANE_AUMID);
            unsafe {
                let _ = SetCurrentProcessExplicitAppUserModelID(&aumid_w);
            }
            let reg_path = format!(r"Software\Classes\AppUserModelId\{ANTLANE_AUMID}");
            write_hkcu_reg_sz(&reg_path, "DisplayName", "Antlane");
            if let Some(icon_path) = ensure_local_toast_icon_path() {
                if let Some(icon_str) = icon_path.to_str() {
                    write_hkcu_reg_sz(&reg_path, "IconUri", icon_str);
                }
            }
        });
    }

    pub fn show_toast(title: &str, body: &str) -> Result<(), String> {
        ensure_aumid_registered();
        let xml_str = build_toast_xml(title, body);
        let doc = XmlDocument::new().map_err(|e| format!("XmlDocument::new failed: {e}"))?;
        doc.LoadXml(&HSTRING::from(xml_str))
            .map_err(|e| format!("XmlDocument::LoadXml failed: {e}"))?;
        let toast = ToastNotification::CreateToastNotification(&doc)
            .map_err(|e| format!("CreateToastNotification failed: {e}"))?;
        let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(
            ANTLANE_AUMID,
        ))
        .map_err(|e| format!("CreateToastNotifierWithId failed: {e}"))?;
        notifier
            .Show(&toast)
            .map_err(|e| format!("ToastNotifier::Show failed: {e}"))?;
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
mod win_toast {
    pub fn ensure_aumid_registered() {}
    pub fn show_toast(_title: &str, _body: &str) -> Result<(), String> {
        Ok(())
    }
}

pub fn ensure_aumid_registered() {
    win_toast::ensure_aumid_registered();
}

pub fn show_toast(title: &str, body: &str) -> Result<(), String> {
    win_toast::show_toast(title, body)
}

pub fn dispatch_exit_guard_alert_toast_non_fatal(locale: AppLocale, ev: ExitGuardAlertEvent) {
    let (title, body) = format_exit_guard_alert_toast(locale, &ev);
    std::thread::spawn(move || {
        if let Err(err) = show_toast(&title, &body) {
            crate::app_log::warn(&format!("Windows toast dispatch failed (non-fatal): {err}"));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn escape_xml_text_sanitizes_special_chars_and_control_bytes() {
        let raw = "Cursor <AI> & \"Claude\" 'Test'\x00\x07\x1b\nLine2";
        let escaped = escape_xml_text(raw);
        assert_eq!(
            escaped,
            "Cursor &lt;AI&gt; &amp; &quot;Claude&quot; &apos;Test&apos;\nLine2"
        );
        assert!(!escaped.contains('\x00'));
        assert!(!escaped.contains('\x07'));
        assert!(!escaped.contains('\x1b'));
    }

    #[test]
    fn build_toast_xml_wraps_escaped_title_and_body() {
        let xml = build_toast_xml("Rule <A & B>", "IP drifted: 1.1.1.1 -> \"2.2.2.2\"");
        assert!(xml.starts_with("<toast><visual><binding template=\"ToastGeneric\">"));
        assert!(xml.contains("<text>Rule &lt;A &amp; B&gt;</text>"));
        assert!(xml.contains("<text>IP drifted: 1.1.1.1 -&gt; &quot;2.2.2.2&quot;</text>"));
        assert!(xml.ends_with("</binding></visual></toast>"));
    }

    #[test]
    fn format_exit_guard_alert_toast_covers_all_locales_and_kinds() {
        let kinds = [
            ExitGuardAlertKind::TrippedBlock,
            ExitGuardAlertKind::FailoverActive,
            ExitGuardAlertKind::Alert,
            ExitGuardAlertKind::Recovered,
        ];
        let locales = [
            AppLocale::ZhCn,
            AppLocale::ZhTw,
            AppLocale::En,
            AppLocale::Ru,
        ];
        for locale in locales {
            let (tt, tb) = format_test_notification_toast(locale);
            assert!(!tt.is_empty() && !tb.is_empty());
            for kind in kinds {
                let ev = ExitGuardAlertEvent {
                    id: 1,
                    rule_id: Uuid::new_v4(),
                    rule_name: "Cursor".to_string(),
                    kind,
                    reason: "Country CN not allowed".to_string(),
                    fallback_target: Some("JP-Backup".to_string()),
                    timestamp_ms: 12345,
                };
                let (title, body) = format_exit_guard_alert_toast(locale, &ev);
                assert!(title.contains("Cursor"));
                assert!(!body.is_empty());
            }
        }
    }
}
