use crate::service_bootstrap::{
    self, BackendStartupPhase, BackendStartupStatus, ServiceBootstrapState,
};
use crate::single_instance::SingleInstanceGuard;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Window, WindowEvent, Wry};

const TRAY_ID: &str = "agentwall-tray";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppLocale {
    ZhCn,
    ZhTw,
    En,
}

impl AppLocale {
    pub fn from_tag(tag: &str) -> Self {
        let norm = tag.trim().to_ascii_lowercase().replace('_', "-");
        let parts: Vec<&str> = norm.split('-').filter(|p| !p.is_empty()).collect();
        if parts.first() == Some(&"zh") {
            if parts[1..]
                .iter()
                .any(|p| matches!(*p, "hant" | "tw" | "hk" | "mo"))
            {
                Self::ZhTw
            } else {
                Self::ZhCn
            }
        } else {
            Self::En
        }
    }

    fn window_title(self) -> &'static str {
        match self {
            Self::ZhCn => "AgentWall — 按应用透明代理与网络锁",
            Self::ZhTw => "AgentWall — 應用程式透明代理與網路鎖",
            Self::En => "AgentWall — Per-App Transparent Proxy & Kill Switch",
        }
    }

    fn show_label(self) -> &'static str {
        match self {
            Self::ZhCn => "显示主窗口",
            Self::ZhTw => "顯示主視窗",
            Self::En => "Show Main Window",
        }
    }

    fn start_service_label(self) -> &'static str {
        match self {
            Self::ZhCn => "启动后台引擎",
            Self::ZhTw => "啟動背景服務",
            Self::En => "Start Background Service",
        }
    }

    fn quit_label(self) -> &'static str {
        match self {
            Self::ZhCn => "退出 AgentWall",
            Self::ZhTw => "結束 AgentWall",
            Self::En => "Quit AgentWall",
        }
    }
}

pub struct AppLifecycleState {
    quitting: AtomicBool,
    locale: Mutex<AppLocale>,
}

impl AppLifecycleState {
    pub fn new() -> Self {
        Self {
            quitting: AtomicBool::new(false),
            locale: Mutex::new(AppLocale::En),
        }
    }

    pub fn mark_quitting(&self) {
        self.quitting.store(true, Ordering::SeqCst);
    }

    pub fn is_quitting(&self) -> bool {
        self.quitting.load(Ordering::SeqCst)
    }

    pub fn locale(&self) -> AppLocale {
        self.locale
            .lock()
            .map(|guard| *guard)
            .unwrap_or(AppLocale::En)
    }

    pub fn set_locale(&self, locale: AppLocale) {
        if let Ok(mut guard) = self.locale.lock() {
            *guard = locale;
        }
    }
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        if win.is_minimized().unwrap_or(false) {
            let _ = win.unminimize();
        }
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn build_tray_menu(app: &AppHandle, locale: AppLocale) -> tauri::Result<Menu<Wry>> {
    let show_item = MenuItem::with_id(app, "show", locale.show_label(), true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let start_item = MenuItem::with_id(
        app,
        "start_service",
        locale.start_service_label(),
        true,
        None::<&str>,
    )?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", locale.quit_label(), true, None::<&str>)?;
    Menu::with_items(app, &[&show_item, &sep1, &start_item, &sep2, &quit_item])
}

fn tooltip_for_status(locale: AppLocale, status: &BackendStartupStatus) -> &'static str {
    match (locale, status.phase.clone()) {
        (AppLocale::ZhCn, BackendStartupPhase::Running) => "AgentWall — 后台引擎运行中",
        (AppLocale::ZhCn, BackendStartupPhase::Checking | BackendStartupPhase::Starting) => {
            "AgentWall — 正在启动后台引擎..."
        }
        (AppLocale::ZhCn, BackendStartupPhase::Failed) => "AgentWall — 后台引擎未运行",
        (AppLocale::ZhTw, BackendStartupPhase::Running) => "AgentWall — 背景服務運作中",
        (AppLocale::ZhTw, BackendStartupPhase::Checking | BackendStartupPhase::Starting) => {
            "AgentWall — 正在啟動背景服務..."
        }
        (AppLocale::ZhTw, BackendStartupPhase::Failed) => "AgentWall — 背景服務未啟動",
        (AppLocale::En, BackendStartupPhase::Running) => "AgentWall — Service Running",
        (AppLocale::En, BackendStartupPhase::Checking | BackendStartupPhase::Starting) => {
            "AgentWall — Starting Service..."
        }
        (AppLocale::En, BackendStartupPhase::Failed) => "AgentWall — Service Offline",
    }
}

pub fn update_tray_tooltip(app: &AppHandle, status: &BackendStartupStatus) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let locale = app.state::<AppLifecycleState>().locale();
        let _ = tray.set_tooltip(Some(tooltip_for_status(locale, status)));
    }
}

pub fn apply_locale(app: &AppHandle, locale: AppLocale) -> tauri::Result<()> {
    app.state::<AppLifecycleState>().set_locale(locale);
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let menu = build_tray_menu(app, locale)?;
        tray.set_menu(Some(menu))?;
        let status = app.state::<ServiceBootstrapState>().snapshot();
        let _ = tray.set_tooltip(Some(tooltip_for_status(locale, &status)));
    }
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.set_title(locale.window_title());
    }
    Ok(())
}

pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let locale = app.state::<AppLifecycleState>().locale();
    let menu = build_tray_menu(app.handle(), locale)?;
    let initial_status = app.state::<ServiceBootstrapState>().snapshot();

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip(tooltip_for_status(locale, &initial_status))
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "start_service" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = service_bootstrap::ensure_service_running(handle).await;
                });
            }
            "quit" => {
                app.state::<AppLifecycleState>().mark_quitting();
                if let Some(guard) = app.try_state::<SingleInstanceGuard>() {
                    guard.signal_shutdown();
                }
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| match event {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => {
                show_main_window(tray.app_handle());
            }
            _ => {}
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder.build(app)?;
    Ok(())
}

pub fn handle_window_event(window: &Window, event: &WindowEvent) {
    if let WindowEvent::CloseRequested { api, .. } = event {
        if window.label() == "main" && !window.state::<AppLifecycleState>().is_quitting() {
            api.prevent_close();
            let _ = window.hide();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_tag_resolution_matches_expected_variants_and_fallback() {
        assert_eq!(AppLocale::from_tag("zh-CN"), AppLocale::ZhCn);
        assert_eq!(AppLocale::from_tag("zh_Hans_CN"), AppLocale::ZhCn);
        assert_eq!(AppLocale::from_tag("zh-Hans-SG"), AppLocale::ZhCn);
        assert_eq!(AppLocale::from_tag("zh-SG"), AppLocale::ZhCn);
        assert_eq!(AppLocale::from_tag("zh"), AppLocale::ZhCn);

        assert_eq!(AppLocale::from_tag("zh-TW"), AppLocale::ZhTw);
        assert_eq!(AppLocale::from_tag("zh-TW-u-ca-roc"), AppLocale::ZhTw);
        assert_eq!(AppLocale::from_tag("zh-HK"), AppLocale::ZhTw);
        assert_eq!(AppLocale::from_tag("zh-MO"), AppLocale::ZhTw);
        assert_eq!(AppLocale::from_tag("zh-Hant"), AppLocale::ZhTw);
        assert_eq!(AppLocale::from_tag("zh-Hant-TW"), AppLocale::ZhTw);
        assert_eq!(AppLocale::from_tag("zh-Hant-HK"), AppLocale::ZhTw);
        assert_eq!(AppLocale::from_tag("zh-Hant-MO"), AppLocale::ZhTw);

        assert_eq!(AppLocale::from_tag("en-US"), AppLocale::En);
        assert_eq!(AppLocale::from_tag("en"), AppLocale::En);
        assert_eq!(AppLocale::from_tag("ja-JP"), AppLocale::En);
        assert_eq!(AppLocale::from_tag("de-DE"), AppLocale::En);
        assert_eq!(AppLocale::from_tag(""), AppLocale::En);
    }
}
