use crate::service_bootstrap::{self, BackendStartupPhase, BackendStartupStatus};
use crate::single_instance::SingleInstanceGuard;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Window, WindowEvent};

const TRAY_ID: &str = "agentwall-tray";

pub struct AppLifecycleState {
    quitting: AtomicBool,
}

impl AppLifecycleState {
    pub fn new() -> Self {
        Self {
            quitting: AtomicBool::new(false),
        }
    }

    pub fn mark_quitting(&self) {
        self.quitting.store(true, Ordering::SeqCst);
    }

    pub fn is_quitting(&self) -> bool {
        self.quitting.load(Ordering::SeqCst)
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

pub fn update_tray_tooltip(app: &AppHandle, status: &BackendStartupStatus) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let tooltip = match status.phase {
            BackendStartupPhase::Running => "AgentWall — 后台引擎运行中",
            BackendStartupPhase::Checking | BackendStartupPhase::Starting => {
                "AgentWall — 正在启动后台引擎..."
            }
            BackendStartupPhase::Failed => "AgentWall — 后台引擎未运行",
        };
        let _ = tray.set_tooltip(Some(tooltip));
    }
}

pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let start_item = MenuItem::with_id(app, "start_service", "启动后台引擎", true, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出 AgentWall", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &sep1, &start_item, &sep2, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("AgentWall — 正在检测后台引擎...")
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
