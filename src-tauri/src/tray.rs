use crate::app_log;
use crate::ipc_client;
use crate::service_bootstrap::{
    self, BackendStartupPhase, BackendStartupStatus, ServiceBootstrapState,
};
use crate::single_instance::SingleInstanceGuard;
use antlane_common::{
    custom_proxy_mihomo_name, EngineStatus, IpcRequest, IpcResponse, MihomoMode,
    MihomoProxiesSnapshot, MihomoProxyGroup,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Window, WindowEvent, Wry};

const TRAY_ID: &str = "antlane-tray";
const CF_UNICODETEXT: u32 = 13;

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
        "Antlane"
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

    fn toggle_engine_label(self) -> &'static str {
        match self {
            Self::ZhCn => "代理引擎",
            Self::ZhTw => "代理引擎",
            Self::En => "Proxy Engine",
        }
    }

    fn mode_menu_label(self) -> &'static str {
        match self {
            Self::ZhCn => "内核模式",
            Self::ZhTw => "核心模式",
            Self::En => "Core Mode",
        }
    }

    fn mode_rule_label(self) -> &'static str {
        match self {
            Self::ZhCn => "规则",
            Self::ZhTw => "規則",
            Self::En => "Rule",
        }
    }

    fn mode_global_label(self) -> &'static str {
        match self {
            Self::ZhCn => "全局",
            Self::ZhTw => "全域",
            Self::En => "Global",
        }
    }

    fn mode_direct_label(self) -> &'static str {
        match self {
            Self::ZhCn => "直连",
            Self::ZhTw => "直連",
            Self::En => "Direct",
        }
    }

    fn mixed_port_label(self, port: u16) -> String {
        match self {
            Self::ZhCn => format!("Mixed 端口 ({port})"),
            Self::ZhTw => format!("Mixed 連接埠 ({port})"),
            Self::En => format!("Mixed Port ({port})"),
        }
    }

    fn copy_mixed_label(self, port: u16) -> String {
        match self {
            Self::ZhCn => format!("复制代理地址 (127.0.0.1:{port})"),
            Self::ZhTw => format!("複製代理位址 (127.0.0.1:{port})"),
            Self::En => format!("Copy Proxy Address (127.0.0.1:{port})"),
        }
    }

    fn current_route_label(
        self,
        profile_name: Option<&str>,
        node_name: Option<&str>,
    ) -> String {
        if let Some(profile) = profile_name.filter(|s| !s.trim().is_empty()) {
            let p = truncate_chars(profile.trim(), 18);
            let summary = if let Some(node) = node_name.filter(|s| !s.trim().is_empty()) {
                let n = truncate_chars(node.trim(), 20);
                format!("{p} · {n}")
            } else {
                p
            };
            match self {
                Self::ZhCn => format!("当前：{summary}"),
                Self::ZhTw => format!("目前：{summary}"),
                Self::En => format!("Active: {summary}"),
            }
        } else {
            match self {
                Self::ZhCn => "打开代理节点".to_string(),
                Self::ZhTw => "開啟代理節點".to_string(),
                Self::En => "Open Proxies".to_string(),
            }
        }
    }

    fn open_connections_label(self) -> &'static str {
        match self {
            Self::ZhCn => "打开连接日志",
            Self::ZhTw => "開啟連線日誌",
            Self::En => "Open Connection Logs",
        }
    }

    fn quit_label(self) -> &'static str {
        match self {
            Self::ZhCn => "退出 Antlane",
            Self::ZhTw => "結束 Antlane",
            Self::En => "Quit Antlane",
        }
    }

    fn mode_tooltip_label(self, mode: MihomoMode) -> &'static str {
        match (self, mode) {
            (Self::ZhCn, MihomoMode::Rule) => "规则模式",
            (Self::ZhCn, MihomoMode::Global) => "全局模式",
            (Self::ZhCn, MihomoMode::Direct) => "直连模式",
            (Self::ZhTw, MihomoMode::Rule) => "規則模式",
            (Self::ZhTw, MihomoMode::Global) => "全域模式",
            (Self::ZhTw, MihomoMode::Direct) => "直連模式",
            (Self::En, MihomoMode::Rule) => "Rule",
            (Self::En, MihomoMode::Global) => "Global",
            (Self::En, MihomoMode::Direct) => "Direct",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayRuntimeState {
    pub service_online: bool,
    pub engine_enabled: bool,
    pub mihomo_enabled: bool,
    pub mihomo_running: bool,
    pub mihomo_mode: MihomoMode,
    pub mixed_port_enabled: bool,
    pub mixed_port: u16,
    pub active_profile_name: Option<String>,
    pub active_node_name: Option<String>,
    pub custom_proxy_names: HashMap<String, String>,
}

impl Default for TrayRuntimeState {
    fn default() -> Self {
        Self {
            service_online: false,
            engine_enabled: false,
            mihomo_enabled: false,
            mihomo_running: false,
            mihomo_mode: MihomoMode::Rule,
            mixed_port_enabled: false,
            mixed_port: 7897,
            active_profile_name: None,
            active_node_name: None,
            custom_proxy_names: HashMap::new(),
        }
    }
}

pub struct AppLifecycleState {
    quitting: AtomicBool,
    action_in_flight: AtomicBool,
    locale: Mutex<AppLocale>,
    runtime: Mutex<TrayRuntimeState>,
}

impl AppLifecycleState {
    pub fn new() -> Self {
        Self {
            quitting: AtomicBool::new(false),
            action_in_flight: AtomicBool::new(false),
            locale: Mutex::new(AppLocale::En),
            runtime: Mutex::new(TrayRuntimeState::default()),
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

    pub fn runtime_snapshot(&self) -> TrayRuntimeState {
        self.runtime
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let clipped: String = head.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{clipped}…")
    } else {
        head
    }
}

pub fn resolve_active_node_name(
    snapshot: &MihomoProxiesSnapshot,
    mode: MihomoMode,
    locale: AppLocale,
) -> Option<String> {
    if mode == MihomoMode::Direct {
        return Some(locale.mode_direct_label().to_string());
    }

    let groups_by_name: HashMap<&str, &MihomoProxyGroup> = snapshot
        .groups
        .iter()
        .map(|g| (g.name.as_str(), g))
        .collect();

    let entry_group = if mode == MihomoMode::Global {
        snapshot
            .groups
            .iter()
            .find(|g| g.name.eq_ignore_ascii_case("GLOBAL"))
    } else {
        let mut visible = snapshot
            .groups
            .iter()
            .filter(|g| !g.hidden && !g.name.eq_ignore_ascii_case("GLOBAL"));
        let first_selector = visible.clone().find(|g| {
            let gt = g.group_type.trim().to_ascii_lowercase();
            gt == "selector" || gt == "select"
        });
        first_selector.or_else(|| visible.next())
    };

    let mut current = entry_group?.now.trim().to_string();
    if current.is_empty() {
        return None;
    }

    let mut visited = HashSet::new();
    for _ in 0..8 {
        if !visited.insert(current.clone()) {
            break;
        }
        let next_raw = groups_by_name
            .get(current.as_str())
            .map(|g| g.now.as_str())
            .or_else(|| {
                snapshot
                    .nodes
                    .get(current.as_str())
                    .and_then(|n| n.now.as_deref())
            })
            .unwrap_or("");
        let next = next_raw.trim();
        if next.is_empty() || next == current {
            break;
        }
        current = next.to_string();
    }

    if current.is_empty() {
        None
    } else {
        Some(current)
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

fn build_tray_menu(
    app: &AppHandle,
    locale: AppLocale,
    state: &TrayRuntimeState,
) -> tauri::Result<Menu<Wry>> {
    let show_item = MenuItem::with_id(app, "show", locale.show_label(), true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let sep3 = PredefinedMenuItem::separator(app)?;

    let active_node = if state.service_online && state.mihomo_running {
        state.active_node_name.as_deref()
    } else {
        None
    };
    let open_proxies_item = MenuItem::with_id(
        app,
        "open_proxies",
        locale.current_route_label(state.active_profile_name.as_deref(), active_node),
        true,
        None::<&str>,
    )?;
    let open_connections_item = MenuItem::with_id(
        app,
        "open_connections",
        locale.open_connections_label(),
        true,
        None::<&str>,
    )?;
    let quit_item = MenuItem::with_id(app, "quit", locale.quit_label(), true, None::<&str>)?;

    if !state.service_online {
        let start_item = MenuItem::with_id(
            app,
            "start_service",
            locale.start_service_label(),
            true,
            None::<&str>,
        )?;
        return Menu::with_items(
            app,
            &[
                &show_item,
                &sep1,
                &start_item,
                &sep2,
                &open_proxies_item,
                &open_connections_item,
                &sep3,
                &quit_item,
            ],
        );
    }

    let engine_item = CheckMenuItem::with_id(
        app,
        "toggle_engine",
        locale.toggle_engine_label(),
        true,
        state.engine_enabled,
        None::<&str>,
    )?;

    let mode_rule = CheckMenuItem::with_id(
        app,
        "mode_rule",
        locale.mode_rule_label(),
        state.mihomo_enabled,
        state.mihomo_mode == MihomoMode::Rule,
        None::<&str>,
    )?;
    let mode_global = CheckMenuItem::with_id(
        app,
        "mode_global",
        locale.mode_global_label(),
        state.mihomo_enabled,
        state.mihomo_mode == MihomoMode::Global,
        None::<&str>,
    )?;
    let mode_direct = CheckMenuItem::with_id(
        app,
        "mode_direct",
        locale.mode_direct_label(),
        state.mihomo_enabled,
        state.mihomo_mode == MihomoMode::Direct,
        None::<&str>,
    )?;
    let mode_submenu = Submenu::with_id_and_items(
        app,
        "mode_menu",
        locale.mode_menu_label(),
        state.mihomo_enabled,
        &[&mode_rule, &mode_global, &mode_direct],
    )?;

    let port = if state.mixed_port > 0 {
        state.mixed_port
    } else {
        7897
    };
    let toggle_mixed_item = CheckMenuItem::with_id(
        app,
        "toggle_mixed",
        locale.mixed_port_label(port),
        state.mihomo_enabled,
        state.mixed_port_enabled,
        None::<&str>,
    )?;
    let copy_mixed_item = MenuItem::with_id(
        app,
        "copy_mixed",
        locale.copy_mixed_label(port),
        state.mihomo_enabled && state.mixed_port_enabled,
        None::<&str>,
    )?;

    Menu::with_items(
        app,
        &[
            &show_item,
            &sep1,
            &engine_item,
            &mode_submenu,
            &toggle_mixed_item,
            &copy_mixed_item,
            &sep2,
            &open_proxies_item,
            &open_connections_item,
            &sep3,
            &quit_item,
        ],
    )
}

fn format_tray_tooltip(
    locale: AppLocale,
    startup: Option<&BackendStartupStatus>,
    state: &TrayRuntimeState,
) -> String {
    if !state.service_online {
        return match (
            locale,
            startup
                .map(|s| s.phase.clone())
                .unwrap_or(BackendStartupPhase::Failed),
        ) {
            (AppLocale::ZhCn, BackendStartupPhase::Running) => {
                "Antlane — 后台引擎运行中".to_string()
            }
            (AppLocale::ZhCn, BackendStartupPhase::Checking | BackendStartupPhase::Starting) => {
                "Antlane — 正在启动后台引擎...".to_string()
            }
            (AppLocale::ZhCn, BackendStartupPhase::Failed) => {
                "Antlane — 后台引擎未运行".to_string()
            }
            (AppLocale::ZhTw, BackendStartupPhase::Running) => {
                "Antlane — 背景服務運作中".to_string()
            }
            (AppLocale::ZhTw, BackendStartupPhase::Checking | BackendStartupPhase::Starting) => {
                "Antlane — 正在啟動背景服務...".to_string()
            }
            (AppLocale::ZhTw, BackendStartupPhase::Failed) => {
                "Antlane — 背景服務未啟動".to_string()
            }
            (AppLocale::En, BackendStartupPhase::Running) => {
                "Antlane — Service Running".to_string()
            }
            (AppLocale::En, BackendStartupPhase::Checking | BackendStartupPhase::Starting) => {
                "Antlane — Starting Service...".to_string()
            }
            (AppLocale::En, BackendStartupPhase::Failed) => {
                "Antlane — Service Offline".to_string()
            }
        };
    }

    let engine_text = match (locale, state.engine_enabled) {
        (AppLocale::ZhCn, true) => "运行中",
        (AppLocale::ZhCn, false) => "已暂停",
        (AppLocale::ZhTw, true) => "運作中",
        (AppLocale::ZhTw, false) => "已暫停",
        (AppLocale::En, true) => "Running",
        (AppLocale::En, false) => "Paused",
    };

    let mut parts = vec![engine_text.to_string()];
    if state.mihomo_enabled {
        parts.push(locale.mode_tooltip_label(state.mihomo_mode).to_string());
    }
    if state.mihomo_running && state.mixed_port_enabled && state.mixed_port > 0 {
        parts.push(format!("Mixed :{}", state.mixed_port));
    }
    format!("Antlane — {}", parts.join(" · "))
}

fn apply_runtime_update(
    app: &AppHandle,
    updater: impl FnOnce(AppLocale, &mut TrayRuntimeState),
) {
    let lifecycle = app.state::<AppLifecycleState>();
    let locale = lifecycle.locale();
    let (changed, next) = {
        let Ok(mut guard) = lifecycle.runtime.lock() else {
            return;
        };
        let prev = guard.clone();
        updater(locale, &mut guard);
        (prev != *guard, guard.clone())
    };
    if !changed {
        return;
    }

    let startup = app.state::<ServiceBootstrapState>().snapshot();
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(menu) = build_tray_menu(app, locale, &next) {
            let _ = tray.set_menu(Some(menu));
        }
        let _ = tray.set_tooltip(Some(format_tray_tooltip(locale, Some(&startup), &next)));
    }
}

pub fn sync_from_engine_status(app: &AppHandle, status: &EngineStatus) {
    apply_runtime_update(app, |locale, state| {
        let next_profile = status
            .mihomo
            .active_profile_name
            .clone()
            .filter(|s| !s.trim().is_empty());
        let next_mode = status.mihomo.config.mode;
        let next_running = status.mihomo.running;
        let effective_mixed_port = status
            .mihomo
            .mixed_port
            .unwrap_or(status.mihomo.config.mixed_port);

        if !next_running || next_profile.is_none() {
            state.active_node_name = None;
        } else if next_mode == MihomoMode::Direct {
            state.active_node_name = Some(locale.mode_direct_label().to_string());
        } else if !state.mihomo_running
            || state.mihomo_mode != next_mode
            || state.active_profile_name != next_profile
        {
            state.active_node_name = None;
        }

        state.service_online = true;
        state.engine_enabled = status.engine_enabled;
        state.mihomo_enabled = status.mihomo.config.enabled;
        state.mihomo_running = next_running;
        state.mihomo_mode = next_mode;
        state.mixed_port_enabled = status.mihomo.config.mixed_port_enabled;
        state.mixed_port = if effective_mixed_port > 0 {
            effective_mixed_port
        } else {
            7897
        };
        state.active_profile_name = next_profile;
        state.custom_proxy_names = status
            .config
            .proxies
            .iter()
            .map(|p| (custom_proxy_mihomo_name(p.id), p.name.clone()))
            .collect();
    });
}

fn resolve_friendly_tray_node_name(
    raw_name: Option<String>,
    custom_proxy_names: &HashMap<String, String>,
) -> Option<String> {
    raw_name.map(|name| {
        custom_proxy_names
            .get(&name)
            .cloned()
            .unwrap_or(name)
    })
}

pub fn sync_from_proxies_snapshot(app: &AppHandle, snap: &MihomoProxiesSnapshot) {
    apply_runtime_update(app, |locale, state| {
        if !state.service_online || !state.mihomo_running || state.active_profile_name.is_none() {
            state.active_node_name = None;
            return;
        }
        let resolved = resolve_friendly_tray_node_name(
            resolve_active_node_name(snap, state.mihomo_mode, locale),
            &state.custom_proxy_names,
        );
        if resolved.is_some() {
            state.active_node_name = resolved;
        }
    });
}

pub fn mark_service_offline(app: &AppHandle) {
    apply_runtime_update(app, |_, state| {
        state.service_online = false;
        state.mihomo_running = false;
        state.active_profile_name = None;
        state.active_node_name = None;
    });
}

pub async fn refresh_from_ipc(app: AppHandle) {
    match ipc_client::request(IpcRequest::GetStatus).await {
        Ok(IpcResponse::Status { data }) => {
            sync_from_engine_status(&app, &data);
            if data.mihomo.running {
                if let Ok(IpcResponse::MihomoProxies { data: snap }) =
                    ipc_client::request(IpcRequest::GetMihomoProxies).await
                {
                    sync_from_proxies_snapshot(&app, &snap);
                }
            }
        }
        Err(_) => {
            mark_service_offline(&app);
        }
        _ => {}
    }
}

pub fn update_tray_tooltip(app: &AppHandle, status: &BackendStartupStatus) {
    match status.phase {
        BackendStartupPhase::Running => {
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                refresh_from_ipc(handle).await;
            });
        }
        BackendStartupPhase::Failed => {
            mark_service_offline(app);
        }
        BackendStartupPhase::Checking | BackendStartupPhase::Starting => {}
    }

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let lifecycle = app.state::<AppLifecycleState>();
        let locale = lifecycle.locale();
        let state = lifecycle.runtime_snapshot();
        let _ = tray.set_tooltip(Some(format_tray_tooltip(locale, Some(status), &state)));
    }
}

pub fn apply_locale(app: &AppHandle, locale: AppLocale) -> tauri::Result<()> {
    let lifecycle = app.state::<AppLifecycleState>();
    lifecycle.set_locale(locale);
    let state = lifecycle.runtime_snapshot();
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let menu = build_tray_menu(app, locale, &state)?;
        tray.set_menu(Some(menu))?;
        let startup = app.state::<ServiceBootstrapState>().snapshot();
        let _ = tray.set_tooltip(Some(format_tray_tooltip(locale, Some(&startup), &state)));
    }
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.set_title(locale.window_title());
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn copy_text_to_windows_clipboard(text: &str) -> bool {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };

    let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = utf16.len() * std::mem::size_of::<u16>();

    let mut opened = false;
    for _ in 0..5 {
        if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
            opened = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    if !opened {
        return false;
    }

    let ok = unsafe {
        if EmptyClipboard() == 0 {
            false
        } else {
            let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
            if hmem.is_null() {
                false
            } else {
                let ptr = GlobalLock(hmem) as *mut u16;
                if ptr.is_null() {
                    GlobalFree(hmem);
                    false
                } else {
                    std::ptr::copy_nonoverlapping(utf16.as_ptr(), ptr, utf16.len());
                    GlobalUnlock(hmem);
                    if SetClipboardData(CF_UNICODETEXT, hmem as *mut c_void).is_null() {
                        GlobalFree(hmem);
                        false
                    } else {
                        true
                    }
                }
            }
        }
    };

    unsafe {
        CloseClipboard();
    }
    ok
}

#[cfg(not(target_os = "windows"))]
fn copy_text_to_windows_clipboard(_text: &str) -> bool {
    false
}

fn spawn_guarded_tray_action<F, Fut>(app: &AppHandle, action_name: &'static str, op: F)
where
    F: FnOnce(AppHandle) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), String>> + Send + 'static,
{
    let lifecycle = app.state::<AppLifecycleState>();
    if lifecycle
        .action_in_flight
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        struct ResetGuard<'a>(&'a AtomicBool);
        impl Drop for ResetGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let guard_state = handle.state::<AppLifecycleState>();
        let _reset = ResetGuard(&guard_state.action_in_flight);

        if let Err(err) = op(handle.clone()).await {
            app_log::warn(&format!("Tray action '{action_name}' failed: {err}"));
        }
        refresh_from_ipc(handle.clone()).await;
        let _ = handle.emit("tray-state-changed", ());
    });
}

pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let lifecycle = app.state::<AppLifecycleState>();
    let locale = lifecycle.locale();
    let runtime = lifecycle.runtime_snapshot();
    let menu = build_tray_menu(app.handle(), locale, &runtime)?;
    let initial_status = app.state::<ServiceBootstrapState>().snapshot();

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip(format_tray_tooltip(locale, Some(&initial_status), &runtime))
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "open_proxies" => {
                show_main_window(app);
                let _ = app.emit("tray-navigate", "proxies");
            }
            "open_connections" => {
                show_main_window(app);
                let _ = app.emit("tray-navigate", "connections");
            }
            "start_service" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = service_bootstrap::ensure_service_running(handle.clone()).await;
                    refresh_from_ipc(handle.clone()).await;
                    let _ = handle.emit("tray-state-changed", ());
                });
            }
            "toggle_engine" => {
                spawn_guarded_tray_action(app, "toggle_engine", |_handle| async {
                    let status = match ipc_client::request(IpcRequest::GetStatus).await {
                        Ok(IpcResponse::Status { data }) => data,
                        Ok(IpcResponse::Error { message }) => return Err(message),
                        Ok(_) => return Err("Unexpected IPC response".into()),
                        Err(e) => return Err(e.to_string()),
                    };
                    let next = !status.engine_enabled;
                    match ipc_client::request(IpcRequest::SetEngineEnabled { enabled: next }).await {
                        Ok(IpcResponse::Ok) => {
                            app_log::info(&format!(
                                "Proxy engine {} from tray menu",
                                if next { "enabled" } else { "paused" }
                            ));
                            Ok(())
                        }
                        Ok(IpcResponse::Error { message }) => Err(message),
                        Ok(_) => Err("Unexpected IPC response".into()),
                        Err(e) => Err(e.to_string()),
                    }
                });
            }
            id @ ("mode_rule" | "mode_global" | "mode_direct") => {
                let mode = match id {
                    "mode_global" => MihomoMode::Global,
                    "mode_direct" => MihomoMode::Direct,
                    _ => MihomoMode::Rule,
                };
                spawn_guarded_tray_action(app, "set_mihomo_mode", move |_handle| async move {
                    match ipc_client::request(IpcRequest::SetMihomoMode { mode }).await {
                        Ok(IpcResponse::Ok) => {
                            app_log::info(&format!("Built-in core mode set to {:?} from tray", mode));
                            Ok(())
                        }
                        Ok(IpcResponse::Error { message }) => Err(message),
                        Ok(_) => Err("Unexpected IPC response".into()),
                        Err(e) => Err(e.to_string()),
                    }
                });
            }
            "toggle_mixed" => {
                spawn_guarded_tray_action(app, "toggle_mixed", |_handle| async {
                    let status = match ipc_client::request(IpcRequest::GetStatus).await {
                        Ok(IpcResponse::Status { data }) => data,
                        Ok(IpcResponse::Error { message }) => return Err(message),
                        Ok(_) => return Err("Unexpected IPC response".into()),
                        Err(e) => return Err(e.to_string()),
                    };
                    let mut cfg = status.mihomo.config;
                    cfg.mixed_port_enabled = !cfg.mixed_port_enabled;
                    match ipc_client::request(IpcRequest::SaveMihomoConfig { config: cfg.clone() })
                        .await
                    {
                        Ok(IpcResponse::Ok) => {
                            app_log::info(&format!(
                                "Mixed port {} from tray menu",
                                if cfg.mixed_port_enabled {
                                    "enabled"
                                } else {
                                    "disabled"
                                }
                            ));
                            Ok(())
                        }
                        Ok(IpcResponse::Error { message }) => Err(message),
                        Ok(_) => Err("Unexpected IPC response".into()),
                        Err(e) => Err(e.to_string()),
                    }
                });
            }
            "copy_mixed" => {
                let state = app.state::<AppLifecycleState>().runtime_snapshot();
                if state.service_online && state.mihomo_enabled && state.mixed_port_enabled {
                    let port = if state.mixed_port > 0 {
                        state.mixed_port
                    } else {
                        7897
                    };
                    let addr = format!("http://127.0.0.1:{port}");
                    if copy_text_to_windows_clipboard(&addr) {
                        app_log::info(&format!("Copied Mixed proxy address {addr} from tray"));
                    } else {
                        app_log::warn(&format!("Failed to copy Mixed proxy address {addr} from tray"));
                    }
                }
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
    use antlane_common::MihomoProxyNode;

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

    #[test]
    fn resolve_active_node_name_handles_modes_nesting_and_cycles() {
        let mut nodes = HashMap::new();
        nodes.insert(
            "HK-01".to_string(),
            MihomoProxyNode {
                name: "HK-01".into(),
                proxy_type: "Shadowsocks".into(),
                ..Default::default()
            },
        );
        nodes.insert(
            "Auto".to_string(),
            MihomoProxyNode {
                name: "Auto".into(),
                proxy_type: "URLTest".into(),
                now: Some("HK-01".into()),
                ..Default::default()
            },
        );
        nodes.insert(
            "CycleA".to_string(),
            MihomoProxyNode {
                name: "CycleA".into(),
                proxy_type: "Selector".into(),
                now: Some("CycleB".into()),
                ..Default::default()
            },
        );
        nodes.insert(
            "CycleB".to_string(),
            MihomoProxyNode {
                name: "CycleB".into(),
                proxy_type: "Selector".into(),
                now: Some("CycleA".into()),
                ..Default::default()
            },
        );

        let snap = MihomoProxiesSnapshot {
            mode: MihomoMode::Rule,
            groups: vec![
                MihomoProxyGroup {
                    name: "Auto".into(),
                    group_type: "URLTest".into(),
                    now: "HK-01".into(),
                    ..Default::default()
                },
                MihomoProxyGroup {
                    name: "Proxy".into(),
                    group_type: "Selector".into(),
                    now: "Auto".into(),
                    ..Default::default()
                },
                MihomoProxyGroup {
                    name: "GLOBAL".into(),
                    group_type: "Selector".into(),
                    now: "JP-02".into(),
                    ..Default::default()
                },
            ],
            nodes: nodes.clone(),
            bindable_nodes: vec![],
        };

        assert_eq!(
            resolve_active_node_name(&snap, MihomoMode::Rule, AppLocale::ZhCn),
            Some("HK-01".to_string())
        );
        assert_eq!(
            resolve_active_node_name(&snap, MihomoMode::Global, AppLocale::ZhCn),
            Some("JP-02".to_string())
        );
        assert_eq!(
            resolve_active_node_name(&snap, MihomoMode::Direct, AppLocale::ZhCn),
            Some("直连".to_string())
        );

        let cycle_snap = MihomoProxiesSnapshot {
            mode: MihomoMode::Rule,
            groups: vec![MihomoProxyGroup {
                name: "Main".into(),
                group_type: "Selector".into(),
                now: "CycleA".into(),
                ..Default::default()
            }],
            nodes,
            bindable_nodes: vec![],
        };
        assert_eq!(
            resolve_active_node_name(&cycle_snap, MihomoMode::Rule, AppLocale::En),
            Some("CycleA".to_string())
        );
    }

    #[test]
    fn truncate_chars_respects_unicode_and_formats_tooltip() {
        assert_eq!(truncate_chars("香港节点01号测试超长名称", 6), "香港节点0…");
        assert_eq!(truncate_chars("Short", 10), "Short");

        let state = TrayRuntimeState {
            service_online: true,
            engine_enabled: true,
            mihomo_enabled: true,
            mihomo_running: true,
            mihomo_mode: MihomoMode::Rule,
            mixed_port_enabled: true,
            mixed_port: 7897,
            active_profile_name: Some("Airport".into()),
            active_node_name: Some("HK-01".into()),
            custom_proxy_names: HashMap::new(),
        };
        assert_eq!(
            format_tray_tooltip(AppLocale::ZhCn, None, &state),
            "Antlane — 运行中 · 规则模式 · Mixed :7897"
        );
        assert_eq!(
            AppLocale::ZhCn.current_route_label(
                state.active_profile_name.as_deref(),
                state.active_node_name.as_deref()
            ),
            "当前：Airport · HK-01"
        );
    }

    #[test]
    fn resolve_friendly_tray_node_name_maps_custom_proxy_ids() {
        let id = uuid::Uuid::new_v4();
        let internal = custom_proxy_mihomo_name(id);
        let mut map = HashMap::new();
        map.insert(internal.clone(), "US Residential".to_string());

        assert_eq!(
            resolve_friendly_tray_node_name(Some(internal), &map),
            Some("US Residential".to_string())
        );
        assert_eq!(
            resolve_friendly_tray_node_name(Some("HK-01".to_string()), &map),
            Some("HK-01".to_string())
        );
        assert_eq!(resolve_friendly_tray_node_name(None, &map), None);
    }
}
