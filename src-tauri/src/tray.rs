use crate::app_log;
use crate::ipc_client;
use crate::service_bootstrap::{
    self, BackendStartupPhase, BackendStartupStatus, ServiceBootstrapState,
};
use crate::single_instance::SingleInstanceGuard;
use crate::ui_prefs::{
    self, DesktopUiPrefs, MonitorRect, SavedWindowBounds, DEFAULT_WINDOW_HEIGHT,
    DEFAULT_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH,
};
use crate::view_state::RelaunchViewState;
use antlane_common::{
    custom_listener_config_fingerprint, custom_listener_runtime_matches_config,
    custom_proxy_mihomo_name, AiServiceProbeResult, EngineStatus, ExitGuardAlertEvent, ExitIpInfo,
    InboundListenScope, InboundListenerProtocol, IpcRequest, IpcResponse, LanGuardReason,
    MihomoMode, MihomoProxiesSnapshot, MihomoProxyGroup, MinimalCustomListenerItem,
    MinimalEngineStatus, MinimalPresetItem, PresetRegistrySnapshot, DEFAULT_PRESET_ID,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::menu::{CheckMenuItem, IsMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, Position, Size, WebviewUrl,
    WebviewWindowBuilder, Window, WindowEvent, Wry,
};
use uuid::Uuid;

const TRAY_ID: &str = "antlane-tray";
const PRESET_MENU_ID_PREFIX: &str = "preset:";
const MODE_MENU_ID_PREFIX: &str = "mode:";
const CUSTOM_INBOUND_MENU_ID_PREFIX: &str = "copy_inbound:";
const CF_UNICODETEXT: u32 = 13;
const MAX_TRAY_TOOLTIP_UTF16_UNITS: usize = 127;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppLocale {
    ZhCn,
    ZhTw,
    En,
    Ru,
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
        } else if parts.first() == Some(&"ru") {
            Self::Ru
        } else {
            Self::En
        }
    }

    pub fn as_tag(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::ZhTw => "zh-TW",
            Self::En => "en",
            Self::Ru => "ru",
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
            Self::Ru => "Показать главное окно",
        }
    }

    fn start_service_label(self) -> &'static str {
        match self {
            Self::ZhCn => "启动后台服务",
            Self::ZhTw => "啟動背景服務",
            Self::En => "Start Background Service",
            Self::Ru => "Запустить фоновую службу",
        }
    }

    fn relaunch_admin_label(self) -> &'static str {
        match self {
            Self::ZhCn => "以管理员身份重启以修改规则",
            Self::ZhTw => "以系統管理員身分重新啟動以修改規則",
            Self::En => "Restart as Administrator",
            Self::Ru => "Перезапустить от имени администратора",
        }
    }

    fn relaunch_standard_label(self) -> &'static str {
        match self {
            Self::ZhCn => "返回普通用户模式",
            Self::ZhTw => "返回一般使用者模式",
            Self::En => "Return to Standard User",
            Self::Ru => "Вернуться в обычный режим",
        }
    }

    fn standard_mode_tooltip_suffix(self) -> &'static str {
        match self {
            Self::ZhCn => "普通用户",
            Self::ZhTw => "一般使用者",
            Self::En => "Standard",
            Self::Ru => "Обычный режим",
        }
    }

    fn toggle_engine_label(self) -> &'static str {
        match self {
            Self::ZhCn => "代理引擎",
            Self::ZhTw => "代理引擎",
            Self::En => "Proxy Engine",
            Self::Ru => "Движок прокси",
        }
    }

    fn presets_menu_label(self) -> &'static str {
        match self {
            Self::ZhCn => "配置方案",
            Self::ZhTw => "組態方案",
            Self::En => "Presets",
            Self::Ru => "Пресеты",
        }
    }

    fn preset_admin_required_suffix(self) -> &'static str {
        match self {
            Self::ZhCn => "需管理员权限",
            Self::ZhTw => "需系統管理員權限",
            Self::En => "Admin required",
            Self::Ru => "Нужны права адм.",
        }
    }

    fn preset_item_label(self, name: &str, allowed: bool) -> String {
        let trimmed = name.trim();
        let base = if trimmed.is_empty() {
            "Default"
        } else {
            trimmed
        };
        let clipped = truncate_chars(base, 32);
        if allowed {
            clipped
        } else {
            format!("{clipped} ({})", self.preset_admin_required_suffix())
        }
    }

    fn preset_switch_error_fallback(self) -> &'static str {
        match self {
            Self::ZhCn => "切换配置方案失败，已保持当前方案",
            Self::ZhTw => "切換組態方案失敗，已保留目前方案",
            Self::En => "Failed to switch preset; kept current preset",
            Self::Ru => "Не удалось переключить пресет; оставлен текущий",
        }
    }

    fn mode_menu_label(self) -> &'static str {
        match self {
            Self::ZhCn => "内核模式",
            Self::ZhTw => "核心模式",
            Self::En => "Core Mode",
            Self::Ru => "Режим ядра",
        }
    }

    fn mode_rule_label(self) -> &'static str {
        match self {
            Self::ZhCn => "规则",
            Self::ZhTw => "規則",
            Self::En => "Rule",
            Self::Ru => "По правилам",
        }
    }

    fn mode_global_label(self) -> &'static str {
        match self {
            Self::ZhCn => "全局",
            Self::ZhTw => "全域",
            Self::En => "Global",
            Self::Ru => "Глобальный",
        }
    }

    fn mode_direct_label(self) -> &'static str {
        match self {
            Self::ZhCn => "直连",
            Self::ZhTw => "直連",
            Self::En => "Direct",
            Self::Ru => "Прямой",
        }
    }

    fn mixed_port_label(self, port: u16, allow_lan: bool) -> String {
        if allow_lan {
            match self {
                Self::ZhCn => format!("Mixed 端口 ({port} · LAN)"),
                Self::ZhTw => format!("Mixed 連接埠 ({port} · LAN)"),
                Self::En => format!("Mixed Port ({port} · LAN)"),
                Self::Ru => format!("Порт Mixed ({port} · LAN)"),
            }
        } else {
            match self {
                Self::ZhCn => format!("Mixed 端口 ({port})"),
                Self::ZhTw => format!("Mixed 連接埠 ({port})"),
                Self::En => format!("Mixed Port ({port})"),
                Self::Ru => format!("Порт Mixed ({port})"),
            }
        }
    }

    fn copy_mixed_label(self, port: u16) -> String {
        match self {
            Self::ZhCn => format!("复制代理地址 (127.0.0.1:{port})"),
            Self::ZhTw => format!("複製代理位址 (127.0.0.1:{port})"),
            Self::En => format!("Copy Proxy Address (127.0.0.1:{port})"),
            Self::Ru => format!("Копировать адрес прокси (127.0.0.1:{port})"),
        }
    }

    fn inbounds_menu_label(self) -> &'static str {
        match self {
            Self::ZhCn => "本地入口",
            Self::ZhTw => "本機入口",
            Self::En => "Local Inbounds",
            Self::Ru => "Локальные входы",
        }
    }

    fn open_inbounds_label(self) -> &'static str {
        match self {
            Self::ZhCn => "管理本地入口...",
            Self::ZhTw => "管理本機入口...",
            Self::En => "Manage Local Inbounds...",
            Self::Ru => "Управление входами...",
        }
    }

    #[cfg(test)]
    fn inbound_item_label(self, item: &MinimalCustomListenerItem, mihomo_running: bool) -> String {
        self.inbound_item_label_with_guard(item, mihomo_running, false)
    }

    fn inbound_item_label_with_guard(
        self,
        item: &MinimalCustomListenerItem,
        mihomo_running: bool,
        lan_guard_active: bool,
    ) -> String {
        let proto = match item.protocol {
            InboundListenerProtocol::Mixed => "Mixed",
            InboundListenerProtocol::Socks5 => "SOCKS5",
            InboundListenerProtocol::Http => "HTTP",
        };
        let name = item.name.trim();
        let display_name = if name.is_empty() {
            proto.to_string()
        } else {
            truncate_chars(name, 20)
        };
        let show_lan_badge = item.listen_scope == InboundListenScope::Lan && !lan_guard_active;
        let base = if show_lan_badge {
            format!("{display_name} ({proto} :{} · LAN)", item.port)
        } else {
            format!("{display_name} ({proto} :{})", item.port)
        };
        let state_suffix = if !item.enabled {
            match self {
                Self::ZhCn => Some("已禁用"),
                Self::ZhTw => Some("已停用"),
                Self::En => Some("Disabled"),
                Self::Ru => Some("Отключено"),
            }
        } else if mihomo_running && item.blocked_by_fail_closed {
            match self {
                Self::ZhCn => Some("已阻断"),
                Self::ZhTw => Some("已阻斷"),
                Self::En => Some("Blocked"),
                Self::Ru => Some("Заблокировано"),
            }
        } else if !mihomo_running || !item.listening {
            match self {
                Self::ZhCn => Some("未运行"),
                Self::ZhTw => Some("未運作"),
                Self::En => Some("Stopped"),
                Self::Ru => Some("Остановлено"),
            }
        } else {
            None
        };
        match state_suffix {
            Some(suffix) => format!("{base} — {suffix}"),
            None => base,
        }
    }

    fn current_route_label(self, profile_name: Option<&str>, node_name: Option<&str>) -> String {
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
                Self::Ru => format!("Активно: {summary}"),
            }
        } else {
            match self {
                Self::ZhCn => "打开代理节点".to_string(),
                Self::ZhTw => "開啟代理節點".to_string(),
                Self::En => "Open Proxies".to_string(),
                Self::Ru => "Открыть прокси".to_string(),
            }
        }
    }

    fn open_connections_label(self) -> &'static str {
        match self {
            Self::ZhCn => "打开连接日志",
            Self::ZhTw => "開啟連線日誌",
            Self::En => "Open Connection Logs",
            Self::Ru => "Открыть журнал соединений",
        }
    }

    fn quit_label(self) -> &'static str {
        match self {
            Self::ZhCn => "退出 Antlane",
            Self::ZhTw => "結束 Antlane",
            Self::En => "Quit Antlane",
            Self::Ru => "Выйти из Antlane",
        }
    }

    fn preset_tooltip_prefix(self) -> &'static str {
        match self {
            Self::ZhCn => "方案：",
            Self::ZhTw => "方案：",
            Self::En => "Preset: ",
            Self::Ru => "Пресет: ",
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
            (Self::Ru, MihomoMode::Rule) => "По правилам",
            (Self::Ru, MihomoMode::Global) => "Глобальный",
            (Self::Ru, MihomoMode::Direct) => "Прямой",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayRuntimeState {
    pub is_elevated: bool,
    pub service_online: bool,
    pub engine_enabled: bool,
    pub mihomo_enabled: bool,
    pub mihomo_running: bool,
    pub mihomo_mode: MihomoMode,
    pub mixed_port_enabled: bool,
    pub mixed_port: u16,
    pub mixed_allow_lan: bool,
    pub lan_guard_active: bool,
    pub lan_guard_reason: Option<LanGuardReason>,
    pub active_profile_name: Option<String>,
    pub active_node_name: Option<String>,
    pub custom_proxy_names: HashMap<String, String>,
    pub active_preset_id: Uuid,
    pub active_preset_name: String,
    pub presets_revision: Option<u64>,
    pub service_started_at_ms: Option<u64>,
    pub presets: Vec<MinimalPresetItem>,
    pub custom_listeners: Vec<MinimalCustomListenerItem>,
}

impl Default for TrayRuntimeState {
    fn default() -> Self {
        Self {
            is_elevated: service_bootstrap::is_current_process_elevated(),
            service_online: false,
            engine_enabled: false,
            mihomo_enabled: false,
            mihomo_running: false,
            mihomo_mode: MihomoMode::Rule,
            mixed_port_enabled: false,
            mixed_port: 7897,
            mixed_allow_lan: false,
            lan_guard_active: false,
            lan_guard_reason: None,
            active_profile_name: None,
            active_node_name: None,
            custom_proxy_names: HashMap::new(),
            active_preset_id: DEFAULT_PRESET_ID,
            active_preset_name: "Default".to_string(),
            presets_revision: None,
            service_started_at_ms: None,
            presets: Vec::new(),
            custom_listeners: Vec::new(),
        }
    }
}

impl TrayRuntimeState {
    fn should_accept_snapshot(
        &self,
        incoming_started_at_ms: Option<u64>,
        incoming_revision: Option<u64>,
    ) -> bool {
        if let (Some(cur_started), Some(next_started)) =
            (self.service_started_at_ms, incoming_started_at_ms)
        {
            if next_started < cur_started {
                return false;
            }
            if next_started > cur_started {
                return true;
            }
        }
        if let (Some(cur_rev), Some(next_rev)) = (self.presets_revision, incoming_revision) {
            if next_rev < cur_rev {
                return false;
            }
        }
        true
    }

    fn update_service_started_at(
        &mut self,
        incoming_started_at_ms: Option<u64>,
        incoming_revision: Option<u64>,
    ) {
        if let Some(next_started) = incoming_started_at_ms {
            if self
                .service_started_at_ms
                .is_some_and(|cur_started| next_started > cur_started)
                && incoming_revision.is_none()
            {
                self.presets_revision = None;
            }
            self.service_started_at_ms = Some(next_started);
        }
    }

    fn apply_engine_status(&mut self, locale: AppLocale, status: &EngineStatus) {
        let incoming_started = (status.started_at_ms > 0).then_some(status.started_at_ms);
        if !self.should_accept_snapshot(incoming_started, Some(status.presets_revision)) {
            return;
        }
        self.update_service_started_at(incoming_started, Some(status.presets_revision));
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
            self.active_node_name = None;
        } else if next_mode == MihomoMode::Direct {
            self.active_node_name = Some(locale.mode_direct_label().to_string());
        } else if !self.mihomo_running
            || self.mihomo_mode != next_mode
            || self.active_profile_name != next_profile
        {
            self.active_node_name = None;
        }

        self.is_elevated = service_bootstrap::is_current_process_elevated();
        self.service_online = true;
        self.engine_enabled = status.engine_enabled;
        self.mihomo_enabled = status.mihomo.config.enabled;
        self.mihomo_running = next_running;
        self.mihomo_mode = next_mode;
        self.mixed_port_enabled = status.mihomo.config.mixed_port_enabled;
        self.mixed_allow_lan = status.mihomo.config.mixed_allow_lan;
        self.lan_guard_active = status.mihomo.lan_guard_active;
        self.lan_guard_reason = status.mihomo.lan_guard_reason;
        self.mixed_port = if effective_mixed_port > 0 {
            effective_mixed_port
        } else {
            7897
        };
        self.active_profile_name = next_profile;
        self.custom_proxy_names = status
            .config
            .proxies
            .iter()
            .map(|p| (custom_proxy_mihomo_name(p.id), p.name.clone()))
            .collect();
        let auth_ids: HashSet<Uuid> = status.custom_listener_auth_ids.iter().copied().collect();
        let runtime_by_id: HashMap<Uuid, &antlane_common::CustomListenerRuntimeStatus> = status
            .mihomo
            .custom_listeners_runtime
            .iter()
            .map(|rt| (rt.id, rt))
            .collect();
        self.custom_listeners = status
            .config
            .custom_listeners
            .iter()
            .map(|cfg| {
                let rt = runtime_by_id.get(&cfg.id).copied();
                let has_auth = auth_ids.contains(&cfg.id)
                    || (cfg
                        .username
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty())
                        && cfg.password.as_deref().is_some_and(|s| !s.is_empty()));
                let fp = custom_listener_config_fingerprint(
                    cfg.protocol,
                    cfg.port,
                    cfg.listen_scope,
                    cfg.udp,
                    has_auth,
                    cfg.target_override.as_deref(),
                    cfg.bypass_lan,
                    cfg.fail_closed,
                );
                let listening = status.mihomo.running
                    && cfg.enabled
                    && rt.is_some_and(|r| {
                        custom_listener_runtime_matches_config(
                            cfg.protocol,
                            cfg.listen_scope,
                            cfg.port,
                            Some(&fp),
                            r,
                        )
                    });
                let blocked_by_fail_closed =
                    listening && rt.is_some_and(|r| r.blocked_by_fail_closed);
                MinimalCustomListenerItem {
                    id: cfg.id,
                    name: cfg.name.clone(),
                    protocol: cfg.protocol,
                    port: cfg.port,
                    listen_scope: cfg.listen_scope,
                    enabled: cfg.enabled,
                    listening,
                    blocked_by_fail_closed,
                }
            })
            .collect();
        self.active_preset_id = status.active_preset_id;
        self.active_preset_name = status.active_preset_name.clone();
        self.presets_revision = Some(status.presets_revision);
        if let Some(existing) = self
            .presets
            .iter_mut()
            .find(|p| p.id == status.active_preset_id)
        {
            existing.name = status.active_preset_name.clone();
        }
    }

    fn apply_minimal_status(&mut self, status: &MinimalEngineStatus) {
        let incoming_started = (status.started_at_ms > 0).then_some(status.started_at_ms);
        if !self.should_accept_snapshot(incoming_started, status.presets_revision) {
            return;
        }
        self.update_service_started_at(incoming_started, status.presets_revision);
        let effective_mixed_port = status.mixed_port.unwrap_or(7897);
        self.is_elevated = service_bootstrap::is_current_process_elevated();
        self.service_online = status.service_running;
        self.engine_enabled = status.engine_enabled;
        self.mihomo_enabled = status.mihomo_enabled;
        self.mihomo_running = status.mihomo_running;
        self.mihomo_mode = status.mihomo_mode;
        self.mixed_port_enabled = status.mixed_port_enabled;
        self.mixed_allow_lan = status.mixed_allow_lan;
        self.lan_guard_active = status.lan_guard_active;
        self.lan_guard_reason = status.lan_guard_reason;
        self.mixed_port = if effective_mixed_port > 0 {
            effective_mixed_port
        } else {
            7897
        };
        self.active_profile_name = None;
        self.active_node_name = None;
        self.custom_proxy_names.clear();
        if let Some(rev) = status.presets_revision {
            self.presets_revision = Some(rev);
        } else if self.active_preset_id != status.active_preset_id {
            self.presets_revision = None;
        }
        self.active_preset_id = status.active_preset_id;
        self.active_preset_name = status.active_preset_name.clone();
        self.presets = status.presets.clone();
        self.custom_listeners = status.custom_listeners.clone();
    }

    fn apply_presets_from_minimal(&mut self, status: &MinimalEngineStatus) {
        let incoming_started = (status.started_at_ms > 0).then_some(status.started_at_ms);
        if !self.should_accept_snapshot(incoming_started, status.presets_revision) {
            return;
        }
        self.update_service_started_at(incoming_started, status.presets_revision);
        let preset_or_rev_changed = self.active_preset_id != status.active_preset_id
            || (status.presets_revision.is_some()
                && self.presets_revision != status.presets_revision);
        let effective_mixed_port = status.mixed_port.unwrap_or(self.mixed_port);
        self.engine_enabled = status.engine_enabled;
        self.mihomo_enabled = status.mihomo_enabled;
        self.mihomo_running = status.mihomo_running;
        self.mihomo_mode = status.mihomo_mode;
        self.mixed_port_enabled = status.mixed_port_enabled;
        self.mixed_allow_lan = status.mixed_allow_lan;
        self.lan_guard_active = status.lan_guard_active;
        self.lan_guard_reason = status.lan_guard_reason;
        if effective_mixed_port > 0 {
            self.mixed_port = effective_mixed_port;
        }
        if preset_or_rev_changed {
            self.active_profile_name = None;
            self.active_node_name = None;
        }
        if let Some(rev) = status.presets_revision {
            self.presets_revision = Some(rev);
        } else if self.active_preset_id != status.active_preset_id {
            self.presets_revision = None;
        }
        self.active_preset_id = status.active_preset_id;
        self.active_preset_name = status.active_preset_name.clone();
        self.presets = status.presets.clone();
        self.custom_listeners = status.custom_listeners.clone();
    }

    fn apply_preset_registry(&mut self, snapshot: &PresetRegistrySnapshot) {
        let incoming_started = (snapshot.started_at_ms > 0).then_some(snapshot.started_at_ms);
        if !self.should_accept_snapshot(incoming_started, Some(snapshot.revision)) {
            return;
        }
        self.update_service_started_at(incoming_started, Some(snapshot.revision));
        let preset_or_rev_changed = self.active_preset_id != snapshot.active_preset_id
            || self.presets_revision != Some(snapshot.revision);
        let active_summary = snapshot
            .presets
            .iter()
            .find(|p| p.id == snapshot.active_preset_id);
        self.active_preset_id = snapshot.active_preset_id;
        self.presets_revision = Some(snapshot.revision);
        self.active_preset_name = active_summary
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "Default".to_string());
        if let Some(active) = active_summary {
            self.mihomo_mode = active.mihomo_mode;
        }
        if preset_or_rev_changed {
            self.active_profile_name = None;
            self.active_node_name = None;
        }
        self.presets = snapshot
            .presets
            .iter()
            .map(|p| MinimalPresetItem {
                id: p.id,
                name: p.name.clone(),
                allow_standard_user_switch: p.allow_standard_user_switch,
            })
            .collect();
    }

    fn apply_preset_switch_committed(&mut self, active_preset_id: Uuid) {
        if self.active_preset_id != active_preset_id {
            self.presets_revision = None;
        }
        self.active_preset_id = active_preset_id;
        if let Some(found) = self.presets.iter().find(|p| p.id == active_preset_id) {
            self.active_preset_name = found.name.clone();
        }
    }

    fn mark_offline(&mut self) {
        self.is_elevated = service_bootstrap::is_current_process_elevated();
        self.service_online = false;
        self.mihomo_running = false;
        self.active_profile_name = None;
        self.active_node_name = None;
        self.active_preset_id = DEFAULT_PRESET_ID;
        self.active_preset_name = "Default".to_string();
        self.presets_revision = None;
        self.service_started_at_ms = None;
        self.presets.clear();
        self.custom_listeners.clear();
        self.mixed_allow_lan = false;
        self.lan_guard_active = false;
        self.lan_guard_reason = None;
    }
}

#[derive(Default)]
struct NavRoutingState {
    listener_ready: bool,
    pending: Option<RelaunchViewState>,
}

#[derive(Debug, Default)]
pub struct ExitGuardAlertToastTracker {
    initialized: bool,
    last_service_started_at_ms: u64,
    last_notified_alert_id: u64,
}

impl ExitGuardAlertToastTracker {
    /// Collects newly-arrived Exit Guard alerts that should be surfaced as Windows native Toasts.
    /// - Never notifies for `user_scoped` (standard-user) snapshots.
    /// - Initializes high-water mark silently on first snapshot so old alerts never burst on startup.
    /// - Resets high-water mark when `service_started_at_ms` changes (service restart).
    /// - Advances high-water mark even when notifications are disabled so re-enabling does not replay stale alerts.
    pub fn collect_new_alerts(
        &mut self,
        service_started_at_ms: u64,
        alerts: &[ExitGuardAlertEvent],
        user_scoped: bool,
        notifications_enabled: bool,
    ) -> Vec<ExitGuardAlertEvent> {
        if user_scoped {
            return Vec::new();
        }
        let max_id = alerts.iter().map(|a| a.id).max().unwrap_or(0);
        if !self.initialized {
            self.initialized = true;
            self.last_service_started_at_ms = service_started_at_ms;
            self.last_notified_alert_id = max_id;
            return Vec::new();
        }
        if service_started_at_ms != 0
            && self.last_service_started_at_ms != 0
            && service_started_at_ms != self.last_service_started_at_ms
        {
            self.last_service_started_at_ms = service_started_at_ms;
            self.last_notified_alert_id = 0;
        } else if self.last_service_started_at_ms == 0 && service_started_at_ms != 0 {
            self.last_service_started_at_ms = service_started_at_ms;
        }

        let mut fresh: Vec<ExitGuardAlertEvent> = alerts
            .iter()
            .filter(|a| a.id > self.last_notified_alert_id)
            .cloned()
            .collect();
        fresh.sort_by_key(|a| a.id);
        if let Some(last) = fresh.last() {
            self.last_notified_alert_id = last.id;
        }
        if notifications_enabled {
            fresh
        } else {
            Vec::new()
        }
    }
}

const MAX_EXIT_PROBE_CACHE_ENTRIES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedExitProbeEntry {
    pub info: Option<ExitIpInfo>,
    pub ip_fetched_at_ms: Option<u64>,
    pub ai_probes: Option<Vec<AiServiceProbeResult>>,
    pub ai_fetched_at_ms: Option<u64>,
    pub ai_legacy_unsupported: bool,
}

#[derive(Default)]
struct ExitProbeCache {
    entries: Vec<(String, CachedExitProbeEntry)>,
}

impl ExitProbeCache {
    fn get_fresh(&mut self, key: &str, now_ms: u64, ttl_ms: u64) -> Option<CachedExitProbeEntry> {
        let idx = self.entries.iter().position(|(k, _)| k == key)?;
        let (_, entry) = &mut self.entries[idx];
        let ip_fresh = entry
            .ip_fetched_at_ms
            .is_some_and(|ts| now_ms.saturating_sub(ts) < ttl_ms);
        let ai_fresh = entry
            .ai_fetched_at_ms
            .is_some_and(|ts| now_ms.saturating_sub(ts) < ttl_ms);
        if !ip_fresh {
            entry.info = None;
            entry.ip_fetched_at_ms = None;
        }
        if !ai_fresh {
            entry.ai_probes = None;
            entry.ai_fetched_at_ms = None;
            entry.ai_legacy_unsupported = false;
        }
        if !ip_fresh && !ai_fresh {
            self.entries.remove(idx);
            return None;
        }
        Some(entry.clone())
    }

    fn set(&mut self, key: String, entry: CachedExitProbeEntry) {
        self.entries.retain(|(k, _)| k != &key);
        if entry.ip_fetched_at_ms.is_none() && entry.ai_fetched_at_ms.is_none() {
            return;
        }
        self.entries.push((key, entry));
        if self.entries.len() > MAX_EXIT_PROBE_CACHE_ENTRIES {
            let overflow = self.entries.len() - MAX_EXIT_PROBE_CACHE_ENTRIES;
            self.entries.drain(0..overflow);
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

pub struct AppLifecycleState {
    quitting: AtomicBool,
    action_in_flight: AtomicBool,
    window_creating: AtomicBool,
    window_ready: AtomicBool,
    pending_maximize: AtomicBool,
    window_maximized: AtomicBool,
    lightweight_mode: AtomicBool,
    desktop_notifications_enabled: AtomicBool,
    mica_active: AtomicBool,
    window_generation: AtomicU64,
    locale: Mutex<AppLocale>,
    theme_mode: Mutex<String>,
    theme_palette: Mutex<String>,
    window_bounds: Mutex<Option<SavedWindowBounds>>,
    last_saved_prefs: Mutex<Option<DesktopUiPrefs>>,
    prefs_save_lock: Mutex<()>,
    nav_state: Mutex<NavRoutingState>,
    active_view_state: Mutex<Option<RelaunchViewState>>,
    last_destroyed_at: Mutex<Option<Instant>>,
    last_hover_refresh: Mutex<Option<Instant>>,
    runtime: Mutex<TrayRuntimeState>,
    alert_toast_tracker: Mutex<ExitGuardAlertToastTracker>,
    exit_probe_cache: Mutex<ExitProbeCache>,
}

impl AppLifecycleState {
    pub fn new() -> Self {
        Self {
            quitting: AtomicBool::new(false),
            action_in_flight: AtomicBool::new(false),
            window_creating: AtomicBool::new(false),
            window_ready: AtomicBool::new(false),
            pending_maximize: AtomicBool::new(false),
            window_maximized: AtomicBool::new(false),
            lightweight_mode: AtomicBool::new(true),
            desktop_notifications_enabled: AtomicBool::new(true),
            mica_active: AtomicBool::new(false),
            window_generation: AtomicU64::new(0),
            locale: Mutex::new(AppLocale::En),
            theme_mode: Mutex::new("system".to_string()),
            theme_palette: Mutex::new(ui_prefs::DEFAULT_THEME_PALETTE.to_string()),
            window_bounds: Mutex::new(None),
            last_saved_prefs: Mutex::new(None),
            prefs_save_lock: Mutex::new(()),
            nav_state: Mutex::new(NavRoutingState::default()),
            active_view_state: Mutex::new(None),
            last_destroyed_at: Mutex::new(None),
            last_hover_refresh: Mutex::new(None),
            runtime: Mutex::new(TrayRuntimeState::default()),
            alert_toast_tracker: Mutex::new(ExitGuardAlertToastTracker::default()),
            exit_probe_cache: Mutex::new(ExitProbeCache::default()),
        }
    }

    pub fn get_cached_exit_probe(
        &self,
        key: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Option<CachedExitProbeEntry> {
        self.exit_probe_cache
            .lock()
            .ok()
            .and_then(|mut cache| cache.get_fresh(key, now_ms, ttl_ms))
    }

    pub fn set_cached_exit_probe(&self, key: String, entry: CachedExitProbeEntry) {
        if let Ok(mut cache) = self.exit_probe_cache.lock() {
            cache.set(key, entry);
        }
    }

    pub fn clear_cached_exit_probes(&self) {
        if let Ok(mut cache) = self.exit_probe_cache.lock() {
            cache.clear();
        }
    }

    pub fn is_mica_active(&self) -> bool {
        self.mica_active.load(Ordering::SeqCst)
    }

    pub fn set_mica_active(&self, active: bool) {
        self.mica_active.store(active, Ordering::SeqCst);
    }

    pub fn init_from_prefs(&self, prefs: &DesktopUiPrefs) {
        let locale = prefs
            .locale
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(AppLocale::from_tag)
            .unwrap_or_else(ui_prefs::detect_windows_ui_locale);
        self.set_locale(locale);

        let theme = prefs
            .theme_mode
            .as_deref()
            .map(ui_prefs::normalize_theme_mode)
            .unwrap_or("system")
            .to_string();
        self.set_theme_mode(theme);
        let palette = prefs
            .theme_palette
            .as_deref()
            .map(ui_prefs::normalize_theme_palette_owned)
            .unwrap_or_else(|| ui_prefs::DEFAULT_THEME_PALETTE.to_string());
        self.set_theme_palette(palette);
        self.set_lightweight_mode(prefs.lightweight_mode.unwrap_or(true));
        self.set_desktop_notifications_enabled(prefs.desktop_notifications_enabled.unwrap_or(true));

        if let Ok(mut guard) = self.window_bounds.lock() {
            *guard = prefs.window_bounds;
        }
        if let Ok(mut guard) = self.last_saved_prefs.lock() {
            let has_persisted = prefs.locale.is_some()
                || prefs.theme_mode.is_some()
                || prefs.theme_palette.is_some()
                || prefs.window_bounds.is_some()
                || prefs.lightweight_mode.is_some()
                || prefs.desktop_notifications_enabled.is_some();
            *guard = if has_persisted {
                Some(prefs.clone())
            } else {
                None
            };
        }
    }

    pub fn mark_quitting(&self) {
        self.quitting.store(true, Ordering::SeqCst);
    }

    pub fn is_quitting(&self) -> bool {
        self.quitting.load(Ordering::SeqCst)
    }

    pub fn is_window_ready(&self) -> bool {
        self.window_ready.load(Ordering::SeqCst)
    }

    pub fn lightweight_mode(&self) -> bool {
        self.lightweight_mode.load(Ordering::SeqCst)
    }

    pub fn set_lightweight_mode(&self, enabled: bool) {
        self.lightweight_mode.store(enabled, Ordering::SeqCst);
    }

    pub fn desktop_notifications_enabled(&self) -> bool {
        self.desktop_notifications_enabled.load(Ordering::SeqCst)
    }

    pub fn set_desktop_notifications_enabled(&self, enabled: bool) {
        self.desktop_notifications_enabled
            .store(enabled, Ordering::SeqCst);
    }

    pub fn set_desktop_notifications_enabled_with_saver<F>(
        &self,
        enabled: bool,
        save_fn: F,
    ) -> Result<bool, String>
    where
        F: FnOnce(&DesktopUiPrefs) -> Result<(), String>,
    {
        let _guard = self
            .prefs_save_lock
            .lock()
            .map_err(|_| "偏好保存状态锁异常".to_string())?;
        let prev = self.desktop_notifications_enabled();
        self.set_desktop_notifications_enabled(enabled);
        if let Some(prefs) = self.dirty_prefs() {
            if let Err(err) = save_fn(&prefs) {
                self.set_desktop_notifications_enabled(prev);
                return Err(err);
            }
            self.mark_prefs_saved(prefs);
        }
        Ok(self.desktop_notifications_enabled())
    }

    pub fn set_lightweight_mode_with_saver<F>(
        &self,
        enabled: bool,
        save_fn: F,
    ) -> Result<bool, String>
    where
        F: FnOnce(&DesktopUiPrefs) -> Result<(), String>,
    {
        let _guard = self
            .prefs_save_lock
            .lock()
            .map_err(|_| "偏好保存状态锁异常".to_string())?;
        let prev = self.lightweight_mode();
        self.set_lightweight_mode(enabled);
        if let Some(prefs) = self.dirty_prefs() {
            if let Err(err) = save_fn(&prefs) {
                self.set_lightweight_mode(prev);
                return Err(err);
            }
            self.mark_prefs_saved(prefs);
        }
        Ok(self.lightweight_mode())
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

    pub fn theme_mode(&self) -> String {
        self.theme_mode
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| "system".to_string())
    }

    pub fn set_theme_mode(&self, mode: String) {
        let normalized = ui_prefs::normalize_theme_mode(&mode).to_string();
        if let Ok(mut guard) = self.theme_mode.lock() {
            *guard = normalized;
        }
    }

    pub fn theme_palette(&self) -> String {
        self.theme_palette
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| ui_prefs::DEFAULT_THEME_PALETTE.to_string())
    }

    pub fn set_theme_palette(&self, palette: String) {
        let normalized = ui_prefs::normalize_theme_palette_owned(&palette);
        if let Ok(mut guard) = self.theme_palette.lock() {
            *guard = normalized;
        }
    }

    pub fn reset_nav_listener(&self) {
        if let Ok(mut guard) = self.nav_state.lock() {
            guard.listener_ready = false;
        }
    }

    pub fn route_tray_navigation(&self, page: &str) -> bool {
        if let Ok(mut guard) = self.nav_state.lock() {
            if guard.listener_ready {
                return true;
            }
            let view = if page.trim() == "rules:inbounds" {
                RelaunchViewState::page_only("rules").map(|mut v| {
                    v.rules_sub_tab = Some("inbounds".to_string());
                    v
                })
            } else {
                RelaunchViewState::page_only(page)
            };
            if let Some(view) = view {
                guard.pending = Some(view);
            }
        }
        false
    }

    pub fn set_pending_view_state(&self, view: RelaunchViewState) {
        let Some(clean) = view.sanitize() else {
            return;
        };
        if let Ok(mut guard) = self.nav_state.lock() {
            guard.pending = Some(clean);
        }
    }

    pub fn claim_nav_listener_and_take_pending(&self) -> Option<RelaunchViewState> {
        let mut guard = self.nav_state.lock().ok()?;
        guard.listener_ready = true;
        guard.pending.take()
    }

    pub fn set_active_view_state(&self, view: RelaunchViewState) {
        let clean = view.sanitize();
        if let Ok(mut guard) = self.active_view_state.lock() {
            *guard = clean;
        }
    }

    pub fn active_view_state(&self) -> Option<RelaunchViewState> {
        self.active_view_state
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
    }

    pub fn clear_active_view_state(&self) {
        if let Ok(mut guard) = self.active_view_state.lock() {
            *guard = None;
        }
    }

    pub fn snapshot_prefs(&self) -> DesktopUiPrefs {
        let window_bounds = self.window_bounds.lock().ok().and_then(|g| *g);
        DesktopUiPrefs {
            locale: Some(self.locale().as_tag().to_string()),
            theme_mode: Some(self.theme_mode()),
            theme_palette: Some(self.theme_palette()),
            window_bounds,
            lightweight_mode: Some(self.lightweight_mode()),
            desktop_notifications_enabled: Some(self.desktop_notifications_enabled()),
        }
    }

    pub fn dirty_prefs(&self) -> Option<DesktopUiPrefs> {
        let next = self.snapshot_prefs();
        let guard = self.last_saved_prefs.lock().ok()?;
        if guard.as_ref() == Some(&next) {
            return None;
        }
        Some(next)
    }

    pub fn mark_prefs_saved(&self, prefs: DesktopUiPrefs) {
        if let Ok(mut guard) = self.last_saved_prefs.lock() {
            *guard = Some(prefs);
        }
    }

    pub fn runtime_snapshot(&self) -> TrayRuntimeState {
        self.runtime
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

fn persist_prefs_if_changed(app: &AppHandle, lifecycle: &AppLifecycleState) {
    let Ok(_guard) = lifecycle.prefs_save_lock.lock() else {
        return;
    };
    if let Some(prefs) = lifecycle.dirty_prefs() {
        if ui_prefs::save_prefs(app, &prefs) {
            lifecycle.mark_prefs_saved(prefs);
        }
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

fn truncate_utf16(s: &str, max_units: usize) -> String {
    if max_units == 0 {
        return String::new();
    }
    if s.encode_utf16().count() <= max_units {
        return s.to_string();
    }
    let budget = max_units.saturating_sub(1);
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let len = ch.len_utf16();
        if used + len > budget {
            break;
        }
        out.push(ch);
        used += len;
    }
    out.push('…');
    out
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

fn show_and_focus_window(app: &AppHandle, win: &tauri::WebviewWindow) {
    let lifecycle = app.state::<AppLifecycleState>();
    if win.is_minimized().unwrap_or(false) {
        let _ = win.unminimize();
    }
    if lifecycle.pending_maximize.swap(false, Ordering::SeqCst) {
        let _ = win.maximize();
    }
    let _ = win.show();
    let _ = win.set_focus();
}

pub fn create_main_window_now(app: &AppHandle) -> Result<(), String> {
    let lifecycle = app.state::<AppLifecycleState>();
    if lifecycle.is_quitting() {
        return Ok(());
    }
    if let Some(win) = app.get_webview_window("main") {
        if lifecycle.is_window_ready() || win.is_visible().unwrap_or(false) {
            show_and_focus_window(app, &win);
        }
        return Ok(());
    }
    if lifecycle
        .window_creating
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Ok(());
    }

    struct ResetGuard<'a>(&'a AtomicBool);
    impl Drop for ResetGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
    let _reset = ResetGuard(&lifecycle.window_creating);

    if lifecycle.is_quitting() {
        return Ok(());
    }
    if let Some(win) = app.get_webview_window("main") {
        if lifecycle.is_window_ready() || win.is_visible().unwrap_or(false) {
            show_and_focus_window(app, &win);
        }
        return Ok(());
    }

    lifecycle.window_ready.store(false, Ordering::SeqCst);
    lifecycle.pending_maximize.store(false, Ordering::SeqCst);
    lifecycle.window_maximized.store(false, Ordering::SeqCst);
    lifecycle.reset_nav_listener();
    let generation = lifecycle.window_generation.fetch_add(1, Ordering::SeqCst) + 1;

    if let Some(destroyed_at) = lifecycle.last_destroyed_at.lock().ok().and_then(|g| *g) {
        let elapsed = destroyed_at.elapsed();
        let min_gap = Duration::from_millis(60);
        if elapsed < min_gap {
            std::thread::sleep(min_gap - elapsed);
        }
    }

    let locale = lifecycle.locale();
    let theme_mode = lifecycle.theme_mode();
    let themes_dir = crate::themes::themes_dir(app);
    let raw_theme_palette = lifecycle.theme_palette();
    let theme_palette =
        ui_prefs::resolve_effective_palette_in_dir(&raw_theme_palette, themes_dir.as_deref());
    if theme_palette != raw_theme_palette {
        lifecycle.set_theme_palette(theme_palette.clone());
        persist_prefs_if_changed(app, &lifecycle);
    }
    let saved_bounds = lifecycle.window_bounds.lock().ok().and_then(|g| *g);
    let use_mica = ui_prefs::supports_windows_mica();
    lifecycle.set_mica_active(use_mica);

    let mut built = None;
    let mut last_err = String::new();
    for attempt in 0..5 {
        if lifecycle.is_quitting() {
            return Ok(());
        }
        if let Some(win) = app.get_webview_window("main") {
            if lifecycle.is_window_ready() || win.is_visible().unwrap_or(false) {
                show_and_focus_window(app, &win);
            }
            return Ok(());
        }
        let mut builder =
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title(locale.window_title())
                .inner_size(
                    f64::from(DEFAULT_WINDOW_WIDTH),
                    f64::from(DEFAULT_WINDOW_HEIGHT),
                )
                .min_inner_size(f64::from(MIN_WINDOW_WIDTH), f64::from(MIN_WINDOW_HEIGHT))
                .center()
                .visible(false)
                .decorations(false)
                .shadow(true)
                .theme(ui_prefs::resolve_tauri_theme(&theme_mode));
        if use_mica {
            builder = builder
                .transparent(true)
                .effects(ui_prefs::resolve_mica_effects(&theme_mode));
        } else {
            builder = builder.background_color(
                ui_prefs::resolve_background_color_for_palette_in_dir(
                    &theme_mode,
                    &theme_palette,
                    themes_dir.as_deref(),
                ),
            );
        }
        if let Some(init_script) = ui_prefs::build_window_init_script_with_themes_dir(
            use_mica,
            &raw_theme_palette,
            themes_dir.as_deref(),
        ) {
            builder = builder.initialization_script(init_script);
        }
        match builder.build() {
            Ok(win) => {
                built = Some(win);
                break;
            }
            Err(err) => {
                last_err = err.to_string();
                if attempt < 4 {
                    std::thread::sleep(Duration::from_millis(80));
                }
            }
        }
    }

    let Some(win) = built else {
        return Err(last_err);
    };

    if lifecycle.is_quitting() {
        let _ = win.destroy();
        return Ok(());
    }

    crate::harden_main_webview_window(&win);

    if let Some(sb) = saved_bounds {
        let monitors: Vec<MonitorRect> = app
            .available_monitors()
            .unwrap_or_default()
            .into_iter()
            .map(|m| {
                let pos = m.position();
                let size = m.size();
                MonitorRect {
                    x: pos.x,
                    y: pos.y,
                    width: size.width,
                    height: size.height,
                }
            })
            .collect();
        if let Some(valid) = ui_prefs::validate_bounds_on_monitors(sb, &monitors) {
            let _ = win.set_position(Position::Physical(PhysicalPosition::new(valid.x, valid.y)));
            let _ = win.set_size(Size::Physical(PhysicalSize::new(valid.width, valid.height)));
            if valid.maximized {
                lifecycle.pending_maximize.store(true, Ordering::SeqCst);
            }
        }
    }

    let fallback_app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(450)).await;
        let lifecycle = fallback_app.state::<AppLifecycleState>();
        if lifecycle.is_quitting()
            || lifecycle.window_generation.load(Ordering::SeqCst) != generation
            || lifecycle.is_window_ready()
        {
            return;
        }
        if let Some(w) = fallback_app.get_webview_window("main") {
            lifecycle.window_ready.store(true, Ordering::SeqCst);
            show_and_focus_window(&fallback_app, &w);
        }
    });

    app_log::info(&format!("Main window created (mica: {use_mica})"));
    Ok(())
}

pub fn is_main_window_visible(app: &AppHandle) -> bool {
    app.get_webview_window("main")
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false)
}

pub fn show_main_window(app: &AppHandle) {
    let lifecycle = app.state::<AppLifecycleState>();
    if let Some(win) = app.get_webview_window("main") {
        if lifecycle.is_window_ready() || win.is_visible().unwrap_or(false) {
            show_and_focus_window(app, &win);
        }
        return;
    }
    if lifecycle.is_quitting() {
        return;
    }
    let handle = app.clone();
    std::thread::spawn(move || {
        if let Err(err) = create_main_window_now(&handle) {
            app_log::error(&format!("Failed creating main window: {err}"));
        }
    });
}

pub fn open_main_window_at(app: &AppHandle, page: &str) {
    let lifecycle = app.state::<AppLifecycleState>();
    if let Some(win) = app.get_webview_window("main") {
        let should_emit = lifecycle.route_tray_navigation(page);
        if lifecycle.is_window_ready() || win.is_visible().unwrap_or(false) {
            show_and_focus_window(app, &win);
        }
        if should_emit {
            let _ = app.emit("tray-navigate", page);
        }
        return;
    }
    let _ = lifecycle.route_tray_navigation(page);
    show_main_window(app);
}

pub fn mark_window_ready(app: &AppHandle) {
    let lifecycle = app.state::<AppLifecycleState>();
    if lifecycle.is_quitting() {
        return;
    }
    lifecycle.window_ready.store(true, Ordering::SeqCst);
    if let Some(win) = app.get_webview_window("main") {
        show_and_focus_window(app, &win);
    }
}

pub fn set_window_theme_mode(app: &AppHandle, mode: &str) {
    let normalized = ui_prefs::normalize_theme_mode(mode);
    let lifecycle = app.state::<AppLifecycleState>();
    lifecycle.set_theme_mode(normalized.to_string());
    persist_prefs_if_changed(app, &lifecycle);

    if let Some(win) = app.get_webview_window("main") {
        let _ = win.set_theme(ui_prefs::resolve_tauri_theme(normalized));
        if lifecycle.is_mica_active() {
            let _ = win.set_effects(ui_prefs::resolve_mica_effects(normalized));
        } else {
            let themes_dir = crate::themes::themes_dir(app);
            let _ = win.set_background_color(Some(
                ui_prefs::resolve_background_color_for_palette_in_dir(
                    normalized,
                    &lifecycle.theme_palette(),
                    themes_dir.as_deref(),
                ),
            ));
        }
    }
}

pub fn set_window_theme_palette(app: &AppHandle, palette: &str) -> String {
    let themes_dir = crate::themes::themes_dir(app);
    let normalized = ui_prefs::resolve_effective_palette_in_dir(palette, themes_dir.as_deref());
    let lifecycle = app.state::<AppLifecycleState>();
    lifecycle.set_theme_palette(normalized.clone());
    persist_prefs_if_changed(app, &lifecycle);

    if let Some(win) = app.get_webview_window("main") {
        if !lifecycle.is_mica_active() {
            let _ = win.set_background_color(Some(
                ui_prefs::resolve_background_color_for_palette_in_dir(
                    &lifecycle.theme_mode(),
                    &normalized,
                    themes_dir.as_deref(),
                ),
            ));
        }
    }
    normalized
}

pub fn set_lightweight_mode(app: &AppHandle, enabled: bool) -> Result<bool, String> {
    let lifecycle = app.state::<AppLifecycleState>();
    let next = lifecycle
        .set_lightweight_mode_with_saver(enabled, |prefs| ui_prefs::try_save_prefs(app, prefs))?;
    app_log::info(&format!(
        "Lightweight mode {}",
        if next { "enabled" } else { "disabled" }
    ));
    Ok(next)
}

pub fn set_desktop_notifications_enabled(app: &AppHandle, enabled: bool) -> Result<bool, String> {
    let lifecycle = app.state::<AppLifecycleState>();
    let next = lifecycle.set_desktop_notifications_enabled_with_saver(enabled, |prefs| {
        ui_prefs::try_save_prefs(app, prefs)
    })?;
    app_log::info(&format!(
        "Desktop notifications {}",
        if next { "enabled" } else { "disabled" }
    ));
    Ok(next)
}

fn preset_menu_item_id(preset_id: Uuid) -> String {
    format!("{PRESET_MENU_ID_PREFIX}{preset_id}")
}

fn parse_preset_menu_item_id(menu_id: &str) -> Option<Uuid> {
    let raw = menu_id.strip_prefix(PRESET_MENU_ID_PREFIX)?;
    Uuid::parse_str(raw).ok()
}

fn custom_inbound_menu_item_id(id: Uuid) -> String {
    format!("{CUSTOM_INBOUND_MENU_ID_PREFIX}{id}")
}

fn parse_custom_inbound_menu_item_id(menu_id: &str) -> Option<Uuid> {
    let raw = menu_id.strip_prefix(CUSTOM_INBOUND_MENU_ID_PREFIX)?;
    Uuid::parse_str(raw).ok()
}

fn format_custom_inbound_copy_url(protocol: InboundListenerProtocol, port: u16) -> String {
    match protocol {
        InboundListenerProtocol::Socks5 => format!("socks5h://127.0.0.1:{port}"),
        InboundListenerProtocol::Mixed | InboundListenerProtocol::Http => {
            format!("http://127.0.0.1:{port}")
        }
    }
}

fn is_toggle_mixed_enabled(state: &TrayRuntimeState) -> bool {
    state.mihomo_enabled
        && (state.is_elevated || !state.mixed_allow_lan || state.mixed_port_enabled)
}

fn is_custom_inbound_copy_enabled(
    state: &TrayRuntimeState,
    item: &MinimalCustomListenerItem,
) -> bool {
    state.service_online
        && state.mihomo_running
        && item.enabled
        && item.listening
        && !item.blocked_by_fail_closed
        && item.port > 0
}

fn mode_menu_item_id(
    mode: MihomoMode,
    active_preset_id: Uuid,
    presets_revision: Option<u64>,
) -> String {
    let mode_key = match mode {
        MihomoMode::Rule => "rule",
        MihomoMode::Global => "global",
        MihomoMode::Direct => "direct",
    };
    match presets_revision {
        Some(rev) => format!("{MODE_MENU_ID_PREFIX}{mode_key}:{active_preset_id}:{rev}"),
        None => format!("{MODE_MENU_ID_PREFIX}{mode_key}:{active_preset_id}"),
    }
}

fn parse_mode_menu_item_id(menu_id: &str) -> Option<(MihomoMode, Uuid, Option<u64>)> {
    let rest = menu_id.strip_prefix(MODE_MENU_ID_PREFIX)?;
    let mut parts = rest.split(':');
    let mode = match parts.next()? {
        "rule" => MihomoMode::Rule,
        "global" => MihomoMode::Global,
        "direct" => MihomoMode::Direct,
        _ => return None,
    };
    let preset_id = Uuid::parse_str(parts.next()?).ok()?;
    let revision = match parts.next() {
        Some(raw_rev) => Some(raw_rev.parse::<u64>().ok()?),
        None => None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((mode, preset_id, revision))
}

fn is_preset_item_enabled(is_elevated: bool, item: &MinimalPresetItem) -> bool {
    is_elevated || item.allow_standard_user_switch
}

fn effective_preset_items(state: &TrayRuntimeState) -> Vec<MinimalPresetItem> {
    if !state.presets.is_empty() {
        return state.presets.clone();
    }
    let name = if state.active_preset_name.trim().is_empty() {
        "Default".to_string()
    } else {
        state.active_preset_name.clone()
    };
    vec![MinimalPresetItem {
        id: state.active_preset_id,
        name,
        allow_standard_user_switch: false,
    }]
}

#[derive(Debug, Clone, Serialize)]
struct TrayActionErrorPayload {
    action: &'static str,
    preset_id: Option<Uuid>,
    message: String,
}

fn is_mode_switch_enabled(state: &TrayRuntimeState) -> bool {
    state.mihomo_enabled && state.presets_revision.is_some()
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

    let port = if state.mixed_port > 0 {
        state.mixed_port
    } else {
        7897
    };

    let mode_switch_enabled = is_mode_switch_enabled(state);
    let mode_rule = CheckMenuItem::with_id(
        app,
        mode_menu_item_id(
            MihomoMode::Rule,
            state.active_preset_id,
            state.presets_revision,
        ),
        locale.mode_rule_label(),
        mode_switch_enabled,
        state.mihomo_mode == MihomoMode::Rule,
        None::<&str>,
    )?;
    let mode_global = CheckMenuItem::with_id(
        app,
        mode_menu_item_id(
            MihomoMode::Global,
            state.active_preset_id,
            state.presets_revision,
        ),
        locale.mode_global_label(),
        mode_switch_enabled,
        state.mihomo_mode == MihomoMode::Global,
        None::<&str>,
    )?;
    let mode_direct = CheckMenuItem::with_id(
        app,
        mode_menu_item_id(
            MihomoMode::Direct,
            state.active_preset_id,
            state.presets_revision,
        ),
        locale.mode_direct_label(),
        mode_switch_enabled,
        state.mihomo_mode == MihomoMode::Direct,
        None::<&str>,
    )?;
    let mode_submenu = Submenu::with_id_and_items(
        app,
        "mode_menu",
        locale.mode_menu_label(),
        mode_switch_enabled,
        &[&mode_rule, &mode_global, &mode_direct],
    )?;

    let preset_items_data = effective_preset_items(state);
    let mut preset_check_items = Vec::with_capacity(preset_items_data.len());
    for item in &preset_items_data {
        let allowed = is_preset_item_enabled(state.is_elevated, item);
        let checked = item.id == state.active_preset_id;
        let label = locale.preset_item_label(&item.name, allowed);
        preset_check_items.push(CheckMenuItem::with_id(
            app,
            preset_menu_item_id(item.id),
            label,
            allowed,
            checked,
            None::<&str>,
        )?);
    }
    let preset_refs: Vec<&dyn IsMenuItem<Wry>> = preset_check_items
        .iter()
        .map(|item| item as &dyn IsMenuItem<Wry>)
        .collect();
    let presets_submenu = Submenu::with_id_and_items(
        app,
        "presets_menu",
        locale.presets_menu_label(),
        true,
        &preset_refs,
    )?;

    let toggle_mixed_enabled = is_toggle_mixed_enabled(state);
    let toggle_mixed_item = CheckMenuItem::with_id(
        app,
        "toggle_mixed",
        locale.mixed_port_label(port, state.mixed_allow_lan && !state.lan_guard_active),
        toggle_mixed_enabled,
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

    let inbounds_submenu = if !state.custom_listeners.is_empty() {
        let mut inbound_items = Vec::with_capacity(state.custom_listeners.len());
        for item in &state.custom_listeners {
            let label = locale.inbound_item_label_with_guard(
                item,
                state.mihomo_running,
                state.lan_guard_active,
            );
            let enabled = is_custom_inbound_copy_enabled(state, item);
            inbound_items.push(MenuItem::with_id(
                app,
                custom_inbound_menu_item_id(item.id),
                label,
                enabled,
                None::<&str>,
            )?);
        }
        let inbounds_sep = PredefinedMenuItem::separator(app)?;
        let open_inbounds_item = MenuItem::with_id(
            app,
            "open_inbounds",
            locale.open_inbounds_label(),
            true,
            None::<&str>,
        )?;
        let mut refs: Vec<&dyn IsMenuItem<Wry>> = inbound_items
            .iter()
            .map(|item| item as &dyn IsMenuItem<Wry>)
            .collect();
        refs.push(&inbounds_sep);
        refs.push(&open_inbounds_item);
        Some(Submenu::with_id_and_items(
            app,
            "inbounds_menu",
            locale.inbounds_menu_label(),
            true,
            &refs,
        )?)
    } else {
        None
    };

    if !state.service_online {
        let start_item = MenuItem::with_id(
            app,
            "start_service",
            locale.start_service_label(),
            true,
            None::<&str>,
        )?;
        if state.is_elevated {
            let relaunch_standard_item = MenuItem::with_id(
                app,
                "relaunch_standard",
                locale.relaunch_standard_label(),
                true,
                None::<&str>,
            )?;
            let sep4 = PredefinedMenuItem::separator(app)?;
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
                    &relaunch_standard_item,
                    &sep4,
                    &quit_item,
                ],
            );
        }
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

    if !state.is_elevated {
        let relaunch_item = MenuItem::with_id(
            app,
            "relaunch_admin",
            locale.relaunch_admin_label(),
            true,
            None::<&str>,
        )?;
        let sep4 = PredefinedMenuItem::separator(app)?;
        let mut items: Vec<&dyn IsMenuItem<Wry>> = vec![
            &show_item,
            &sep1,
            &presets_submenu,
            &mode_submenu,
            &toggle_mixed_item,
            &copy_mixed_item,
        ];
        if let Some(ref submenu) = inbounds_submenu {
            items.push(submenu);
        }
        items.extend([
            &sep2 as &dyn IsMenuItem<Wry>,
            &open_proxies_item,
            &sep3,
            &relaunch_item,
            &sep4,
            &quit_item,
        ]);
        return Menu::with_items(app, &items);
    }

    let engine_item = CheckMenuItem::with_id(
        app,
        "toggle_engine",
        locale.toggle_engine_label(),
        true,
        state.engine_enabled,
        None::<&str>,
    )?;
    let relaunch_standard_item = MenuItem::with_id(
        app,
        "relaunch_standard",
        locale.relaunch_standard_label(),
        true,
        None::<&str>,
    )?;
    let sep4 = PredefinedMenuItem::separator(app)?;

    let mut items: Vec<&dyn IsMenuItem<Wry>> = vec![
        &show_item,
        &sep1,
        &engine_item,
        &presets_submenu,
        &mode_submenu,
        &toggle_mixed_item,
        &copy_mixed_item,
    ];
    if let Some(ref submenu) = inbounds_submenu {
        items.push(submenu);
    }
    items.extend([
        &sep2 as &dyn IsMenuItem<Wry>,
        &open_proxies_item,
        &open_connections_item,
        &sep3,
        &relaunch_standard_item,
        &sep4,
        &quit_item,
    ]);
    Menu::with_items(app, &items)
}

fn format_tray_tooltip(
    locale: AppLocale,
    startup: Option<&BackendStartupStatus>,
    state: &TrayRuntimeState,
) -> String {
    let tooltip = if !state.service_online {
        let status_line = match (
            locale,
            startup
                .map(|s| s.phase.clone())
                .unwrap_or(BackendStartupPhase::Failed),
        ) {
            (AppLocale::ZhCn, BackendStartupPhase::Running) => "后台服务运行中",
            (AppLocale::ZhCn, BackendStartupPhase::Checking | BackendStartupPhase::Starting) => {
                "正在启动后台服务..."
            }
            (AppLocale::ZhCn, BackendStartupPhase::Failed) => "后台服务未运行",
            (AppLocale::ZhTw, BackendStartupPhase::Running) => "背景服務運作中",
            (AppLocale::ZhTw, BackendStartupPhase::Checking | BackendStartupPhase::Starting) => {
                "正在啟動背景服務..."
            }
            (AppLocale::ZhTw, BackendStartupPhase::Failed) => "背景服務未啟動",
            (AppLocale::En, BackendStartupPhase::Running) => "Service Running",
            (AppLocale::En, BackendStartupPhase::Checking | BackendStartupPhase::Starting) => {
                "Starting Service..."
            }
            (AppLocale::En, BackendStartupPhase::Failed) => "Service Offline",
            (AppLocale::Ru, BackendStartupPhase::Running) => "Служба работает",
            (AppLocale::Ru, BackendStartupPhase::Checking | BackendStartupPhase::Starting) => {
                "Запуск службы..."
            }
            (AppLocale::Ru, BackendStartupPhase::Failed) => "Служба не запущена",
        };
        format!("Antlane\n{status_line}")
    } else {
        let engine_text = match (locale, state.engine_enabled) {
            (AppLocale::ZhCn, true) => "运行中",
            (AppLocale::ZhCn, false) => "已暂停",
            (AppLocale::ZhTw, true) => "運作中",
            (AppLocale::ZhTw, false) => "已暫停",
            (AppLocale::En, true) => "Running",
            (AppLocale::En, false) => "Paused",
            (AppLocale::Ru, true) => "Работает",
            (AppLocale::Ru, false) => "Пауза",
        };

        let header = if state.is_elevated {
            format!("Antlane · {engine_text}")
        } else {
            format!(
                "Antlane · {engine_text} ({})",
                locale.standard_mode_tooltip_suffix()
            )
        };

        let mixed_line = (state.mihomo_running && state.mixed_port_enabled && state.mixed_port > 0)
            .then(|| format!("Mixed :{}", state.mixed_port));
        let preset_prefix = locale.preset_tooltip_prefix();
        let mode_suffix = if state.mihomo_enabled {
            format!(" · {}", locale.mode_tooltip_label(state.mihomo_mode))
        } else {
            String::new()
        };
        let fixed_units = header.encode_utf16().count()
            + 1
            + preset_prefix.encode_utf16().count()
            + mode_suffix.encode_utf16().count()
            + mixed_line
                .as_ref()
                .map_or(0, |line| 1 + line.encode_utf16().count());
        let preset_budget = MAX_TRAY_TOOLTIP_UTF16_UNITS.saturating_sub(fixed_units);

        let sanitized_preset = state.active_preset_name.replace(['\r', '\n'], " ");
        let preset_name = sanitized_preset.trim();
        let preset_label = if preset_name.is_empty() {
            truncate_utf16("Default", preset_budget)
        } else {
            truncate_utf16(preset_name, preset_budget)
        };
        let preset_line = format!("{preset_prefix}{preset_label}{mode_suffix}");

        let mut lines = vec![header, preset_line];
        if let Some(mixed) = mixed_line {
            lines.push(mixed);
        }
        lines.join("\n")
    };

    truncate_utf16(&tooltip, MAX_TRAY_TOOLTIP_UTF16_UNITS)
}

fn rebuild_tray_menu_and_tooltip(app: &AppHandle) {
    let lifecycle = app.state::<AppLifecycleState>();
    let locale = lifecycle.locale();
    let state = lifecycle.runtime_snapshot();
    let startup = app.state::<ServiceBootstrapState>().snapshot();
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(menu) = build_tray_menu(app, locale, &state) {
            let _ = tray.set_menu(Some(menu));
        }
        let _ = tray.set_tooltip(Some(format_tray_tooltip(locale, Some(&startup), &state)));
    }
}

fn apply_runtime_update(app: &AppHandle, updater: impl FnOnce(AppLocale, &mut TrayRuntimeState)) {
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
    let mut should_clear_exit_cache = false;
    apply_runtime_update(app, |locale, state| {
        let service_restarted = state.service_started_at_ms.is_some()
            && state.service_started_at_ms != Some(status.started_at_ms);
        let mihomo_stopped = state.mihomo_running && !status.mihomo.running;
        if service_restarted || mihomo_stopped {
            should_clear_exit_cache = true;
        }
        state.apply_engine_status(locale, status);
    });
    let lifecycle = app.state::<AppLifecycleState>();
    if should_clear_exit_cache {
        lifecycle.clear_cached_exit_probes();
    }
    let locale = lifecycle.locale();
    let enabled = lifecycle.desktop_notifications_enabled();
    let to_notify = lifecycle
        .alert_toast_tracker
        .lock()
        .ok()
        .map(|mut tracker| {
            tracker.collect_new_alerts(
                status.started_at_ms,
                &status.exit_guard_alerts,
                status.user_scoped,
                enabled,
            )
        })
        .unwrap_or_default();
    for ev in to_notify {
        crate::notifications::dispatch_exit_guard_alert_toast_non_fatal(locale, ev);
    }
}

fn resolve_friendly_tray_node_name(
    raw_name: Option<String>,
    custom_proxy_names: &HashMap<String, String>,
) -> Option<String> {
    raw_name.map(|name| custom_proxy_names.get(&name).cloned().unwrap_or(name))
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

pub fn sync_from_minimal_status(app: &AppHandle, status: &MinimalEngineStatus) {
    apply_runtime_update(app, |_, state| {
        state.apply_minimal_status(status);
    });
}

pub fn sync_presets_from_minimal(app: &AppHandle, status: &MinimalEngineStatus) {
    apply_runtime_update(app, |_, state| {
        state.apply_presets_from_minimal(status);
    });
}

pub fn sync_from_preset_registry(app: &AppHandle, snapshot: &PresetRegistrySnapshot) {
    apply_runtime_update(app, |_, state| {
        state.apply_preset_registry(snapshot);
    });
}

pub fn mark_service_offline(app: &AppHandle) {
    let mut went_offline = false;
    apply_runtime_update(app, |_, state| {
        went_offline = state.service_online;
        state.mark_offline();
    });
    if went_offline {
        app.state::<AppLifecycleState>().clear_cached_exit_probes();
    }
}

pub async fn refresh_from_ipc(app: AppHandle) {
    match ipc_client::get_status_for_current_privilege().await {
        Ok(data) => {
            sync_from_engine_status(&app, &data);
            let mut active_data = data;
            if let Ok(minimal) = ipc_client::get_minimal_status().await {
                sync_presets_from_minimal(&app, &minimal);
                let mismatched = minimal.active_preset_id != active_data.active_preset_id
                    || (minimal.presets_revision.is_some()
                        && minimal.presets_revision != Some(active_data.presets_revision));
                if mismatched {
                    if let Ok(fresh) = ipc_client::get_status_for_current_privilege().await {
                        if fresh.presets_revision >= minimal.presets_revision.unwrap_or(0) {
                            sync_from_engine_status(&app, &fresh);
                            active_data = fresh;
                        }
                    }
                }
            }
            if active_data.mihomo.running {
                if let Ok(IpcResponse::MihomoProxies { data: snap }) =
                    ipc_client::request(IpcRequest::GetMihomoProxies).await
                {
                    sync_from_proxies_snapshot(&app, &snap);
                }
            }
        }
        Err(_) => {
            if !service_bootstrap::is_current_process_elevated() {
                match ipc_client::get_minimal_status().await {
                    Ok(minimal) => sync_from_minimal_status(&app, &minimal),
                    Err(_) => mark_service_offline(&app),
                }
            } else {
                mark_service_offline(&app);
            }
        }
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
    let changed = lifecycle.locale() != locale;
    lifecycle.set_locale(locale);
    persist_prefs_if_changed(app, &lifecycle);
    if !changed {
        return Ok(());
    }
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
            rebuild_tray_menu_and_tooltip(&handle);
        }
        refresh_from_ipc(handle.clone()).await;
        let _ = handle.emit("tray-state-changed", ());
    });
}

fn tray_icon(app: &tauri::App) -> Option<tauri::image::Image<'_>> {
    #[cfg(target_os = "windows")]
    {
        use tauri::utils::platform::WINDOWS_APP_ICON_RESOURCE_ID;
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSMICON};

        // Load the small ICO frame directly instead of shrinking the taskbar icon.
        let size = unsafe { GetSystemMetrics(SM_CXSMICON) };
        if size > 0 {
            if let Ok(icon) = tauri::image::Image::from_icon_resource(
                WINDOWS_APP_ICON_RESOURCE_ID,
                size as u32,
                size as u32,
            ) {
                return Some(icon);
            }
        }
    }
    app.default_window_icon().cloned()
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
            "open_proxies" => open_main_window_at(app, "proxies"),
            "open_inbounds" => open_main_window_at(app, "rules:inbounds"),
            "open_connections" => open_main_window_at(app, "connections"),
            "start_service" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = service_bootstrap::ensure_service_running(handle.clone()).await;
                    refresh_from_ipc(handle.clone()).await;
                    let _ = handle.emit("tray-state-changed", ());
                });
            }
            "relaunch_admin" => {
                let handle = app.clone();
                let lifecycle = app.state::<AppLifecycleState>();
                let locale = lifecycle.locale();
                let view_state = if app.get_webview_window("main").is_some() {
                    lifecycle.active_view_state()
                } else {
                    None
                };
                std::thread::spawn(move || {
                    if let Err(err) =
                        service_bootstrap::relaunch_gui_as_admin(&handle, locale, view_state)
                    {
                        app_log::warn(&format!("Tray relaunch as admin failed: {err}"));
                    }
                });
            }
            "relaunch_standard" => {
                let handle = app.clone();
                let lifecycle = app.state::<AppLifecycleState>();
                let locale = lifecycle.locale();
                let view_state = if app.get_webview_window("main").is_some() {
                    lifecycle.active_view_state()
                } else {
                    None
                };
                std::thread::spawn(move || {
                    if let Err(err) = service_bootstrap::relaunch_gui_as_standard_user(
                        &handle, locale, view_state,
                    ) {
                        app_log::warn(&format!("Tray return to standard user failed: {err}"));
                    }
                });
            }
            "toggle_engine" => {
                spawn_guarded_tray_action(app, "toggle_engine", |_handle| async {
                    let status = match ipc_client::request(IpcRequest::GetStatus {
                        include_dashboard_sockets: false,
                    })
                    .await
                    {
                        Ok(IpcResponse::Status { data }) => data,
                        Ok(IpcResponse::Error { message }) => return Err(message),
                        Ok(_) => return Err("Unexpected IPC response".into()),
                        Err(e) => return Err(e.to_string()),
                    };
                    let next = !status.engine_enabled;
                    match ipc_client::request(IpcRequest::SetEngineEnabled { enabled: next }).await
                    {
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
            id if parse_preset_menu_item_id(id).is_some() => {
                if let Some(preset_id) = parse_preset_menu_item_id(id) {
                    spawn_guarded_tray_action(app, "switch_preset", move |handle| async move {
                        let locale = handle.state::<AppLifecycleState>().locale();
                        match ipc_client::switch_preset(preset_id).await {
                            Ok(res) if res.committed => {
                                app_log::info(&format!(
                                    "Preset switched to {} from tray menu",
                                    res.active_preset_id
                                ));
                                apply_runtime_update(&handle, |_, state| {
                                    state.apply_preset_switch_committed(res.active_preset_id);
                                });
                                if let Some(err_msg) = res.apply_error {
                                    app_log::warn(&format!(
                                        "Tray preset switch applied with error: {err_msg}"
                                    ));
                                    let _ = handle.emit(
                                        "tray-action-error",
                                        TrayActionErrorPayload {
                                            action: "switch_preset",
                                            preset_id: Some(preset_id),
                                            message: err_msg,
                                        },
                                    );
                                }
                                Ok(())
                            }
                            Ok(res) => {
                                let err_msg = res
                                    .apply_error
                                    .or_else(|| {
                                        (!res.warnings.is_empty()).then(|| res.warnings.join("; "))
                                    })
                                    .unwrap_or_else(|| {
                                        locale.preset_switch_error_fallback().to_string()
                                    });
                                let _ = handle.emit(
                                    "tray-action-error",
                                    TrayActionErrorPayload {
                                        action: "switch_preset",
                                        preset_id: Some(preset_id),
                                        message: err_msg.clone(),
                                    },
                                );
                                Err(err_msg)
                            }
                            Err(err) => {
                                let err_msg = err.to_string();
                                let _ = handle.emit(
                                    "tray-action-error",
                                    TrayActionErrorPayload {
                                        action: "switch_preset",
                                        preset_id: Some(preset_id),
                                        message: err_msg.clone(),
                                    },
                                );
                                Err(err_msg)
                            }
                        }
                    });
                }
            }
            id if parse_mode_menu_item_id(id).is_some() => {
                if let Some((mode, expected_preset_id, expected_revision)) =
                    parse_mode_menu_item_id(id)
                {
                    spawn_guarded_tray_action(app, "set_mihomo_mode", move |handle| async move {
                        let emit_error = |err_msg: &str| {
                            let _ = handle.emit(
                                "tray-action-error",
                                TrayActionErrorPayload {
                                    action: "set_mihomo_mode",
                                    preset_id: Some(expected_preset_id),
                                    message: err_msg.to_string(),
                                },
                            );
                        };
                        let Some(rev) = expected_revision else {
                            let msg =
                                "Preset revision unavailable; tray state refreshed".to_string();
                            emit_error(&msg);
                            return Err(msg);
                        };
                        match ipc_client::request(IpcRequest::SetMihomoMode {
                            mode,
                            expected_preset_id: Some(expected_preset_id),
                            expected_revision: Some(rev),
                        })
                        .await
                        {
                            Ok(IpcResponse::Ok) => {
                                app_log::info(&format!(
                                    "Built-in core mode set to {:?} from tray",
                                    mode
                                ));
                                Ok(())
                            }
                            Ok(IpcResponse::Error { message }) => {
                                emit_error(&message);
                                Err(message)
                            }
                            Ok(_) => {
                                let msg = "Unexpected IPC response".to_string();
                                emit_error(&msg);
                                Err(msg)
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                emit_error(&msg);
                                Err(msg)
                            }
                        }
                    });
                }
            }
            "toggle_mixed" => {
                spawn_guarded_tray_action(app, "toggle_mixed", |_handle| async {
                    let status = ipc_client::get_status_for_current_privilege()
                        .await
                        .map_err(|e| e.to_string())?;
                    let next_enabled = !status.mihomo.config.mixed_port_enabled;
                    let patch = antlane_common::UserMihomoConfigPatch {
                        mixed_port_enabled: Some(next_enabled),
                        ..Default::default()
                    };
                    let req = IpcRequest::SaveUserMihomoConfig {
                        patch,
                        expected_preset_id: None,
                        expected_revision: None,
                    };
                    match ipc_client::request(req).await {
                        Ok(IpcResponse::Ok) => {
                            app_log::info(&format!(
                                "Mixed port {} from tray menu",
                                if next_enabled { "enabled" } else { "disabled" }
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
                        app_log::warn(&format!(
                            "Failed to copy Mixed proxy address {addr} from tray"
                        ));
                    }
                }
            }
            id if parse_custom_inbound_menu_item_id(id).is_some() => {
                if let Some(listener_id) = parse_custom_inbound_menu_item_id(id) {
                    let state = app.state::<AppLifecycleState>().runtime_snapshot();
                    if let Some(item) = state
                        .custom_listeners
                        .iter()
                        .find(|l| l.id == listener_id && is_custom_inbound_copy_enabled(&state, l))
                    {
                        let addr = format_custom_inbound_copy_url(item.protocol, item.port);
                        if copy_text_to_windows_clipboard(&addr) {
                            app_log::info(&format!(
                                "Copied custom inbound address {addr} from tray"
                            ));
                        } else {
                            app_log::warn(&format!(
                                "Failed to copy custom inbound address {addr} from tray"
                            ));
                        }
                    }
                }
            }
            "quit" => {
                capture_and_persist_main_window_bounds(app);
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
            TrayIconEvent::Enter { .. } => {
                let handle = tray.app_handle().clone();
                if !is_main_window_visible(&handle) {
                    let should_refresh = {
                        let lifecycle = handle.state::<AppLifecycleState>();
                        let ok = match lifecycle.last_hover_refresh.lock() {
                            Ok(mut guard) => {
                                let due = guard
                                    .map(|t| t.elapsed() >= Duration::from_secs(3))
                                    .unwrap_or(true);
                                if due {
                                    *guard = Some(Instant::now());
                                }
                                due
                            }
                            Err(_) => false,
                        };
                        ok
                    };
                    if should_refresh {
                        tauri::async_runtime::spawn(async move {
                            refresh_from_ipc(handle).await;
                        });
                    }
                }
            }
            TrayIconEvent::Click {
                button: MouseButton::Right,
                button_state: MouseButtonState::Up,
                ..
            } => {
                let handle = tray.app_handle().clone();
                if !is_main_window_visible(&handle) {
                    if let Ok(mut guard) = handle
                        .state::<AppLifecycleState>()
                        .last_hover_refresh
                        .lock()
                    {
                        *guard = Some(Instant::now());
                    }
                    tauri::async_runtime::spawn(async move {
                        refresh_from_ipc(handle).await;
                    });
                }
            }
            _ => {}
        });

    if let Some(icon) = tray_icon(app) {
        builder = builder.icon(icon);
    }

    builder.build(app)?;
    Ok(())
}

fn record_window_bounds_snapshot(
    lifecycle: &AppLifecycleState,
    is_max: bool,
    is_min: bool,
    outer_pos: Option<PhysicalPosition<i32>>,
    inner_size: Option<PhysicalSize<u32>>,
    monitor: Option<MonitorRect>,
) {
    if let Ok(mut guard) = lifecycle.window_bounds.lock() {
        if !is_max && !is_min {
            if let (Some(pos), Some(size)) = (outer_pos, inner_size) {
                if pos.x > -30_000 && pos.y > -30_000 && size.width >= 320 && size.height >= 240 {
                    *guard = Some(SavedWindowBounds {
                        x: pos.x,
                        y: pos.y,
                        width: size.width,
                        height: size.height,
                        maximized: false,
                    });
                }
            }
        } else if is_max {
            if let Some(ref mut existing) = *guard {
                existing.maximized = true;
            } else {
                let (x, y) = monitor
                    .map(|m| {
                        let cx = m.x + ((m.width as i32 - DEFAULT_WINDOW_WIDTH as i32) / 2).max(0);
                        let cy =
                            m.y + ((m.height as i32 - DEFAULT_WINDOW_HEIGHT as i32) / 2).max(0);
                        (cx, cy)
                    })
                    .unwrap_or((100, 100));
                *guard = Some(SavedWindowBounds {
                    x,
                    y,
                    width: DEFAULT_WINDOW_WIDTH,
                    height: DEFAULT_WINDOW_HEIGHT,
                    maximized: true,
                });
            }
        }
    }
}

pub fn capture_and_persist_main_window_bounds(app: &AppHandle) {
    let lifecycle = app.state::<AppLifecycleState>();
    if let Some(win) = app.get_webview_window("main") {
        if win.is_visible().unwrap_or(false) {
            let is_max = win.is_maximized().unwrap_or(false);
            let is_min = win.is_minimized().unwrap_or(false);
            let outer_pos = win.outer_position().ok();
            let inner_size = win.inner_size().ok();
            let monitor = win.current_monitor().ok().flatten().map(|m| {
                let mp = m.position();
                let ms = m.size();
                MonitorRect {
                    x: mp.x,
                    y: mp.y,
                    width: ms.width,
                    height: ms.height,
                }
            });
            record_window_bounds_snapshot(
                &lifecycle, is_max, is_min, outer_pos, inner_size, monitor,
            );
        }
    }
    persist_prefs_if_changed(app, &lifecycle);
}

pub fn handle_window_event(window: &Window, event: &WindowEvent) {
    if window.label() != "main" {
        return;
    }
    let lifecycle = window.state::<AppLifecycleState>();
    match event {
        WindowEvent::Moved(_) | WindowEvent::Resized(_) => {
            if matches!(event, WindowEvent::Resized(_)) {
                let is_max = window.is_maximized().unwrap_or(false);
                if lifecycle.window_maximized.swap(is_max, Ordering::SeqCst) != is_max {
                    let _ = window.app_handle().emit("window-maximized-changed", is_max);
                }
            }
            if window.is_visible().unwrap_or(false)
                && !window.is_minimized().unwrap_or(false)
                && !window.is_maximized().unwrap_or(false)
            {
                if let (Ok(pos), Ok(size)) = (window.outer_position(), window.inner_size()) {
                    if pos.x > -30_000 && pos.y > -30_000 && size.width >= 320 && size.height >= 240
                    {
                        if let Ok(mut guard) = lifecycle.window_bounds.lock() {
                            *guard = Some(SavedWindowBounds {
                                x: pos.x,
                                y: pos.y,
                                width: size.width,
                                height: size.height,
                                maximized: false,
                            });
                        }
                    }
                }
            }
        }
        WindowEvent::CloseRequested { api, .. } => {
            let is_max = window.is_maximized().unwrap_or(false);
            let is_min = window.is_minimized().unwrap_or(false);
            let outer_pos = window.outer_position().ok();
            let inner_size = window.inner_size().ok();
            let monitor = window.current_monitor().ok().flatten().map(|m| {
                let mp = m.position();
                let ms = m.size();
                MonitorRect {
                    x: mp.x,
                    y: mp.y,
                    width: ms.width,
                    height: ms.height,
                }
            });
            record_window_bounds_snapshot(
                &lifecycle, is_max, is_min, outer_pos, inner_size, monitor,
            );
            persist_prefs_if_changed(window.app_handle(), &lifecycle);

            if lifecycle.is_quitting() {
                return;
            }
            if crate::updater::is_in_progress(window.app_handle()) {
                api.prevent_close();
                let _ = window.hide();
                app_log::info(
                    "Main window hidden instead of destroyed while update is in progress",
                );
                return;
            }
            if !lifecycle.lightweight_mode() {
                api.prevent_close();
                let _ = window.hide();
                app_log::info("Main window hidden to tray (lightweight mode disabled)");
                return;
            }
            app_log::info("Main window closed; entering lightweight mode (WebView destroyed)");
        }
        WindowEvent::Destroyed => {
            lifecycle.window_ready.store(false, Ordering::SeqCst);
            lifecycle.pending_maximize.store(false, Ordering::SeqCst);
            lifecycle.window_maximized.store(false, Ordering::SeqCst);
            lifecycle.reset_nav_listener();
            lifecycle.clear_active_view_state();
            lifecycle.window_generation.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut guard) = lifecycle.last_destroyed_at.lock() {
                *guard = Some(Instant::now());
            }
        }
        _ => {}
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

        assert_eq!(AppLocale::from_tag("ru"), AppLocale::Ru);
        assert_eq!(AppLocale::from_tag("ru-RU"), AppLocale::Ru);
        assert_eq!(AppLocale::from_tag("ru_RU"), AppLocale::Ru);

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
            is_elevated: true,
            service_online: true,
            engine_enabled: true,
            mihomo_enabled: true,
            mihomo_running: true,
            mihomo_mode: MihomoMode::Rule,
            mixed_port_enabled: true,
            mixed_port: 7897,
            mixed_allow_lan: false,
            lan_guard_active: false,
            lan_guard_reason: None,
            active_profile_name: Some("Airport".into()),
            active_node_name: Some("HK-01".into()),
            custom_proxy_names: HashMap::new(),
            active_preset_id: DEFAULT_PRESET_ID,
            active_preset_name: "Default".to_string(),
            presets_revision: Some(1),
            service_started_at_ms: None,
            presets: vec![],
            custom_listeners: vec![],
        };
        assert_eq!(
            format_tray_tooltip(AppLocale::ZhCn, None, &state),
            "Antlane · 运行中\n方案：Default · 规则模式\nMixed :7897"
        );
        assert_eq!(
            format_tray_tooltip(AppLocale::ZhTw, None, &state),
            "Antlane · 運作中\n方案：Default · 規則模式\nMixed :7897"
        );
        assert_eq!(
            format_tray_tooltip(AppLocale::En, None, &state),
            "Antlane · Running\nPreset: Default · Rule\nMixed :7897"
        );
        let ro_state = TrayRuntimeState {
            is_elevated: false,
            ..state.clone()
        };
        assert_eq!(
            format_tray_tooltip(AppLocale::ZhCn, None, &ro_state),
            "Antlane · 运行中 (普通用户)\n方案：Default · 规则模式\nMixed :7897"
        );
        assert_eq!(
            AppLocale::ZhCn.current_route_label(
                state.active_profile_name.as_deref(),
                state.active_node_name.as_deref()
            ),
            "当前：Airport · HK-01"
        );
        assert_eq!(
            format_tray_tooltip(AppLocale::Ru, None, &state),
            "Antlane · Работает\nПресет: Default · По правилам\nMixed :7897"
        );
        assert_eq!(
            format_tray_tooltip(AppLocale::Ru, None, &ro_state),
            "Antlane · Работает (Обычный режим)\nПресет: Default · По правилам\nMixed :7897"
        );
        assert_eq!(
            AppLocale::Ru.current_route_label(
                state.active_profile_name.as_deref(),
                state.active_node_name.as_deref()
            ),
            "Активно: Airport · HK-01"
        );
    }

    #[test]
    fn preset_menu_localization_and_standard_user_authorization_work() {
        assert_eq!(AppLocale::ZhCn.presets_menu_label(), "配置方案");
        assert_eq!(AppLocale::ZhTw.presets_menu_label(), "組態方案");
        assert_eq!(AppLocale::En.presets_menu_label(), "Presets");
        assert_eq!(AppLocale::Ru.presets_menu_label(), "Пресеты");

        let id = Uuid::new_v4();
        let menu_id = preset_menu_item_id(id);
        assert_eq!(parse_preset_menu_item_id(&menu_id), Some(id));
        assert_eq!(parse_preset_menu_item_id("mode_rule"), None);
        assert_eq!(parse_preset_menu_item_id("preset:not-a-uuid"), None);

        let allowed_item = MinimalPresetItem {
            id,
            name: "Work".to_string(),
            allow_standard_user_switch: true,
        };
        let admin_only_item = MinimalPresetItem {
            id: DEFAULT_PRESET_ID,
            name: "Default".to_string(),
            allow_standard_user_switch: false,
        };
        assert!(is_preset_item_enabled(true, &allowed_item));
        assert!(is_preset_item_enabled(true, &admin_only_item));
        assert!(is_preset_item_enabled(false, &allowed_item));
        assert!(!is_preset_item_enabled(false, &admin_only_item));

        assert_eq!(AppLocale::En.preset_item_label("Work", true), "Work");
        assert_eq!(
            AppLocale::ZhCn.preset_item_label("Default", false),
            "Default (需管理员权限)"
        );
        assert_eq!(
            AppLocale::ZhTw.preset_item_label("Default", false),
            "Default (需系統管理員權限)"
        );
        assert_eq!(
            AppLocale::En.preset_item_label("Default", false),
            "Default (Admin required)"
        );
        assert_eq!(
            AppLocale::Ru.preset_item_label("Default", false),
            "Default (Нужны права адм.)"
        );

        let fallback_state = TrayRuntimeState {
            active_preset_id: DEFAULT_PRESET_ID,
            active_preset_name: "CustomFallback".to_string(),
            presets: vec![],
            ..Default::default()
        };
        let fallback_items = effective_preset_items(&fallback_state);
        assert_eq!(fallback_items.len(), 1);
        assert_eq!(fallback_items[0].id, DEFAULT_PRESET_ID);
        assert_eq!(fallback_items[0].name, "CustomFallback");
        assert!(!fallback_items[0].allow_standard_user_switch);

        let work_tooltip_state = TrayRuntimeState {
            service_online: true,
            engine_enabled: true,
            mihomo_enabled: false,
            is_elevated: false,
            active_preset_id: id,
            active_preset_name: "Work".to_string(),
            ..Default::default()
        };
        assert_eq!(
            format_tray_tooltip(AppLocale::En, None, &work_tooltip_state),
            "Antlane · Running (Standard)\nPreset: Work"
        );

        let elevated_work_tooltip_state = TrayRuntimeState {
            is_elevated: true,
            ..work_tooltip_state
        };
        assert_eq!(
            format_tray_tooltip(AppLocale::En, None, &elevated_work_tooltip_state),
            "Antlane · Running\nPreset: Work"
        );
    }

    #[test]
    fn multiline_tray_tooltip_respects_windows_utf16_limit_and_offline_states() {
        assert_eq!(truncate_utf16("Short", 10), "Short");
        assert_eq!(truncate_utf16("abcdefghij", 6), "abcde…");
        assert_eq!(truncate_utf16("香港节点测试超长名称", 6), "香港节点测…");
        let emoji_clipped = truncate_utf16(&"🚀".repeat(10), 7);
        assert_eq!(emoji_clipped, "🚀🚀🚀…");
        assert_eq!(emoji_clipped.encode_utf16().count(), 7);
        assert_eq!(truncate_utf16("anything", 0), "");

        let locales = [
            AppLocale::ZhCn,
            AppLocale::ZhTw,
            AppLocale::En,
            AppLocale::Ru,
        ];
        let phases = [
            BackendStartupPhase::Running,
            BackendStartupPhase::Checking,
            BackendStartupPhase::Starting,
            BackendStartupPhase::Failed,
        ];
        let offline_state = TrayRuntimeState {
            service_online: false,
            ..Default::default()
        };

        for locale in locales {
            for phase in &phases {
                let startup = BackendStartupStatus {
                    seq: 1,
                    phase: phase.clone(),
                    error_code: None,
                    message: None,
                };
                let tip = format_tray_tooltip(locale, Some(&startup), &offline_state);
                assert!(
                    tip.encode_utf16().count() <= MAX_TRAY_TOOLTIP_UTF16_UNITS,
                    "offline tooltip exceeded UTF-16 limit for {locale:?}/{phase:?}: {tip:?}"
                );
                assert!(!tip.contains('\r'));
                assert_eq!(tip.lines().count(), 2);
                assert_eq!(tip.lines().next(), Some("Antlane"));
            }
        }

        let long_presets = [
            "A".repeat(80),
            "超长配置方案名称测试".repeat(6),
            "🚀".repeat(40),
            "Line1\r\nLine2\nLine3 with extra text".to_string(),
        ];
        let modes = [MihomoMode::Rule, MihomoMode::Global, MihomoMode::Direct];

        for locale in locales {
            for mode in modes {
                for engine_enabled in [true, false] {
                    for preset in &long_presets {
                        let state = TrayRuntimeState {
                            is_elevated: false,
                            service_online: true,
                            engine_enabled,
                            mihomo_enabled: true,
                            mihomo_running: true,
                            mihomo_mode: mode,
                            mixed_port_enabled: true,
                            mixed_port: 65535,
                            active_preset_name: preset.clone(),
                            ..Default::default()
                        };
                        let tip = format_tray_tooltip(locale, None, &state);
                        assert!(
                            tip.encode_utf16().count() <= MAX_TRAY_TOOLTIP_UTF16_UNITS,
                            "online tooltip exceeded UTF-16 limit for {locale:?}/{mode:?}: {tip:?}"
                        );
                        assert!(!tip.contains('\r'));
                        assert_eq!(tip.lines().count(), 3, "unexpected lines in {tip:?}");
                        assert_eq!(tip.lines().nth(2), Some("Mixed :65535"));
                    }
                }
            }
        }

        let shared_prefix_preset = "Company-VPN-Production-Tokyo-01";
        for locale in [AppLocale::ZhCn, AppLocale::En] {
            let state = TrayRuntimeState {
                is_elevated: false,
                service_online: true,
                engine_enabled: true,
                mihomo_enabled: true,
                mihomo_running: true,
                mihomo_mode: MihomoMode::Rule,
                mixed_port_enabled: true,
                mixed_port: 65535,
                active_preset_name: shared_prefix_preset.to_string(),
                ..Default::default()
            };
            let tip = format_tray_tooltip(locale, None, &state);
            assert!(
                tip.contains(shared_prefix_preset),
                "expected full preset name in {locale:?} tooltip: {tip:?}"
            );
            assert!(!tip.contains('…'), "unexpected truncation in {tip:?}");
        }

        let overlong_ascii_state = TrayRuntimeState {
            is_elevated: false,
            service_online: true,
            engine_enabled: true,
            mihomo_enabled: true,
            mihomo_running: true,
            mihomo_mode: MihomoMode::Rule,
            mixed_port_enabled: true,
            mixed_port: 65535,
            active_preset_name: "A".repeat(120),
            ..Default::default()
        };
        let overlong_tip = format_tray_tooltip(AppLocale::En, None, &overlong_ascii_state);
        assert_eq!(
            overlong_tip.encode_utf16().count(),
            MAX_TRAY_TOOLTIP_UTF16_UNITS
        );
        assert!(overlong_tip.contains('…'));
        assert_eq!(overlong_tip.lines().nth(2), Some("Mixed :65535"));
    }

    #[test]
    fn tray_runtime_state_preserves_presets_across_sync_and_updates_on_commit() {
        let work_id = Uuid::new_v4();
        let mut state = TrayRuntimeState::default();
        let minimal = MinimalEngineStatus {
            service_running: true,
            engine_enabled: true,
            mihomo_enabled: true,
            mihomo_running: true,
            mihomo_mode: MihomoMode::Rule,
            mixed_port_enabled: true,
            mixed_port: Some(7897),
            active_preset_id: DEFAULT_PRESET_ID,
            active_preset_name: "Default".to_string(),
            presets: vec![
                MinimalPresetItem {
                    id: DEFAULT_PRESET_ID,
                    name: "Default".to_string(),
                    allow_standard_user_switch: false,
                },
                MinimalPresetItem {
                    id: work_id,
                    name: "Work".to_string(),
                    allow_standard_user_switch: true,
                },
            ],
            ..Default::default()
        };
        state.apply_minimal_status(&minimal);
        assert_eq!(state.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(state.active_preset_name, "Default");
        assert_eq!(state.presets_revision, None);
        assert!(!is_mode_switch_enabled(&state));
        assert_eq!(state.presets.len(), 2);

        let minimal_with_rev = MinimalEngineStatus {
            presets_revision: Some(3),
            ..minimal.clone()
        };
        state.apply_minimal_status(&minimal_with_rev);
        assert_eq!(state.presets_revision, Some(3));
        assert!(is_mode_switch_enabled(&state));

        state.apply_preset_switch_committed(work_id);
        assert_eq!(state.active_preset_id, work_id);
        assert_eq!(state.active_preset_name, "Work");
        assert_eq!(state.presets_revision, None);
        assert!(!is_mode_switch_enabled(&state));

        let mut engine_status = EngineStatus {
            service_running: true,
            engine_enabled: true,
            windivert_loaded: true,
            windivert_error: None,
            config_error: None,
            wfp_active: false,
            persistent_kill_switch_rules: 0,
            wfp_error: None,
            wfp_filters: vec![],
            upstream_health: HashMap::new(),
            active_tracked_pids: 0,
            active_connections: None,
            active_apps: None,
            live_apps: vec![],
            rules_count: None,
            enabled_rules_count: None,
            kill_switch_rules_count: None,
            builtin_proxy_kill_switch_rules_count: None,
            total_connections: None,
            total_proxied: None,
            total_blocked: None,
            privileged_proxy_ids: vec![],
            privileged_custom_proxy_group_ids: vec![],
            custom_proxy_group_refs: HashMap::new(),
            custom_listener_auth_ids: vec![],
            user_scoped: false,
            detected_default_gateways: vec![],
            config: Default::default(),
            diagnostics: None,
            started_at_ms: 0,
            mihomo: Default::default(),
            wsl_status: Default::default(),
            active_preset_id: work_id,
            active_preset_name: "Work Renamed".to_string(),
            presets_revision: 2,
            active_default_policy: Default::default(),
            presets_count: 2,
            automation: Default::default(),
            exit_guard_statuses: Vec::new(),
            exit_guard_alerts: Vec::new(),
        };
        engine_status.mihomo.config.enabled = true;
        state.apply_engine_status(AppLocale::En, &engine_status);
        assert_eq!(state.active_preset_id, work_id);
        assert_eq!(state.active_preset_name, "Work Renamed");
        assert_eq!(state.presets_revision, Some(2));
        assert!(is_mode_switch_enabled(&state));
        assert_eq!(state.presets.len(), 2);
        assert_eq!(state.presets[1].name, "Work Renamed");

        // Switching to a different preset clears stale presets_revision until refreshed.
        state.apply_preset_switch_committed(DEFAULT_PRESET_ID);
        assert_eq!(state.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(state.presets_revision, None);
        assert!(!is_mode_switch_enabled(&state));

        state.mark_offline();
        assert!(!state.service_online);
        assert_eq!(state.active_preset_id, DEFAULT_PRESET_ID);
        assert_eq!(state.active_preset_name, "Default");
        assert_eq!(state.presets_revision, None);
        assert!(!is_mode_switch_enabled(&state));
        assert!(state.presets.is_empty());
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

    #[test]
    fn pending_navigate_set_override_and_take_once() {
        let state = AppLifecycleState::new();
        assert_eq!(state.claim_nav_listener_and_take_pending(), None);

        // New window lifecycle resets listener_ready
        state.reset_nav_listener();

        // Before listener is ready: route queues and overrides pending, returns should_emit=false
        assert!(!state.route_tray_navigation("proxies"));
        assert!(!state.route_tray_navigation("connections"));

        // Atomically claim listener ready and drain pending
        assert_eq!(
            state.claim_nav_listener_and_take_pending(),
            RelaunchViewState::page_only("connections")
        );

        // After listener is ready: route emits immediately (true) without leaving stale pending
        assert!(state.route_tray_navigation("proxies"));

        // Next window open must NOT replay the already-executed navigation
        state.reset_nav_listener();
        assert_eq!(state.claim_nav_listener_and_take_pending(), None);
    }

    #[test]
    fn pending_view_state_and_active_view_state_lifecycle() {
        let state = AppLifecycleState::new();
        state.set_pending_view_state(RelaunchViewState {
            page: "settings".to_string(),
            proxy_sub_tab: Some("providers".to_string()),
            rules_sub_tab: None,
            routing_sub_tab: None,
            logs_sub_tab: None,
            connections_sub_tab: None,
            traffic_tab: None,
            traffic_range: None,
            scroll_top: Some(420),
        });
        assert_eq!(
            state.claim_nav_listener_and_take_pending(),
            Some(RelaunchViewState {
                page: "settings".to_string(),
                proxy_sub_tab: None,
                rules_sub_tab: None,
                routing_sub_tab: None,
                logs_sub_tab: None,
                connections_sub_tab: None,
                traffic_tab: None,
                traffic_range: None,
                scroll_top: Some(420),
            })
        );

        // Tray navigation before listener ready overrides restored view state
        state.reset_nav_listener();
        state.set_pending_view_state(RelaunchViewState {
            page: "settings".to_string(),
            proxy_sub_tab: None,
            rules_sub_tab: None,
            routing_sub_tab: None,
            logs_sub_tab: None,
            connections_sub_tab: None,
            traffic_tab: None,
            traffic_range: None,
            scroll_top: Some(300),
        });
        assert!(!state.route_tray_navigation("proxies"));
        assert_eq!(
            state.claim_nav_listener_and_take_pending(),
            RelaunchViewState::page_only("proxies")
        );

        // Active view state stores sanitized view and clears cleanly
        state.set_active_view_state(RelaunchViewState {
            page: "traffic".to_string(),
            proxy_sub_tab: None,
            rules_sub_tab: None,
            routing_sub_tab: None,
            logs_sub_tab: None,
            connections_sub_tab: None,
            traffic_tab: Some("proxies".to_string()),
            traffic_range: Some("last_30d".to_string()),
            scroll_top: Some(0),
        });
        assert_eq!(
            state.active_view_state(),
            Some(RelaunchViewState {
                page: "traffic".to_string(),
                proxy_sub_tab: None,
                rules_sub_tab: None,
                routing_sub_tab: None,
                logs_sub_tab: None,
                connections_sub_tab: None,
                traffic_tab: Some("proxies".to_string()),
                traffic_range: Some("last_30d".to_string()),
                scroll_top: None,
            })
        );
        state.clear_active_view_state();
        assert_eq!(state.active_view_state(), None);
    }

    #[test]
    fn window_generation_and_ready_flags_reset_cleanly() {
        let state = AppLifecycleState::new();
        assert!(!state.is_window_ready());
        assert_eq!(state.window_generation.load(Ordering::SeqCst), 0);

        let gen1 = state.window_generation.fetch_add(1, Ordering::SeqCst) + 1;
        state.window_ready.store(true, Ordering::SeqCst);
        state.pending_maximize.store(true, Ordering::SeqCst);
        assert_eq!(gen1, 1);
        assert!(state.is_window_ready());

        // Simulate window destroy reset
        state.window_ready.store(false, Ordering::SeqCst);
        state.pending_maximize.store(false, Ordering::SeqCst);
        let gen2 = state.window_generation.fetch_add(1, Ordering::SeqCst) + 1;
        assert!(!state.is_window_ready());
        assert!(!state.pending_maximize.load(Ordering::SeqCst));
        assert_ne!(gen1, gen2);
    }

    #[test]
    fn persist_prefs_deduplication_skips_unchanged_snapshots_and_retries_failed_writes() {
        let state = AppLifecycleState::new();
        let initial = DesktopUiPrefs {
            locale: Some("zh-CN".to_string()),
            theme_mode: Some("dark".to_string()),
            theme_palette: Some("default".to_string()),
            window_bounds: Some(SavedWindowBounds {
                x: 100,
                y: 100,
                width: 1120,
                height: 740,
                maximized: false,
            }),
            lightweight_mode: Some(true),
            desktop_notifications_enabled: Some(true),
        };
        state.init_from_prefs(&initial);
        assert!(state.lightweight_mode());
        assert!(state.desktop_notifications_enabled());
        assert_eq!(state.dirty_prefs(), None);

        state.set_locale(AppLocale::ZhCn);
        assert_eq!(state.dirty_prefs(), None);

        state.set_theme_mode("light".to_string());
        let dirty = state.dirty_prefs().expect("theme change should be dirty");
        assert_eq!(dirty.theme_mode.as_deref(), Some("light"));

        // If save fails and mark_prefs_saved is not called, dirty_prefs stays non-None so it retries
        assert!(state.dirty_prefs().is_some());

        // Once save succeeds and mark_prefs_saved is called, identical snapshot is deduplicated
        state.mark_prefs_saved(dirty);
        assert_eq!(state.dirty_prefs(), None);

        state.set_lightweight_mode(false);
        assert!(!state.lightweight_mode());
        let dirty_lw = state
            .dirty_prefs()
            .expect("lightweight_mode change should be dirty");
        assert_eq!(dirty_lw.lightweight_mode, Some(false));
        state.mark_prefs_saved(dirty_lw);
        assert_eq!(state.dirty_prefs(), None);

        state.set_theme_palette("atelier".to_string());
        assert_eq!(state.theme_palette(), "atelier");
        let dirty_palette = state
            .dirty_prefs()
            .expect("theme_palette change should be dirty");
        assert_eq!(dirty_palette.theme_palette.as_deref(), Some("atelier"));
        state.mark_prefs_saved(dirty_palette);
        assert_eq!(state.dirty_prefs(), None);
    }

    #[test]
    fn lightweight_mode_defaults_to_true_for_fresh_and_legacy_prefs() {
        let fresh = AppLifecycleState::new();
        assert!(fresh.lightweight_mode());
        assert_eq!(fresh.theme_palette(), "default");

        fresh.init_from_prefs(&DesktopUiPrefs::default());
        assert!(fresh.lightweight_mode());
        assert_eq!(fresh.theme_palette(), "default");

        let legacy = DesktopUiPrefs {
            locale: Some("en".to_string()),
            theme_mode: Some("system".to_string()),
            theme_palette: None,
            window_bounds: None,
            lightweight_mode: None,
            desktop_notifications_enabled: None,
        };
        fresh.init_from_prefs(&legacy);
        assert!(fresh.lightweight_mode());
        assert!(fresh.desktop_notifications_enabled());
        assert_eq!(fresh.theme_palette(), "default");

        let disabled = DesktopUiPrefs {
            lightweight_mode: Some(false),
            desktop_notifications_enabled: Some(false),
            ..legacy
        };
        fresh.init_from_prefs(&disabled);
        assert!(!fresh.lightweight_mode());
        assert!(!fresh.desktop_notifications_enabled());
    }

    #[test]
    fn exit_guard_alert_toast_tracker_dedups_startup_and_respects_user_scope() {
        use antlane_common::ExitGuardAlertKind;
        let mk = |id: u64| ExitGuardAlertEvent {
            id,
            rule_id: Uuid::new_v4(),
            rule_name: "Cursor".into(),
            kind: ExitGuardAlertKind::TrippedBlock,
            reason: "bad country".into(),
            fallback_target: None,
            timestamp_ms: 1000 + id,
        };
        let mut tracker = ExitGuardAlertToastTracker::default();
        assert!(tracker.collect_new_alerts(100, &[mk(1)], true, true).is_empty());
        assert!(tracker
            .collect_new_alerts(100, &[mk(1), mk(2)], false, true)
            .is_empty());
        let batch = tracker.collect_new_alerts(100, &[mk(1), mk(2), mk(3)], false, true);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].id, 3);
        assert!(tracker
            .collect_new_alerts(100, &[mk(1), mk(2), mk(3)], false, true)
            .is_empty());
        assert!(tracker
            .collect_new_alerts(100, &[mk(3), mk(4)], false, false)
            .is_empty());
        assert!(tracker
            .collect_new_alerts(100, &[mk(3), mk(4)], false, true)
            .is_empty());
        let after_restart = tracker.collect_new_alerts(200, &[mk(1)], false, true);
        assert_eq!(after_restart.len(), 1);
        assert_eq!(after_restart[0].id, 1);
    }

    #[test]
    fn set_lightweight_mode_rolls_back_and_returns_err_when_save_fails() {
        let state = AppLifecycleState::new();
        let initial = DesktopUiPrefs {
            locale: Some("zh-CN".to_string()),
            theme_mode: Some("system".to_string()),
            theme_palette: Some("default".to_string()),
            window_bounds: None,
            lightweight_mode: Some(true),
            desktop_notifications_enabled: Some(true),
        };
        state.init_from_prefs(&initial);
        assert!(state.lightweight_mode());
        assert_eq!(state.dirty_prefs(), None);

        let err = state
            .set_lightweight_mode_with_saver(false, |_| Err("disk full".to_string()))
            .expect_err("failed persistence must return Err");
        assert_eq!(err, "disk full");
        assert!(
            state.lightweight_mode(),
            "in-memory lightweight_mode must roll back to previous value on save error"
        );
        assert_eq!(
            state.dirty_prefs(),
            None,
            "rolled-back snapshot must match previously persisted state"
        );

        let saved = state
            .set_lightweight_mode_with_saver(false, |_| Ok(()))
            .expect("successful persistence must return Ok");
        assert!(!saved);
        assert!(!state.lightweight_mode());
        assert_eq!(state.dirty_prefs(), None);
    }

    #[test]
    fn record_window_bounds_snapshot_preserves_normal_bounds_and_synthesizes_first_run_maximize() {
        let state = AppLifecycleState::new();
        let mon = Some(MonitorRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        });

        // First-run maximize before any normal bounds recorded synthesizes centered bounds
        record_window_bounds_snapshot(&state, true, false, None, None, mon);
        assert_eq!(
            state.snapshot_prefs().window_bounds,
            Some(SavedWindowBounds {
                x: 400,
                y: 170,
                width: DEFAULT_WINDOW_WIDTH,
                height: DEFAULT_WINDOW_HEIGHT,
                maximized: true,
            })
        );

        // Normal resize/move updates bounds and clears maximized flag
        record_window_bounds_snapshot(
            &state,
            false,
            false,
            Some(PhysicalPosition::new(150, 90)),
            Some(PhysicalSize::new(1280, 800)),
            mon,
        );
        assert_eq!(
            state.snapshot_prefs().window_bounds,
            Some(SavedWindowBounds {
                x: 150,
                y: 90,
                width: 1280,
                height: 800,
                maximized: false,
            })
        );

        // Subsequent maximize preserves normal bounds and sets maximized: true
        record_window_bounds_snapshot(
            &state,
            true,
            false,
            Some(PhysicalPosition::new(-8, -8)),
            Some(PhysicalSize::new(1920, 1040)),
            mon,
        );
        assert_eq!(
            state.snapshot_prefs().window_bounds,
            Some(SavedWindowBounds {
                x: 150,
                y: 90,
                width: 1280,
                height: 800,
                maximized: true,
            })
        );
    }

    #[test]
    fn mode_menu_item_id_roundtrips_with_preset_and_revision() {
        let preset_id = Uuid::new_v4();

        let with_rev = mode_menu_item_id(MihomoMode::Direct, preset_id, Some(42));
        assert_eq!(
            parse_mode_menu_item_id(&with_rev),
            Some((MihomoMode::Direct, preset_id, Some(42)))
        );

        let without_rev = mode_menu_item_id(MihomoMode::Global, preset_id, None);
        assert_eq!(
            parse_mode_menu_item_id(&without_rev),
            Some((MihomoMode::Global, preset_id, None))
        );

        let rule_with_rev = mode_menu_item_id(MihomoMode::Rule, preset_id, Some(0));
        assert_eq!(
            parse_mode_menu_item_id(&rule_with_rev),
            Some((MihomoMode::Rule, preset_id, Some(0)))
        );

        assert_eq!(parse_mode_menu_item_id("mode_rule"), None);
        assert_eq!(
            parse_mode_menu_item_id("mode:invalid:00000000-0000-0000-0000-000000000000"),
            None
        );
        assert_eq!(parse_mode_menu_item_id("mode:rule:not-a-uuid:1"), None);
        assert_eq!(
            parse_mode_menu_item_id(&format!("mode:rule:{preset_id}:not-a-num")),
            None
        );
        assert_eq!(
            parse_mode_menu_item_id(&format!("mode:rule:{preset_id}:1:extra")),
            None
        );
    }

    #[test]
    fn apply_presets_from_minimal_syncs_mode_and_ignores_stale_revision() {
        let preset_a = Uuid::new_v4();
        let preset_b = Uuid::new_v4();
        let mut state = TrayRuntimeState {
            service_online: true,
            engine_enabled: true,
            mihomo_enabled: true,
            mihomo_running: true,
            mihomo_mode: MihomoMode::Rule,
            active_profile_name: Some("ProfileA".into()),
            active_node_name: Some("NodeA".into()),
            active_preset_id: preset_a,
            active_preset_name: "PresetA".into(),
            presets_revision: Some(5),
            ..Default::default()
        };

        // Newer minimal snapshot reflecting switch to PresetB in Direct mode updates mode + clears stale A node/profile.
        let newer_minimal = MinimalEngineStatus {
            service_running: true,
            engine_enabled: true,
            mihomo_enabled: true,
            mihomo_running: true,
            mihomo_mode: MihomoMode::Direct,
            mixed_port_enabled: true,
            mixed_port: Some(7897),
            active_preset_id: preset_b,
            active_preset_name: "PresetB".into(),
            presets_revision: Some(6),
            ..Default::default()
        };
        state.apply_presets_from_minimal(&newer_minimal);
        assert_eq!(state.active_preset_id, preset_b);
        assert_eq!(state.presets_revision, Some(6));
        assert_eq!(state.mihomo_mode, MihomoMode::Direct);
        assert_eq!(state.active_profile_name, None);
        assert_eq!(state.active_node_name, None);

        // Older minimal snapshot (revision < current) must be ignored.
        let stale_minimal = MinimalEngineStatus {
            mihomo_mode: MihomoMode::Global,
            active_preset_id: preset_a,
            active_preset_name: "PresetA".into(),
            presets_revision: Some(4),
            ..newer_minimal
        };
        state.apply_presets_from_minimal(&stale_minimal);
        assert_eq!(state.active_preset_id, preset_b);
        assert_eq!(state.presets_revision, Some(6));
        assert_eq!(state.mihomo_mode, MihomoMode::Direct);
    }

    #[test]
    fn apply_preset_registry_syncs_mode_and_ignores_stale_revision() {
        let preset_a = Uuid::new_v4();
        let preset_b = Uuid::new_v4();
        let mut state = TrayRuntimeState {
            service_online: true,
            engine_enabled: true,
            mihomo_enabled: true,
            mihomo_running: true,
            mihomo_mode: MihomoMode::Rule,
            active_profile_name: Some("ProfileA".into()),
            active_node_name: Some("NodeA".into()),
            active_preset_id: preset_a,
            active_preset_name: "PresetA".into(),
            presets_revision: Some(5),
            ..Default::default()
        };

        let make_summary = |id: Uuid, name: &str, mode: MihomoMode| antlane_common::PresetSummary {
            id,
            name: name.to_string(),
            is_builtin: false,
            is_active: id == preset_b,
            default_app_policy: antlane_common::DefaultAppPolicy::Direct,
            rules_count: 0,
            enabled_rules_count: 0,
            active_profile_id: None,
            active_profile_name: None,
            active_routing_template_id: None,
            active_routing_template_name: None,
            mihomo_mode: mode,
            group_selections_count: 0,
            group_selections_state: antlane_common::GroupSelectionsState::FreshBlank,
            allow_standard_user_switch: true,
            profile_valid: true,
            template_valid: true,
            proxies_valid: true,
            reference_errors: vec![],
            created_at_ms: 0,
            updated_at_ms: 0,
        };

        let newer_reg = PresetRegistrySnapshot {
            revision: 6,
            started_at_ms: 0,
            active_preset_id: preset_b,
            presets: vec![
                make_summary(preset_a, "PresetA", MihomoMode::Rule),
                make_summary(preset_b, "PresetB", MihomoMode::Direct),
            ],
        };
        state.apply_preset_registry(&newer_reg);
        assert_eq!(state.active_preset_id, preset_b);
        assert_eq!(state.presets_revision, Some(6));
        assert_eq!(state.mihomo_mode, MihomoMode::Direct);
        assert_eq!(state.active_profile_name, None);
        assert_eq!(state.active_node_name, None);

        let stale_reg = PresetRegistrySnapshot {
            revision: 4,
            started_at_ms: 0,
            active_preset_id: preset_a,
            presets: vec![
                make_summary(preset_a, "PresetA", MihomoMode::Global),
                make_summary(preset_b, "PresetB", MihomoMode::Direct),
            ],
        };
        state.apply_preset_registry(&stale_reg);
        assert_eq!(state.active_preset_id, preset_b);
        assert_eq!(state.presets_revision, Some(6));
        assert_eq!(state.mihomo_mode, MihomoMode::Direct);
    }

    #[test]
    fn all_tray_update_paths_reject_stale_revision_and_accept_service_restart() {
        let preset_a = Uuid::new_v4();
        let preset_b = Uuid::new_v4();
        let mut state = TrayRuntimeState::default();

        let make_engine =
            |started_at_ms: u64, rev: u64, preset_id: Uuid, name: &str, mode: MihomoMode| {
                let mut st = EngineStatus {
                    service_running: true,
                    engine_enabled: true,
                    windivert_loaded: true,
                    windivert_error: None,
                    config_error: None,
                    wfp_active: false,
                    persistent_kill_switch_rules: 0,
                    wfp_error: None,
                    wfp_filters: vec![],
                    upstream_health: HashMap::new(),
                    active_tracked_pids: 0,
                    active_connections: None,
                    active_apps: None,
                    live_apps: vec![],
                    rules_count: None,
                    enabled_rules_count: None,
                    kill_switch_rules_count: None,
                    builtin_proxy_kill_switch_rules_count: None,
                    total_connections: None,
                    total_proxied: None,
                    total_blocked: None,
                    privileged_proxy_ids: vec![],
                    privileged_custom_proxy_group_ids: vec![],
                    custom_proxy_group_refs: HashMap::new(),
                    custom_listener_auth_ids: vec![],
                    user_scoped: false,
                    detected_default_gateways: vec![],
                    config: Default::default(),
                    diagnostics: None,
                    started_at_ms,
                    mihomo: Default::default(),
                    wsl_status: Default::default(),
                    active_preset_id: preset_id,
                    active_preset_name: name.to_string(),
                    presets_revision: rev,
                    active_default_policy: Default::default(),
                    presets_count: 2,
                    automation: Default::default(),
            exit_guard_statuses: Vec::new(),
            exit_guard_alerts: Vec::new(),
                };
                st.mihomo.config.enabled = true;
                st.mihomo.config.mode = mode;
                st
            };

        let make_minimal = |started_at_ms: u64,
                            rev: Option<u64>,
                            preset_id: Uuid,
                            name: &str,
                            mode: MihomoMode| {
            MinimalEngineStatus {
                service_running: true,
                engine_enabled: true,
                mihomo_enabled: true,
                mihomo_running: true,
                mihomo_mode: mode,
                mixed_port_enabled: true,
                mixed_port: Some(7897),
                started_at_ms,
                active_preset_id: preset_id,
                active_preset_name: name.to_string(),
                presets_revision: rev,
                ..Default::default()
            }
        };

        let make_reg =
            |started_at_ms: u64, rev: u64, preset_id: Uuid, name: &str, mode: MihomoMode| {
                PresetRegistrySnapshot {
                    active_preset_id: preset_id,
                    revision: rev,
                    started_at_ms,
                    presets: vec![antlane_common::PresetSummary {
                        id: preset_id,
                        name: name.to_string(),
                        is_builtin: false,
                        is_active: true,
                        default_app_policy: antlane_common::DefaultAppPolicy::Direct,
                        rules_count: 0,
                        enabled_rules_count: 0,
                        active_profile_id: None,
                        active_profile_name: None,
                        active_routing_template_id: None,
                        active_routing_template_name: None,
                        mihomo_mode: mode,
                        group_selections_count: 0,
                        group_selections_state: antlane_common::GroupSelectionsState::FreshBlank,
                        allow_standard_user_switch: true,
                        profile_valid: true,
                        template_valid: true,
                        proxies_valid: true,
                        reference_errors: vec![],
                        created_at_ms: 0,
                        updated_at_ms: 0,
                    }],
                }
            };

        // Initial service instance started at 1000, advanced to rev 3 on PresetB/Direct.
        state.apply_engine_status(
            AppLocale::En,
            &make_engine(1000, 3, preset_b, "Direct B", MihomoMode::Direct),
        );
        assert_eq!(state.service_started_at_ms, Some(1000));
        assert_eq!(state.presets_revision, Some(3));
        assert_eq!(state.active_preset_id, preset_b);
        assert_eq!(state.mihomo_mode, MihomoMode::Direct);

        // Stale rev 2 updates from ALL partial/full/registry entry points must be rejected.
        state.apply_minimal_status(&make_minimal(
            1000,
            Some(2),
            preset_a,
            "Default",
            MihomoMode::Rule,
        ));
        state.apply_presets_from_minimal(&make_minimal(
            1000,
            Some(2),
            preset_a,
            "Default",
            MihomoMode::Rule,
        ));
        state.apply_preset_registry(&make_reg(1000, 2, preset_a, "Default", MihomoMode::Rule));
        state.apply_engine_status(
            AppLocale::En,
            &make_engine(1000, 2, preset_a, "Default", MihomoMode::Rule),
        );
        assert_eq!(state.presets_revision, Some(3));
        assert_eq!(state.active_preset_id, preset_b);
        assert_eq!(state.mihomo_mode, MihomoMode::Direct);

        // Restarted service instance (started_at_ms = 2000) with lower rev 1 must be accepted.
        state.apply_minimal_status(&make_minimal(
            2000,
            Some(1),
            preset_a,
            "Restarted",
            MihomoMode::Rule,
        ));
        assert_eq!(state.service_started_at_ms, Some(2000));
        assert_eq!(state.presets_revision, Some(1));
        assert_eq!(state.active_preset_id, preset_a);
        assert_eq!(state.mihomo_mode, MihomoMode::Rule);

        // Out-of-order responses (including late PresetRegistrySnapshot) from old service instance
        // (started_at_ms = 1000) with HIGHER rev 99 must be rejected, and subsequent refreshes
        // from the new service instance must remain unaffected.
        state.apply_engine_status(
            AppLocale::En,
            &make_engine(1000, 99, preset_b, "OldInstance", MihomoMode::Global),
        );
        state.apply_presets_from_minimal(&make_minimal(
            1000,
            Some(99),
            preset_b,
            "OldInstance",
            MihomoMode::Global,
        ));
        state.apply_preset_registry(&make_reg(
            1000,
            99,
            preset_b,
            "OldInstance",
            MihomoMode::Global,
        ));
        assert_eq!(state.service_started_at_ms, Some(2000));
        assert_eq!(state.presets_revision, Some(1));
        assert_eq!(state.active_preset_id, preset_a);
        assert_eq!(state.mihomo_mode, MihomoMode::Rule);

        state.apply_engine_status(
            AppLocale::En,
            &make_engine(2000, 1, preset_a, "Restarted", MihomoMode::Rule),
        );
        assert_eq!(state.service_started_at_ms, Some(2000));
        assert_eq!(state.presets_revision, Some(1));
        assert_eq!(state.active_preset_id, preset_a);
        assert_eq!(state.mihomo_mode, MihomoMode::Rule);

        // Newer restarted service instance via apply_preset_registry must also be accepted.
        state.apply_preset_registry(&make_reg(
            3000,
            1,
            preset_b,
            "Restarted3",
            MihomoMode::Direct,
        ));
        assert_eq!(state.service_started_at_ms, Some(3000));
        assert_eq!(state.presets_revision, Some(1));
        assert_eq!(state.active_preset_id, preset_b);
        assert_eq!(state.mihomo_mode, MihomoMode::Direct);
    }

    #[test]
    fn custom_inbound_menu_id_and_copy_url_helpers() {
        let id = Uuid::new_v4();
        let menu_id = custom_inbound_menu_item_id(id);
        assert_eq!(menu_id, format!("copy_inbound:{id}"));
        assert_eq!(parse_custom_inbound_menu_item_id(&menu_id), Some(id));
        assert_eq!(parse_custom_inbound_menu_item_id("copy_mixed"), None);
        assert_eq!(
            parse_custom_inbound_menu_item_id("copy_inbound:not-a-uuid"),
            None
        );
        assert_eq!(
            parse_custom_inbound_menu_item_id(&format!("preset:{id}")),
            None
        );

        assert_eq!(
            format_custom_inbound_copy_url(InboundListenerProtocol::Mixed, 10808),
            "http://127.0.0.1:10808"
        );
        assert_eq!(
            format_custom_inbound_copy_url(InboundListenerProtocol::Http, 8080),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            format_custom_inbound_copy_url(InboundListenerProtocol::Socks5, 1080),
            "socks5h://127.0.0.1:1080"
        );
    }

    #[test]
    fn custom_inbound_labels_cover_all_locales_and_states() {
        assert_eq!(AppLocale::ZhCn.inbounds_menu_label(), "本地入口");
        assert_eq!(AppLocale::ZhTw.inbounds_menu_label(), "本機入口");
        assert_eq!(AppLocale::En.inbounds_menu_label(), "Local Inbounds");
        assert_eq!(AppLocale::Ru.inbounds_menu_label(), "Локальные входы");

        assert_eq!(AppLocale::ZhCn.open_inbounds_label(), "管理本地入口...");
        assert_eq!(AppLocale::ZhTw.open_inbounds_label(), "管理本機入口...");
        assert_eq!(
            AppLocale::En.open_inbounds_label(),
            "Manage Local Inbounds..."
        );
        assert_eq!(AppLocale::Ru.open_inbounds_label(), "Управление входами...");

        let lan_running = MinimalCustomListenerItem {
            id: Uuid::new_v4(),
            name: "Dev LAN Proxy Very Long Name Here".to_string(),
            protocol: InboundListenerProtocol::Socks5,
            port: 10808,
            listen_scope: InboundListenScope::Lan,
            enabled: true,
            listening: true,
            blocked_by_fail_closed: false,
        };
        let label_en = AppLocale::En.inbound_item_label(&lan_running, true);
        assert!(label_en.contains("SOCKS5 :10808 · LAN"));
        assert!(label_en.contains('…'));
        assert!(!label_en.contains("Stopped"));
        assert!(!label_en.contains("Disabled"));

        let stopped = MinimalCustomListenerItem {
            name: "Local".to_string(),
            protocol: InboundListenerProtocol::Mixed,
            listen_scope: InboundListenScope::Loopback,
            listening: false,
            ..lan_running.clone()
        };
        assert_eq!(
            AppLocale::ZhCn.inbound_item_label(&stopped, true),
            "Local (Mixed :10808) — 未运行"
        );
        assert_eq!(
            AppLocale::ZhTw.inbound_item_label(&stopped, true),
            "Local (Mixed :10808) — 未運作"
        );
        assert_eq!(
            AppLocale::En.inbound_item_label(&stopped, false),
            "Local (Mixed :10808) — Stopped"
        );
        assert_eq!(
            AppLocale::Ru.inbound_item_label(&stopped, true),
            "Local (Mixed :10808) — Остановлено"
        );

        let disabled = MinimalCustomListenerItem {
            enabled: false,
            ..stopped.clone()
        };
        assert_eq!(
            AppLocale::ZhCn.inbound_item_label(&disabled, true),
            "Local (Mixed :10808) — 已禁用"
        );
        assert_eq!(
            AppLocale::ZhTw.inbound_item_label(&disabled, true),
            "Local (Mixed :10808) — 已停用"
        );
        assert_eq!(
            AppLocale::En.inbound_item_label(&disabled, true),
            "Local (Mixed :10808) — Disabled"
        );
        assert_eq!(
            AppLocale::Ru.inbound_item_label(&disabled, true),
            "Local (Mixed :10808) — Отключено"
        );

        let blocked = MinimalCustomListenerItem {
            enabled: true,
            listening: true,
            blocked_by_fail_closed: true,
            ..stopped
        };
        assert_eq!(
            AppLocale::ZhCn.inbound_item_label(&blocked, true),
            "Local (Mixed :10808) — 已阻断"
        );
        assert_eq!(
            AppLocale::ZhTw.inbound_item_label(&blocked, true),
            "Local (Mixed :10808) — 已阻斷"
        );
        assert_eq!(
            AppLocale::En.inbound_item_label(&blocked, true),
            "Local (Mixed :10808) — Blocked"
        );
        assert_eq!(
            AppLocale::Ru.inbound_item_label(&blocked, true),
            "Local (Mixed :10808) — Заблокировано"
        );

        // Disabled takes precedence over blocked, and stopped core takes precedence over blocked.
        let disabled_and_blocked = MinimalCustomListenerItem {
            enabled: false,
            ..blocked.clone()
        };
        assert_eq!(
            AppLocale::En.inbound_item_label(&disabled_and_blocked, true),
            "Local (Mixed :10808) — Disabled"
        );
        assert_eq!(
            AppLocale::En.inbound_item_label(&blocked, false),
            "Local (Mixed :10808) — Stopped"
        );

        let online_state = TrayRuntimeState {
            service_online: true,
            mihomo_running: true,
            ..Default::default()
        };
        assert!(is_custom_inbound_copy_enabled(&online_state, &lan_running));
        assert!(!is_custom_inbound_copy_enabled(&online_state, &blocked));
        assert!(!is_custom_inbound_copy_enabled(
            &online_state,
            &MinimalCustomListenerItem {
                listening: false,
                ..lan_running.clone()
            }
        ));
        assert!(!is_custom_inbound_copy_enabled(
            &online_state,
            &MinimalCustomListenerItem {
                port: 0,
                ..lan_running.clone()
            }
        ));
        assert!(!is_custom_inbound_copy_enabled(
            &TrayRuntimeState {
                mihomo_running: false,
                ..online_state
            },
            &lan_running
        ));
    }

    #[test]
    fn custom_listeners_sync_respects_stale_guard_and_clears_offline() {
        let id_a = Uuid::new_v4();
        let id_b = Uuid::new_v4();
        let mut state = TrayRuntimeState::default();

        let mut engine_status = EngineStatus {
            service_running: true,
            engine_enabled: true,
            windivert_loaded: false,
            windivert_error: None,
            config_error: None,
            wfp_active: false,
            persistent_kill_switch_rules: 0,
            wfp_error: None,
            wfp_filters: vec![],
            upstream_health: HashMap::new(),
            active_tracked_pids: 0,
            active_connections: None,
            active_apps: None,
            live_apps: vec![],
            rules_count: None,
            enabled_rules_count: None,
            kill_switch_rules_count: None,
            builtin_proxy_kill_switch_rules_count: None,
            total_connections: None,
            total_proxied: None,
            total_blocked: None,
            privileged_proxy_ids: vec![],
            privileged_custom_proxy_group_ids: vec![],
            custom_proxy_group_refs: HashMap::new(),
            custom_listener_auth_ids: vec![],
            user_scoped: false,
            detected_default_gateways: vec![],
            config: Default::default(),
            diagnostics: None,
            started_at_ms: 1000,
            mihomo: Default::default(),
            wsl_status: Default::default(),
            active_preset_id: DEFAULT_PRESET_ID,
            active_preset_name: "Default".to_string(),
            presets_revision: 5,
            active_default_policy: Default::default(),
            presets_count: 1,
            automation: Default::default(),
            exit_guard_statuses: Vec::new(),
            exit_guard_alerts: Vec::new(),
        };
        engine_status.config.custom_listeners = vec![
            antlane_common::CustomListenerConfig {
                id: id_a,
                name: "Socks".to_string(),
                enabled: true,
                protocol: InboundListenerProtocol::Socks5,
                port: 10808,
                listen_scope: InboundListenScope::Loopback,
                udp: true,
                username: None,
                password: None,
                target_override: None,
                bypass_lan: true,
                fail_closed: false,
            },
            antlane_common::CustomListenerConfig {
                id: id_b,
                name: "LAN HTTP".to_string(),
                enabled: false,
                protocol: InboundListenerProtocol::Http,
                port: 8080,
                listen_scope: InboundListenScope::Lan,
                udp: false,
                username: Some("u".to_string()),
                password: Some("p".to_string()),
                target_override: None,
                bypass_lan: true,
                fail_closed: false,
            },
        ];
        let socks_fp = engine_status.config.custom_listeners[0].runtime_fingerprint();
        engine_status.mihomo.running = true;
        engine_status.mihomo.custom_listeners_runtime =
            vec![antlane_common::CustomListenerRuntimeStatus {
                id: id_a,
                listening: true,
                listen_addr: Some("127.0.0.1:10808".to_string()),
                protocol: Some(InboundListenerProtocol::Socks5),
                config_fingerprint: Some(socks_fp.clone()),
                ..Default::default()
            }];

        state.apply_engine_status(AppLocale::En, &engine_status);
        assert_eq!(state.custom_listeners.len(), 2);
        assert!(state.custom_listeners[0].listening);
        assert!(!state.custom_listeners[0].blocked_by_fail_closed);
        assert!(!state.custom_listeners[1].listening);
        assert!(!state.custom_listeners[1].blocked_by_fail_closed);
        assert_eq!(
            state.custom_listeners[1].listen_scope,
            InboundListenScope::Lan
        );

        // Matching runtime with blocked_by_fail_closed: true propagates blocked and disables copy.
        engine_status.mihomo.custom_listeners_runtime =
            vec![antlane_common::CustomListenerRuntimeStatus {
                id: id_a,
                listening: true,
                listen_addr: Some("127.0.0.1:10808".to_string()),
                protocol: Some(InboundListenerProtocol::Socks5),
                config_fingerprint: Some(socks_fp.clone()),
                blocked_by_fail_closed: true,
                ..Default::default()
            }];
        state.apply_engine_status(AppLocale::En, &engine_status);
        assert!(state.custom_listeners[0].listening);
        assert!(state.custom_listeners[0].blocked_by_fail_closed);
        assert!(!is_custom_inbound_copy_enabled(
            &state,
            &state.custom_listeners[0]
        ));

        // Hot-reload port mismatch yields listening == false and does NOT carry old blocked state.
        engine_status.mihomo.custom_listeners_runtime = vec![
            antlane_common::CustomListenerRuntimeStatus {
                id: id_a,
                listening: true,
                listen_addr: Some("127.0.0.1:18080".to_string()),
                protocol: Some(InboundListenerProtocol::Socks5),
                config_fingerprint: Some(socks_fp.clone()),
                blocked_by_fail_closed: true,
                ..Default::default()
            },
            antlane_common::CustomListenerRuntimeStatus {
                id: id_b,
                listening: true,
                listen_addr: Some("0.0.0.0:8080".to_string()),
                protocol: Some(InboundListenerProtocol::Http),
                blocked_by_fail_closed: true,
                ..Default::default()
            },
        ];
        state.apply_engine_status(AppLocale::En, &engine_status);
        assert!(!state.custom_listeners[0].listening);
        assert!(!state.custom_listeners[0].blocked_by_fail_closed);
        assert!(!is_custom_inbound_copy_enabled(
            &state,
            &state.custom_listeners[0]
        ));
        // Disabled listener stays non-listening and non-blocked in runtime view.
        assert!(!state.custom_listeners[1].listening);
        assert!(!state.custom_listeners[1].blocked_by_fail_closed);

        // Same-port protocol change (config Socks5:10808 vs runtime Http:10808) yields
        // listening == false, blocked_by_fail_closed == false, and copy disabled.
        engine_status.mihomo.custom_listeners_runtime =
            vec![antlane_common::CustomListenerRuntimeStatus {
                id: id_a,
                listening: true,
                listen_addr: Some("127.0.0.1:10808".to_string()),
                protocol: Some(InboundListenerProtocol::Http),
                config_fingerprint: Some(socks_fp),
                blocked_by_fail_closed: true,
                ..Default::default()
            }];
        state.apply_engine_status(AppLocale::En, &engine_status);
        assert!(!state.custom_listeners[0].listening);
        assert!(!state.custom_listeners[0].blocked_by_fail_closed);
        assert!(!is_custom_inbound_copy_enabled(
            &state,
            &state.custom_listeners[0]
        ));

        // Same-port fingerprint mismatch also yields listening == false, blocked == false, copy disabled.
        engine_status.mihomo.custom_listeners_runtime =
            vec![antlane_common::CustomListenerRuntimeStatus {
                id: id_a,
                listening: true,
                listen_addr: Some("127.0.0.1:10808".to_string()),
                protocol: Some(InboundListenerProtocol::Socks5),
                config_fingerprint: Some("0000000000000000".to_string()),
                blocked_by_fail_closed: true,
                ..Default::default()
            }];
        state.apply_engine_status(AppLocale::En, &engine_status);
        assert!(!state.custom_listeners[0].listening);
        assert!(!state.custom_listeners[0].blocked_by_fail_closed);
        assert!(!is_custom_inbound_copy_enabled(
            &state,
            &state.custom_listeners[0]
        ));

        // Stopped core clears listening and blocked_by_fail_closed.
        engine_status.mihomo.running = false;
        state.apply_engine_status(AppLocale::En, &engine_status);
        assert!(!state.custom_listeners[0].listening);
        assert!(!state.custom_listeners[0].blocked_by_fail_closed);

        // Stale minimal status (rev 4 < 5) must NOT overwrite custom_listeners.
        let stale_minimal = MinimalEngineStatus {
            service_running: true,
            engine_enabled: true,
            started_at_ms: 1000,
            presets_revision: Some(4),
            custom_listeners: vec![],
            ..Default::default()
        };
        state.apply_minimal_status(&stale_minimal);
        assert_eq!(state.custom_listeners.len(), 2);

        // Newer minimal status (rev 6 > 5) updates custom_listeners.
        let replacement = MinimalCustomListenerItem {
            id: id_b,
            name: "Replaced".to_string(),
            protocol: InboundListenerProtocol::Mixed,
            port: 9090,
            listen_scope: InboundListenScope::Loopback,
            enabled: true,
            listening: true,
            blocked_by_fail_closed: false,
        };
        let newer_minimal = MinimalEngineStatus {
            service_running: true,
            engine_enabled: true,
            started_at_ms: 1000,
            presets_revision: Some(6),
            custom_listeners: vec![replacement.clone()],
            ..Default::default()
        };
        state.apply_minimal_status(&newer_minimal);
        assert_eq!(state.custom_listeners, vec![replacement]);

        state.mark_offline();
        assert!(state.custom_listeners.is_empty());
    }

    #[test]
    fn apply_engine_status_matches_authenticated_listener_from_user_status() {
        let listener_id = Uuid::new_v4();
        let original_cfg = antlane_common::CustomListenerConfig {
            id: listener_id,
            name: "Auth SOCKS".to_string(),
            enabled: true,
            protocol: InboundListenerProtocol::Socks5,
            port: 10808,
            listen_scope: InboundListenScope::Loopback,
            udp: true,
            username: Some("alice".to_string()),
            password: Some("secret".to_string()),
            target_override: None,
            bypass_lan: true,
            fail_closed: false,
        };
        let rt_status = antlane_common::CustomListenerRuntimeStatus {
            id: listener_id,
            listening: true,
            listen_addr: Some("127.0.0.1:10808".to_string()),
            protocol: Some(InboundListenerProtocol::Socks5),
            config_fingerprint: Some(original_cfg.runtime_fingerprint()),
            blocked_by_fail_closed: false,
            ..Default::default()
        };

        let mut user_status = antlane_common::UserEngineStatus {
            service_running: true,
            engine_enabled: true,
            started_at_ms: 1000,
            presets_revision: 2,
            custom_listeners: vec![original_cfg.to_redacted()],
            ..Default::default()
        };
        user_status.mihomo.running = true;
        user_status.mihomo.custom_listeners_runtime = vec![rt_status];

        let mapped = EngineStatus::from_user_status(user_status);
        assert_eq!(mapped.custom_listener_auth_ids, vec![listener_id]);
        assert!(mapped.config.custom_listeners[0].username.is_none());
        assert!(mapped.config.custom_listeners[0].password.is_none());

        let mut state = TrayRuntimeState::default();
        state.apply_engine_status(AppLocale::En, &mapped);
        assert_eq!(state.custom_listeners.len(), 1);
        assert!(state.custom_listeners[0].listening);
        assert!(!state.custom_listeners[0].blocked_by_fail_closed);
        assert!(is_custom_inbound_copy_enabled(
            &state,
            &state.custom_listeners[0]
        ));
    }

    #[test]
    fn mixed_port_lan_label_and_toggle_permission_matrix() {
        assert_eq!(
            AppLocale::ZhCn.mixed_port_label(7897, false),
            "Mixed 端口 (7897)"
        );
        assert_eq!(
            AppLocale::ZhCn.mixed_port_label(7897, true),
            "Mixed 端口 (7897 · LAN)"
        );
        assert_eq!(
            AppLocale::En.mixed_port_label(7897, true),
            "Mixed Port (7897 · LAN)"
        );
        assert_eq!(
            AppLocale::ZhTw.mixed_port_label(7897, true),
            "Mixed 連接埠 (7897 · LAN)"
        );
        assert_eq!(
            AppLocale::Ru.mixed_port_label(7897, true),
            "Порт Mixed (7897 · LAN)"
        );

        let mut state = TrayRuntimeState::default();
        state.mihomo_enabled = true;
        state.mixed_allow_lan = true;
        state.is_elevated = false;

        // Standard user CAN turn OFF when enabled.
        state.mixed_port_enabled = true;
        assert!(is_toggle_mixed_enabled(&state));

        // Standard user CANNOT turn ON when disabled and LAN is enabled.
        state.mixed_port_enabled = false;
        assert!(!is_toggle_mixed_enabled(&state));

        // Admin CAN turn ON when disabled and LAN is enabled.
        state.is_elevated = true;
        assert!(is_toggle_mixed_enabled(&state));
    }

    #[test]
    fn route_tray_navigation_rules_inbounds_queues_sub_tab() {
        let state = AppLifecycleState::new();
        assert!(!state.route_tray_navigation("rules:inbounds"));
        assert_eq!(
            state.claim_nav_listener_and_take_pending(),
            Some(RelaunchViewState {
                page: "rules".to_string(),
                proxy_sub_tab: None,
                rules_sub_tab: Some("inbounds".to_string()),
                routing_sub_tab: None,
                logs_sub_tab: None,
                connections_sub_tab: None,
                traffic_tab: None,
                traffic_range: None,
                scroll_top: None,
            })
        );
    }

    #[test]
    fn tray_respects_lan_guard_for_mixed_and_custom_listeners() {
        let lan_id = Uuid::new_v4();
        let mut engine_status =
            EngineStatus::from_user_status(antlane_common::UserEngineStatus::default());
        engine_status.started_at_ms = 1000;
        engine_status.presets_revision = 1;
        engine_status.mihomo.running = true;
        engine_status.mihomo.config.enabled = true;
        engine_status.mihomo.config.mixed_port_enabled = true;
        engine_status.mihomo.config.mixed_port = 7897;
        engine_status.mihomo.config.mixed_allow_lan = true;
        engine_status.mihomo.lan_guard_active = true;
        engine_status.mihomo.lan_guard_reason = Some(LanGuardReason::PublicNetwork);

        let lan_cfg = antlane_common::CustomListenerConfig {
            id: lan_id,
            name: "LAN Mixed".to_string(),
            enabled: true,
            protocol: InboundListenerProtocol::Mixed,
            port: 17897,
            listen_scope: InboundListenScope::Lan,
            udp: true,
            username: None,
            password: None,
            target_override: None,
            bypass_lan: true,
            fail_closed: false,
        };
        let fp = lan_cfg.runtime_fingerprint();
        engine_status.config.custom_listeners = vec![lan_cfg];
        engine_status.mihomo.custom_listeners_runtime =
            vec![antlane_common::CustomListenerRuntimeStatus {
                id: lan_id,
                listening: true,
                listen_addr: Some("127.0.0.1:17897".to_string()),
                protocol: Some(InboundListenerProtocol::Mixed),
                config_fingerprint: Some(fp),
                target_stale: false,
                blocked_by_fail_closed: false,
                firewall_rule_synced: false,
                lan_suppressed_by_guard: true,
                last_error: None,
            }];

        let mut state = TrayRuntimeState::default();
        state.apply_engine_status(AppLocale::En, &engine_status);
        assert!(state.mixed_allow_lan);
        assert!(state.lan_guard_active);
        assert_eq!(state.lan_guard_reason, Some(LanGuardReason::PublicNetwork));
        assert!(
            state.custom_listeners[0].listening,
            "guarded LAN listener bound on 127.0.0.1 must count as listening"
        );
        assert_eq!(
            AppLocale::En.mixed_port_label(7897, state.mixed_allow_lan && !state.lan_guard_active),
            "Mixed Port (7897)"
        );
        let label = AppLocale::En.inbound_item_label_with_guard(
            &state.custom_listeners[0],
            state.mihomo_running,
            state.lan_guard_active,
        );
        assert_eq!(label, "LAN Mixed (Mixed :17897)");

        let minimal = MinimalEngineStatus {
            service_running: true,
            started_at_ms: 2000,
            mixed_allow_lan: true,
            lan_guard_active: true,
            lan_guard_reason: Some(LanGuardReason::UntrustedNetwork),
            ..Default::default()
        };
        state.apply_minimal_status(&minimal);
        assert!(state.lan_guard_active);
        assert_eq!(state.lan_guard_reason, Some(LanGuardReason::UntrustedNetwork));
        state.mark_offline();
        assert!(!state.lan_guard_active);
        assert_eq!(state.lan_guard_reason, None);
    }

    #[test]
    fn exit_probe_cache_handles_partial_ttl_lru_eviction_and_clear() {
        let state = AppLifecycleState::new();
        let ttl = 180_000u64;
        let sample_info = |ip: &str| ExitIpInfo {
            ip: ip.to_string(),
            country: None,
            country_code: None,
            region: None,
            city: None,
            isp: None,
            asn: None,
            organization: None,
            via_kind: "mihomo".to_string(),
            via_label: "Proxy".to_string(),
            mihomo_mode: Some(MihomoMode::Rule),
            provider: "IPPure".to_string(),
            latency_ms: 50,
            checked_at_ms: 1_000,
            risk_score: None,
            risk_provider: None,
            network_type: None,
            is_native: None,
            ai_probes: vec![],
        };
        let entry = CachedExitProbeEntry {
            info: Some(sample_info("203.0.113.1")),
            ip_fetched_at_ms: Some(1_000),
            ai_probes: Some(vec![]),
            ai_fetched_at_ms: Some(100_000),
            ai_legacy_unsupported: false,
        };

        state.set_cached_exit_probe("k0".to_string(), entry);
        // Both fresh at t=10_000
        let hit1 = state.get_cached_exit_probe("k0", 10_000, ttl).unwrap();
        assert_eq!(hit1.info.as_ref().unwrap().ip, "203.0.113.1");
        assert!(hit1.ai_probes.is_some());

        // IP expired, AI still fresh at t=200_000
        let hit2 = state.get_cached_exit_probe("k0", 200_000, ttl).unwrap();
        assert!(hit2.info.is_none());
        assert!(hit2.ip_fetched_at_ms.is_none());
        assert!(hit2.ai_probes.is_some());
        assert_eq!(hit2.ai_fetched_at_ms, Some(100_000));

        // Both expired at t=300_000
        assert!(state.get_cached_exit_probe("k0", 300_000, ttl).is_none());

        // LRU eviction capped at 8 entries
        for i in 0..10u64 {
            state.set_cached_exit_probe(
                format!("k{i}"),
                CachedExitProbeEntry {
                    info: Some(sample_info(&format!("198.51.100.{i}"))),
                    ip_fetched_at_ms: Some(1_000 + i),
                    ai_probes: None,
                    ai_fetched_at_ms: None,
                    ai_legacy_unsupported: false,
                },
            );
        }
        assert!(state.get_cached_exit_probe("k0", 2_000, ttl).is_none());
        assert!(state.get_cached_exit_probe("k1", 2_000, ttl).is_none());
        assert!(state.get_cached_exit_probe("k2", 2_000, ttl).is_some());
        assert!(state.get_cached_exit_probe("k9", 2_000, ttl).is_some());

        // Clear removes all entries
        state.clear_cached_exit_probes();
        assert!(state.get_cached_exit_probe("k9", 2_000, ttl).is_none());
    }
}
