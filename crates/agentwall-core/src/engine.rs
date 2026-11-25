use crate::interceptor::{EventSink, InterceptorCounters, SharedInterceptorState, WinDivertInterceptor};
use crate::nat_table::NatTable;
use crate::process_tree::ProcessTreeTracker;
use crate::proxy_client::probe_proxy;
use crate::wfp::WfpManager;
use crate::windivert_ffi::WinDivertApi;
use agentwall_common::{
    AppConfig, AppRule, ConnectionEvent, DiagnosticsSnapshot, EngineStatus, MatchMode,
    ProxyHealthStatus, ProxyServerConfig,
};
use anyhow::Result;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tracing::{error, info, warn};
use uuid::Uuid;

struct RingEventSink {
    events: Mutex<VecDeque<ConnectionEvent>>,
    capacity: usize,
}

impl RingEventSink {
    fn new(capacity: usize) -> Self {
        Self {
            events: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
        }
    }

    fn recent(&self, since_id: u64, limit: usize) -> Vec<ConnectionEvent> {
        let guard = self.events.lock().unwrap();
        let mut items: Vec<ConnectionEvent> = guard
            .iter()
            .filter(|e| e.id > since_id)
            .cloned()
            .collect();
        if items.len() > limit {
            let start = items.len() - limit;
            items.drain(..start);
        }
        items
    }

    fn clear(&self) {
        self.events.lock().unwrap().clear();
    }
}

impl EventSink for RingEventSink {
    fn emit(&self, event: ConnectionEvent) {
        let mut guard = self.events.lock().unwrap();
        if guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(event);
    }
}

pub struct AgentWallEngine {
    config_path: PathBuf,
    state: Arc<SharedInterceptorState>,
    events: Arc<RingEventSink>,
    windivert_loaded: bool,
    windivert_error: Option<String>,
    interceptor: AsyncMutex<Option<WinDivertInterceptor>>,
    wfp: AsyncMutex<Option<WfpManager>>,
    wfp_active: Arc<std::sync::atomic::AtomicBool>,
    persistent_rules: Arc<std::sync::atomic::AtomicUsize>,
    bg_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl AgentWallEngine {
    pub fn default_config_path() -> PathBuf {
        if let Ok(program_data) = std::env::var("ProgramData") {
            let p = PathBuf::from(program_data).join("AgentWall").join("config.json");
            return p;
        }
        PathBuf::from("config").join("agentwall.json")
    }

    pub async fn start(config_path: Option<PathBuf>) -> Result<Arc<Self>> {
        let config_path = config_path.unwrap_or_else(Self::default_config_path);
        let config = load_or_init_config(&config_path);

        let process_tree = Arc::new(ProcessTreeTracker::new());
        process_tree.update_rules(&config.rules);

        let events = Arc::new(RingEventSink::new(1000));
        let event_sink: Arc<dyn EventSink> = events.clone();

        let state = Arc::new(SharedInterceptorState {
            config: RwLock::new(config.clone()),
            health: RwLock::new(HashMap::new()),
            process_tree,
            nat_table: Arc::new(NatTable::new()),
            socket_pids: dashmap::DashMap::new(),
            tcp_bypass: dashmap::DashMap::new(),
            udp_policies: dashmap::DashMap::new(),
            counters: InterceptorCounters::default(),
            event_sink,
            next_event_id: std::sync::atomic::AtomicU64::new(0),
            self_pid: std::process::id(),
        });

        let mut windivert_loaded = false;
        let mut windivert_error = None;
        let mut interceptor_opt = None;

        match WinDivertApi::load() {
            Ok(api) => {
                info!("Loaded WinDivert.dll from {}", api.loaded_path().display());
                match WinDivertInterceptor::start(api, Arc::clone(&state)).await {
                    Ok(interceptor) => {
                        windivert_loaded = true;
                        interceptor_opt = Some(interceptor);
                    }
                    Err(e) => {
                        error!("Failed starting WinDivert interceptor: {}", e);
                        windivert_error = Some(e.to_string());
                    }
                }
            }
            Err(e) => {
                error!("Failed loading WinDivert.dll: {}", e);
                windivert_error = Some(e.to_string());
            }
        }

        let relay_port = interceptor_opt.as_ref().map(|i| i.relay_port()).unwrap_or(19081);

        let mut wfp_opt = None;
        let mut wfp_active = false;
        let mut persistent_count = 0usize;

        match WfpManager::initialize(relay_port) {
            Ok(mut wfp_mgr) => {
                wfp_active = true;
                let health_snapshot = state.health.read().unwrap().clone();
                match wfp_mgr.sync_rules(&config, windivert_loaded, &health_snapshot) {
                    Ok(cnt) => persistent_count = cnt,
                    Err(e) => warn!("Initial WFP rule sync failed: {}", e),
                }
                wfp_opt = Some(wfp_mgr);
            }
            Err(e) => {
                warn!("WFP Kill Switch initialization failed (requires elevated Admin/SYSTEM): {}", e);
            }
        }

        let engine = Arc::new(Self {
            config_path,
            state,
            events,
            windivert_loaded,
            windivert_error,
            interceptor: AsyncMutex::new(interceptor_opt),
            wfp: AsyncMutex::new(wfp_opt),
            wfp_active: Arc::new(std::sync::atomic::AtomicBool::new(wfp_active)),
            persistent_rules: Arc::new(std::sync::atomic::AtomicUsize::new(persistent_count)),
            bg_tasks: Mutex::new(Vec::new()),
        });

        engine.spawn_background_workers();
        Ok(engine)
    }

    fn spawn_background_workers(self: &Arc<Self>) {
        let mut tasks = self.bg_tasks.lock().unwrap();

        // 1. Process snapshot & NAT cleanup every 1 second
        let eng1 = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            loop {
                ticker.tick().await;
                eng1.state.process_tree.refresh_snapshot();
                eng1.state.process_tree.attach_matching_running_roots();
                eng1.state.nat_table.prune_expired(Duration::from_secs(600));
                let now = std::time::Instant::now();
                eng1.state
                    .tcp_bypass
                    .retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(300));
            }
        }));

        // 2. Upstream proxy health monitor every 5 seconds -> dynamically triggers WFP Kill Switch
        let eng2 = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            loop {
                ticker.tick().await;
                eng2.check_all_proxies_and_sync_wfp().await;
            }
        }));
    }

    async fn check_all_proxies_and_sync_wfp(&self) {
        let proxies = {
            let cfg = self.state.config.read().unwrap();
            cfg.proxies.clone()
        };
        if proxies.is_empty() {
            return;
        }
        let mut changed = false;
        let mut next_health = HashMap::new();
        for p in &proxies {
            let status = probe_proxy(p).await;
            next_health.insert(p.id, status);
        }

        {
            let mut guard = self.state.health.write().unwrap();
            for (id, new_st) in &next_health {
                if guard.get(id).map(|old| old.healthy) != Some(new_st.healthy) {
                    changed = true;
                }
            }
            *guard = next_health;
        }

        if changed {
            self.sync_wfp_state().await;
        }
    }

    async fn sync_wfp_state(&self) {
        let cfg = self.state.config.read().unwrap().clone();
        let health = self.state.health.read().unwrap().clone();
        let mut wfp_guard = self.wfp.lock().await;
        if let Some(wfp) = wfp_guard.as_mut() {
            match wfp.sync_rules(&cfg, self.windivert_loaded, &health) {
                Ok(cnt) => {
                    self.persistent_rules.store(cnt, Ordering::Relaxed);
                }
                Err(e) => warn!("WFP sync_rules failed: {}", e),
            }
        }
    }

    pub async fn get_status(&self) -> EngineStatus {
        let cfg = self.state.config.read().unwrap().clone();
        let health = self.state.health.read().unwrap().clone();
        let relay_port = self
            .interceptor
            .lock()
            .await
            .as_ref()
            .map(|i| i.relay_port())
            .unwrap_or(0);

        EngineStatus {
            service_running: true,
            engine_enabled: cfg.engine_enabled,
            windivert_loaded: self.windivert_loaded,
            windivert_error: self.windivert_error.clone(),
            wfp_active: self.wfp_active.load(Ordering::Relaxed),
            persistent_kill_switch_rules: self.persistent_rules.load(Ordering::Relaxed),
            upstream_health: health,
            active_tracked_pids: self.state.process_tree.tracked_count(),
            config: cfg,
            diagnostics: Some(DiagnosticsSnapshot {
                relay_port,
                nat_entries: self.state.nat_table.len(),
                udp_flows: self.state.udp_policies.len(),
                cached_processes: self.state.process_tree.tracked_count(),
                active_jobs: self.state.process_tree.active_job_count(),
                total_connections: self.state.counters.total_connections.load(Ordering::Relaxed),
                total_blocked: self.state.counters.total_blocked.load(Ordering::Relaxed),
                total_proxied: self.state.counters.total_proxied.load(Ordering::Relaxed),
            }),
        }
    }

    pub fn get_recent_events(&self, since_id: u64, limit: usize) -> Vec<ConnectionEvent> {
        self.events.recent(since_id, limit)
    }

    pub fn clear_events(&self) {
        self.events.clear();
    }

    pub async fn set_engine_enabled(&self, enabled: bool) -> Result<()> {
        {
            let mut cfg = self.state.config.write().unwrap();
            cfg.engine_enabled = enabled;
            save_config(&self.config_path, &cfg)?;
        }
        self.sync_wfp_state().await;
        Ok(())
    }

    pub async fn save_proxy(&self, mut proxy: ProxyServerConfig) -> Result<()> {
        proxy.host = proxy.host.trim().to_string();
        proxy.name = proxy.name.trim().to_string();
        {
            let mut cfg = self.state.config.write().unwrap();
            if let Some(existing) = cfg.proxies.iter_mut().find(|p| p.id == proxy.id) {
                *existing = proxy.clone();
            } else {
                cfg.proxies.push(proxy.clone());
            }
            if cfg.default_proxy_id.is_none() {
                cfg.default_proxy_id = Some(proxy.id);
            }
            save_config(&self.config_path, &cfg)?;
        }
        let status = probe_proxy(&proxy).await;
        self.state.health.write().unwrap().insert(proxy.id, status);
        self.sync_wfp_state().await;
        Ok(())
    }

    pub async fn delete_proxy(&self, proxy_id: Uuid) -> Result<()> {
        {
            let mut cfg = self.state.config.write().unwrap();
            cfg.proxies.retain(|p| p.id != proxy_id);
            if cfg.default_proxy_id == Some(proxy_id) {
                cfg.default_proxy_id = cfg.proxies.first().map(|p| p.id);
            }
            save_config(&self.config_path, &cfg)?;
        }
        self.state.health.write().unwrap().remove(&proxy_id);
        self.sync_wfp_state().await;
        Ok(())
    }

    pub async fn test_proxy(&self, proxy: &ProxyServerConfig) -> ProxyHealthStatus {
        let status = probe_proxy(proxy).await;
        self.state
            .health
            .write()
            .unwrap()
            .insert(proxy.id, status.clone());
        status
    }

    pub async fn save_rule(&self, mut rule: AppRule) -> Result<()> {
        rule.pattern = AppConfig::normalize_pattern(rule.match_mode, &rule.pattern);
        if rule.name.trim().is_empty() {
            rule.name = match rule.match_mode {
                MatchMode::ExecutablePath | MatchMode::ProcessName => Path::new(&rule.pattern)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&rule.pattern)
                    .to_string(),
                MatchMode::DirectoryPrefix => rule.pattern.clone(),
            };
        }

        let rules_snapshot = {
            let mut cfg = self.state.config.write().unwrap();
            if let Some(existing) = cfg.rules.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule;
            } else {
                cfg.rules.push(rule);
            }
            save_config(&self.config_path, &cfg)?;
            cfg.rules.clone()
        };

        self.state.process_tree.update_rules(&rules_snapshot);
        self.sync_wfp_state().await;
        Ok(())
    }

    pub async fn delete_rule(&self, rule_id: Uuid) -> Result<()> {
        let rules_snapshot = {
            let mut cfg = self.state.config.write().unwrap();
            cfg.rules.retain(|r| r.id != rule_id);
            save_config(&self.config_path, &cfg)?;
            cfg.rules.clone()
        };
        self.state.process_tree.update_rules(&rules_snapshot);
        self.sync_wfp_state().await;
        Ok(())
    }

    pub async fn emergency_unlock(&self) -> Result<()> {
        {
            let mut cfg = self.state.config.write().unwrap();
            for rule in &mut cfg.rules {
                rule.kill_switch = false;
            }
            save_config(&self.config_path, &cfg)?;
        }
        {
            let mut wfp_guard = self.wfp.lock().await;
            *wfp_guard = None;
        }
        WfpManager::unlock_all_persistent()?;
        self.persistent_rules.store(0, Ordering::Relaxed);
        self.wfp_active.store(false, Ordering::Relaxed);
        Ok(())
    }

    pub async fn shutdown(&self) {
        for task in self.bg_tasks.lock().unwrap().drain(..) {
            task.abort();
        }
        if let Some(mut interceptor) = self.interceptor.lock().await.take() {
            interceptor.stop();
        }
        // Dropping `wfp` closes the DYNAMIC session (releasing runtime permits) while preserving
        // PERSISTENT Kill Switch blocks!
        let _ = self.wfp.lock().await.take();
    }
}

fn load_or_init_config(path: &Path) -> AppConfig {
    if path.exists() {
        match std::fs::read_to_string(path) {
            Ok(text) => match serde_json::from_str::<AppConfig>(&text) {
                Ok(cfg) => return cfg,
                Err(e) => warn!("Failed parsing config {}: {}", path.display(), e),
            },
            Err(e) => warn!("Failed reading config {}: {}", path.display(), e),
        }
    }
    AppConfig::default()
}

fn save_config(path: &Path, config: &AppConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(config)?;
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}
