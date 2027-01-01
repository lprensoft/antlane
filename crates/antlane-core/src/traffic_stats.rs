use crate::engine::{harden_program_data_dir, harden_program_data_path};
use crate::mihomo::MihomoConnectionsSnapshot;
use antlane_common::{
    parse_cross_profile_node_mihomo_name, parse_custom_listener_mihomo_name,
    parse_custom_proxy_mihomo_name, parse_traffic_custom_listener_key,
    traffic_custom_listener_key, AppConfig, LiveAppLane, LiveLaneOutboundKind, MihomoMode,
    MihomoProxiesSnapshot, ProxyServerConfig, TrafficAppStat, TrafficBucketPoint,
    TrafficBucketWindow, TrafficDomainStat, TrafficProxyStat, TrafficRuleStat,
    TrafficStatsSnapshot, CUSTOM_LISTENER_PREFIX, DEFAULT_POLICY_RULE_ID, KS_AUTO_GROUP_PREFIX,
    MIXED_PORT_LISTENER_NAME, SYSTEM_UPDATER_LISTENER_NAME, TRAFFIC_APP_RULES_SUMMARY_KEY,
    TRAFFIC_DEFAULT_POLICY_KEY, TRAFFIC_MIXED_PORT_KEY, TRAFFIC_OTHER_DOMAINS_KEY,
    TRAFFIC_RUN_SESSION_KEY, TRAFFIC_SYSTEM_UPDATER_KEY, TRAFFIC_UNRESOLVED_DOMAIN_KEY,
    TRAFFIC_WSL_PROXY_KEY,
};
use anyhow::{bail, Result};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::warn;
use uuid::Uuid;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

const TRAFFIC_STATS_SCHEMA_VERSION: u32 = 2;
pub const TRAFFIC_RETENTION_HOURS: i64 = 65 * 24;
const MAX_TRAFFIC_STATS_FILE_BYTES: u64 = 32 * 1024 * 1024;
const SOFT_TRAFFIC_STATS_FILE_BYTES: usize = 24 * 1024 * 1024;
const MAX_QUERY_BUCKETS: usize = 64;
const MAX_QUERY_SPAN_HOURS: i64 = 90 * 24;
const MAX_RULES_PER_HOUR: usize = 512;
const MAX_PROXIES_PER_HOUR: usize = 512;
const MAX_APPS_PER_RULE_HOUR: usize = 512;
const MAX_DOMAINS_PER_HOUR: usize = 256;
const MAX_DOMAINS_PER_RULE_HOUR: usize = 64;
const DOMAIN_CANDIDATE_MULTIPLIER: usize = 4;
const MAX_DOMAIN_CANDIDATES_PER_HOUR: usize = MAX_DOMAINS_PER_HOUR * DOMAIN_CANDIDATE_MULTIPLIER;
const MAX_DOMAIN_CANDIDATES_PER_RULE_HOUR: usize =
    MAX_DOMAINS_PER_RULE_HOUR * DOMAIN_CANDIDATE_MULTIPLIER;
const MAX_DOMAIN_LEN: usize = 128;

const VIRTUAL_OUTBOUNDS: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"];
const MIXED_LIVE_SNAPSHOT_STALE_AFTER: Duration = Duration::from_secs(5);
const DASHBOARD_LOCAL_LEASE_DURATION: Duration = Duration::from_secs(10);

pub fn traffic_stats_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(|p| p.join("traffic_stats.json"))
        .unwrap_or_else(|| PathBuf::from("traffic_stats.json"))
}

fn traffic_stats_delta_path(base_path: &Path) -> PathBuf {
    base_path.with_extension("delta.json")
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

pub fn current_utc_hour_epoch() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    secs / 3600
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficCounter {
    #[serde(default)]
    pub upload_bytes: u64,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub connections: u64,
}

impl TrafficCounter {
    fn add_delta(&mut self, up: u64, down: u64, conns: u64) {
        self.upload_bytes = self.upload_bytes.saturating_add(up);
        self.download_bytes = self.download_bytes.saturating_add(down);
        self.connections = self.connections.saturating_add(conns);
    }

    fn is_zero(&self) -> bool {
        self.upload_bytes == 0 && self.download_bytes == 0 && self.connections == 0
    }

    fn has_bytes(&self) -> bool {
        self.upload_bytes > 0 || self.download_bytes > 0
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppBucketEntry {
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub exe_path: String,
    #[serde(default)]
    pub total: TrafficCounter,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleBucketEntry {
    #[serde(default)]
    pub rule_name: String,
    #[serde(default)]
    pub total: TrafficCounter,
    #[serde(default)]
    pub apps: HashMap<String, AppBucketEntry>,
    #[serde(default)]
    pub domains: HashMap<String, TrafficCounter>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HourBucket {
    pub hour_epoch: i64,
    #[serde(default)]
    pub total: TrafficCounter,
    #[serde(default)]
    pub rules: HashMap<String, RuleBucketEntry>,
    #[serde(default)]
    pub proxies: HashMap<String, TrafficCounter>,
    #[serde(default)]
    pub domains: HashMap<String, TrafficCounter>,
    #[serde(skip)]
    revision: u64,
    #[serde(skip)]
    domain_caps_enforced: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HourCacheFingerprint {
    revision: u64,
    total_up: u64,
    total_down: u64,
    total_conns: u64,
    rules_len: usize,
    proxies_len: usize,
    domains_len: usize,
}

impl HourCacheFingerprint {
    fn of(bucket: &HourBucket) -> Self {
        Self {
            revision: bucket.revision,
            total_up: bucket.total.upload_bytes,
            total_down: bucket.total.download_bytes,
            total_conns: bucket.total.connections,
            rules_len: bucket.rules.len(),
            proxies_len: bucket.proxies.len(),
            domains_len: bucket.domains.len(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HourDomainCompactionCaps {
    can_trim: bool,
    can_fold: bool,
}

impl HourDomainCompactionCaps {
    fn of(hour: &HourBucket) -> Self {
        let can_trim =
            hour.domains.len() > 16 || hour.rules.values().any(|r| r.domains.len() > 4);
        let can_fold =
            hour.domains.len() > 1 || hour.rules.values().any(|r| !r.domains.is_empty());
        Self { can_trim, can_fold }
    }

    fn can_compact(self, pass: DomainCompactionPass) -> bool {
        match pass {
            DomainCompactionPass::Trimmed => self.can_trim,
            DomainCompactionPass::Folded => self.can_fold,
        }
    }
}

struct CachedHourJson {
    fingerprint: HourCacheFingerprint,
    compaction_caps: HourDomainCompactionCaps,
    json: String,
}

#[derive(Default)]
struct TrafficPersistState {
    cached_hours: BTreeMap<i64, CachedHourJson>,
    persisted_generation: u64,
    base_checkpoint_hour: Option<i64>,
    delta_epochs: BTreeSet<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedTrafficStats {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    generation: u64,
    #[serde(default)]
    hours: Vec<HourBucket>,
}

#[cfg(test)]
#[derive(Serialize)]
struct PersistedTrafficStatsRef<'a> {
    schema_version: u32,
    hours: &'a [HourBucket],
}

impl Default for PersistedTrafficStats {
    fn default() -> Self {
        Self {
            schema_version: TRAFFIC_STATS_SCHEMA_VERSION,
            generation: 0,
            hours: Vec::new(),
        }
    }
}

fn default_schema_version() -> u32 {
    TRAFFIC_STATS_SCHEMA_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlowOutbound {
    Proxy(String),
    Excluded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlowLiveOutbound {
    Proxy(String),
    Direct,
    Block,
    Unknown,
}

impl FlowLiveOutbound {
    fn kind(&self) -> LiveLaneOutboundKind {
        match self {
            Self::Proxy(_) => LiveLaneOutboundKind::Proxy,
            Self::Direct => LiveLaneOutboundKind::Direct,
            Self::Block => LiveLaneOutboundKind::Block,
            Self::Unknown => LiveLaneOutboundKind::Unknown,
        }
    }

    fn proxy_name(&self) -> Option<String> {
        match self {
            Self::Proxy(name) if !name.is_empty() => Some(name.clone()),
            _ => None,
        }
    }

    fn rank(&self) -> u8 {
        match self {
            Self::Block => 3,
            Self::Proxy(_) => 2,
            Self::Direct => 1,
            Self::Unknown => 0,
        }
    }
}

fn should_replace_live_outbound(
    current: Option<(u64, &FlowLiveOutbound)>,
    candidate_bytes: u64,
    candidate: &FlowLiveOutbound,
) -> bool {
    let Some((cur_bytes, cur)) = current else {
        return true;
    };
    let cur_known = !matches!(cur, FlowLiveOutbound::Unknown);
    let cand_known = !matches!(candidate, FlowLiveOutbound::Unknown);
    if cand_known != cur_known {
        return cand_known;
    }
    if candidate_bytes != cur_bytes {
        return candidate_bytes > cur_bytes;
    }
    let cand_rank = candidate.rank();
    let cur_rank = cur.rank();
    if cand_rank != cur_rank {
        return cand_rank > cur_rank;
    }
    match (candidate, cur) {
        (FlowLiveOutbound::Proxy(cand_name), FlowLiveOutbound::Proxy(cur_name)) => {
            cand_name < cur_name
        }
        _ => false,
    }
}

fn should_replace_best_proxy(
    current: Option<(u64, &str)>,
    candidate_bytes: u64,
    candidate_name: &str,
) -> bool {
    if candidate_name.is_empty() {
        return false;
    }
    let Some((cur_bytes, cur_name)) = current else {
        return true;
    };
    if candidate_bytes != cur_bytes {
        candidate_bytes > cur_bytes
    } else {
        candidate_name < cur_name
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LiveFlowSummary {
    conn_count: usize,
    proxied_count: usize,
    direct_count: usize,
    blocked_count: usize,
    best_bytes: u64,
    best_outbound: FlowLiveOutbound,
    best_proxy: Option<(u64, String)>,
}

impl LiveFlowSummary {
    fn single(conn_bytes: u64, outbound: FlowLiveOutbound) -> Self {
        let mut summary = Self {
            conn_count: 0,
            proxied_count: 0,
            direct_count: 0,
            blocked_count: 0,
            best_bytes: 0,
            best_outbound: FlowLiveOutbound::Unknown,
            best_proxy: None,
        };
        summary.add_conn(conn_bytes, outbound);
        summary
    }

    fn add_conn(&mut self, conn_bytes: u64, outbound: FlowLiveOutbound) {
        let is_first = self.conn_count == 0;
        self.conn_count += 1;
        match &outbound {
            FlowLiveOutbound::Proxy(name) => {
                self.proxied_count += 1;
                if should_replace_best_proxy(
                    self.best_proxy.as_ref().map(|(b, n)| (*b, n.as_str())),
                    conn_bytes,
                    name.as_str(),
                ) {
                    self.best_proxy = Some((conn_bytes, name.clone()));
                }
            }
            FlowLiveOutbound::Direct => self.direct_count += 1,
            FlowLiveOutbound::Block => self.blocked_count += 1,
            FlowLiveOutbound::Unknown => {}
        }
        if is_first
            || should_replace_live_outbound(
                Some((self.best_bytes, &self.best_outbound)),
                conn_bytes,
                &outbound,
            )
        {
            self.best_bytes = conn_bytes;
            self.best_outbound = outbound;
        }
    }
}

#[derive(Debug, Clone, Default)]
struct RoutingContext {
    mihomo_mode: MihomoMode,
    proxies_snap: Option<Arc<MihomoProxiesSnapshot>>,
    custom_proxies: Arc<Vec<ProxyServerConfig>>,
}

#[derive(Debug)]
pub struct FlowByteCounters {
    pub up: AtomicU64,
    pub down: AtomicU64,
}

impl FlowByteCounters {
    fn new() -> Self {
        Self {
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn add_up(&self, bytes: u64) {
        if bytes > 0 {
            self.up.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn add_down(&self, bytes: u64) {
        if bytes > 0 {
            self.down.fetch_add(bytes, Ordering::Relaxed);
        }
    }
}

#[derive(Debug)]
struct ActiveRelayFlow {
    flow_id: u64,
    proto: FlowProto,
    rule_key: String,
    rule_name: String,
    app_key: String,
    app_name: String,
    exe_path: String,
    mihomo_target: Option<String>,
    kill_switch: bool,
    domain: Option<String>,
    mihomo_domain: RwLock<Option<String>>,
    counters: Arc<FlowByteCounters>,
    committed_up: AtomicU64,
    committed_down: AtomicU64,
    connection_counted: AtomicBool,
    udp_seen_by_mihomo: AtomicBool,
    outbound: RwLock<Option<FlowOutbound>>,
    external_proxy_name: RwLock<Option<String>>,
    commit_lock: Mutex<()>,
}

#[derive(Debug, Clone, Default)]
struct MixedConnTracker {
    last_up: u64,
    last_down: u64,
    counted: bool,
}

/// Ephemeral loopback metadata, kept inside the service and never serialized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalFlow {
    pub family: crate::mihomo::LoopbackIpFamily,
    pub source: u16,
    pub listener: Option<u16>,
    pub kind: LiveLaneOutboundKind,
    pub outbound: Option<String>,
}

#[derive(Debug, Default)]
struct MixedLiveSnapshotState {
    local: Vec<(Option<Uuid>, LocalFlow)>,
    dashboard_local_until: Option<Instant>,
    /// Count of ALL currently open Mixed Port / WSL Mixed Port connections from the latest
    /// successful Mihomo `/connections` poll (including `DIRECT`, independent of proxy-only
    /// `active_mixed_conns` byte accounting).
    count: usize,
    /// WSL Mixed Port subset for the Dashboard lane map (regular Mixed Port is excluded).
    wsl_count: usize,
    wsl_proxied_count: usize,
    wsl_direct_count: usize,
    wsl_blocked_count: usize,
    wsl_upload_bytes: u64,
    wsl_download_bytes: u64,
    wsl_outbound: Option<String>,
    wsl_proxy_outbound: Option<String>,
    wsl_outbound_kind: Option<LiveLaneOutboundKind>,
    last_success_at: Option<Instant>,
    failing_since: Option<Instant>,
}

pub struct FlowTrafficGuard {
    collector: Arc<TrafficStatsCollector>,
    proto: FlowProto,
    local_port: Option<u16>,
    flow_id: u64,
    flow: Arc<ActiveRelayFlow>,
    finished: bool,
}

impl FlowTrafficGuard {
    pub fn counters(&self) -> Arc<FlowByteCounters> {
        Arc::clone(&self.flow.counters)
    }

    #[inline]
    pub fn add_up(&self, bytes: u64) {
        self.flow.counters.add_up(bytes);
    }

    #[inline]
    pub fn add_down(&self, bytes: u64) {
        self.flow.counters.add_down(bytes);
    }

    pub fn mark_external_proxy(&self, proxy_name: impl Into<String>) {
        *self.flow.external_proxy_name.write().unwrap() = Some(proxy_name.into());
    }
}

impl Drop for FlowTrafficGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            self.collector
                .finish_flow(self.proto, self.local_port, self.flow_id, &self.flow);
        }
    }
}

pub struct TrafficStatsCollector {
    storage_path: Option<PathBuf>,
    buckets: Mutex<BTreeMap<i64, HourBucket>>,
    active_flows: DashMap<(FlowProto, u16), Arc<ActiveRelayFlow>>,
    live_flows: DashMap<u64, Arc<ActiveRelayFlow>>,
    active_mixed_conns: Mutex<HashMap<String, MixedConnTracker>>,
    mixed_live_state: Mutex<MixedLiveSnapshotState>,
    active_udp_conns: Mutex<HashMap<String, MixedConnTracker>>,
    routing_context: RwLock<RoutingContext>,
    custom_listener_names: RwLock<HashMap<Uuid, String>>,
    profile_names: RwLock<HashMap<Uuid, String>>,
    next_flow_id: AtomicU64,
    clear_epoch: AtomicU64,
    live_outbounds: RwLock<HashMap<u64, LiveFlowSummary>>,
    dirty: AtomicBool,
    persist_state: Mutex<TrafficPersistState>,
}

impl TrafficStatsCollector {
    pub fn new_in_memory() -> Arc<Self> {
        Arc::new(Self {
            storage_path: None,
            buckets: Mutex::new(BTreeMap::new()),
            active_flows: DashMap::new(),
            live_flows: DashMap::new(),
            active_mixed_conns: Mutex::new(HashMap::new()),
            mixed_live_state: Mutex::new(MixedLiveSnapshotState::default()),
            active_udp_conns: Mutex::new(HashMap::new()),
            routing_context: RwLock::new(RoutingContext::default()),
            custom_listener_names: RwLock::new(HashMap::new()),
            profile_names: RwLock::new(HashMap::new()),
            next_flow_id: AtomicU64::new(1),
            clear_epoch: AtomicU64::new(0),
            live_outbounds: RwLock::new(HashMap::new()),
            dirty: AtomicBool::new(false),
            persist_state: Mutex::new(TrafficPersistState::default()),
        })
    }

    pub fn load_or_new(path: PathBuf) -> Arc<Self> {
        let mut map = BTreeMap::new();
        let min_hour = current_utc_hour_epoch() - TRAFFIC_RETENTION_HOURS;
        let mut base_gen = 0u64;
        if let Some(parsed) = read_persisted_stats_file(&path) {
            base_gen = parsed.generation;
            for hour in parsed.hours {
                if hour.hour_epoch >= min_hour && !hour.total.is_zero() {
                    map.insert(hour.hour_epoch, hour);
                }
            }
        }
        let mut persisted_generation = base_gen;
        let delta_path = traffic_stats_delta_path(&path);
        if let Some(delta) = read_persisted_stats_file(&delta_path) {
            if delta.generation > base_gen {
                persisted_generation = delta.generation;
                for hour in delta.hours {
                    if hour.hour_epoch >= min_hour && !hour.total.is_zero() {
                        map.insert(hour.hour_epoch, hour);
                    }
                }
            }
        }
        Arc::new(Self {
            storage_path: Some(path),
            buckets: Mutex::new(map),
            active_flows: DashMap::new(),
            live_flows: DashMap::new(),
            active_mixed_conns: Mutex::new(HashMap::new()),
            mixed_live_state: Mutex::new(MixedLiveSnapshotState::default()),
            active_udp_conns: Mutex::new(HashMap::new()),
            routing_context: RwLock::new(RoutingContext::default()),
            custom_listener_names: RwLock::new(HashMap::new()),
            profile_names: RwLock::new(HashMap::new()),
            next_flow_id: AtomicU64::new(1),
            clear_epoch: AtomicU64::new(0),
            live_outbounds: RwLock::new(HashMap::new()),
            dirty: AtomicBool::new(false),
            persist_state: Mutex::new(TrafficPersistState {
                persisted_generation,
                ..Default::default()
            }),
        })
    }

    pub fn update_routing_context(
        &self,
        mihomo_mode: MihomoMode,
        proxies_snap: Option<Arc<MihomoProxiesSnapshot>>,
        custom_proxies: Arc<Vec<ProxyServerConfig>>,
    ) {
        {
            let ctx = self.routing_context.read().unwrap();
            let same_proxies_snap = match (&ctx.proxies_snap, &proxies_snap) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            };
            if ctx.mihomo_mode == mihomo_mode
                && same_proxies_snap
                && Arc::ptr_eq(&ctx.custom_proxies, &custom_proxies)
            {
                return;
            }
        }
        let mut ctx = self.routing_context.write().unwrap();
        ctx.mihomo_mode = mihomo_mode;
        ctx.proxies_snap = proxies_snap;
        ctx.custom_proxies = custom_proxies;
    }

    pub fn clear_cached_proxies_snapshot(&self) {
        self.routing_context.write().unwrap().proxies_snap = None;
    }

    pub fn update_custom_listener_names(&self, names: HashMap<Uuid, String>) {
        *self.custom_listener_names.write().unwrap() = names;
    }

    pub fn update_profile_names(&self, names: HashMap<Uuid, String>) {
        *self.profile_names.write().unwrap() = names;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_flow(
        self: &Arc<Self>,
        proto: FlowProto,
        local_port: Option<u16>,
        rule_key: String,
        rule_name: String,
        app_key: String,
        app_name: String,
        exe_path: String,
        mihomo_target: Option<String>,
        kill_switch: bool,
        domain: Option<String>,
    ) -> FlowTrafficGuard {
        let flow_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let default_rule_id_str = DEFAULT_POLICY_RULE_ID.to_string();
        let (rule_key, rule_name) =
            if rule_key == TRAFFIC_DEFAULT_POLICY_KEY || rule_key == default_rule_id_str {
                (
                    TRAFFIC_DEFAULT_POLICY_KEY.to_string(),
                    TRAFFIC_DEFAULT_POLICY_KEY.to_string(),
                )
            } else {
                (rule_key, rule_name)
            };
        let normalized_domain = normalize_optional_domain(domain);
        let flow = Arc::new(ActiveRelayFlow {
            flow_id,
            proto,
            rule_key,
            rule_name,
            app_key,
            app_name,
            exe_path,
            mihomo_target,
            kill_switch,
            domain: normalized_domain,
            mihomo_domain: RwLock::new(None),
            counters: Arc::new(FlowByteCounters::new()),
            committed_up: AtomicU64::new(0),
            committed_down: AtomicU64::new(0),
            connection_counted: AtomicBool::new(false),
            udp_seen_by_mihomo: AtomicBool::new(false),
            outbound: RwLock::new(None),
            external_proxy_name: RwLock::new(None),
            commit_lock: Mutex::new(()),
        });
        self.live_flows.insert(flow_id, Arc::clone(&flow));
        if let Some(port) = local_port.filter(|&p| p > 0) {
            self.active_flows.insert((proto, port), Arc::clone(&flow));
        }
        FlowTrafficGuard {
            collector: Arc::clone(self),
            proto,
            local_port,
            flow_id,
            flow,
            finished: false,
        }
    }

    pub fn has_active_flows(&self) -> bool {
        !self.active_flows.is_empty()
    }

    pub fn has_unconfirmed_active_flows(&self) -> bool {
        self.active_flows.iter().any(|entry| {
            let (proto, _) = *entry.key();
            let flow = entry.value();
            match proto {
                FlowProto::Tcp => flow.outbound.read().unwrap().is_none(),
                FlowProto::Udp => true,
            }
        })
    }

    pub fn has_active_mixed_conns(&self) -> bool {
        !self.active_mixed_conns.lock().unwrap().is_empty()
            || self.mixed_live_state.lock().unwrap().count > 0
    }

    /// Returns `(active_connections, active_apps)`:
    /// - `active_connections`: `Some(transparent_relay_flows + live_mixed_conns)`, or `None` when
    ///   the mixed-port snapshot is stale/unavailable due to Mihomo `/connections` polling failure.
    /// - `active_apps`: distinct non-empty `app_key`s among live transparent-proxy flows (always
    ///   tracked locally in-process; excludes mixed-port).
    pub fn live_counts(&self) -> (Option<usize>, usize) {
        self.live_counts_at(Instant::now())
    }

    pub(crate) fn live_counts_at(&self, now: Instant) -> (Option<usize>, usize) {
        let (mixed_count, live_snap_stale) = {
            let state = self.mixed_live_state.lock().unwrap();
            let mixed_stale = Self::is_mixed_state_stale(&state, now);
            let snap_stale = state.last_success_at.is_some_and(|ts| {
                now.saturating_duration_since(ts) >= MIXED_LIVE_SNAPSHOT_STALE_AFTER
            });
            (if mixed_stale { None } else { Some(state.count) }, snap_stale)
        };
        let live_outbounds = self.live_outbounds.read().unwrap();
        let mut active_relay_conns = 0usize;
        let mut apps: HashSet<String> = HashSet::new();
        for entry in self.live_flows.iter() {
            let flow = entry.value();
            let is_external = flow.external_proxy_name.read().unwrap().is_some();
            let count = if !is_external && !live_snap_stale {
                live_outbounds
                    .get(&flow.flow_id)
                    .map(|s| s.conn_count)
                    .unwrap_or(1)
            } else {
                1
            };
            active_relay_conns += count;
            let app_key = flow.app_key.as_str();
            if !app_key.is_empty() {
                apps.insert(app_key.to_string());
            }
        }
        drop(live_outbounds);
        (mixed_count.map(|m| active_relay_conns + m), apps.len())
    }

    fn is_mixed_state_stale(state: &MixedLiveSnapshotState, now: Instant) -> bool {
        if state.count > 0 {
            state
                .last_success_at
                .map(|ts| now.saturating_duration_since(ts) >= MIXED_LIVE_SNAPSHOT_STALE_AFTER)
                .unwrap_or(true)
        } else if let Some(failing_since) = state.failing_since {
            now.saturating_duration_since(failing_since) >= MIXED_LIVE_SNAPSHOT_STALE_AFTER
        } else {
            false
        }
    }

    /// Aggregates active transparent-proxy flows (grouped by rule, or per-app for default-policy
    /// and CLI-run sentinels) plus fresh WSL mixed-port connections (excluding regular Mixed Port).
    pub fn live_app_lanes(&self) -> Vec<LiveAppLane> {
        self.live_app_lanes_at(Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn touch_dashboard_local_lease_at(&self, now: Instant) {
        let mut state = self.mixed_live_state.lock().unwrap();
        state.dashboard_local_until = Some(now + DASHBOARD_LOCAL_LEASE_DURATION);
    }

    fn is_dashboard_local_lease_active(state: &MixedLiveSnapshotState, now: Instant) -> bool {
        state
            .dashboard_local_until
            .is_some_and(|until| now < until)
    }

    pub(crate) fn local_outbounds(
        &self,
        listeners: &[antlane_common::CustomListenerConfig],
    ) -> Vec<LocalFlow> {
        self.local_outbounds_at(listeners, Instant::now())
    }

    pub(crate) fn local_outbounds_at(
        &self,
        listeners: &[antlane_common::CustomListenerConfig],
        now: Instant,
    ) -> Vec<LocalFlow> {
        let mut state = self.mixed_live_state.lock().unwrap();
        let was_active = Self::is_dashboard_local_lease_active(&state, now);
        state.dashboard_local_until = Some(now + DASHBOARD_LOCAL_LEASE_DURATION);
        if !was_active || state.failing_since.is_some() || Self::is_mixed_state_stale(&state, now) {
            state.local.clear();
            return Vec::new();
        }
        // Some controller responses identify a custom listener by its UUID only.
        // Never match a missing or changed custom port against the main Mixed port.
        let ports: HashMap<_, _> = listeners
            .iter()
            .filter(|l| l.enabled && l.port != 0)
            .map(|l| (l.id, l.port))
            .collect();
        state
            .local
            .iter()
            .filter_map(|(id, flow)| {
                let mut flow = flow.clone();
                if let Some(id) = id {
                    let port = *ports.get(id)?;
                    if flow.listener.is_some_and(|p| p != port) {
                        return None;
                    }
                    flow.listener = Some(port);
                }
                Some(flow)
            })
            .collect()
    }

    pub(crate) fn live_app_lanes_at(&self, now: Instant) -> Vec<LiveAppLane> {
        let live_snap_stale = {
            let state = self.mixed_live_state.lock().unwrap();
            state.last_success_at.is_some_and(|ts| {
                now.saturating_duration_since(ts) >= MIXED_LIVE_SNAPSHOT_STALE_AFTER
            })
        };
        let live_outbounds = self.live_outbounds.read().unwrap();
        let mut lanes: HashMap<
            String,
            (
                LiveAppLane,
                Option<(u64, FlowLiveOutbound)>,
                Option<(u64, String)>,
            ),
        > = HashMap::new();
        for entry in self.live_flows.iter() {
            let flow = entry.value();
            let id = if flow.rule_key == TRAFFIC_DEFAULT_POLICY_KEY
                || flow.rule_key == TRAFFIC_RUN_SESSION_KEY
            {
                if !flow.app_key.is_empty() {
                    format!("{}:{}", flow.rule_key, flow.app_key)
                } else {
                    flow.rule_key.clone()
                }
            } else {
                flow.rule_key.clone()
            };
            let up = flow.counters.up.load(Ordering::Relaxed);
            let down = flow.counters.down.load(Ordering::Relaxed);
            let flow_bytes = up.saturating_add(down);
            let external_proxy = flow.external_proxy_name.read().unwrap().clone();

            let (lane, best_out, best_proxy) = lanes.entry(id.clone()).or_insert_with(|| {
                (
                    LiveAppLane {
                        id,
                        rule_key: flow.rule_key.clone(),
                        rule_name: flow.rule_name.clone(),
                        app_name: flow.app_name.clone(),
                        exe_path: flow.exe_path.clone(),
                        mihomo_target: flow.mihomo_target.clone(),
                        kill_switch: flow.kill_switch,
                        active_connections: 0,
                        proxied_connections: Some(0),
                        direct_connections: Some(0),
                        blocked_connections: Some(0),
                        upload_bytes: 0,
                        download_bytes: 0,
                        outbound: None,
                        outbound_kind: None,
                    },
                    None,
                    None,
                )
            });
            lane.upload_bytes = lane.upload_bytes.saturating_add(up);
            lane.download_bytes = lane.download_bytes.saturating_add(down);
            lane.kill_switch |= flow.kill_switch;
            if lane.exe_path.is_empty() && !flow.exe_path.is_empty() {
                lane.exe_path = flow.exe_path.clone();
            }
            if lane.app_name.is_empty() && !flow.app_name.is_empty() {
                lane.app_name = flow.app_name.clone();
            }
            if lane.mihomo_target.is_none() && flow.mihomo_target.is_some() {
                lane.mihomo_target = flow.mihomo_target.clone();
            }

            if let Some(ext_name) = external_proxy {
                lane.active_connections += 1;
                *lane.proxied_connections.get_or_insert(0) += 1;
                if should_replace_best_proxy(
                    best_proxy.as_ref().map(|(b, n)| (*b, n.as_str())),
                    flow_bytes,
                    ext_name.as_str(),
                ) {
                    *best_proxy = Some((flow_bytes, ext_name.clone()));
                }
                let live_out = FlowLiveOutbound::Proxy(ext_name);
                if should_replace_live_outbound(
                    best_out.as_ref().map(|(b, v)| (*b, v)),
                    flow_bytes,
                    &live_out,
                ) {
                    *best_out = Some((flow_bytes, live_out));
                }
            } else if !live_snap_stale {
                if let Some(summary) = live_outbounds.get(&flow.flow_id) {
                    lane.active_connections += summary.conn_count;
                    *lane.proxied_connections.get_or_insert(0) += summary.proxied_count;
                    *lane.direct_connections.get_or_insert(0) += summary.direct_count;
                    *lane.blocked_connections.get_or_insert(0) += summary.blocked_count;
                    // Multiplexed UDP relays accumulate bytes from closed destinations in
                    // `flow.counters`, so UDP must always use per-connection snapshot weights.
                    let use_flow_bytes = flow.proto == FlowProto::Tcp;
                    let best_bytes = if use_flow_bytes {
                        flow_bytes
                    } else {
                        summary.best_bytes
                    };
                    if let Some((proxy_bytes, ref name)) = summary.best_proxy {
                        let eff_proxy_bytes = if use_flow_bytes {
                            flow_bytes
                        } else {
                            proxy_bytes
                        };
                        if should_replace_best_proxy(
                            best_proxy.as_ref().map(|(b, n)| (*b, n.as_str())),
                            eff_proxy_bytes,
                            name.as_str(),
                        ) {
                            *best_proxy = Some((eff_proxy_bytes, name.clone()));
                        }
                    }
                    if should_replace_live_outbound(
                        best_out.as_ref().map(|(b, v)| (*b, v)),
                        best_bytes,
                        &summary.best_outbound,
                    ) {
                        *best_out = Some((best_bytes, summary.best_outbound.clone()));
                    }
                } else {
                    lane.active_connections += 1;
                    let live_out = FlowLiveOutbound::Unknown;
                    if should_replace_live_outbound(
                        best_out.as_ref().map(|(b, v)| (*b, v)),
                        flow_bytes,
                        &live_out,
                    ) {
                        *best_out = Some((flow_bytes, live_out));
                    }
                }
            } else {
                lane.active_connections += 1;
                let live_out = FlowLiveOutbound::Unknown;
                if should_replace_live_outbound(
                    best_out.as_ref().map(|(b, v)| (*b, v)),
                    flow_bytes,
                    &live_out,
                ) {
                    *best_out = Some((flow_bytes, live_out));
                }
            }
        }
        drop(live_outbounds);

        {
            let state = self.mixed_live_state.lock().unwrap();
            if !Self::is_mixed_state_stale(&state, now) && state.wsl_count > 0 {
                let (lane, best_out, best_proxy) = lanes
                    .entry(TRAFFIC_WSL_PROXY_KEY.to_string())
                    .or_insert_with(|| {
                        (
                            LiveAppLane {
                                id: TRAFFIC_WSL_PROXY_KEY.to_string(),
                                rule_key: TRAFFIC_WSL_PROXY_KEY.to_string(),
                                rule_name: TRAFFIC_WSL_PROXY_KEY.to_string(),
                                app_name: "WSL 2".to_string(),
                                exe_path: String::new(),
                                mihomo_target: None,
                                kill_switch: false,
                                active_connections: 0,
                                proxied_connections: Some(0),
                                direct_connections: Some(0),
                                blocked_connections: Some(0),
                                upload_bytes: 0,
                                download_bytes: 0,
                                outbound: None,
                                outbound_kind: None,
                            },
                            None,
                            None,
                        )
                    });
                lane.active_connections += state.wsl_count;
                *lane.proxied_connections.get_or_insert(0) += state.wsl_proxied_count;
                *lane.direct_connections.get_or_insert(0) += state.wsl_direct_count;
                *lane.blocked_connections.get_or_insert(0) += state.wsl_blocked_count;
                lane.upload_bytes = lane.upload_bytes.saturating_add(state.wsl_upload_bytes);
                lane.download_bytes = lane.download_bytes.saturating_add(state.wsl_download_bytes);
                let wsl_bytes = state
                    .wsl_upload_bytes
                    .saturating_add(state.wsl_download_bytes);
                if let Some(ref name) = state.wsl_proxy_outbound {
                    if should_replace_best_proxy(
                        best_proxy.as_ref().map(|(b, n)| (*b, n.as_str())),
                        wsl_bytes,
                        name.as_str(),
                    ) {
                        *best_proxy = Some((wsl_bytes, name.clone()));
                    }
                }
                let wsl_live = match (state.wsl_outbound_kind, state.wsl_outbound.as_deref()) {
                    (Some(LiveLaneOutboundKind::Block), _) => FlowLiveOutbound::Block,
                    (Some(LiveLaneOutboundKind::Direct), _) => FlowLiveOutbound::Direct,
                    (Some(LiveLaneOutboundKind::Proxy), Some(name)) if !name.is_empty() => {
                        FlowLiveOutbound::Proxy(name.to_string())
                    }
                    (None, Some(name)) if !name.is_empty() => {
                        FlowLiveOutbound::Proxy(name.to_string())
                    }
                    _ => FlowLiveOutbound::Unknown,
                };
                if should_replace_live_outbound(
                    best_out.as_ref().map(|(b, v)| (*b, v)),
                    wsl_bytes,
                    &wsl_live,
                ) {
                    *best_out = Some((wsl_bytes, wsl_live));
                }
            }
        }

        let mut list: Vec<LiveAppLane> = lanes
            .into_values()
            .map(|(mut lane, best_out, best_proxy)| {
                if let Some((_, winner)) = best_out {
                    lane.outbound_kind = Some(winner.kind());
                    lane.outbound = winner.proxy_name().or_else(|| best_proxy.map(|(_, n)| n));
                } else {
                    lane.outbound_kind = Some(LiveLaneOutboundKind::Unknown);
                    lane.outbound = best_proxy.map(|(_, n)| n);
                }
                lane
            })
            .collect();
        list.sort_by(|a, b| {
            b.active_connections
                .cmp(&a.active_connections)
                .then_with(|| {
                    b.upload_bytes
                        .saturating_add(b.download_bytes)
                        .cmp(&a.upload_bytes.saturating_add(a.download_bytes))
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        list
    }

    pub fn record_mihomo_poll_failure(&self, mixed_listener_active: bool) {
        self.record_mihomo_poll_failure_at(mixed_listener_active, Instant::now());
    }

    pub(crate) fn record_mihomo_poll_failure_at(&self, mixed_listener_active: bool, now: Instant) {
        let mut state = self.mixed_live_state.lock().unwrap();
        state.local.clear();
        if mixed_listener_active || state.count > 0 {
            state.failing_since.get_or_insert(now);
        } else {
            state.failing_since = None;
        }
    }

    pub fn clear_mixed_poll_failure_if_idle(&self) {
        let mut state = self.mixed_live_state.lock().unwrap();
        if state.count == 0 {
            state.failing_since = None;
        }
    }

    pub fn clear_mihomo_tracked_conns(&self) {
        self.live_outbounds.write().unwrap().clear();
        self.active_mixed_conns.lock().unwrap().clear();
        self.active_udp_conns.lock().unwrap().clear();
        *self.mixed_live_state.lock().unwrap() = MixedLiveSnapshotState::default();
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }

    pub fn reconcile_mihomo_connections(
        &self,
        snapshot: &MihomoConnectionsSnapshot,
        custom_proxies: &[ProxyServerConfig],
    ) {
        self.reconcile_at_hour(snapshot, custom_proxies, current_utc_hour_epoch());
    }

    fn reconcile_at_hour(
        &self,
        snapshot: &MihomoConnectionsSnapshot,
        custom_proxies: &[ProxyServerConfig],
        hour_epoch: i64,
    ) {
        self.reconcile_at_hour_with_now(snapshot, custom_proxies, hour_epoch, Instant::now());
    }

    fn reconcile_at_hour_with_now(
        &self,
        snapshot: &MihomoConnectionsSnapshot,
        custom_proxies: &[ProxyServerConfig],
        hour_epoch: i64,
        now: Instant,
    ) {
        let start_epoch = self.clear_epoch.load(Ordering::Acquire);
        let mut next_live_outbounds: HashMap<u64, LiveFlowSummary> = HashMap::new();
        let proxies_snap = self.routing_context.read().unwrap().proxies_snap.clone();
        let profile_names = self.profile_names.read().unwrap().clone();
        let mut seen_mixed_ids = HashSet::new();
        let mut seen_udp_ids = HashSet::new();
        let mut wsl_seen_count = 0usize;
        let mut wsl_proxied_count = 0usize;
        let mut wsl_direct_count = 0usize;
        let mut wsl_blocked_count = 0usize;
        let mut wsl_up = 0u64;
        let mut wsl_down = 0u64;
        let collect_dashboard_local = {
            let state = self.mixed_live_state.lock().unwrap();
            Self::is_dashboard_local_lease_active(&state, now)
        };
        let mut local = Vec::new();
        let mut wsl_live_best: Option<(u64, FlowLiveOutbound)> = None;
        let mut wsl_best_proxy: Option<(u64, String)> = None;
        let mut udp_flow_summaries: HashMap<u64, LiveFlowSummary> = HashMap::new();
        let mut pending_deltas: Vec<(
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            u64,
            u64,
            u64,
        )> = Vec::new();

        for conn in &snapshot.connections {
            let is_wsl = conn
                .metadata
                .inbound_name
                .starts_with(antlane_common::WSL_MIXED_LISTENER_PREFIX);
            let custom_listener_id =
                parse_custom_listener_mihomo_name(&conn.metadata.inbound_name);
            if conn.metadata.inbound_name == MIXED_PORT_LISTENER_NAME
                || is_wsl
                || custom_listener_id.is_some()
            {
                seen_mixed_ids.insert(conn.id.clone());
                if collect_dashboard_local && !is_wsl && conn.metadata.network == "tcp" {
                    if let (Some(family), Some(source)) = (
                        conn.metadata.local_source_family,
                        conn.metadata.source_port.filter(|p| *p != 0),
                    ) {
                        let route = classify_mihomo_chain_live_outbound_with_profiles(
                            &conn.chains,
                            proxies_snap.as_deref(),
                            custom_proxies,
                            &profile_names,
                        );
                        let listener = conn.metadata.inbound_port.filter(|p| *p != 0);
                        local.push((
                            custom_listener_id,
                            LocalFlow {
                                family,
                                source,
                                listener,
                                kind: route.kind(),
                                outbound: route.proxy_name(),
                            },
                        ));
                    }
                }
                if is_wsl {
                    wsl_seen_count += 1;
                    wsl_up = wsl_up.saturating_add(conn.upload);
                    wsl_down = wsl_down.saturating_add(conn.download);
                    let live_out = classify_mihomo_chain_live_outbound_with_profiles(
                        &conn.chains,
                        proxies_snap.as_deref(),
                        custom_proxies,
                        &profile_names,
                    );
                    let conn_bytes = conn.upload.saturating_add(conn.download);
                    match &live_out {
                        FlowLiveOutbound::Proxy(name) => {
                            wsl_proxied_count += 1;
                            if should_replace_best_proxy(
                                wsl_best_proxy.as_ref().map(|(b, n)| (*b, n.as_str())),
                                conn_bytes,
                                name.as_str(),
                            ) {
                                wsl_best_proxy = Some((conn_bytes, name.clone()));
                            }
                        }
                        FlowLiveOutbound::Direct => wsl_direct_count += 1,
                        FlowLiveOutbound::Block => wsl_blocked_count += 1,
                        FlowLiveOutbound::Unknown => {}
                    }
                    if should_replace_live_outbound(
                        wsl_live_best.as_ref().map(|(b, v)| (*b, v)),
                        conn_bytes,
                        &live_out,
                    ) {
                        wsl_live_best = Some((conn_bytes, live_out));
                    }
                }
                let Some(proxy_name) = classify_mihomo_chains_with_profiles(
                    &conn.chains,
                    proxies_snap.as_deref(),
                    custom_proxies,
                    &profile_names,
                ) else {
                    continue;
                };
                let mut mixed_guard = self.active_mixed_conns.lock().unwrap();
                let entry = mixed_guard.entry(conn.id.clone()).or_default();
                let delta_up = conn.upload.saturating_sub(entry.last_up);
                let delta_down = conn.download.saturating_sub(entry.last_down);
                if conn.upload > entry.last_up {
                    entry.last_up = conn.upload;
                }
                if conn.download > entry.last_down {
                    entry.last_down = conn.download;
                }
                let has_bytes = entry.last_up > 0 || entry.last_down > 0;
                let delta_conn = if has_bytes && !entry.counted {
                    entry.counted = true;
                    1
                } else {
                    0
                };
                drop(mixed_guard);

                if delta_up > 0 || delta_down > 0 || delta_conn > 0 {
                    let (rule_key, rule_name, app_key, app_name) =
                        if let Some(listener_id) = custom_listener_id {
                            let key = traffic_custom_listener_key(listener_id);
                            let display_name = self
                                .custom_listener_names
                                .read()
                                .unwrap()
                                .get(&listener_id)
                                .map(|s| s.trim())
                                .filter(|s| !s.is_empty())
                                .map(ToString::to_string)
                                .unwrap_or_else(|| key.clone());
                            (key.clone(), display_name.clone(), key, display_name)
                        } else if is_wsl {
                            (
                                TRAFFIC_WSL_PROXY_KEY.to_string(),
                                TRAFFIC_WSL_PROXY_KEY.to_string(),
                                TRAFFIC_WSL_PROXY_KEY.to_string(),
                                "WSL 2".to_string(),
                            )
                        } else {
                            (
                                TRAFFIC_MIXED_PORT_KEY.to_string(),
                                TRAFFIC_MIXED_PORT_KEY.to_string(),
                                TRAFFIC_MIXED_PORT_KEY.to_string(),
                                TRAFFIC_MIXED_PORT_KEY.to_string(),
                            )
                        };
                    let domain_key = normalize_traffic_domain(Some(conn.metadata.host.as_str()));
                    pending_deltas.push((
                        rule_key,
                        rule_name,
                        app_key,
                        app_name,
                        String::new(),
                        proxy_name,
                        domain_key,
                        delta_up,
                        delta_down,
                        delta_conn,
                    ));
                }
                continue;
            }

            let proto = match conn.metadata.network.as_str() {
                "tcp" => Some(FlowProto::Tcp),
                "udp" => Some(FlowProto::Udp),
                _ => None,
            };

            let matched_flow = proto
                .zip(conn.metadata.source_port)
                .and_then(|(p, port)| self.active_flows.get(&(p, port)).map(|e| Arc::clone(e.value())));

            if let Some(flow) = matched_flow {
                if proto == Some(FlowProto::Udp) {
                    flow.udp_seen_by_mihomo.store(true, Ordering::Release);
                    seen_udp_ids.insert(conn.id.clone());
                    let live_out = classify_mihomo_chain_live_outbound_with_profiles(
                        &conn.chains,
                        proxies_snap.as_deref(),
                        custom_proxies,
                        &profile_names,
                    );
                    let conn_bytes = conn.upload.saturating_add(conn.download);
                    match udp_flow_summaries.get_mut(&flow.flow_id) {
                        Some(summary) => summary.add_conn(conn_bytes, live_out),
                        None => {
                            udp_flow_summaries
                                .insert(flow.flow_id, LiveFlowSummary::single(conn_bytes, live_out));
                        }
                    }
                    let Some(proxy_name) = classify_mihomo_chains_with_profiles(
                        &conn.chains,
                        proxies_snap.as_deref(),
                        custom_proxies,
                        &profile_names,
                    ) else {
                        continue;
                    };
                    let mut udp_guard = self.active_udp_conns.lock().unwrap();
                    let entry = udp_guard.entry(conn.id.clone()).or_default();
                    let delta_up = conn.upload.saturating_sub(entry.last_up);
                    let delta_down = conn.download.saturating_sub(entry.last_down);
                    if conn.upload > entry.last_up {
                        entry.last_up = conn.upload;
                    }
                    if conn.download > entry.last_down {
                        entry.last_down = conn.download;
                    }
                    let has_bytes = entry.last_up > 0 || entry.last_down > 0;
                    let delta_conn = if has_bytes && !entry.counted {
                        entry.counted = true;
                        1
                    } else {
                        0
                    };
                    drop(udp_guard);

                    if delta_up > 0 || delta_down > 0 || delta_conn > 0 {
                        let from_conn = normalize_traffic_domain(Some(conn.metadata.host.as_str()));
                        let domain_key = if from_conn != TRAFFIC_UNRESOLVED_DOMAIN_KEY {
                            from_conn
                        } else {
                            flow.domain
                                .clone()
                                .unwrap_or_else(|| TRAFFIC_UNRESOLVED_DOMAIN_KEY.to_string())
                        };
                        pending_deltas.push((
                            flow.rule_key.clone(),
                            flow.rule_name.clone(),
                            flow.app_key.clone(),
                            flow.app_name.clone(),
                            flow.exe_path.clone(),
                            proxy_name,
                            domain_key,
                            delta_up,
                            delta_down,
                            delta_conn,
                        ));
                    }
                    continue;
                }

                let classified = classify_mihomo_chains_borrowed_with_profiles(
                    &conn.chains,
                    proxies_snap.as_deref(),
                    custom_proxies,
                    Some(&profile_names),
                );
                let live_out = classify_mihomo_chain_live_outbound_with_profiles(
                    &conn.chains,
                    proxies_snap.as_deref(),
                    custom_proxies,
                    &profile_names,
                );
                let _guard = flow.commit_lock.lock().unwrap();
                let conn_bytes = conn.upload.saturating_add(conn.download);
                next_live_outbounds
                    .insert(flow.flow_id, LiveFlowSummary::single(conn_bytes, live_out));
                match classified {
                    Some(proxy_name) => {
                        let proxy_ref = proxy_name.as_ref();
                        let needs_outbound_update = match &*flow.outbound.read().unwrap() {
                            Some(FlowOutbound::Proxy(existing)) => existing != proxy_ref,
                            _ => true,
                        };
                        if needs_outbound_update {
                            *flow.outbound.write().unwrap() =
                                Some(FlowOutbound::Proxy(proxy_ref.to_string()));
                        }
                        let cur_up = flow.counters.up.load(Ordering::Relaxed);
                        let cur_down = flow.counters.down.load(Ordering::Relaxed);
                        if cur_up == 0 && cur_down == 0 {
                            continue;
                        }
                        let prev_up = flow.committed_up.load(Ordering::Relaxed);
                        let prev_down = flow.committed_down.load(Ordering::Relaxed);
                        let already_counted = flow.connection_counted.load(Ordering::Relaxed);
                        if cur_up == prev_up && cur_down == prev_down && already_counted {
                            continue;
                        }
                        flow.committed_up.store(cur_up, Ordering::Release);
                        flow.committed_down.store(cur_down, Ordering::Release);
                        let delta_up = cur_up.saturating_sub(prev_up);
                        let delta_down = cur_down.saturating_sub(prev_down);
                        let delta_conn = if !flow.connection_counted.swap(true, Ordering::AcqRel) {
                            1
                        } else {
                            0
                        };
                        if delta_up > 0 || delta_down > 0 || delta_conn > 0 {
                            let domain_key = if let Some(ref d) = flow.domain {
                                d.clone()
                            } else {
                                let from_conn =
                                    normalize_traffic_domain(Some(conn.metadata.host.as_str()));
                                if from_conn != TRAFFIC_UNRESOLVED_DOMAIN_KEY {
                                    let mut learned = flow.mihomo_domain.write().unwrap();
                                    if learned.is_none() {
                                        *learned = Some(from_conn.clone());
                                    }
                                    from_conn
                                } else {
                                    flow.mihomo_domain
                                        .read()
                                        .unwrap()
                                        .clone()
                                        .unwrap_or_else(|| TRAFFIC_UNRESOLVED_DOMAIN_KEY.to_string())
                                }
                            };
                            pending_deltas.push((
                                flow.rule_key.clone(),
                                flow.rule_name.clone(),
                                flow.app_key.clone(),
                                flow.app_name.clone(),
                                flow.exe_path.clone(),
                                proxy_name.into_owned(),
                                domain_key,
                                delta_up,
                                delta_down,
                                delta_conn,
                            ));
                        }
                    }
                    None => {
                        let already_excluded = matches!(
                            &*flow.outbound.read().unwrap(),
                            Some(FlowOutbound::Excluded)
                        );
                        if !already_excluded {
                            *flow.outbound.write().unwrap() = Some(FlowOutbound::Excluded);
                        }
                    }
                }
                continue;
            }
        }

        for (flow_id, summary) in udp_flow_summaries {
            next_live_outbounds.insert(flow_id, summary);
        }
        *self.live_outbounds.write().unwrap() = next_live_outbounds;
        {
            let mut mixed_guard = self.active_mixed_conns.lock().unwrap();
            mixed_guard.retain(|id, _| seen_mixed_ids.contains(id));
        }
        {
            let mut live_mixed = self.mixed_live_state.lock().unwrap();
            live_mixed.count = seen_mixed_ids.len();
            if Self::is_dashboard_local_lease_active(&live_mixed, now) {
                live_mixed.local = local;
            } else {
                live_mixed.local.clear();
                live_mixed.dashboard_local_until = None;
            }
            live_mixed.wsl_count = wsl_seen_count;
            live_mixed.wsl_proxied_count = wsl_proxied_count;
            live_mixed.wsl_direct_count = wsl_direct_count;
            live_mixed.wsl_blocked_count = wsl_blocked_count;
            live_mixed.wsl_upload_bytes = wsl_up;
            live_mixed.wsl_download_bytes = wsl_down;
            live_mixed.wsl_proxy_outbound = wsl_best_proxy.map(|(_, name)| name);
            match wsl_live_best {
                Some((_, best)) => {
                    live_mixed.wsl_outbound_kind = Some(best.kind());
                    live_mixed.wsl_outbound = best.proxy_name();
                }
                None => {
                    live_mixed.wsl_outbound_kind = None;
                    live_mixed.wsl_outbound = None;
                }
            }
            live_mixed.last_success_at = Some(now);
            live_mixed.failing_since = None;
        }
        {
            let mut udp_guard = self.active_udp_conns.lock().unwrap();
            udp_guard.retain(|id, _| seen_udp_ids.contains(id));
        }

        if !pending_deltas.is_empty() {
            let mut buckets = self.buckets.lock().unwrap();
            if self.clear_epoch.load(Ordering::Acquire) != start_epoch {
                return;
            }
            for (
                rule_key,
                rule_name,
                app_key,
                app_name,
                exe_path,
                proxy_name,
                domain_key,
                up,
                down,
                conns,
            ) in pending_deltas
            {
                record_delta_locked(
                    &mut buckets,
                    hour_epoch,
                    &rule_key,
                    &rule_name,
                    &app_key,
                    &app_name,
                    &exe_path,
                    &proxy_name,
                    &domain_key,
                    up,
                    down,
                    conns,
                );
            }
            prune_old_buckets_locked(&mut buckets, hour_epoch);
            self.dirty.store(true, Ordering::Release);
        }
    }

    fn finish_flow(
        &self,
        proto: FlowProto,
        local_port: Option<u16>,
        flow_id: u64,
        flow: &Arc<ActiveRelayFlow>,
    ) {
        self.finish_flow_at_hour(proto, local_port, flow_id, flow, current_utc_hour_epoch());
    }

    fn finish_flow_at_hour(
        &self,
        proto: FlowProto,
        local_port: Option<u16>,
        flow_id: u64,
        flow: &Arc<ActiveRelayFlow>,
        hour_epoch: i64,
    ) {
        let start_epoch = self.clear_epoch.load(Ordering::Acquire);
        self.live_flows.remove(&flow_id);
        if let Some(port) = local_port.filter(|&p| p > 0) {
            self.active_flows
                .remove_if(&(proto, port), |_, existing| existing.flow_id == flow_id);
        }

        if proto == FlowProto::Udp && flow.udp_seen_by_mihomo.load(Ordering::Acquire) {
            return;
        }

        let _guard = flow.commit_lock.lock().unwrap();

        let outbound = flow.outbound.read().unwrap().clone();
        let proxy_name = match outbound {
            Some(FlowOutbound::Excluded) => return,
            Some(FlowOutbound::Proxy(name)) => Some(name),
            None => {
                let ctx = self.routing_context.read().unwrap();
                let profile_names = self.profile_names.read().unwrap();
                resolve_fallback_proxy_name_with_profiles(
                    flow.mihomo_target.as_deref(),
                    flow.kill_switch,
                    ctx.mihomo_mode,
                    ctx.proxies_snap.as_deref(),
                    &ctx.custom_proxies,
                    &profile_names,
                )
            }
        };
        let Some(proxy_name) = proxy_name else {
            return;
        };

        let cur_up = flow.counters.up.load(Ordering::Relaxed);
        let cur_down = flow.counters.down.load(Ordering::Relaxed);
        if cur_up == 0 && cur_down == 0 {
            return;
        }
        let prev_up = flow.committed_up.swap(cur_up, Ordering::AcqRel);
        let prev_down = flow.committed_down.swap(cur_down, Ordering::AcqRel);
        let delta_up = cur_up.saturating_sub(prev_up);
        let delta_down = cur_down.saturating_sub(prev_down);
        let delta_conn = if !flow.connection_counted.swap(true, Ordering::AcqRel) {
            1
        } else {
            0
        };

        if delta_up == 0 && delta_down == 0 && delta_conn == 0 {
            return;
        }

        let mut buckets = self.buckets.lock().unwrap();
        if self.clear_epoch.load(Ordering::Acquire) != start_epoch {
            return;
        }
        let domain_key = flow
            .domain
            .clone()
            .or_else(|| flow.mihomo_domain.read().unwrap().clone())
            .unwrap_or_else(|| TRAFFIC_UNRESOLVED_DOMAIN_KEY.to_string());
        record_delta_locked(
            &mut buckets,
            hour_epoch,
            &flow.rule_key,
            &flow.rule_name,
            &flow.app_key,
            &flow.app_name,
            &flow.exe_path,
            &proxy_name,
            &domain_key,
            delta_up,
            delta_down,
            delta_conn,
        );
        prune_old_buckets_locked(&mut buckets, hour_epoch);
        self.dirty.store(true, Ordering::Release);
    }

    pub fn flush_if_dirty(&self) -> Result<()> {
        if !self.dirty.load(Ordering::Acquire) {
            return Ok(());
        }
        self.flush_internal(SOFT_TRAFFIC_STATS_FILE_BYTES, false)
    }

    pub fn flush_now(&self) -> Result<()> {
        self.flush_now_with_budget(SOFT_TRAFFIC_STATS_FILE_BYTES)
    }

    fn flush_now_with_budget(&self, max_bytes: usize) -> Result<()> {
        self.flush_internal(max_bytes, true)
    }

    fn flush_internal(&self, max_bytes: usize, force_full_checkpoint: bool) -> Result<()> {
        self.flush_internal_impl(max_bytes, force_full_checkpoint, || {})
    }

    fn flush_internal_impl<F>(
        &self,
        max_bytes: usize,
        force_full_checkpoint: bool,
        before_compaction_sync: F,
    ) -> Result<()>
    where
        F: FnOnce(),
    {
        let Some(path) = self.storage_path.as_ref() else {
            self.dirty.store(false, Ordering::Release);
            return Ok(());
        };
        let mut persist = self.persist_state.lock().unwrap();
        let current_hour = current_utc_hour_epoch();
        let (dirty_buckets, live_epochs): (Vec<(HourCacheFingerprint, HourBucket)>, HashSet<i64>) = {
            let mut buckets = self.buckets.lock().unwrap();
            prune_old_buckets_locked(&mut buckets, current_hour);
            for (&epoch, bucket) in buckets.iter_mut() {
                if epoch < current_hour && !bucket.domain_caps_enforced {
                    enforce_hour_domain_caps(bucket);
                    bucket.domain_caps_enforced = true;
                }
            }
            let mut dirty_list = Vec::new();
            let mut live = HashSet::with_capacity(buckets.len());
            for (&epoch, bucket) in buckets.iter() {
                live.insert(epoch);
                let fp = HourCacheFingerprint::of(bucket);
                if persist
                    .cached_hours
                    .get(&epoch)
                    .map_or(true, |c| c.fingerprint != fp)
                {
                    dirty_list.push((fp, bucket.clone()));
                }
            }
            self.dirty.store(false, Ordering::Release);
            (dirty_list, live)
        };

        let mut is_delta_attempt = false;
        let result: Result<()> = (|| {
            let prev_cached_len = persist.cached_hours.len();
            persist
                .cached_hours
                .retain(|epoch, _| live_epochs.contains(epoch));
            let any_removed = persist.cached_hours.len() < prev_cached_len;

            let mut dirty_epochs = Vec::with_capacity(dirty_buckets.len());
            for (fp, mut bucket) in dirty_buckets {
                let epoch = bucket.hour_epoch;
                enforce_hour_domain_caps(&mut bucket);
                let compaction_caps = HourDomainCompactionCaps::of(&bucket);
                let json = serde_json::to_string(&bucket)?;
                persist.cached_hours.insert(
                    epoch,
                    CachedHourJson {
                        fingerprint: fp,
                        compaction_caps,
                        json,
                    },
                );
                dirty_epochs.push(epoch);
            }

            let next_gen = persist.persisted_generation.saturating_add(1);
            let full_prefix = persisted_json_prefix(next_gen);
            let total_bytes = persisted_json_byte_len(
                &full_prefix,
                persist.cached_hours.values().map(|c| c.json.len()),
            );

            let can_write_delta = !force_full_checkpoint
                && persist.base_checkpoint_hour == Some(current_hour)
                && !any_removed
                && total_bytes <= max_bytes
                && dirty_epochs.iter().all(|&e| e == current_hour);

            if can_write_delta {
                is_delta_attempt = true;
                let delta_path = traffic_stats_delta_path(path);
                let delta_json = if let Some(cur) = persist.cached_hours.get(&current_hour) {
                    let cap = persisted_json_byte_len(&full_prefix, std::iter::once(cur.json.len()));
                    assemble_persisted_json_with_capacity(
                        next_gen,
                        cap,
                        std::iter::once(cur.json.as_str()),
                    )
                } else {
                    assemble_persisted_json_with_capacity(
                        next_gen,
                        full_prefix.len() + 2,
                        std::iter::empty(),
                    )
                };
                write_raw_json_atomic(&delta_path, &delta_json)?;
                persist.persisted_generation = next_gen;
                persist.delta_epochs.insert(current_hour);
                return Ok(());
            }

            let mut final_bytes = total_bytes;
            let mut removed_epochs: Vec<(i64, HourCacheFingerprint)> = Vec::new();
            let mut domain_compactions: Vec<(i64, DomainCompactionPass)> = Vec::new();
            let mut compacted_hour: Option<i64> = None;

            if final_bytes > max_bytes && !persist.cached_hours.is_empty() {
                let epochs_asc: Vec<i64> = persist.cached_hours.keys().copied().collect();
                for pass in [DomainCompactionPass::Trimmed, DomainCompactionPass::Folded] {
                    if final_bytes <= max_bytes {
                        break;
                    }
                    for &epoch in &epochs_asc {
                        if final_bytes <= max_bytes {
                            break;
                        }
                        let Some(entry) = persist.cached_hours.get_mut(&epoch) else {
                            continue;
                        };
                        if !entry.compaction_caps.can_compact(pass) {
                            continue;
                        }
                        let mut parsed: HourBucket = serde_json::from_str(&entry.json)?;
                        if compact_hour_domains(&mut parsed, pass) {
                            let new_json = serde_json::to_string(&parsed)?;
                            let old_len = entry.json.len();
                            let new_len = new_json.len();
                            entry.json = new_json;
                            entry.compaction_caps = HourDomainCompactionCaps::of(&parsed);
                            final_bytes = final_bytes.saturating_sub(old_len).saturating_add(new_len);
                            domain_compactions.push((epoch, pass));
                        }
                    }
                }

                let mut remaining = persist.cached_hours.len();
                for &epoch in &epochs_asc {
                    if remaining <= 1 || final_bytes <= max_bytes {
                        break;
                    }
                    if let Some(removed) = persist.cached_hours.remove(&epoch) {
                        final_bytes = final_bytes.saturating_sub(removed.json.len() + 1);
                        removed_epochs.push((epoch, removed.fingerprint));
                        remaining -= 1;
                    }
                }

                if persist.cached_hours.len() == 1 && final_bytes > max_bytes {
                    if let Some((&epoch, entry)) = persist.cached_hours.iter_mut().next() {
                        let mut parsed: HourBucket = serde_json::from_str(&entry.json)?;
                        parsed.rules.clear();
                        parsed.proxies.clear();
                        parsed.domains.clear();
                        entry.json = serde_json::to_string(&parsed)?;
                        entry.compaction_caps = HourDomainCompactionCaps::of(&parsed);
                        final_bytes = persisted_json_byte_len(
                            &full_prefix,
                            std::iter::once(entry.json.len()),
                        );
                        compacted_hour = Some(epoch);
                    }
                }
            }

            let mut stale_cache_epochs: Vec<i64> = Vec::new();
            if !removed_epochs.is_empty()
                || !domain_compactions.is_empty()
                || compacted_hour.is_some()
            {
                before_compaction_sync();
                let mut buckets = self.buckets.lock().unwrap();
                for &(epoch, expected_fp) in &removed_epochs {
                    if buckets
                        .get(&epoch)
                        .is_some_and(|b| HourCacheFingerprint::of(b) == expected_fp)
                    {
                        buckets.remove(&epoch);
                    } else if buckets.contains_key(&epoch) {
                        self.dirty.store(true, Ordering::Release);
                    }
                }
                let mut passes_by_epoch: BTreeMap<i64, Vec<DomainCompactionPass>> = BTreeMap::new();
                for &(epoch, pass) in &domain_compactions {
                    passes_by_epoch.entry(epoch).or_default().push(pass);
                }
                let mut affected_epochs: BTreeSet<i64> = passes_by_epoch.keys().copied().collect();
                if let Some(ep) = compacted_hour {
                    affected_epochs.insert(ep);
                }
                for epoch in affected_epochs {
                    if let Some(bucket) = buckets.get_mut(&epoch) {
                        let unchanged = persist
                            .cached_hours
                            .get(&epoch)
                            .map(|e| e.fingerprint)
                            .is_some_and(|fp| HourCacheFingerprint::of(bucket) == fp);
                        if let Some(passes) = passes_by_epoch.get(&epoch) {
                            for &pass in passes {
                                compact_hour_domains(bucket, pass);
                            }
                        }
                        if compacted_hour == Some(epoch) {
                            bucket.rules.clear();
                            bucket.proxies.clear();
                            bucket.domains.clear();
                            bucket.revision = bucket.revision.wrapping_add(1);
                        }
                        if unchanged {
                            if let Some(entry) = persist.cached_hours.get_mut(&epoch) {
                                entry.fingerprint = HourCacheFingerprint::of(bucket);
                                entry.compaction_caps = HourDomainCompactionCaps::of(bucket);
                            }
                        } else {
                            stale_cache_epochs.push(epoch);
                            self.dirty.store(true, Ordering::Release);
                        }
                    }
                }
            }

            let full_json = assemble_persisted_json_with_capacity(
                next_gen,
                final_bytes,
                persist.cached_hours.values().map(|c| c.json.as_str()),
            );
            for epoch in stale_cache_epochs {
                persist.cached_hours.remove(&epoch);
            }
            write_raw_json_atomic(path, &full_json)?;
            let delta_path = traffic_stats_delta_path(path);
            let _ = fs::remove_file(&delta_path);
            persist.persisted_generation = next_gen;
            persist.base_checkpoint_hour = Some(current_hour);
            persist.delta_epochs.clear();
            Ok(())
        })();

        if result.is_err() {
            if !is_delta_attempt {
                persist.base_checkpoint_hour = None;
            }
            self.dirty.store(true, Ordering::Release);
        }
        result
    }

    pub fn clear(&self) -> Result<()> {
        let flows: Vec<Arc<ActiveRelayFlow>> = self
            .active_flows
            .iter()
            .map(|entry| Arc::clone(entry.value()))
            .collect();
        for flow in flows {
            let _guard = flow.commit_lock.lock().unwrap();
            let cur_up = flow.counters.up.load(Ordering::Relaxed);
            let cur_down = flow.counters.down.load(Ordering::Relaxed);
            flow.committed_up.store(cur_up, Ordering::Release);
            flow.committed_down.store(cur_down, Ordering::Release);
            flow.connection_counted.store(true, Ordering::Release);
        }

        {
            let mut mixed_guard = self.active_mixed_conns.lock().unwrap();
            for tracker in mixed_guard.values_mut() {
                tracker.counted = true;
            }
        }
        {
            let mut udp_guard = self.active_udp_conns.lock().unwrap();
            for tracker in udp_guard.values_mut() {
                tracker.counted = true;
            }
        }

        let mut persist = self.persist_state.lock().unwrap();
        {
            let mut buckets = self.buckets.lock().unwrap();
            self.clear_epoch.fetch_add(1, Ordering::AcqRel);
            buckets.clear();
            self.dirty.store(false, Ordering::Release);
        }
        persist.cached_hours.clear();
        persist.delta_epochs.clear();
        persist.base_checkpoint_hour = None;
        let next_gen = persist.persisted_generation.saturating_add(1);
        persist.persisted_generation = next_gen;

        if let Some(path) = self.storage_path.as_ref() {
            if let Err(err) = write_persisted_stats_atomic(
                path,
                &PersistedTrafficStats {
                    schema_version: TRAFFIC_STATS_SCHEMA_VERSION,
                    generation: next_gen,
                    hours: Vec::new(),
                },
            ) {
                self.dirty.store(true, Ordering::Release);
                return Err(err);
            }
            let _ = fs::remove_file(traffic_stats_delta_path(path));
        }
        Ok(())
    }

    pub fn query(
        &self,
        windows: &[TrafficBucketWindow],
        cfg: &AppConfig,
    ) -> Result<TrafficStatsSnapshot> {
        if windows.len() > MAX_QUERY_BUCKETS {
            bail!("请求的统计分桶数量过多");
        }
        for w in windows {
            if w.start_hour_epoch > w.end_hour_epoch {
                bail!("无效的统计时间窗口");
            }
            if w.end_hour_epoch.saturating_sub(w.start_hour_epoch) > MAX_QUERY_SPAN_HOURS {
                bail!("统计分桶时间跨度过大");
            }
        }

        let live_rule_names: HashMap<String, String> = cfg
            .rules
            .iter()
            .map(|r| (r.id.to_string(), r.name.clone()))
            .collect();
        let live_custom_listener_names: HashMap<Uuid, String> = cfg
            .custom_listeners
            .iter()
            .filter_map(|l| {
                let trimmed = l.name.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some((l.id, trimmed.to_string()))
                }
            })
            .collect();

        let buckets_guard = self.buckets.lock().unwrap();

        let mut bucket_points = Vec::with_capacity(windows.len());
        let mut matched_hours: HashSet<i64> = HashSet::new();

        for w in windows {
            let mut point = TrafficBucketPoint {
                start_hour_epoch: w.start_hour_epoch,
                end_hour_epoch: w.end_hour_epoch,
                ..Default::default()
            };
            if w.start_hour_epoch < w.end_hour_epoch {
                for (&hour_epoch, bucket) in
                    buckets_guard.range(w.start_hour_epoch..w.end_hour_epoch)
                {
                    point.upload_bytes = point.upload_bytes.saturating_add(bucket.total.upload_bytes);
                    point.download_bytes = point
                        .download_bytes
                        .saturating_add(bucket.total.download_bytes);
                    point.connections = point.connections.saturating_add(bucket.total.connections);
                    matched_hours.insert(hour_epoch);
                }
            }
            bucket_points.push(point);
        }

        let mut total_upload_bytes = 0u64;
        let mut total_download_bytes = 0u64;
        let mut total_connections = 0u64;

        struct AggApp {
            app_name: String,
            exe_path: String,
            counter: TrafficCounter,
        }
        struct AggRule {
            rule_name: String,
            counter: TrafficCounter,
            apps: HashMap<String, AggApp>,
            domains: HashMap<String, TrafficCounter>,
        }

        let mut rules_map: HashMap<String, AggRule> = HashMap::new();
        let mut proxies_map: HashMap<String, TrafficCounter> = HashMap::new();
        let mut apps_map: HashMap<String, AggApp> = HashMap::new();
        let mut domains_map: HashMap<String, TrafficCounter> = HashMap::new();

        for hour_epoch in matched_hours {
            let Some(hour) = buckets_guard.get(&hour_epoch) else {
                continue;
            };
            total_upload_bytes = total_upload_bytes.saturating_add(hour.total.upload_bytes);
            total_download_bytes = total_download_bytes.saturating_add(hour.total.download_bytes);
            total_connections = total_connections.saturating_add(hour.total.connections);

            for (proxy_name, counter) in &hour.proxies {
                if !counter.has_bytes() {
                    continue;
                }
                proxies_map
                    .entry(proxy_name.clone())
                    .or_default()
                    .add_delta(counter.upload_bytes, counter.download_bytes, counter.connections);
            }

            for (domain, counter) in &hour.domains {
                if !counter.has_bytes() {
                    continue;
                }
                domains_map
                    .entry(domain.clone())
                    .or_default()
                    .add_delta(counter.upload_bytes, counter.download_bytes, counter.connections);
            }

            for (raw_rule_key, rule_entry) in &hour.rules {
                if !rule_entry.total.has_bytes() {
                    continue;
                }
                let default_rule_id_str = DEFAULT_POLICY_RULE_ID.to_string();
                let rule_key = if raw_rule_key == &default_rule_id_str {
                    TRAFFIC_DEFAULT_POLICY_KEY.to_string()
                } else {
                    raw_rule_key.clone()
                };
                let resolved_rule_name = if rule_key == TRAFFIC_MIXED_PORT_KEY
                    || rule_key == TRAFFIC_SYSTEM_UPDATER_KEY
                    || rule_key == TRAFFIC_WSL_PROXY_KEY
                    || rule_key == TRAFFIC_RUN_SESSION_KEY
                    || rule_key == TRAFFIC_DEFAULT_POLICY_KEY
                {
                    rule_key.clone()
                } else if let Some(listener_id) = parse_traffic_custom_listener_key(&rule_key) {
                    live_custom_listener_names
                        .get(&listener_id)
                        .cloned()
                        .unwrap_or_else(|| {
                            if !rule_entry.rule_name.is_empty() {
                                rule_entry.rule_name.clone()
                            } else {
                                rule_key.clone()
                            }
                        })
                } else {
                    live_rule_names
                        .get(&rule_key)
                        .cloned()
                        .unwrap_or_else(|| rule_entry.rule_name.clone())
                };
                let agg_rule = rules_map.entry(rule_key).or_insert_with(|| AggRule {
                    rule_name: resolved_rule_name.clone(),
                    counter: TrafficCounter::default(),
                    apps: HashMap::new(),
                    domains: HashMap::new(),
                });
                agg_rule.rule_name = resolved_rule_name;
                agg_rule.counter.add_delta(
                    rule_entry.total.upload_bytes,
                    rule_entry.total.download_bytes,
                    rule_entry.total.connections,
                );

                for (domain, counter) in &rule_entry.domains {
                    if !counter.has_bytes() {
                        continue;
                    }
                    agg_rule
                        .domains
                        .entry(domain.clone())
                        .or_default()
                        .add_delta(counter.upload_bytes, counter.download_bytes, counter.connections);
                }

                for (app_key, app_entry) in &rule_entry.apps {
                    if !app_entry.total.has_bytes() {
                        continue;
                    }
                    let rule_app = agg_rule
                        .apps
                        .entry(app_key.clone())
                        .or_insert_with(|| AggApp {
                            app_name: app_entry.app_name.clone(),
                            exe_path: app_entry.exe_path.clone(),
                            counter: TrafficCounter::default(),
                        });
                    if !app_entry.app_name.is_empty() {
                        rule_app.app_name = app_entry.app_name.clone();
                    }
                    if !app_entry.exe_path.is_empty() {
                        rule_app.exe_path = app_entry.exe_path.clone();
                    }
                    rule_app.counter.add_delta(
                        app_entry.total.upload_bytes,
                        app_entry.total.download_bytes,
                        app_entry.total.connections,
                    );

                    let global_app = apps_map
                        .entry(app_key.clone())
                        .or_insert_with(|| AggApp {
                            app_name: app_entry.app_name.clone(),
                            exe_path: app_entry.exe_path.clone(),
                            counter: TrafficCounter::default(),
                        });
                    if !app_entry.app_name.is_empty() {
                        global_app.app_name = app_entry.app_name.clone();
                    }
                    if !app_entry.exe_path.is_empty() {
                        global_app.exe_path = app_entry.exe_path.clone();
                    }
                    global_app.counter.add_delta(
                        app_entry.total.upload_bytes,
                        app_entry.total.download_bytes,
                        app_entry.total.connections,
                    );
                }
            }
        }

        drop(buckets_guard);

        let mut rules: Vec<TrafficRuleStat> = rules_map
            .into_iter()
            .filter(|(_, r)| r.counter.has_bytes())
            .map(|(rule_key, mut r)| {
                let mut child_apps: Vec<TrafficAppStat> = r
                    .apps
                    .into_iter()
                    .filter(|(_, a)| a.counter.has_bytes())
                    .map(|(app_key, a)| TrafficAppStat {
                        app_key,
                        app_name: a.app_name,
                        exe_path: a.exe_path,
                        upload_bytes: a.counter.upload_bytes,
                        download_bytes: a.counter.download_bytes,
                        connections: a.counter.connections,
                    })
                    .collect();
                sort_apps(&mut child_apps);
                enforce_domain_cap(&mut r.domains, MAX_DOMAINS_PER_RULE_HOUR);
                let mut child_domains: Vec<TrafficDomainStat> = r
                    .domains
                    .into_iter()
                    .filter(|(_, c)| c.has_bytes())
                    .map(|(domain, c)| TrafficDomainStat {
                        domain,
                        upload_bytes: c.upload_bytes,
                        download_bytes: c.download_bytes,
                        connections: c.connections,
                    })
                    .collect();
                sort_domains(&mut child_domains);
                TrafficRuleStat {
                    rule_key,
                    rule_name: r.rule_name,
                    upload_bytes: r.counter.upload_bytes,
                    download_bytes: r.counter.download_bytes,
                    connections: r.counter.connections,
                    apps: child_apps,
                    domains: child_domains,
                }
            })
            .collect();
        sort_rules(&mut rules);

        let mut proxies: Vec<TrafficProxyStat> = proxies_map
            .into_iter()
            .filter(|(_, c)| c.has_bytes())
            .map(|(proxy_name, c)| TrafficProxyStat {
                proxy_name,
                upload_bytes: c.upload_bytes,
                download_bytes: c.download_bytes,
                connections: c.connections,
            })
            .collect();
        proxies.sort_by(|a, b| {
            b.download_bytes
                .cmp(&a.download_bytes)
                .then_with(|| b.upload_bytes.cmp(&a.upload_bytes))
                .then_with(|| a.proxy_name.cmp(&b.proxy_name))
        });

        let mut apps: Vec<TrafficAppStat> = apps_map
            .into_iter()
            .filter(|(_, a)| a.counter.has_bytes())
            .map(|(app_key, a)| TrafficAppStat {
                app_key,
                app_name: a.app_name,
                exe_path: a.exe_path,
                upload_bytes: a.counter.upload_bytes,
                download_bytes: a.counter.download_bytes,
                connections: a.counter.connections,
            })
            .collect();
        sort_apps(&mut apps);

        enforce_domain_cap(&mut domains_map, MAX_DOMAINS_PER_HOUR);
        let mut domains: Vec<TrafficDomainStat> = domains_map
            .into_iter()
            .filter(|(_, c)| c.has_bytes())
            .map(|(domain, c)| TrafficDomainStat {
                domain,
                upload_bytes: c.upload_bytes,
                download_bytes: c.download_bytes,
                connections: c.connections,
            })
            .collect();
        sort_domains(&mut domains);

        Ok(TrafficStatsSnapshot {
            total_upload_bytes,
            total_download_bytes,
            total_connections,
            buckets: bucket_points,
            rules,
            proxies,
            apps,
            domains,
        })
    }

    /// Queries traffic stats with caller privilege enforcement:
    /// standard (non-elevated) callers receive full totals, time-series buckets, proxy breakdown,
    /// Mixed Port and non-expandable system updater totals, plus all `AppRule` entries merged into a
    /// single anonymous `TRAFFIC_APP_RULES_SUMMARY_KEY` row without rule names or process paths.
    pub fn query_for_caller(
        &self,
        windows: &[TrafficBucketWindow],
        cfg: &AppConfig,
        caller_elevated: bool,
    ) -> Result<TrafficStatsSnapshot> {
        let full = self.query(windows, cfg)?;
        if caller_elevated {
            return Ok(full);
        }

        let mut scoped_rules: Vec<TrafficRuleStat> = Vec::new();
        let mut app_rules_up = 0u64;
        let mut app_rules_down = 0u64;
        let mut app_rules_conns = 0u64;

        for rule in full.rules {
            if rule.rule_key == TRAFFIC_MIXED_PORT_KEY
                || rule.rule_key == TRAFFIC_SYSTEM_UPDATER_KEY
                || rule.rule_key == TRAFFIC_WSL_PROXY_KEY
                || rule.rule_key == TRAFFIC_RUN_SESSION_KEY
                || rule.rule_key == TRAFFIC_DEFAULT_POLICY_KEY
                || parse_traffic_custom_listener_key(&rule.rule_key).is_some()
            {
                scoped_rules.push(TrafficRuleStat {
                    rule_key: rule.rule_key,
                    rule_name: rule.rule_name,
                    upload_bytes: rule.upload_bytes,
                    download_bytes: rule.download_bytes,
                    connections: rule.connections,
                    apps: Vec::new(),
                    domains: Vec::new(),
                });
            } else {
                app_rules_up = app_rules_up.saturating_add(rule.upload_bytes);
                app_rules_down = app_rules_down.saturating_add(rule.download_bytes);
                app_rules_conns = app_rules_conns.saturating_add(rule.connections);
            }
        }

        if app_rules_up > 0 || app_rules_down > 0 {
            scoped_rules.push(TrafficRuleStat {
                rule_key: TRAFFIC_APP_RULES_SUMMARY_KEY.to_string(),
                rule_name: TRAFFIC_APP_RULES_SUMMARY_KEY.to_string(),
                upload_bytes: app_rules_up,
                download_bytes: app_rules_down,
                connections: app_rules_conns,
                apps: Vec::new(),
                domains: Vec::new(),
            });
        }
        sort_rules(&mut scoped_rules);

        let scoped_apps: Vec<TrafficAppStat> = full
            .apps
            .into_iter()
            .filter(|a| {
                a.app_key == TRAFFIC_MIXED_PORT_KEY
                    || a.app_key == TRAFFIC_WSL_PROXY_KEY
                    || parse_traffic_custom_listener_key(&a.app_key).is_some()
            })
            .map(|mut a| {
                a.exe_path.clear();
                a
            })
            .collect();

        Ok(TrafficStatsSnapshot {
            total_upload_bytes: full.total_upload_bytes,
            total_download_bytes: full.total_download_bytes,
            total_connections: full.total_connections,
            buckets: full.buckets,
            rules: scoped_rules,
            proxies: full.proxies,
            apps: scoped_apps,
            domains: Vec::new(),
        })
    }
}

pub fn normalize_traffic_domain(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return TRAFFIC_UNRESOLVED_DOMAIN_KEY.to_string();
    };
    let mut s = raw.trim();
    if s.is_empty() || s.chars().any(|c| c.is_control()) {
        return TRAFFIC_UNRESOLVED_DOMAIN_KEY.to_string();
    }
    if s.parse::<SocketAddr>().is_ok() {
        return TRAFFIC_UNRESOLVED_DOMAIN_KEY.to_string();
    }
    if let Some((host_part, port_part)) = s.rsplit_once(':') {
        if !host_part.contains(':') && port_part.parse::<u16>().is_ok() {
            s = host_part.trim();
        }
    }
    let unbracketed = s
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(s);
    let trimmed = unbracketed.trim().trim_end_matches('.').trim();
    if trimmed.is_empty() {
        return TRAFFIC_UNRESOLVED_DOMAIN_KEY.to_string();
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return TRAFFIC_UNRESOLVED_DOMAIN_KEY.to_string();
    }
    if let Some((ip_part, _zone)) = trimmed.split_once('%') {
        if ip_part.parse::<Ipv6Addr>().is_ok() {
            return TRAFFIC_UNRESOLVED_DOMAIN_KEY.to_string();
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == TRAFFIC_OTHER_DOMAINS_KEY || lower == TRAFFIC_UNRESOLVED_DOMAIN_KEY {
        return TRAFFIC_UNRESOLVED_DOMAIN_KEY.to_string();
    }
    if lower.chars().count() > MAX_DOMAIN_LEN {
        lower.chars().take(MAX_DOMAIN_LEN).collect()
    } else {
        lower
    }
}

fn normalize_optional_domain(raw: Option<String>) -> Option<String> {
    let normalized = normalize_traffic_domain(raw.as_deref());
    if normalized == TRAFFIC_UNRESOLVED_DOMAIN_KEY {
        None
    } else {
        Some(normalized)
    }
}

fn sort_rules(rules: &mut [TrafficRuleStat]) {
    rules.sort_by(|a, b| {
        b.download_bytes
            .cmp(&a.download_bytes)
            .then_with(|| b.upload_bytes.cmp(&a.upload_bytes))
            .then_with(|| a.rule_name.cmp(&b.rule_name))
    });
}

fn sort_apps(apps: &mut [TrafficAppStat]) {
    apps.sort_by(|a, b| {
        b.download_bytes
            .cmp(&a.download_bytes)
            .then_with(|| b.upload_bytes.cmp(&a.upload_bytes))
            .then_with(|| a.app_name.cmp(&b.app_name))
    });
}

fn sort_domains(domains: &mut [TrafficDomainStat]) {
    domains.sort_by(|a, b| {
        b.download_bytes
            .cmp(&a.download_bytes)
            .then_with(|| b.upload_bytes.cmp(&a.upload_bytes))
            .then_with(|| a.domain.cmp(&b.domain))
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DomainCompactionPass {
    Trimmed,
    Folded,
}

#[derive(Debug)]
#[cfg(test)]
struct BudgetSerializationResult {
    json: String,
    removed_epochs: Vec<i64>,
    compacted_hour: Option<i64>,
    domain_compactions: Vec<(i64, DomainCompactionPass)>,
}

fn enforce_domain_cap(domains: &mut HashMap<String, TrafficCounter>, max_entries: usize) {
    if domains.len() <= max_entries {
        return;
    }
    let mut other = domains
        .remove(TRAFFIC_OTHER_DOMAINS_KEY)
        .unwrap_or_default();
    let keep_limit = max_entries.saturating_sub(1);
    if domains.len() > keep_limit {
        let mut ranked: Vec<(String, u64, u64)> = domains
            .iter()
            .map(|(k, c)| {
                (
                    k.clone(),
                    c.upload_bytes.saturating_add(c.download_bytes),
                    c.connections,
                )
            })
            .collect();
        ranked.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.0.cmp(&b.0))
        });
        for (key, _, _) in ranked.into_iter().skip(keep_limit) {
            if let Some(counter) = domains.remove(&key) {
                other.add_delta(
                    counter.upload_bytes,
                    counter.download_bytes,
                    counter.connections,
                );
            }
        }
    }
    if !other.is_zero() {
        domains.insert(TRAFFIC_OTHER_DOMAINS_KEY.to_string(), other);
    }
}

fn record_domain_delta(
    domains: &mut HashMap<String, TrafficCounter>,
    domain_key: &str,
    max_candidates: usize,
    compact_to: usize,
    up: u64,
    down: u64,
    conns: u64,
) {
    if max_candidates == 0 || compact_to == 0 {
        return;
    }
    domains
        .entry(domain_key.to_string())
        .or_default()
        .add_delta(up, down, conns);
    if domains.len() > max_candidates {
        enforce_domain_cap(domains, compact_to);
    }
}

fn enforce_hour_domain_caps(hour: &mut HourBucket) {
    let before_dom = hour.domains.len();
    enforce_domain_cap(&mut hour.domains, MAX_DOMAINS_PER_HOUR);
    let mut changed = hour.domains.len() != before_dom;
    for rule in hour.rules.values_mut() {
        let before = rule.domains.len();
        enforce_domain_cap(&mut rule.domains, MAX_DOMAINS_PER_RULE_HOUR);
        if rule.domains.len() != before {
            changed = true;
        }
    }
    if changed {
        hour.revision = hour.revision.wrapping_add(1);
    }
}

fn compact_hour_domains(hour: &mut HourBucket, pass: DomainCompactionPass) -> bool {
    let mut changed = false;
    match pass {
        DomainCompactionPass::Trimmed => {
            if hour.domains.len() > 16 {
                enforce_domain_cap(&mut hour.domains, 16);
                changed = true;
            }
            for rule in hour.rules.values_mut() {
                if rule.domains.len() > 4 {
                    enforce_domain_cap(&mut rule.domains, 4);
                    changed = true;
                }
            }
        }
        DomainCompactionPass::Folded => {
            if hour.domains.len() > 1 {
                enforce_domain_cap(&mut hour.domains, 1);
                changed = true;
            }
            for rule in hour.rules.values_mut() {
                if !rule.domains.is_empty() {
                    rule.domains.clear();
                    changed = true;
                }
            }
        }
    }
    if changed {
        hour.revision = hour.revision.wrapping_add(1);
    }
    changed
}

fn persisted_json_prefix(generation: u64) -> String {
    if generation == 0 {
        format!(r#"{{"schema_version":{TRAFFIC_STATS_SCHEMA_VERSION},"hours":["#)
    } else {
        format!(
            r#"{{"schema_version":{TRAFFIC_STATS_SCHEMA_VERSION},"generation":{generation},"hours":["#
        )
    }
}

fn persisted_json_byte_len<I: Iterator<Item = usize>>(prefix: &str, fragment_lens: I) -> usize {
    let mut count = 0usize;
    let mut sum = 0usize;
    for len in fragment_lens {
        count += 1;
        sum = sum.saturating_add(len);
    }
    prefix.len() + 2 + count.saturating_sub(1) + sum
}

fn assemble_persisted_json_with_capacity<'a, I: Iterator<Item = &'a str>>(
    generation: u64,
    capacity: usize,
    fragments: I,
) -> String {
    let prefix = persisted_json_prefix(generation);
    let mut out = String::with_capacity(capacity.max(prefix.len() + 2));
    out.push_str(&prefix);
    let mut first = true;
    for frag in fragments {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(frag);
    }
    out.push_str("]}");
    out
}

#[cfg(test)]
fn assemble_persisted_json<'a, I: Iterator<Item = &'a str>>(
    generation: u64,
    fragments: I,
) -> String {
    assemble_persisted_json_with_capacity(generation, 0, fragments)
}

fn read_persisted_stats_file(path: &Path) -> Option<PersistedTrafficStats> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink()
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        warn!(
            "Refusing to read traffic stats from symlink/reparse point {}",
            path.display()
        );
        return None;
    }
    if meta.len() > MAX_TRAFFIC_STATS_FILE_BYTES {
        warn!(
            "Traffic stats file {} exceeds size limit ({} bytes); ignoring",
            path.display(),
            meta.len()
        );
        return None;
    }
    match fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<PersistedTrafficStats>(&text) {
            Ok(parsed) => Some(parsed),
            Err(e) => {
                warn!("Failed parsing traffic stats {}: {}", path.display(), e);
                None
            }
        },
        Err(e) => {
            warn!("Failed reading traffic stats {}: {}", path.display(), e);
            None
        }
    }
}

#[cfg(test)]
fn serialize_stats_within_budget(
    hours: &mut Vec<HourBucket>,
    max_bytes: usize,
) -> Result<BudgetSerializationResult> {
    let prefix = persisted_json_prefix(0);
    let mut hour_jsons: Vec<String> = Vec::with_capacity(hours.len());
    for hour in hours.iter() {
        hour_jsons.push(serde_json::to_string(hour)?);
    }
    let mut total_bytes =
        persisted_json_byte_len(&prefix, hour_jsons.iter().map(|s| s.len()));
    if total_bytes <= max_bytes {
        return Ok(BudgetSerializationResult {
            json: assemble_persisted_json(0, hour_jsons.iter().map(|s| s.as_str())),
            removed_epochs: Vec::new(),
            compacted_hour: None,
            domain_compactions: Vec::new(),
        });
    }

    let mut domain_compactions: Vec<(i64, DomainCompactionPass)> = Vec::new();
    for pass in [DomainCompactionPass::Trimmed, DomainCompactionPass::Folded] {
        if total_bytes <= max_bytes {
            break;
        }
        for idx in 0..hours.len() {
            if total_bytes <= max_bytes {
                break;
            }
            if compact_hour_domains(&mut hours[idx], pass) {
                let new_json = serde_json::to_string(&hours[idx])?;
                let old_len = hour_jsons[idx].len();
                let new_len = new_json.len();
                hour_jsons[idx] = new_json;
                total_bytes = total_bytes.saturating_sub(old_len).saturating_add(new_len);
                domain_compactions.push((hours[idx].hour_epoch, pass));
            }
        }
    }

    let mut removed_epochs = Vec::new();
    let mut drop_count = 0usize;
    while hours.len().saturating_sub(drop_count) > 1 && total_bytes > max_bytes {
        total_bytes = total_bytes.saturating_sub(hour_jsons[drop_count].len() + 1);
        removed_epochs.push(hours[drop_count].hour_epoch);
        drop_count += 1;
    }
    if drop_count > 0 {
        hours.drain(..drop_count);
        hour_jsons.drain(..drop_count);
    }

    let mut compacted_hour = None;
    if hours.len() == 1 && total_bytes > max_bytes {
        compacted_hour = Some(hours[0].hour_epoch);
        hours[0].rules.clear();
        hours[0].proxies.clear();
        hours[0].domains.clear();
        hour_jsons[0] = serde_json::to_string(&hours[0])?;
    }

    Ok(BudgetSerializationResult {
        json: assemble_persisted_json(0, hour_jsons.iter().map(|s| s.as_str())),
        removed_epochs,
        compacted_hour,
        domain_compactions,
    })
}

fn write_raw_json_atomic(path: &Path, json: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        harden_program_data_dir(parent);
    }
    let tmp = path.with_extension(format!("{}.json.tmp", std::process::id()));
    fs::write(&tmp, json)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    harden_program_data_path(path);
    Ok(())
}

fn write_persisted_stats_atomic(path: &Path, stats: &PersistedTrafficStats) -> Result<()> {
    let json = serde_json::to_string(stats)?;
    write_raw_json_atomic(path, &json)
}

fn prune_old_buckets_locked(buckets: &mut BTreeMap<i64, HourBucket>, current_hour: i64) {
    let min_hour = current_hour - TRAFFIC_RETENTION_HOURS;
    buckets.retain(|&hour, bucket| hour >= min_hour && !bucket.total.is_zero());
}

#[allow(clippy::too_many_arguments)]
fn record_delta_locked(
    buckets: &mut BTreeMap<i64, HourBucket>,
    hour_epoch: i64,
    rule_key: &str,
    rule_name: &str,
    app_key: &str,
    app_name: &str,
    exe_path: &str,
    proxy_name: &str,
    domain_key: &str,
    up: u64,
    down: u64,
    conns: u64,
) {
    if up == 0 && down == 0 && conns == 0 {
        return;
    }
    let hour = buckets
        .entry(hour_epoch)
        .or_insert_with(|| HourBucket {
            hour_epoch,
            ..Default::default()
        });
    hour.total.add_delta(up, down, conns);
    hour.revision = hour.revision.wrapping_add(1);
    hour.domain_caps_enforced = false;

    let effective_domain_key = if domain_key.is_empty() {
        TRAFFIC_UNRESOLVED_DOMAIN_KEY
    } else {
        domain_key
    };
    record_domain_delta(
        &mut hour.domains,
        effective_domain_key,
        MAX_DOMAIN_CANDIDATES_PER_HOUR,
        MAX_DOMAINS_PER_HOUR,
        up,
        down,
        conns,
    );

    let effective_rule_key = if hour.rules.contains_key(rule_key) || hour.rules.len() < MAX_RULES_PER_HOUR {
        rule_key
    } else {
        "__other_rules__"
    };
    let effective_rule_name = if effective_rule_key == "__other_rules__" {
        "Other Rules"
    } else {
        rule_name
    };
    let rule_entry = hour
        .rules
        .entry(effective_rule_key.to_string())
        .or_insert_with(|| RuleBucketEntry {
            rule_name: effective_rule_name.to_string(),
            ..Default::default()
        });
    if !effective_rule_name.is_empty() {
        rule_entry.rule_name = effective_rule_name.to_string();
    }
    rule_entry.total.add_delta(up, down, conns);
    record_domain_delta(
        &mut rule_entry.domains,
        effective_domain_key,
        MAX_DOMAIN_CANDIDATES_PER_RULE_HOUR,
        MAX_DOMAINS_PER_RULE_HOUR,
        up,
        down,
        conns,
    );

    let effective_app_key = if rule_entry.apps.contains_key(app_key)
        || rule_entry.apps.len() < MAX_APPS_PER_RULE_HOUR
    {
        app_key
    } else {
        "__other_apps__"
    };
    let effective_app_name = if effective_app_key == "__other_apps__" {
        "Other Apps"
    } else {
        app_name
    };
    let app_entry = rule_entry
        .apps
        .entry(effective_app_key.to_string())
        .or_insert_with(|| AppBucketEntry {
            app_name: effective_app_name.to_string(),
            exe_path: exe_path.to_string(),
            ..Default::default()
        });
    if !effective_app_name.is_empty() {
        app_entry.app_name = effective_app_name.to_string();
    }
    if !exe_path.is_empty() {
        app_entry.exe_path = exe_path.to_string();
    }
    app_entry.total.add_delta(up, down, conns);

    let effective_proxy_name =
        if hour.proxies.contains_key(proxy_name) || hour.proxies.len() < MAX_PROXIES_PER_HOUR {
            proxy_name
        } else {
            "Other Proxies"
        };
    hour.proxies
        .entry(effective_proxy_name.to_string())
        .or_default()
        .add_delta(up, down, conns);
}

pub fn is_virtual_non_proxy_outbound(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.is_empty()
        || VIRTUAL_OUTBOUNDS
            .iter()
            .any(|v| v.eq_ignore_ascii_case(trimmed))
}

pub fn is_virtual_non_proxy_type(proxy_type: &str) -> bool {
    let trimmed = proxy_type.trim();
    trimmed.eq_ignore_ascii_case("direct")
        || trimmed.eq_ignore_ascii_case("reject")
        || trimmed.eq_ignore_ascii_case("rejectdrop")
        || trimmed.eq_ignore_ascii_case("reject-drop")
        || trimmed.eq_ignore_ascii_case("pass")
        || trimmed.eq_ignore_ascii_case("compatible")
}

fn is_reject_proxy_type(proxy_type: &str) -> bool {
    let trimmed = proxy_type.trim();
    trimmed.eq_ignore_ascii_case("reject")
        || trimmed.eq_ignore_ascii_case("rejectdrop")
        || trimmed.eq_ignore_ascii_case("reject-drop")
}

fn classify_mihomo_chains_borrowed_with_profiles<'a>(
    chains: &'a [String],
    proxies_snap: Option<&MihomoProxiesSnapshot>,
    custom_proxies: &'a [ProxyServerConfig],
    profile_names: Option<&HashMap<Uuid, String>>,
) -> Option<Cow<'a, str>> {
    if chains.is_empty() {
        return None;
    }
    for hop in chains {
        let trimmed = hop.trim();
        if trimmed.eq_ignore_ascii_case("REJECT") || trimmed.eq_ignore_ascii_case("REJECT-DROP") {
            return None;
        }
        if let Some(node) = proxies_snap.and_then(|snap| snap.nodes.get(trimmed)) {
            if is_reject_proxy_type(&node.proxy_type) {
                return None;
            }
        }
    }

    let mut chosen: Option<&'a str> = None;
    for hop in chains {
        let trimmed = hop.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_virtual_non_proxy_outbound(trimmed) {
            return None;
        }
        if let Some(node) = proxies_snap.and_then(|snap| snap.nodes.get(trimmed)) {
            if is_virtual_non_proxy_type(&node.proxy_type) {
                return None;
            }
        }
        if trimmed.starts_with(KS_AUTO_GROUP_PREFIX) {
            continue;
        }
        chosen = Some(trimmed);
        break;
    }

    let leaf = chosen?;
    if let Some(custom_id) = parse_custom_proxy_mihomo_name(leaf) {
        let name = custom_proxies
            .iter()
            .find(|p| p.id == custom_id)
            .map(|p| p.name.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("Custom Proxy");
        return Some(Cow::Borrowed(name));
    }
    if let Some((profile_id, node_name)) = parse_cross_profile_node_mihomo_name(leaf) {
        if let Some(profile_name) = profile_names
            .and_then(|m| m.get(&profile_id))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return Some(Cow::Owned(format!("{profile_name} / {node_name}")));
        }
        return Some(Cow::Owned(node_name));
    }
    Some(Cow::Borrowed(leaf))
}

fn classify_mihomo_chain_live_outbound_with_profiles(
    chains: &[String],
    proxies_snap: Option<&MihomoProxiesSnapshot>,
    custom_proxies: &[ProxyServerConfig],
    profile_names: &HashMap<Uuid, String>,
) -> FlowLiveOutbound {
    if chains.is_empty() {
        return FlowLiveOutbound::Unknown;
    }
    for hop in chains {
        let trimmed = hop.trim();
        if trimmed.eq_ignore_ascii_case("REJECT") || trimmed.eq_ignore_ascii_case("REJECT-DROP") {
            return FlowLiveOutbound::Block;
        }
        if let Some(node) = proxies_snap.and_then(|snap| snap.nodes.get(trimmed)) {
            if is_reject_proxy_type(&node.proxy_type) {
                return FlowLiveOutbound::Block;
            }
        }
    }
    if let Some(proxy_name) = classify_mihomo_chains_borrowed_with_profiles(
        chains,
        proxies_snap,
        custom_proxies,
        Some(profile_names),
    ) {
        return FlowLiveOutbound::Proxy(proxy_name.into_owned());
    }
    for hop in chains {
        let trimmed = hop.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_virtual_non_proxy_outbound(trimmed) {
            return FlowLiveOutbound::Direct;
        }
        if let Some(node) = proxies_snap.and_then(|snap| snap.nodes.get(trimmed)) {
            if is_virtual_non_proxy_type(&node.proxy_type) {
                return FlowLiveOutbound::Direct;
            }
        }
    }
    FlowLiveOutbound::Unknown
}

pub fn classify_mihomo_chains(
    chains: &[String],
    proxies_snap: Option<&MihomoProxiesSnapshot>,
    custom_proxies: &[ProxyServerConfig],
) -> Option<String> {
    classify_mihomo_chains_borrowed_with_profiles(chains, proxies_snap, custom_proxies, None)
        .map(Cow::into_owned)
}

pub fn classify_mihomo_chains_with_profiles(
    chains: &[String],
    proxies_snap: Option<&MihomoProxiesSnapshot>,
    custom_proxies: &[ProxyServerConfig],
    profile_names: &HashMap<Uuid, String>,
) -> Option<String> {
    classify_mihomo_chains_borrowed_with_profiles(
        chains,
        proxies_snap,
        custom_proxies,
        Some(profile_names),
    )
    .map(Cow::into_owned)
}

pub fn resolve_fallback_proxy_name(
    target: Option<&str>,
    kill_switch: bool,
    mode: MihomoMode,
    proxies_snap: Option<&MihomoProxiesSnapshot>,
    custom_proxies: &[ProxyServerConfig],
) -> Option<String> {
    let empty = HashMap::new();
    resolve_fallback_proxy_name_with_profiles(
        target,
        kill_switch,
        mode,
        proxies_snap,
        custom_proxies,
        &empty,
    )
}

pub fn resolve_fallback_proxy_name_with_profiles(
    target: Option<&str>,
    kill_switch: bool,
    mode: MihomoMode,
    proxies_snap: Option<&MihomoProxiesSnapshot>,
    custom_proxies: &[ProxyServerConfig],
    profile_names: &HashMap<Uuid, String>,
) -> Option<String> {
    if mode == MihomoMode::Direct {
        return None;
    }
    let trimmed_target = target.map(str::trim).filter(|s| !s.is_empty());
    if trimmed_target.is_none() && !kill_switch && mode != MihomoMode::Global {
        return None;
    }

    if let Some(t) = trimmed_target {
        if t == SYSTEM_UPDATER_LISTENER_NAME
            || t == MIXED_PORT_LISTENER_NAME
            || t.starts_with(CUSTOM_LISTENER_PREFIX)
        {
            return None;
        }
        if parse_custom_proxy_mihomo_name(t).is_some()
            || parse_cross_profile_node_mihomo_name(t).is_some()
        {
            return classify_mihomo_chains_with_profiles(
                &[t.to_string()],
                proxies_snap,
                custom_proxies,
                profile_names,
            );
        }
    }

    let snap = proxies_snap?;
    let initial = if let Some(t) = trimmed_target {
        t.to_string()
    } else if mode == MihomoMode::Global {
        "GLOBAL".to_string()
    } else {
        let visible_groups: Vec<_> = snap
            .groups
            .iter()
            .filter(|g| !g.hidden && !g.name.eq_ignore_ascii_case("GLOBAL"))
            .collect();
        visible_groups
            .iter()
            .find(|g| {
                let gt = g.group_type.to_ascii_lowercase();
                gt == "selector" || gt == "select"
            })
            .or_else(|| visible_groups.first())
            .map(|g| g.name.clone())?
    };

    let mut current = initial;
    let mut visited = HashSet::new();
    for _ in 0..8 {
        if !visited.insert(current.clone()) {
            break;
        }
        let next = snap
            .groups
            .iter()
            .find(|g| g.name == current)
            .map(|g| g.now.trim())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                snap.nodes
                    .get(&current)
                    .and_then(|n| n.now.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        match next {
            Some(n) if n != current => current = n.to_string(),
            _ => break,
        }
    }

    if parse_custom_proxy_mihomo_name(&current).is_none()
        && parse_cross_profile_node_mihomo_name(&current).is_none()
    {
        let still_group = snap.groups.iter().any(|g| g.name == current);
        let known_node = snap.nodes.contains_key(&current);
        if still_group || !known_node {
            return None;
        }
    }

    classify_mihomo_chains_with_profiles(&[current], Some(snap), custom_proxies, profile_names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mihomo::{MihomoConnectionItem, MihomoConnectionMetadata};
    use antlane_common::{
        custom_proxy_mihomo_name, AppRule, MatchMode, MihomoProxyGroup, MihomoProxyNode,
        ProxyProtocol, RuleAction, BUILTIN_MIHOMO_PROXY_ID,
    };
    use uuid::Uuid;

    fn sample_custom_proxy(id: Uuid, name: &str) -> ProxyServerConfig {
        ProxyServerConfig {
            id,
            name: name.to_string(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 1080,
            username: None,
            password: None,
            udp_enabled: true,
            probe_target: None,
            tls: false,
            tls_server_name: None,
            mihomo_type: None,
            mihomo_node_yaml: None,
            mihomo_node_summary: None,
            dialer_proxy: None,
        }
    }

    fn make_conn(
        id: &str,
        network: &str,
        source_port: u16,
        inbound_name: &str,
        chains: Vec<&str>,
        upload: u64,
        download: u64,
    ) -> MihomoConnectionItem {
        make_conn_with_host(id, network, source_port, inbound_name, "", chains, upload, download)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_conn_with_host(
        id: &str,
        network: &str,
        source_port: u16,
        inbound_name: &str,
        host: &str,
        chains: Vec<&str>,
        upload: u64,
        download: u64,
    ) -> MihomoConnectionItem {
        MihomoConnectionItem {
            id: id.to_string(),
            upload,
            download,
            chains: chains.into_iter().map(ToString::to_string).collect(),
            rule: String::new(),
            rule_payload: String::new(),
            metadata: MihomoConnectionMetadata {
                network: network.to_string(),
                source_port: Some(source_port),
                inbound_name: inbound_name.to_string(),
                inbound_port: None,
                host: host.to_string(),
                ..Default::default()
            },
        }
    }

    #[test]
    fn classify_chains_excludes_virtual_outbounds_and_resolves_custom_proxies() {
        let cid = Uuid::new_v4();
        let custom = vec![sample_custom_proxy(cid, "My Office SOCKS5")];
        let encoded = custom_proxy_mihomo_name(cid);

        assert_eq!(classify_mihomo_chains(&[], None, &custom), None);
        assert_eq!(
            classify_mihomo_chains(&["DIRECT".into(), "Proxy".into()], None, &custom),
            None
        );
        assert_eq!(
            classify_mihomo_chains(&["REJECT".into(), "Proxy".into()], None, &custom),
            None
        );
        assert_eq!(
            classify_mihomo_chains(&["reject-drop".into()], None, &custom),
            None
        );
        assert_eq!(
            classify_mihomo_chains(&["HK-01".into(), "Proxy".into()], None, &custom),
            Some("HK-01".to_string())
        );
        assert_eq!(
            classify_mihomo_chains(&[encoded, "GLOBAL".into()], None, &custom),
            Some("My Office SOCKS5".to_string())
        );
    }

    #[test]
    fn classify_chains_excludes_custom_named_direct_and_reject_nodes_by_proxy_type() {
        let snap = MihomoProxiesSnapshot {
            mode: MihomoMode::Rule,
            groups: vec![],
            nodes: HashMap::from([
                (
                    "Local".to_string(),
                    MihomoProxyNode {
                        name: "Local".to_string(),
                        proxy_type: "Direct".to_string(),
                        udp: true,
                        delay_ms: None,
                        now: None,
                    },
                ),
                (
                    "Blackhole".to_string(),
                    MihomoProxyNode {
                        name: "Blackhole".to_string(),
                        proxy_type: "RejectDrop".to_string(),
                        udp: false,
                        delay_ms: None,
                        now: None,
                    },
                ),
                (
                    "HK-01".to_string(),
                    MihomoProxyNode {
                        name: "HK-01".to_string(),
                        proxy_type: "Shadowsocks".to_string(),
                        udp: true,
                        delay_ms: None,
                        now: None,
                    },
                ),
            ]),
            bindable_nodes: vec![],
        };

        assert_eq!(
            classify_mihomo_chains(&["Local".into(), "Proxy".into()], Some(&snap), &[]),
            None
        );
        assert_eq!(
            classify_mihomo_chains(&["Blackhole".into(), "Proxy".into()], Some(&snap), &[]),
            None
        );
        assert_eq!(
            classify_mihomo_chains(&["HK-01".into(), "Proxy".into()], Some(&snap), &[]),
            Some("HK-01".to_string())
        );
    }

    #[test]
    fn active_flow_reconciles_deltas_and_flushes_tail_on_drop() {
        let collector = TrafficStatsCollector::new_in_memory();
        let rule_id = Uuid::new_v4();
        let rule_key = rule_id.to_string();

        let guard = collector.register_flow(
            FlowProto::Tcp,
            Some(50001),
            rule_key.clone(),
            "Chrome".to_string(),
            "c:\\chrome.exe".to_string(),
            "chrome.exe".to_string(),
            "C:\\chrome.exe".to_string(),
            Some("Proxy".to_string()),
            true,
            None,
        );
        guard.add_up(120);
        guard.add_down(500);

        let snap = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "c1",
                "tcp",
                50001,
                "antlane-t-1",
                vec!["JP-02", "Proxy"],
                120,
                500,
            )],
        };
        let hour = current_utc_hour_epoch();
        collector.reconcile_at_hour(&snap, &[], hour);

        guard.add_up(80);
        guard.add_down(300);
        drop(guard);

        let cfg = AppConfig {
            rules: vec![AppRule {
                id: rule_id,
                name: "Chrome Renamed".to_string(),
                enabled: true,
                match_mode: MatchMode::ExecutablePath,
                pattern: "C:\\chrome.exe".to_string(),
                include_children: true,
                kill_switch: true,
                action: RuleAction::Proxy {
                    proxy_id: BUILTIN_MIHOMO_PROXY_ID,
                },
                mihomo_target: Some("Proxy".to_string()),
                allow_quic: false,
                bypass_tailscale: false,
                bypass_lan_direct: false,
                split_lanes: Vec::new(),
                exit_guard: None,
                process_filter: None,
                target_scope: None,
            }],
            ..Default::default()
        };

        let res = collector
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: hour,
                    end_hour_epoch: hour + 1,
                }],
                &cfg,
            )
            .unwrap();

        assert_eq!(res.total_upload_bytes, 200);
        assert_eq!(res.total_download_bytes, 800);
        assert_eq!(res.total_connections, 1);
        assert_eq!(res.rules.len(), 1);
        assert_eq!(res.rules[0].rule_name, "Chrome Renamed");
        assert_eq!(res.rules[0].apps.len(), 1);
        assert_eq!(res.proxies.len(), 1);
        assert_eq!(res.proxies[0].proxy_name, "JP-02");
        assert_eq!(res.apps.len(), 1);
    }

    #[test]
    fn direct_outbound_flow_is_excluded_even_after_drop() {
        let collector = TrafficStatsCollector::new_in_memory();
        let guard = collector.register_flow(
            FlowProto::Tcp,
            Some(50002),
            "r1".to_string(),
            "App".to_string(),
            "app.exe".to_string(),
            "app.exe".to_string(),
            "C:\\app.exe".to_string(),
            None,
            false,
            None,
        );
        guard.add_up(1000);
        guard.add_down(2000);

        let snap = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "c2",
                "tcp",
                50002,
                "antlane-internal-socks",
                vec!["DIRECT"],
                1000,
                2000,
            )],
        };
        let hour = current_utc_hour_epoch();
        collector.reconcile_at_hour(&snap, &[], hour);
        drop(guard);

        let res = collector
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: hour,
                    end_hour_epoch: hour + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(res.total_upload_bytes, 0);
        assert_eq!(res.total_download_bytes, 0);
        assert_eq!(res.total_connections, 0);
        assert!(res.rules.is_empty());
        assert!(res.proxies.is_empty());
        assert!(res.apps.is_empty());
    }

    #[test]
    fn short_lived_pinned_flow_falls_back_when_missed_by_polling() {
        let collector = TrafficStatsCollector::new_in_memory();
        let proxies_snap = MihomoProxiesSnapshot {
            mode: MihomoMode::Rule,
            groups: vec![MihomoProxyGroup {
                name: "Proxy".to_string(),
                group_type: "Selector".to_string(),
                now: "SG-01".to_string(),
                all: vec!["SG-01".to_string()],
                udp: true,
                hidden: false,
                icon: None,
            }],
            nodes: HashMap::from([(
                "SG-01".to_string(),
                MihomoProxyNode {
                    name: "SG-01".to_string(),
                    proxy_type: "Shadowsocks".to_string(),
                    udp: true,
                    delay_ms: None,
                    now: None,
                },
            )]),
            bindable_nodes: vec![],
        };
        collector.update_routing_context(
            MihomoMode::Rule,
            Some(Arc::new(proxies_snap)),
            Arc::new(vec![]),
        );

        let guard = collector.register_flow(
            FlowProto::Udp,
            Some(51000),
            "r-short".to_string(),
            "ShortApp".to_string(),
            "short.exe".to_string(),
            "short.exe".to_string(),
            "C:\\short.exe".to_string(),
            Some("Proxy".to_string()),
            true,
            None,
        );
        guard.add_up(64);
        guard.add_down(256);
        drop(guard);

        let hour = current_utc_hour_epoch();
        let res = collector
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: hour,
                    end_hour_epoch: hour + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(res.total_upload_bytes, 64);
        assert_eq!(res.total_download_bytes, 256);
        assert_eq!(res.total_connections, 1);
        assert_eq!(res.proxies[0].proxy_name, "SG-01");
    }

    #[test]
    fn mixed_port_connections_use_mixed_sentinel_and_ignore_direct() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();

        let snap1 = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn(
                    "m1",
                    "tcp",
                    61001,
                    MIXED_PORT_LISTENER_NAME,
                    vec!["US-01", "Proxy"],
                    100,
                    400,
                ),
                make_conn(
                    "m2",
                    "tcp",
                    61002,
                    MIXED_PORT_LISTENER_NAME,
                    vec!["DIRECT"],
                    999,
                    999,
                ),
            ],
        };
        collector.reconcile_at_hour(&snap1, &[], hour);

        let snap2 = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "m1",
                "tcp",
                61001,
                MIXED_PORT_LISTENER_NAME,
                vec!["US-01", "Proxy"],
                150,
                900,
            )],
        };
        collector.reconcile_at_hour(&snap2, &[], hour);

        let res = collector
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: hour,
                    end_hour_epoch: hour + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(res.total_upload_bytes, 150);
        assert_eq!(res.total_download_bytes, 900);
        assert_eq!(res.total_connections, 1);
        assert_eq!(res.rules[0].rule_key, TRAFFIC_MIXED_PORT_KEY);
        assert_eq!(res.apps[0].app_key, TRAFFIC_MIXED_PORT_KEY);
        assert_eq!(res.proxies[0].proxy_name, "US-01");
    }

    #[test]
    fn wsl_mixed_port_connections_use_wsl_sentinel_for_rule_and_app_keys() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();
        let snap = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "w1",
                "tcp",
                62001,
                "antlane-wsl-mixed-lo",
                vec!["US-01", "Proxy"],
                120,
                480,
            )],
        };
        collector.reconcile_at_hour(&snap, &[], hour);
        let windows = [TrafficBucketWindow {
            start_hour_epoch: hour,
            end_hour_epoch: hour + 1,
        }];

        let full = collector.query(&windows, &AppConfig::default()).unwrap();
        let rule = full
            .rules
            .iter()
            .find(|r| r.rule_key == TRAFFIC_WSL_PROXY_KEY)
            .expect("WSL rule stats");
        assert_eq!(rule.rule_name, TRAFFIC_WSL_PROXY_KEY);
        assert!(rule
            .apps
            .iter()
            .any(|a| a.app_key == TRAFFIC_WSL_PROXY_KEY && a.app_name == "WSL 2"));
        assert!(full
            .apps
            .iter()
            .any(|a| a.app_key == TRAFFIC_WSL_PROXY_KEY && a.app_name == "WSL 2"));

        let scoped = collector
            .query_for_caller(&windows, &AppConfig::default(), false)
            .unwrap();
        assert!(scoped
            .rules
            .iter()
            .any(|r| r.rule_key == TRAFFIC_WSL_PROXY_KEY));
        assert!(scoped
            .apps
            .iter()
            .any(|a| a.app_key == TRAFFIC_WSL_PROXY_KEY));
    }

    #[test]
    fn clear_resets_history_and_prevents_pre_clear_recommit() {
        let dir = std::env::temp_dir().join(format!("antlane-traffic-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("traffic_stats.json");
        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let hour = current_utc_hour_epoch();

        let guard = collector.register_flow(
            FlowProto::Tcp,
            Some(52000),
            "r1".to_string(),
            "App".to_string(),
            "app.exe".to_string(),
            "app.exe".to_string(),
            "C:\\app.exe".to_string(),
            Some("Proxy".to_string()),
            true,
            None,
        );
        guard.add_up(100);
        guard.add_down(500);

        let snap = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "c3",
                "tcp",
                52000,
                "antlane-t-1",
                vec!["TW-01", "Proxy"],
                100,
                500,
            )],
        };
        collector.reconcile_at_hour(&snap, &[], hour);
        collector.clear().unwrap();

        guard.add_up(40);
        guard.add_down(60);
        drop(guard);
        collector.flush_now().unwrap();

        let reloaded = TrafficStatsCollector::load_or_new(path.clone());
        let res = reloaded
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: hour,
                    end_hour_epoch: hour + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(res.total_upload_bytes, 40);
        assert_eq!(res.total_download_bytes, 60);
        assert_eq!(res.total_connections, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistence_retains_65_days_and_prunes_older_hours() {
        let dir = std::env::temp_dir().join(format!("antlane-traffic-ret-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("traffic_stats.json");
        let now_h = current_utc_hour_epoch();
        let old_h = now_h - TRAFFIC_RETENTION_HOURS - 5;
        let kept_h = now_h - 40 * 24;

        let mut map = BTreeMap::new();
        record_delta_locked(&mut map, old_h, "r", "R", "a", "A", "", "P", "example.com", 10, 20, 1);
        record_delta_locked(&mut map, kept_h, "r", "R", "a", "A", "", "P", "example.com", 30, 40, 1);
        let persisted = PersistedTrafficStats {
            schema_version: TRAFFIC_STATS_SCHEMA_VERSION,
            generation: 0,
            hours: map.into_values().collect(),
        };
        write_persisted_stats_atomic(&path, &persisted).unwrap();

        let loaded = TrafficStatsCollector::load_or_new(path.clone());
        let res = loaded
            .query(
                &[
                    TrafficBucketWindow {
                        start_hour_epoch: old_h,
                        end_hour_epoch: old_h + 1,
                    },
                    TrafficBucketWindow {
                        start_hour_epoch: kept_h,
                        end_hour_epoch: kept_h + 1,
                    },
                ],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(res.buckets[0].upload_bytes, 0);
        assert_eq!(res.buckets[1].upload_bytes, 30);
        assert_eq!(res.buckets[1].download_bytes, 40);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn udp_multi_destination_direct_does_not_poison_proxied_and_no_double_count_on_drop() {
        let collector = TrafficStatsCollector::new_in_memory();
        let guard = collector.register_flow(
            FlowProto::Udp,
            Some(53000),
            "r-udp".to_string(),
            "Game".to_string(),
            "game.exe".to_string(),
            "game.exe".to_string(),
            "C:\\game.exe".to_string(),
            Some("Proxy".to_string()),
            true,
            None,
        );
        guard.add_up(999);
        guard.add_down(999);

        let hour = current_utc_hour_epoch();
        let snap = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn(
                    "u-direct",
                    "udp",
                    53000,
                    "antlane-t-1",
                    vec!["DIRECT"],
                    111,
                    222,
                ),
                make_conn(
                    "u-proxy-a",
                    "udp",
                    53000,
                    "antlane-t-1",
                    vec!["HK-01", "Proxy"],
                    100,
                    300,
                ),
                make_conn(
                    "u-proxy-b",
                    "udp",
                    53000,
                    "antlane-t-1",
                    vec!["JP-01", "Proxy"],
                    50,
                    150,
                ),
            ],
        };
        collector.reconcile_at_hour(&snap, &[], hour);
        drop(guard);

        let res = collector
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: hour,
                    end_hour_epoch: hour + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(res.total_upload_bytes, 150);
        assert_eq!(res.total_download_bytes, 450);
        assert_eq!(res.total_connections, 2);
        assert_eq!(res.proxies.len(), 2);
    }

    #[test]
    fn fallback_rejects_system_updater_listener_and_unresolved_group_or_unknown_node() {
        let snap = MihomoProxiesSnapshot {
            mode: MihomoMode::Rule,
            groups: vec![MihomoProxyGroup {
                name: "EmptyGroup".to_string(),
                group_type: "Selector".to_string(),
                now: String::new(),
                all: vec![],
                udp: true,
                hidden: false,
                icon: None,
            }],
            nodes: HashMap::from([(
                "EmptyGroup".to_string(),
                MihomoProxyNode {
                    name: "EmptyGroup".to_string(),
                    proxy_type: "Selector".to_string(),
                    udp: true,
                    delay_ms: None,
                    now: None,
                },
            )]),
            bindable_nodes: vec![],
        };

        assert_eq!(
            resolve_fallback_proxy_name(
                Some(SYSTEM_UPDATER_LISTENER_NAME),
                false,
                MihomoMode::Rule,
                Some(&snap),
                &[],
            ),
            None
        );
        assert_eq!(
            resolve_fallback_proxy_name(
                Some("EmptyGroup"),
                true,
                MihomoMode::Rule,
                Some(&snap),
                &[],
            ),
            None
        );
        assert_eq!(
            resolve_fallback_proxy_name(
                Some("NonExistentNode"),
                true,
                MihomoMode::Rule,
                Some(&snap),
                &[],
            ),
            None
        );
    }

    #[test]
    fn zero_byte_connections_are_not_counted_and_zero_traffic_rules_omitted() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();

        let guard = collector.register_flow(
            FlowProto::Tcp,
            Some(54000),
            "r-zero".to_string(),
            "ZeroRule".to_string(),
            "zero.exe".to_string(),
            "zero.exe".to_string(),
            "C:\\zero.exe".to_string(),
            Some("Proxy".to_string()),
            true,
            None,
        );
        let snap = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn(
                    "z1",
                    "tcp",
                    54000,
                    "antlane-t-1",
                    vec!["HK-01", "Proxy"],
                    0,
                    0,
                ),
                make_conn(
                    "zm",
                    "tcp",
                    61005,
                    MIXED_PORT_LISTENER_NAME,
                    vec!["US-01", "Proxy"],
                    0,
                    0,
                ),
            ],
        };
        collector.reconcile_at_hour(&snap, &[], hour);
        drop(guard);

        let res = collector
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: hour,
                    end_hour_epoch: hour + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(res.total_upload_bytes, 0);
        assert_eq!(res.total_download_bytes, 0);
        assert_eq!(res.total_connections, 0);
        assert!(res.rules.is_empty());
        assert!(res.proxies.is_empty());
        assert!(res.apps.is_empty());
    }

    #[test]
    fn clear_epoch_prevents_stale_commit_after_clear() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();
        let before = collector.clear_epoch.load(Ordering::Acquire);
        collector.clear().unwrap();
        let after = collector.clear_epoch.load(Ordering::Acquire);
        assert_eq!(after, before + 1);

        let guard = collector.register_flow(
            FlowProto::Tcp,
            Some(55000),
            "r1".to_string(),
            "App".to_string(),
            "app.exe".to_string(),
            "app.exe".to_string(),
            "C:\\app.exe".to_string(),
            Some("Proxy".to_string()),
            true,
            None,
        );
        guard.add_up(100);
        guard.add_down(200);
        let snap = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "c-epoch",
                "tcp",
                55000,
                "antlane-t-1",
                vec!["HK-01", "Proxy"],
                100,
                200,
            )],
        };
        collector.reconcile_at_hour(&snap, &[], hour);
        collector.clear().unwrap();
        drop(guard);

        let res = collector
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: hour,
                    end_hour_epoch: hour + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(res.total_upload_bytes, 0);
        assert_eq!(res.total_download_bytes, 0);
        assert_eq!(res.total_connections, 0);
    }

    #[test]
    fn serialize_stats_within_budget_trims_oldest_hours_first() {
        let base_h = current_utc_hour_epoch() - 20;
        let mut hours = Vec::new();
        for offset in 0..10 {
            let mut map = BTreeMap::new();
            record_delta_locked(
                &mut map,
                base_h + offset,
                &format!("rule-{offset}"),
                "RuleName",
                &format!("app-{offset}"),
                "app.exe",
                "C:\\app.exe",
                "HK-01",
                "example.com",
                100 + offset as u64,
                200 + offset as u64,
                1,
            );
            hours.extend(map.into_values());
        }

        let single_len = serde_json::to_string(&PersistedTrafficStats {
            schema_version: TRAFFIC_STATS_SCHEMA_VERSION,
            generation: 0,
            hours: vec![hours.last().unwrap().clone()],
        })
        .unwrap()
        .len();
        let budget = single_len * 3;
        let outcome = serialize_stats_within_budget(&mut hours, budget).unwrap();
        assert!(!outcome.removed_epochs.is_empty());
        assert_eq!(outcome.compacted_hour, None);
        assert!(outcome.json.len() <= budget);
        assert!(!hours.is_empty());
        assert_eq!(hours.last().unwrap().hour_epoch, base_h + 9);
        assert!(outcome
            .removed_epochs
            .iter()
            .all(|&h| h < hours.first().unwrap().hour_epoch));
    }

    #[test]
    fn serialize_stats_within_budget_preserves_single_oversized_hour_total() {
        let hour = current_utc_hour_epoch();
        let mut map = BTreeMap::new();
        for idx in 0..20 {
            record_delta_locked(
                &mut map,
                hour,
                &format!("rule-{idx}"),
                "RuleName",
                &format!("app-{idx}"),
                "app.exe",
                "C:\\app.exe",
                &format!("Node-{idx}"),
                &format!("d-{idx}.example.com"),
                100,
                200,
                1,
            );
        }
        let mut hours: Vec<HourBucket> = map.into_values().collect();
        let outcome = serialize_stats_within_budget(&mut hours, 256).unwrap();
        assert!(outcome.removed_epochs.is_empty());
        assert_eq!(outcome.compacted_hour, Some(hour));
        assert_eq!(hours.len(), 1);
        assert!(hours[0].rules.is_empty());
        assert!(hours[0].proxies.is_empty());
        assert!(hours[0].domains.is_empty());
        assert_eq!(hours[0].total.upload_bytes, 2000);
        assert_eq!(hours[0].total.download_bytes, 4000);
        assert_eq!(hours[0].total.connections, 20);
        let reparsed: PersistedTrafficStats = serde_json::from_str(&outcome.json).unwrap();
        assert_eq!(reparsed.hours.len(), 1);
        assert_eq!(reparsed.hours[0].total.download_bytes, 4000);
    }

    #[test]
    fn flush_syncs_compacted_oversized_hour_to_memory_across_consecutive_hours() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_traffic_stats_compact_{}",
            Uuid::new_v4()
        ));
        let path = dir.join("traffic_stats.json");
        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let hour_1 = current_utc_hour_epoch() - 1;
        let hour_2 = current_utc_hour_epoch();

        {
            let mut buckets = collector.buckets.lock().unwrap();
            for idx in 0..20 {
                record_delta_locked(
                    &mut buckets,
                    hour_1,
                    &format!("rule-{idx}"),
                    "RuleName",
                    &format!("app-{idx}"),
                    "app.exe",
                    "C:\\app.exe",
                    &format!("Node-{idx}"),
                    &format!("d-{idx}.example.com"),
                    100,
                    200,
                    1,
                );
            }
            let uncompacted_len = serde_json::to_string(&PersistedTrafficStatsRef {
                schema_version: TRAFFIC_STATS_SCHEMA_VERSION,
                hours: &[buckets.get(&hour_1).unwrap().clone()],
            })
            .unwrap()
            .len();
            assert!(uncompacted_len > 1024);
        }

        let budget = 1024;
        collector.flush_now_with_budget(budget).unwrap();
        {
            let buckets = collector.buckets.lock().unwrap();
            let b1 = buckets.get(&hour_1).unwrap();
            assert!(b1.rules.is_empty());
            assert!(b1.proxies.is_empty());
            assert!(b1.domains.is_empty());
            assert_eq!(b1.total.upload_bytes, 2000);
            assert_eq!(b1.total.download_bytes, 4000);
            assert_eq!(b1.total.connections, 20);
        }

        {
            let mut buckets = collector.buckets.lock().unwrap();
            record_delta_locked(
                &mut buckets,
                hour_2,
                "rule-next",
                "NextRule",
                "next.exe",
                "next.exe",
                "C:\\next.exe",
                "JP-01",
                "next.example.com",
                300,
                700,
                2,
            );
        }
        collector.flush_now_with_budget(budget).unwrap();

        let disk_len = fs::metadata(&path).unwrap().len() as usize;
        assert!(disk_len <= budget);

        let reloaded = TrafficStatsCollector::load_or_new(path);
        let snapshot = reloaded
            .query(
                &[
                    TrafficBucketWindow {
                        start_hour_epoch: hour_1,
                        end_hour_epoch: hour_1 + 1,
                    },
                    TrafficBucketWindow {
                        start_hour_epoch: hour_2,
                        end_hour_epoch: hour_2 + 1,
                    },
                ],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(snapshot.buckets.len(), 2);
        assert_eq!(snapshot.buckets[0].download_bytes, 4000);
        assert_eq!(snapshot.buckets[1].download_bytes, 700);
        assert_eq!(snapshot.total_upload_bytes, 2300);
        assert_eq!(snapshot.total_download_bytes, 4700);
        assert_eq!(snapshot.total_connections, 22);
        assert_eq!(snapshot.rules.len(), 1);
        assert_eq!(snapshot.rules[0].rule_key, "rule-next");
        assert_eq!(snapshot.proxies.len(), 1);
        assert_eq!(snapshot.proxies[0].proxy_name, "JP-01");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn query_for_standard_user_aggregates_app_rules_and_strips_all_controlled_process_details() {
        let collector = TrafficStatsCollector::new_in_memory();
        let h = current_utc_hour_epoch();
        let rule_id_a = Uuid::new_v4().to_string();
        let rule_id_b = Uuid::new_v4().to_string();

        let mut cfg = AppConfig::default();
        cfg.rules.push(antlane_common::AppRule {
            id: Uuid::parse_str(&rule_id_a).unwrap(),
            name: "SecretBrowser".into(),
            enabled: true,
            match_mode: antlane_common::MatchMode::ExecutablePath,
            pattern: r"C:\Users\alice\SecretBrowser.exe".into(),
            include_children: true,
            kill_switch: true,
            action: antlane_common::RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });

        {
            let mut buckets = collector.buckets.lock().unwrap();
            record_delta_locked(
                &mut buckets,
                h,
                TRAFFIC_MIXED_PORT_KEY,
                TRAFFIC_MIXED_PORT_KEY,
                TRAFFIC_MIXED_PORT_KEY,
                TRAFFIC_MIXED_PORT_KEY,
                "",
                "US-01",
                "mixed.example.com",
                100,
                500,
                2,
            );
            record_delta_locked(
                &mut buckets,
                h,
                TRAFFIC_SYSTEM_UPDATER_KEY,
                TRAFFIC_SYSTEM_UPDATER_KEY,
                "svchost.exe",
                "svchost.exe",
                r"C:\Windows\System32\svchost.exe",
                "US-01",
                "update.microsoft.com",
                50,
                250,
                1,
            );
            record_delta_locked(
                &mut buckets,
                h,
                &rule_id_a,
                "SecretBrowser",
                r"c:\users\alice\secretbrowser.exe",
                "SecretBrowser.exe",
                r"C:\Users\alice\SecretBrowser.exe",
                "US-01",
                "secret-app.internal.example",
                300,
                1200,
                4,
            );
            record_delta_locked(
                &mut buckets,
                h,
                &rule_id_b,
                "HistoricalSecretApp",
                r"c:\users\alice\vault.exe",
                "vault.exe",
                r"C:\Users\alice\vault.exe",
                "JP-02",
                "vault.corp.example",
                70,
                330,
                3,
            );
        }

        let windows = vec![TrafficBucketWindow {
            start_hour_epoch: h,
            end_hour_epoch: h + 1,
        }];

        let admin = collector.query_for_caller(&windows, &cfg, true).unwrap();
        assert_eq!(admin.rules.len(), 4);
        assert_eq!(admin.apps.len(), 4);

        let std_snap = collector.query_for_caller(&windows, &cfg, false).unwrap();
        assert_eq!(std_snap.total_upload_bytes, admin.total_upload_bytes);
        assert_eq!(std_snap.total_download_bytes, admin.total_download_bytes);
        assert_eq!(std_snap.total_connections, admin.total_connections);
        assert_eq!(std_snap.buckets, admin.buckets);
        assert_eq!(std_snap.proxies, admin.proxies);

        // Rules: Mixed port, System updater (no apps), and one merged App Rules Summary row
        assert_eq!(std_snap.rules.len(), 3);
        for rule in &std_snap.rules {
            assert!(
                rule.apps.is_empty(),
                "standard user must never see per-rule child apps: {:?}",
                rule
            );
        }
        let summary_row = std_snap
            .rules
            .iter()
            .find(|r| r.rule_key == TRAFFIC_APP_RULES_SUMMARY_KEY)
            .expect("missing merged app rules summary row");
        assert_eq!(summary_row.upload_bytes, 370);
        assert_eq!(summary_row.download_bytes, 1530);
        assert_eq!(summary_row.connections, 7);

        // Apps: only Mixed Port entry retained, without exe_path
        assert_eq!(std_snap.apps.len(), 1);
        assert_eq!(std_snap.apps[0].app_key, TRAFFIC_MIXED_PORT_KEY);
        assert!(std_snap.apps[0].exe_path.is_empty());

        let json = serde_json::to_string(&std_snap).unwrap();
        for forbidden in [
            &rule_id_a,
            &rule_id_b,
            "SecretBrowser",
            "HistoricalSecretApp",
            "vault.exe",
            "svchost.exe",
            "alice",
        ] {
            assert!(
                !json.contains(forbidden),
                "sensitive token '{forbidden}' leaked into standard-user traffic stats: {json}"
            );
        }
    }

    #[test]
    fn cli_run_session_traffic_is_preserved_for_admin_and_redacted_for_standard_user() {
        let collector = TrafficStatsCollector::new_in_memory();
        let cfg = AppConfig::default();
        let h = current_utc_hour_epoch();
        let windows = vec![TrafficBucketWindow {
            start_hour_epoch: h,
            end_hour_epoch: h + 1,
        }];

        {
            let mut buckets = collector.buckets.lock().unwrap();
            record_delta_locked(
                &mut buckets,
                h,
                TRAFFIC_RUN_SESSION_KEY,
                TRAFFIC_RUN_SESSION_KEY,
                r"c:\users\alice\secret-tool.exe",
                "secret-tool.exe",
                r"C:\Users\alice\secret-tool.exe",
                "Proxy",
                "cli.secret.example",
                120,
                480,
                2,
            );
        }

        let admin = collector.query_for_caller(&windows, &cfg, true).unwrap();
        assert_eq!(admin.rules.len(), 1);
        assert_eq!(admin.rules[0].rule_key, TRAFFIC_RUN_SESSION_KEY);
        assert_eq!(admin.rules[0].rule_name, TRAFFIC_RUN_SESSION_KEY);
        assert_eq!(admin.rules[0].apps.len(), 1);

        let std_snap = collector.query_for_caller(&windows, &cfg, false).unwrap();
        assert_eq!(std_snap.rules.len(), 1);
        assert_eq!(std_snap.rules[0].rule_key, TRAFFIC_RUN_SESSION_KEY);
        assert_eq!(std_snap.rules[0].upload_bytes, 120);
        assert_eq!(std_snap.rules[0].download_bytes, 480);
        assert!(std_snap.rules[0].apps.is_empty());
        assert!(std_snap.apps.is_empty());
        let json = serde_json::to_string(&std_snap).unwrap();
        assert!(!json.contains("secret-tool.exe"));
        assert!(!json.contains("alice"));
    }

    #[test]
    fn default_policy_traffic_maps_rule_id_to_reserved_key_and_redacts_for_standard_user() {
        let collector = TrafficStatsCollector::new_in_memory();
        let explicit_rule_id = Uuid::new_v4();
        let mut cfg = AppConfig::default();
        cfg.rules.push(antlane_common::AppRule {
            id: explicit_rule_id,
            name: "ExplicitRule".to_string(),
            enabled: true,
            match_mode: antlane_common::MatchMode::ProcessName,
            pattern: "explicit.exe".to_string(),
            include_children: false,
            kill_switch: false,
            action: antlane_common::RuleAction::Proxy {
                proxy_id: antlane_common::BUILTIN_MIHOMO_PROXY_ID,
            },
            mihomo_target: None,
            allow_quic: false,
            bypass_tailscale: false,
            bypass_lan_direct: false,
            split_lanes: Vec::new(),
            exit_guard: None,
            process_filter: None,
            target_scope: None,
        });
        let proxies_snap = MihomoProxiesSnapshot {
            mode: MihomoMode::Rule,
            groups: vec![MihomoProxyGroup {
                name: "Proxy".to_string(),
                group_type: "Selector".to_string(),
                now: "SG-01".to_string(),
                all: vec!["SG-01".to_string()],
                udp: true,
                hidden: false,
                icon: None,
            }],
            nodes: HashMap::from([(
                "SG-01".to_string(),
                MihomoProxyNode {
                    name: "SG-01".to_string(),
                    proxy_type: "Shadowsocks".to_string(),
                    udp: true,
                    delay_ms: None,
                    now: None,
                },
            )]),
            bindable_nodes: vec![],
        };
        collector.update_routing_context(
            MihomoMode::Rule,
            Some(Arc::new(proxies_snap)),
            Arc::new(Vec::new()),
        );

        let guard = collector.register_flow(
            FlowProto::Tcp,
            Some(54321),
            DEFAULT_POLICY_RULE_ID.to_string(),
            "默认策略".to_string(),
            r"c:\users\alice\default-app.exe".to_string(),
            "default-app.exe".to_string(),
            r"C:\Users\alice\default-app.exe".to_string(),
            Some("Proxy".to_string()),
            false,
            None,
        );
        guard.add_up(150);
        guard.add_down(650);
        drop(guard);

        let explicit_guard = collector.register_flow(
            FlowProto::Tcp,
            Some(54322),
            explicit_rule_id.to_string(),
            "ExplicitRule".to_string(),
            r"c:\users\alice\explicit.exe".to_string(),
            "explicit.exe".to_string(),
            r"C:\Users\alice\explicit.exe".to_string(),
            Some("Proxy".to_string()),
            false,
            None,
        );
        explicit_guard.add_up(100);
        explicit_guard.add_down(300);
        drop(explicit_guard);

        let h = current_utc_hour_epoch();
        let windows = vec![TrafficBucketWindow {
            start_hour_epoch: h,
            end_hour_epoch: h + 1,
        }];

        let admin = collector.query_for_caller(&windows, &cfg, true).unwrap();
        assert_eq!(admin.rules.len(), 2);
        let default_row = admin
            .rules
            .iter()
            .find(|r| r.rule_key == TRAFFIC_DEFAULT_POLICY_KEY)
            .expect("missing __default_policy__ row");
        assert_eq!(default_row.rule_name, TRAFFIC_DEFAULT_POLICY_KEY);
        assert_eq!(default_row.upload_bytes, 150);
        assert_eq!(default_row.download_bytes, 650);
        assert_eq!(default_row.apps.len(), 1);
        assert_eq!(default_row.apps[0].app_name, "default-app.exe");

        let explicit_row = admin
            .rules
            .iter()
            .find(|r| r.rule_key == explicit_rule_id.to_string())
            .expect("missing explicit rule row");
        assert_eq!(explicit_row.upload_bytes, 100);
        assert_eq!(explicit_row.download_bytes, 300);

        let std_snap = collector.query_for_caller(&windows, &cfg, false).unwrap();
        assert_eq!(std_snap.rules.len(), 2);
        let std_default = std_snap
            .rules
            .iter()
            .find(|r| r.rule_key == TRAFFIC_DEFAULT_POLICY_KEY)
            .expect("standard user should keep __default_policy__ aggregate row");
        assert_eq!(std_default.upload_bytes, 150);
        assert_eq!(std_default.download_bytes, 650);
        assert!(std_default.apps.is_empty());

        let std_summary = std_snap
            .rules
            .iter()
            .find(|r| r.rule_key == TRAFFIC_APP_RULES_SUMMARY_KEY)
            .expect("explicit rules must remain distinct in __app_rules_summary__");
        assert_eq!(std_summary.upload_bytes, 100);
        assert_eq!(std_summary.download_bytes, 300);
        assert!(std_snap.apps.is_empty());

        let json = serde_json::to_string(&std_snap).unwrap();
        assert!(!json.contains("default-app.exe"));
        assert!(!json.contains("explicit.exe"));
        assert!(!json.contains("alice"));
    }

    #[test]
    fn live_counts_deduplicate_apps_include_portless_flows_and_exclude_mixed_from_apps() {
        let collector = TrafficStatsCollector::new_in_memory();
        assert_eq!(collector.live_counts(), (Some(0), 0));

        // Multiple concurrent TCP + UDP flows from the same app count as 2 connections, 1 app.
        let chrome_tcp = collector.register_flow(
            FlowProto::Tcp,
            Some(50001),
            "r1".to_string(),
            "Browser".to_string(),
            r"c:\program files\google\chrome.exe".to_string(),
            "chrome.exe".to_string(),
            r"C:\Program Files\Google\Chrome.exe".to_string(),
            None,
            false,
            None,
        );
        let chrome_udp = collector.register_flow(
            FlowProto::Udp,
            Some(50002),
            "r1".to_string(),
            "Browser".to_string(),
            r"c:\program files\google\chrome.exe".to_string(),
            "chrome.exe".to_string(),
            r"C:\Program Files\Google\Chrome.exe".to_string(),
            None,
            false,
            None,
        );
        assert_eq!(collector.live_counts(), (Some(2), 1));

        // Portless flow (e.g. WSL UDP) counts in both connections and distinct apps.
        let wsl_udp = collector.register_flow(
            FlowProto::Udp,
            None,
            TRAFFIC_WSL_PROXY_KEY.to_string(),
            TRAFFIC_WSL_PROXY_KEY.to_string(),
            TRAFFIC_WSL_PROXY_KEY.to_string(),
            "WSL 2".to_string(),
            String::new(),
            None,
            false,
            None,
        );
        assert_eq!(collector.live_counts(), (Some(3), 2));

        // Empty app_key increments connections without inflating apps.
        let anon_tcp = collector.register_flow(
            FlowProto::Tcp,
            Some(50003),
            "r2".to_string(),
            "Anon".to_string(),
            String::new(),
            "unknown".to_string(),
            String::new(),
            None,
            false,
            None,
        );
        assert_eq!(collector.live_counts(), (Some(4), 2));

        // Mixed-port connections increment active_connections but NOT active_apps (Option A).
        let snap = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "m1",
                "tcp",
                61001,
                MIXED_PORT_LISTENER_NAME,
                vec!["US-01", "Proxy"],
                64,
                128,
            )],
        };
        collector.reconcile_at_hour(&snap, &[], current_utc_hour_epoch());
        assert_eq!(collector.live_counts(), (Some(5), 2));

        // Clearing tracked mihomo connections drops the mixed-port connection immediately.
        collector.clear_mihomo_tracked_conns();
        assert_eq!(collector.live_counts(), (Some(4), 2));

        drop(anon_tcp);
        assert_eq!(collector.live_counts(), (Some(3), 2));
        drop(wsl_udp);
        assert_eq!(collector.live_counts(), (Some(2), 1));
        drop(chrome_udp);
        assert_eq!(collector.live_counts(), (Some(1), 1));
        drop(chrome_tcp);
        assert_eq!(collector.live_counts(), (Some(0), 0));
    }

    #[test]
    fn live_counts_include_direct_mixed_port_connections_without_polluting_proxy_traffic_stats() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();
        let direct_only = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "m-direct",
                "tcp",
                61010,
                MIXED_PORT_LISTENER_NAME,
                vec!["DIRECT"],
                512,
                1024,
            )],
        };
        collector.reconcile_at_hour(&direct_only, &[], hour);
        assert_eq!(collector.live_counts(), (Some(1), 0));
        assert!(collector.has_active_mixed_conns());

        let direct_and_proxy = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn(
                    "m-direct",
                    "tcp",
                    61010,
                    MIXED_PORT_LISTENER_NAME,
                    vec!["DIRECT"],
                    512,
                    1024,
                ),
                make_conn(
                    "m-proxy",
                    "tcp",
                    61011,
                    MIXED_PORT_LISTENER_NAME,
                    vec!["US-01", "Proxy"],
                    100,
                    200,
                ),
            ],
        };
        collector.reconcile_at_hour(&direct_and_proxy, &[], hour);
        assert_eq!(collector.live_counts(), (Some(2), 0));

        // Historical traffic stats only record the proxied connection, not DIRECT.
        let windows = [TrafficBucketWindow {
            start_hour_epoch: hour,
            end_hour_epoch: hour + 1,
        }];
        let stats = collector.query(&windows, &AppConfig::default()).unwrap();
        assert_eq!(stats.total_upload_bytes, 100);
        assert_eq!(stats.total_download_bytes, 200);
        assert_eq!(stats.total_connections, 1);

        // Once mixed connections close, live_counts and has_active_mixed_conns drop to 0/false.
        collector.reconcile_at_hour(&MihomoConnectionsSnapshot::default(), &[], hour);
        assert_eq!(collector.live_counts(), (Some(0), 0));
        assert!(!collector.has_active_mixed_conns());
    }

    #[test]
    fn stale_mihomo_poll_marks_active_connections_unavailable_without_double_counting_traffic() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();
        let t0 = Instant::now();

        let local_flow = collector.register_flow(
            FlowProto::Tcp,
            Some(51001),
            "r1".to_string(),
            "App".to_string(),
            r"c:\app.exe".to_string(),
            "app.exe".to_string(),
            r"C:\app.exe".to_string(),
            None,
            false,
            None,
        );

        let snap1 = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "m1",
                "tcp",
                61001,
                MIXED_PORT_LISTENER_NAME,
                vec!["US-01", "Proxy"],
                100,
                200,
            )],
        };
        collector.reconcile_at_hour_with_now(&snap1, &[], hour, t0);
        assert_eq!(collector.live_counts_at(t0), (Some(2), 1));

        // Transient poll failure (< 5s) does not flicker the count.
        let t2 = t0 + Duration::from_secs(2);
        collector.record_mihomo_poll_failure_at(true, t2);
        assert_eq!(collector.live_counts_at(t2), (Some(2), 1));

        // Once stale (>= 5s), active_connections becomes None while local active_apps stays accurate.
        let t5 = t0 + Duration::from_secs(5);
        assert_eq!(collector.live_counts_at(t5), (None, 1));

        // Recovery updates live_counts AND applies only the delta (no double-counting of 100/200).
        let t8 = t0 + Duration::from_secs(8);
        let snap2 = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "m1",
                "tcp",
                61001,
                MIXED_PORT_LISTENER_NAME,
                vec!["US-01", "Proxy"],
                150,
                260,
            )],
        };
        collector.reconcile_at_hour_with_now(&snap2, &[], hour, t8);
        assert_eq!(collector.live_counts_at(t8), (Some(2), 1));

        let windows = [TrafficBucketWindow {
            start_hour_epoch: hour,
            end_hour_epoch: hour + 1,
        }];
        let stats = collector.query(&windows, &AppConfig::default()).unwrap();
        assert_eq!(stats.total_upload_bytes, 150);
        assert_eq!(stats.total_download_bytes, 260);
        assert_eq!(stats.total_connections, 1);

        drop(local_flow);
    }

    #[test]
    fn mixed_listener_failure_with_zero_count_and_inactive_listener_isolation() {
        let collector = TrafficStatsCollector::new_in_memory();
        let t0 = Instant::now();

        let local_flow = collector.register_flow(
            FlowProto::Tcp,
            Some(51002),
            "r1".to_string(),
            "App".to_string(),
            r"c:\app.exe".to_string(),
            "app.exe".to_string(),
            r"C:\app.exe".to_string(),
            None,
            false,
            None,
        );

        // Inactive mixed listener + 0 mixed count: poll failure does NOT degrade transparent live_counts.
        collector.record_mihomo_poll_failure_at(false, t0);
        assert_eq!(
            collector.live_counts_at(t0 + Duration::from_secs(10)),
            (Some(1), 1)
        );

        // Active mixed listener + 0 mixed count: failing >= 5s marks active_connections None.
        collector.record_mihomo_poll_failure_at(true, t0);
        assert_eq!(
            collector.live_counts_at(t0 + Duration::from_secs(4)),
            (Some(1), 1)
        );
        assert_eq!(
            collector.live_counts_at(t0 + Duration::from_secs(5)),
            (None, 1)
        );

        // Disabling mixed listener when mixed count is 0 recovers active_connections immediately.
        collector.clear_mixed_poll_failure_if_idle();
        assert_eq!(
            collector.live_counts_at(t0 + Duration::from_secs(6)),
            (Some(1), 1)
        );

        drop(local_flow);
    }

    #[test]
    fn mixed_and_wsl_mixed_connections_with_colliding_source_ports_do_not_hijack_transparent_flows() {
        let collector = TrafficStatsCollector::new_in_memory();
        let proxies_snap = MihomoProxiesSnapshot {
            mode: MihomoMode::Rule,
            groups: vec![MihomoProxyGroup {
                name: "Proxy".to_string(),
                group_type: "Selector".to_string(),
                now: "US-01".to_string(),
                all: vec!["US-01".to_string()],
                udp: true,
                hidden: false,
                icon: None,
            }],
            nodes: HashMap::from([(
                "US-01".to_string(),
                MihomoProxyNode {
                    name: "US-01".to_string(),
                    proxy_type: "Shadowsocks".to_string(),
                    udp: true,
                    delay_ms: None,
                    now: None,
                },
            )]),
            bindable_nodes: vec![],
        };
        collector.update_routing_context(
            MihomoMode::Rule,
            Some(Arc::new(proxies_snap)),
            Arc::new(Vec::new()),
        );
        let hour = current_utc_hour_epoch();

        // Windows transparent TCP (51001) and UDP (51002) flows for app.exe
        let win_tcp = collector.register_flow(
            FlowProto::Tcp,
            Some(51001),
            "r-win".to_string(),
            "AppRule".to_string(),
            r"c:\app.exe".to_string(),
            "app.exe".to_string(),
            r"C:\app.exe".to_string(),
            Some("Proxy".to_string()),
            false,
            None,
        );
        let win_udp = collector.register_flow(
            FlowProto::Udp,
            Some(51002),
            "r-win".to_string(),
            "AppRule".to_string(),
            r"c:\app.exe".to_string(),
            "app.exe".to_string(),
            r"C:\app.exe".to_string(),
            Some("Proxy".to_string()),
            false,
            None,
        );
        win_udp.add_up(40);
        win_udp.add_down(80);

        // Colliding source ports from WSL mixed-port connections (TCP DIRECT on 51001, UDP Proxy on 51002)
        let snap = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn(
                    "wsl-tcp-collide",
                    "tcp",
                    51001,
                    "antlane-wsl-mixed-lo",
                    vec!["DIRECT"],
                    100,
                    200,
                ),
                make_conn(
                    "wsl-udp-collide",
                    "udp",
                    51002,
                    "antlane-wsl-mixed-lo",
                    vec!["US-01", "Proxy"],
                    300,
                    700,
                ),
            ],
        };
        collector.reconcile_at_hour(&snap, &[], hour);

        // Both Windows transparent flows + both WSL mixed connections must be counted (4 total, 1 Windows app).
        assert_eq!(collector.live_counts(), (Some(4), 1));

        let windows = [TrafficBucketWindow {
            start_hour_epoch: hour,
            end_hour_epoch: hour + 1,
        }];
        let before_drop = collector.query(&windows, &AppConfig::default()).unwrap();
        let wsl_app = before_drop
            .apps
            .iter()
            .find(|a| a.app_key == TRAFFIC_WSL_PROXY_KEY)
            .expect("WSL mixed UDP traffic must attribute to WSL 2");
        assert_eq!(wsl_app.upload_bytes, 300);
        assert_eq!(wsl_app.download_bytes, 700);
        assert_eq!(wsl_app.connections, 1);
        assert!(
            !before_drop.apps.iter().any(|a| a.app_key == r"c:\app.exe"),
            "WSL mixed UDP traffic must not be hijacked to Windows app.exe"
        );

        // Dropping the Windows transparent UDP flow still commits its own bytes because
        // udp_seen_by_mihomo was NOT falsely set by the colliding WSL mixed connection.
        drop(win_udp);
        drop(win_tcp);
        let after_drop = collector.query(&windows, &AppConfig::default()).unwrap();
        let win_app = after_drop
            .apps
            .iter()
            .find(|a| a.app_key == r"c:\app.exe")
            .expect("Windows transparent UDP flow should commit its own fallback stats on drop");
        assert_eq!(win_app.upload_bytes, 40);
        assert_eq!(win_app.download_bytes, 80);
        assert_eq!(win_app.connections, 1);
        assert_eq!(collector.live_counts(), (Some(2), 0));
    }

    #[test]
    fn live_app_lanes_groups_rules_separates_default_policy_and_merges_wsl_only() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();
        let now = Instant::now();

        // Two flows (parent + child) under the same explicit AppRule collapse into one lane.
        let r_parent = collector.register_flow(
            FlowProto::Tcp,
            Some(60001),
            "rule-app-1".to_string(),
            "Claude Code".to_string(),
            r"c:\claude.exe".to_string(),
            "claude.exe".to_string(),
            r"C:\claude.exe".to_string(),
            Some("SG-01".to_string()),
            true,
            None,
        );
        r_parent.add_up(100);
        r_parent.add_down(500);
        let r_child = collector.register_flow(
            FlowProto::Udp,
            Some(60002),
            "rule-app-1".to_string(),
            "Claude Code".to_string(),
            r"c:\node.exe".to_string(),
            "node.exe".to_string(),
            r"C:\node.exe".to_string(),
            Some("SG-01".to_string()),
            true,
            None,
        );
        r_child.add_up(50);
        r_child.add_down(200);

        // Two distinct apps under default policy stay separate lanes.
        let d_a = collector.register_flow(
            FlowProto::Tcp,
            Some(60003),
            TRAFFIC_DEFAULT_POLICY_KEY.to_string(),
            TRAFFIC_DEFAULT_POLICY_KEY.to_string(),
            r"c:\alpha.exe".to_string(),
            "alpha.exe".to_string(),
            r"C:\alpha.exe".to_string(),
            None,
            false,
            None,
        );
        d_a.add_down(30);
        let d_b = collector.register_flow(
            FlowProto::Tcp,
            Some(60004),
            TRAFFIC_DEFAULT_POLICY_KEY.to_string(),
            TRAFFIC_DEFAULT_POLICY_KEY.to_string(),
            r"c:\beta.exe".to_string(),
            "beta.exe".to_string(),
            r"C:\beta.exe".to_string(),
            None,
            false,
            None,
        );
        d_b.add_down(10);

        // Transparent WSL flow + WSL mixed-port conn merge; regular Mixed Port is excluded.
        let wsl_tcp = collector.register_flow(
            FlowProto::Tcp,
            Some(60005),
            TRAFFIC_WSL_PROXY_KEY.to_string(),
            "WSL 代理".to_string(),
            TRAFFIC_WSL_PROXY_KEY.to_string(),
            "WSL 2".to_string(),
            String::new(),
            None,
            false,
            None,
        );
        wsl_tcp.add_up(25);
        wsl_tcp.add_down(75);

        let snap = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn(
                    "wsl-mixed-1",
                    "tcp",
                    61001,
                    "antlane-wsl-mixed-lo",
                    vec!["JP-01", "Proxy"],
                    100,
                    300,
                ),
                make_conn(
                    "regular-mixed-1",
                    "tcp",
                    61002,
                    MIXED_PORT_LISTENER_NAME,
                    vec!["US-01", "Proxy"],
                    999,
                    999,
                ),
            ],
        };
        collector.reconcile_at_hour_with_now(&snap, &[], hour, now);

        let lanes = collector.live_app_lanes_at(now);
        assert_eq!(lanes.len(), 4);
        assert!(
            !lanes.iter().any(|l| l.rule_key == TRAFFIC_MIXED_PORT_KEY),
            "regular Mixed Port must be excluded from live_app_lanes"
        );

        let app_lane = lanes
            .iter()
            .find(|l| l.rule_key == "rule-app-1")
            .expect("explicit app rule lane");
        assert_eq!(app_lane.active_connections, 2);
        assert_eq!(app_lane.upload_bytes, 150);
        assert_eq!(app_lane.download_bytes, 700);
        assert!(app_lane.kill_switch);
        assert_eq!(app_lane.mihomo_target.as_deref(), Some("SG-01"));

        let wsl_lane = lanes
            .iter()
            .find(|l| l.rule_key == TRAFFIC_WSL_PROXY_KEY)
            .expect("merged WSL lane");
        assert_eq!(wsl_lane.active_connections, 2);
        assert_eq!(wsl_lane.upload_bytes, 125);
        assert_eq!(wsl_lane.download_bytes, 375);
        assert_eq!(wsl_lane.outbound.as_deref(), Some("JP-01"));

        assert!(lanes
            .iter()
            .any(|l| l.id == format!("{}:{}", TRAFFIC_DEFAULT_POLICY_KEY, r"c:\alpha.exe")));
        assert!(lanes
            .iter()
            .any(|l| l.id == format!("{}:{}", TRAFFIC_DEFAULT_POLICY_KEY, r"c:\beta.exe")));

        // Dropping flow guards removes them cleanly; stale mixed snapshot drops WSL mixed-port part.
        drop(r_parent);
        drop(r_child);
        drop(d_a);
        drop(d_b);
        drop(wsl_tcp);
        assert_eq!(
            collector
                .live_app_lanes_at(now)
                .iter()
                .map(|l| (l.rule_key.as_str(), l.active_connections))
                .collect::<Vec<_>>(),
            vec![(TRAFFIC_WSL_PROXY_KEY, 1)]
        );
        assert!(collector
            .live_app_lanes_at(now + MIXED_LIVE_SNAPSHOT_STALE_AFTER + Duration::from_secs(1))
            .is_empty());
    }

    #[test]
    fn live_app_lanes_picks_deterministic_heaviest_outbound() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();
        let now = Instant::now();

        let light = collector.register_flow(
            FlowProto::Tcp,
            Some(62001),
            "rule-multi".to_string(),
            "Multi".to_string(),
            r"c:\multi.exe".to_string(),
            "multi.exe".to_string(),
            r"C:\multi.exe".to_string(),
            None,
            false,
            None,
        );
        light.add_up(40);
        light.add_down(60);

        let heavy = collector.register_flow(
            FlowProto::Tcp,
            Some(62002),
            "rule-multi".to_string(),
            "Multi".to_string(),
            r"c:\multi.exe".to_string(),
            "multi.exe".to_string(),
            r"C:\multi.exe".to_string(),
            None,
            false,
            None,
        );
        heavy.add_up(200);
        heavy.add_down(300);

        let snap = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn("c-light", "tcp", 62001, "tproxy", vec!["US-01", "Proxy"], 40, 60),
                make_conn("c-heavy", "tcp", 62002, "tproxy", vec!["JP-01", "Proxy"], 200, 300),
                make_conn("w-light", "tcp", 63001, "antlane-wsl-mixed-lo", vec!["US-01", "Proxy"], 10, 10),
                make_conn("w-heavy", "tcp", 63002, "antlane-wsl-mixed-lo", vec!["SG-01", "Proxy"], 90, 90),
            ],
        };
        collector.reconcile_at_hour_with_now(&snap, &[], hour, now);

        let lanes = collector.live_app_lanes_at(now);
        assert_eq!(
            lanes.iter().find(|l| l.rule_key == "rule-multi").and_then(|l| l.outbound.as_deref()),
            Some("JP-01")
        );
        assert_eq!(
            lanes.iter().find(|l| l.rule_key == TRAFFIC_WSL_PROXY_KEY).and_then(|l| l.outbound.as_deref()),
            Some("SG-01")
        );

        // Equal-byte tie breaks deterministically to lexicographically smaller outbound name.
        light.add_up(400);
        let tie_snap = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn("c-us", "tcp", 62001, "tproxy", vec!["US-01", "Proxy"], 440, 60),
                make_conn("c-hk", "tcp", 62002, "tproxy", vec!["HK-01", "Proxy"], 200, 300),
                make_conn("w-us", "tcp", 63001, "antlane-wsl-mixed-lo", vec!["US-01", "Proxy"], 50, 50),
                make_conn("w-hk", "tcp", 63002, "antlane-wsl-mixed-lo", vec!["HK-01", "Proxy"], 50, 50),
            ],
        };
        collector.reconcile_at_hour_with_now(&tie_snap, &[], hour, now);

        let tie_lanes = collector.live_app_lanes_at(now);
        assert_eq!(
            tie_lanes.iter().find(|l| l.rule_key == "rule-multi").and_then(|l| l.outbound.as_deref()),
            Some("HK-01")
        );
        assert_eq!(
            tie_lanes.iter().find(|l| l.rule_key == TRAFFIC_WSL_PROXY_KEY).and_then(|l| l.outbound.as_deref()),
            Some("HK-01")
        );
    }

    #[test]
    fn live_app_lanes_track_actual_direct_block_proxy_across_tcp_udp_and_wsl() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();
        let now = Instant::now();

        let tcp_direct = collector.register_flow(
            FlowProto::Tcp,
            Some(64001),
            "rule-tcp-direct".to_string(),
            "TcpDirect".to_string(),
            r"c:\tcp-direct.exe".to_string(),
            "tcp-direct.exe".to_string(),
            r"C:\tcp-direct.exe".to_string(),
            None,
            false,
            None,
        );
        tcp_direct.add_up(100);
        tcp_direct.add_down(200);

        let tcp_block = collector.register_flow(
            FlowProto::Tcp,
            Some(64002),
            "rule-tcp-block".to_string(),
            "TcpBlock".to_string(),
            r"c:\tcp-block.exe".to_string(),
            "tcp-block.exe".to_string(),
            r"C:\tcp-block.exe".to_string(),
            None,
            false,
            None,
        );
        tcp_block.add_up(50);

        let udp_direct = collector.register_flow(
            FlowProto::Udp,
            Some(64003),
            "rule-udp-direct".to_string(),
            "UdpDirect".to_string(),
            r"c:\udp-direct.exe".to_string(),
            "udp-direct.exe".to_string(),
            r"C:\udp-direct.exe".to_string(),
            None,
            false,
            None,
        );
        udp_direct.add_up(80);

        let udp_proxy = collector.register_flow(
            FlowProto::Udp,
            Some(64004),
            "rule-udp-proxy".to_string(),
            "UdpProxy".to_string(),
            r"c:\udp-proxy.exe".to_string(),
            "udp-proxy.exe".to_string(),
            r"C:\udp-proxy.exe".to_string(),
            None,
            false,
            None,
        );
        udp_proxy.add_up(30);

        let snap = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn("t-dir", "tcp", 64001, "tproxy", vec!["DIRECT"], 100, 200),
                make_conn("t-blk", "tcp", 64002, "tproxy", vec!["REJECT"], 50, 0),
                make_conn("u-dir", "udp", 64003, "tproxy", vec!["DIRECT"], 80, 0),
                make_conn("u-prx", "udp", 64004, "tproxy", vec!["HK-01", "Proxy"], 30, 90),
                make_conn("w-dir", "tcp", 64005, "antlane-wsl-mixed-lo", vec!["DIRECT"], 70, 30),
            ],
        };
        collector.reconcile_at_hour_with_now(&snap, &[], hour, now);

        let lanes = collector.live_app_lanes_at(now);
        let find_lane = |key: &str| lanes.iter().find(|l| l.rule_key == key).unwrap();

        assert_eq!(find_lane("rule-tcp-direct").outbound_kind, Some(LiveLaneOutboundKind::Direct));
        assert_eq!(find_lane("rule-tcp-direct").outbound, None);

        assert_eq!(find_lane("rule-tcp-block").outbound_kind, Some(LiveLaneOutboundKind::Block));
        assert_eq!(find_lane("rule-tcp-block").outbound, None);

        assert_eq!(find_lane("rule-udp-direct").outbound_kind, Some(LiveLaneOutboundKind::Direct));
        assert_eq!(find_lane("rule-udp-direct").outbound, None);

        assert_eq!(find_lane("rule-udp-proxy").outbound_kind, Some(LiveLaneOutboundKind::Proxy));
        assert_eq!(find_lane("rule-udp-proxy").outbound.as_deref(), Some("HK-01"));

        assert_eq!(find_lane(TRAFFIC_WSL_PROXY_KEY).outbound_kind, Some(LiveLaneOutboundKind::Direct));
        assert_eq!(find_lane(TRAFFIC_WSL_PROXY_KEY).outbound, None);
        assert_eq!(find_lane(TRAFFIC_WSL_PROXY_KEY).proxied_connections, Some(0));
        assert_eq!(find_lane(TRAFFIC_WSL_PROXY_KEY).direct_connections, Some(1));
        assert_eq!(find_lane(TRAFFIC_WSL_PROXY_KEY).blocked_connections, Some(0));

        // Proxy-only traffic stats MUST exclude DIRECT / REJECT / WSL DIRECT.
        let stats = collector
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: hour,
                    end_hour_epoch: hour + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(stats.total_upload_bytes, 30);
        assert_eq!(stats.total_download_bytes, 90);
        assert_eq!(stats.rules.len(), 1);
        assert_eq!(stats.rules[0].rule_key, "rule-udp-proxy");
    }

    #[test]
    fn live_app_lanes_splits_mixed_connections_and_preserves_best_proxy() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();
        let now = Instant::now();

        let tcp_proxy_small = collector.register_flow(
            FlowProto::Tcp,
            Some(64201),
            "rule-mixed".to_string(),
            "Browser".to_string(),
            r"c:\chrome.exe".to_string(),
            "chrome.exe".to_string(),
            r"C:\chrome.exe".to_string(),
            None,
            false,
            None,
        );
        tcp_proxy_small.add_up(100);
        tcp_proxy_small.add_down(50);

        let tcp_proxy_big = collector.register_flow(
            FlowProto::Tcp,
            Some(64202),
            "rule-mixed".to_string(),
            "Browser".to_string(),
            r"c:\chrome.exe".to_string(),
            "chrome.exe".to_string(),
            r"C:\chrome.exe".to_string(),
            None,
            false,
            None,
        );
        tcp_proxy_big.add_up(300);
        tcp_proxy_big.add_down(200);

        let tcp_direct_heaviest = collector.register_flow(
            FlowProto::Tcp,
            Some(64203),
            "rule-mixed".to_string(),
            "Browser".to_string(),
            r"c:\chrome.exe".to_string(),
            "chrome.exe".to_string(),
            r"C:\chrome.exe".to_string(),
            None,
            false,
            None,
        );
        tcp_direct_heaviest.add_up(1000);
        tcp_direct_heaviest.add_down(5000);

        let udp_block = collector.register_flow(
            FlowProto::Udp,
            Some(64204),
            "rule-mixed".to_string(),
            "Browser".to_string(),
            r"c:\chrome.exe".to_string(),
            "chrome.exe".to_string(),
            r"C:\chrome.exe".to_string(),
            None,
            false,
            None,
        );
        udp_block.add_up(20);

        let _tcp_unknown = collector.register_flow(
            FlowProto::Tcp,
            Some(64205),
            "rule-mixed".to_string(),
            "Browser".to_string(),
            r"c:\chrome.exe".to_string(),
            "chrome.exe".to_string(),
            r"C:\chrome.exe".to_string(),
            None,
            false,
            None,
        );

        let snap = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn("m-p1", "tcp", 64201, "tproxy", vec!["US-01", "Proxy"], 100, 50),
                make_conn("m-p2", "tcp", 64202, "tproxy", vec!["HK-01", "Proxy"], 300, 200),
                make_conn("m-dir", "tcp", 64203, "tproxy", vec!["DIRECT"], 1000, 5000),
                make_conn("m-blk", "udp", 64204, "tproxy", vec!["REJECT"], 20, 0),
                make_conn("w-p1", "tcp", 64210, "antlane-wsl-mixed-lo", vec!["JP-01", "Proxy"], 40, 60),
                make_conn("w-dir", "tcp", 64211, "antlane-wsl-mixed-lo", vec!["DIRECT"], 500, 900),
                make_conn("w-blk", "tcp", 64212, "antlane-wsl-mixed-lo", vec!["REJECT"], 10, 0),
            ],
        };
        collector.reconcile_at_hour_with_now(&snap, &[], hour, now);

        let lanes = collector.live_app_lanes_at(now);
        let mixed = lanes.iter().find(|l| l.rule_key == "rule-mixed").unwrap();
        assert_eq!(mixed.active_connections, 5);
        assert_eq!(mixed.proxied_connections, Some(2));
        assert_eq!(mixed.direct_connections, Some(1));
        assert_eq!(mixed.blocked_connections, Some(1));
        assert_eq!(mixed.outbound_kind, Some(LiveLaneOutboundKind::Direct));
        assert_eq!(mixed.outbound.as_deref(), Some("HK-01"));

        let wsl = lanes.iter().find(|l| l.rule_key == TRAFFIC_WSL_PROXY_KEY).unwrap();
        assert_eq!(wsl.active_connections, 3);
        assert_eq!(wsl.proxied_connections, Some(1));
        assert_eq!(wsl.direct_connections, Some(1));
        assert_eq!(wsl.blocked_connections, Some(1));
        assert_eq!(wsl.outbound_kind, Some(LiveLaneOutboundKind::Direct));
        assert_eq!(wsl.outbound.as_deref(), Some("JP-01"));

        let stale = collector.live_app_lanes_at(
            now + MIXED_LIVE_SNAPSHOT_STALE_AFTER + Duration::from_secs(1),
        );
        let stale_mixed = stale.iter().find(|l| l.rule_key == "rule-mixed").unwrap();
        assert_eq!(stale_mixed.active_connections, 5);
        assert_eq!(stale_mixed.proxied_connections, Some(0));
        assert_eq!(stale_mixed.direct_connections, Some(0));
        assert_eq!(stale_mixed.blocked_connections, Some(0));
        assert_eq!(stale_mixed.outbound_kind, Some(LiveLaneOutboundKind::Unknown));
        assert_eq!(stale_mixed.outbound, None);
    }

    #[test]
    fn live_app_lanes_expands_multiplexed_udp_and_tracks_external_proxy() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();
        let now = Instant::now();

        let udp_mux = collector.register_flow(
            FlowProto::Udp,
            Some(64300),
            "rule-udp-mux".to_string(),
            "BrowserUdp".to_string(),
            r"c:\browser.exe".to_string(),
            "browser.exe".to_string(),
            r"C:\browser.exe".to_string(),
            None,
            false,
            None,
        );
        udp_mux.add_up(100);
        udp_mux.add_down(500);

        let snap = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn("u-mux-p", "udp", 64300, "tproxy", vec!["HK-01", "Proxy"], 20_000, 80_000),
                make_conn("u-mux-d", "udp", 64300, "tproxy", vec!["DIRECT"], 100_000, 400_000),
            ],
        };
        collector.reconcile_at_hour_with_now(&snap, &[], hour, now);

        let lanes = collector.live_app_lanes_at(now);
        let mux = lanes.iter().find(|l| l.rule_key == "rule-udp-mux").unwrap();
        assert_eq!(mux.active_connections, 2);
        assert_eq!(mux.proxied_connections, Some(1));
        assert_eq!(mux.direct_connections, Some(1));
        assert_eq!(mux.blocked_connections, Some(0));
        assert_eq!(mux.outbound_kind, Some(LiveLaneOutboundKind::Direct));
        assert_eq!(mux.outbound.as_deref(), Some("HK-01"));
        assert_eq!(collector.live_counts_at(now), (Some(2), 1));

        let stale_at = now + MIXED_LIVE_SNAPSHOT_STALE_AFTER + Duration::from_secs(1);
        let stale_lanes = collector.live_app_lanes_at(stale_at);
        let stale_mux = stale_lanes.iter().find(|l| l.rule_key == "rule-udp-mux").unwrap();
        assert_eq!(stale_mux.active_connections, 1);
        assert_eq!(stale_mux.proxied_connections, Some(0));
        assert_eq!(stale_mux.direct_connections, Some(0));
        assert_eq!(stale_mux.blocked_connections, Some(0));
        assert_eq!(stale_mux.outbound_kind, Some(LiveLaneOutboundKind::Unknown));
        assert_eq!(stale_mux.outbound, None);
        assert_eq!(collector.live_counts_at(stale_at), (Some(1), 1));

        // External custom proxy flows bypass Mihomo /connections and stay confirmed Proxy even when stale.
        let ext = collector.register_flow(
            FlowProto::Tcp,
            Some(64301),
            "rule-ext".to_string(),
            "CustomSocks".to_string(),
            r"c:\ext.exe".to_string(),
            "ext.exe".to_string(),
            r"C:\ext.exe".to_string(),
            None,
            false,
            None,
        );
        ext.mark_external_proxy("MySocks5");
        let ext_lanes = collector.live_app_lanes_at(stale_at);
        let ext_lane = ext_lanes.iter().find(|l| l.rule_key == "rule-ext").unwrap();
        assert_eq!(ext_lane.active_connections, 1);
        assert_eq!(ext_lane.proxied_connections, Some(1));
        assert_eq!(ext_lane.direct_connections, Some(0));
        assert_eq!(ext_lane.blocked_connections, Some(0));
        assert_eq!(ext_lane.outbound_kind, Some(LiveLaneOutboundKind::Proxy));
        assert_eq!(ext_lane.outbound.as_deref(), Some("MySocks5"));
    }

    #[test]
    fn live_app_lanes_udp_weight_ignores_closed_multiplexed_bytes_after_shrink() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();
        let now = Instant::now();

        let tcp_jp = collector.register_flow(
            FlowProto::Tcp,
            Some(64400),
            "rule-shrink".to_string(),
            "Browser".to_string(),
            r"c:\browser.exe".to_string(),
            "browser.exe".to_string(),
            r"C:\browser.exe".to_string(),
            None,
            false,
            None,
        );
        tcp_jp.add_down(50_000);

        let udp_mux = collector.register_flow(
            FlowProto::Udp,
            Some(64401),
            "rule-shrink".to_string(),
            "Browser".to_string(),
            r"c:\browser.exe".to_string(),
            "browser.exe".to_string(),
            r"C:\browser.exe".to_string(),
            None,
            false,
            None,
        );
        // Relay cumulative counters include 1000 KB from a DIRECT destination + 1 KB from HK-01.
        udp_mux.add_down(1_001_000);

        let snap_initial = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn("t-jp", "tcp", 64400, "tproxy", vec!["JP-01", "Proxy"], 0, 50_000),
                make_conn("u-hk", "udp", 64401, "tproxy", vec!["HK-01", "Proxy"], 0, 1_000),
                make_conn("u-dir", "udp", 64401, "tproxy", vec!["DIRECT"], 0, 1_000_000),
            ],
        };
        collector.reconcile_at_hour_with_now(&snap_initial, &[], hour, now);

        // Now the heavy DIRECT UDP destination closes; only TCP JP (50 KB) and UDP HK (1 KB) remain.
        let snap_shrunk = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn("t-jp", "tcp", 64400, "tproxy", vec!["JP-01", "Proxy"], 0, 50_000),
                make_conn("u-hk", "udp", 64401, "tproxy", vec!["HK-01", "Proxy"], 0, 1_000),
            ],
        };
        collector.reconcile_at_hour_with_now(&snap_shrunk, &[], hour, now);

        let lanes = collector.live_app_lanes_at(now);
        let lane = lanes.iter().find(|l| l.rule_key == "rule-shrink").unwrap();
        assert_eq!(lane.active_connections, 2);
        assert_eq!(lane.proxied_connections, Some(2));
        assert_eq!(lane.direct_connections, Some(0));
        assert_eq!(lane.outbound_kind, Some(LiveLaneOutboundKind::Proxy));
        assert_eq!(lane.outbound.as_deref(), Some("JP-01"));
    }

    #[test]
    fn live_app_lanes_clears_stale_udp_outbound_on_empty_snapshot_and_clear() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();
        let now = Instant::now();

        let udp = collector.register_flow(
            FlowProto::Udp,
            Some(64100),
            "rule-udp-stale".to_string(),
            "UdpStale".to_string(),
            r"c:\udp-stale.exe".to_string(),
            "udp-stale.exe".to_string(),
            r"C:\udp-stale.exe".to_string(),
            None,
            false,
            None,
        );
        udp.add_up(120);

        // 1. Snapshot reports DIRECT.
        let direct_snap = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "u-dir",
                "udp",
                64100,
                "tproxy",
                vec!["DIRECT"],
                120,
                0,
            )],
        };
        collector.reconcile_at_hour_with_now(&direct_snap, &[], hour, now);
        let lanes = collector.live_app_lanes_at(now);
        assert_eq!(lanes.len(), 1);
        assert_eq!(lanes[0].outbound_kind, Some(LiveLaneOutboundKind::Direct));
        assert_eq!(lanes[0].outbound, None);

        // 2. Empty snapshot expires UDP live outbound immediately to Unknown.
        let empty_snap = MihomoConnectionsSnapshot {
            connections: vec![],
        };
        collector.reconcile_at_hour_with_now(&empty_snap, &[], hour, now);
        let lanes = collector.live_app_lanes_at(now);
        assert_eq!(lanes.len(), 1);
        assert_eq!(lanes[0].outbound_kind, Some(LiveLaneOutboundKind::Unknown));
        assert_eq!(lanes[0].outbound, None);

        // 3. Snapshot reports Proxy("HK-01").
        let proxy_snap = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "u-prx",
                "udp",
                64100,
                "tproxy",
                vec!["HK-01", "Proxy"],
                120,
                40,
            )],
        };
        collector.reconcile_at_hour_with_now(&proxy_snap, &[], hour, now);
        let lanes = collector.live_app_lanes_at(now);
        assert_eq!(lanes[0].outbound_kind, Some(LiveLaneOutboundKind::Proxy));
        assert_eq!(lanes[0].outbound.as_deref(), Some("HK-01"));

        // 4. clear_mihomo_tracked_conns immediately expires live outbound to Unknown
        //    (without resurrecting flow.outbound).
        collector.clear_mihomo_tracked_conns();
        let lanes = collector.live_app_lanes_at(now);
        assert_eq!(lanes[0].outbound_kind, Some(LiveLaneOutboundKind::Unknown));
        assert_eq!(lanes[0].outbound, None);

        // 5. Advancing past MIXED_LIVE_SNAPSHOT_STALE_AFTER expires DIRECT to Unknown.
        collector.reconcile_at_hour_with_now(&direct_snap, &[], hour, now);
        let fresh = collector.live_app_lanes_at(now);
        assert_eq!(fresh[0].outbound_kind, Some(LiveLaneOutboundKind::Direct));
        let stale = collector.live_app_lanes_at(
            now + MIXED_LIVE_SNAPSHOT_STALE_AFTER + Duration::from_secs(1),
        );
        assert_eq!(stale[0].outbound_kind, Some(LiveLaneOutboundKind::Unknown));
        assert_eq!(stale[0].outbound, None);
    }

    #[test]
    fn live_app_lanes_has_no_unknown_gap_during_concurrent_reconcile() {
        let collector = TrafficStatsCollector::new_in_memory();
        let hour = current_utc_hour_epoch();
        let now = Instant::now();

        let udp = collector.register_flow(
            FlowProto::Udp,
            Some(64101),
            "rule-udp-race".to_string(),
            "UdpRace".to_string(),
            r"c:\udp-race.exe".to_string(),
            "udp-race.exe".to_string(),
            r"C:\udp-race.exe".to_string(),
            None,
            false,
            None,
        );
        udp.add_up(64);

        let direct_snap = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "u-dir-race",
                "udp",
                64101,
                "tproxy",
                vec!["DIRECT"],
                64,
                0,
            )],
        };
        collector.reconcile_at_hour_with_now(&direct_snap, &[], hour, now);

        let done = Arc::new(AtomicBool::new(false));
        let done_w = Arc::clone(&done);
        let col_w = Arc::clone(&collector);
        let writer = std::thread::spawn(move || {
            for _ in 0..400 {
                col_w.reconcile_at_hour_with_now(&direct_snap, &[], hour, now);
            }
            done_w.store(true, Ordering::Release);
        });

        let mut reads = 0usize;
        while !done.load(Ordering::Acquire) || reads < 200 {
            let lanes = collector.live_app_lanes_at(now);
            assert_eq!(lanes.len(), 1);
            assert_eq!(
                lanes[0].outbound_kind,
                Some(LiveLaneOutboundKind::Direct),
                "unexpected transient non-Direct outbound at read #{reads}"
            );
            reads += 1;
        }
        writer.join().unwrap();
    }

    #[test]
    fn has_unconfirmed_active_flows_tracks_tcp_confirmation_and_udp_flows() {
        let collector = TrafficStatsCollector::new_in_memory();
        assert!(!collector.has_unconfirmed_active_flows());

        let tcp_guard = collector.register_flow(
            FlowProto::Tcp,
            Some(45678),
            "r1".into(),
            "Rule 1".into(),
            "app.exe".into(),
            "app.exe".into(),
            "C:\\app.exe".into(),
            None,
            false,
            None,
        );
        assert!(collector.has_unconfirmed_active_flows());

        let snap = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "tcp-1",
                "tcp",
                45678,
                "antlane-internal-socks",
                vec!["NodeA", "Proxy"],
                120,
                800,
            )],
        };
        collector.reconcile_at_hour(&snap, &[], 100);
        assert!(!collector.has_unconfirmed_active_flows());

        let udp_guard = collector.register_flow(
            FlowProto::Udp,
            Some(55555),
            "r1".into(),
            "Rule 1".into(),
            "app.exe".into(),
            "app.exe".into(),
            "C:\\app.exe".into(),
            None,
            false,
            None,
        );
        assert!(collector.has_unconfirmed_active_flows());
        drop(udp_guard);
        assert!(!collector.has_unconfirmed_active_flows());
        drop(tcp_guard);
    }

    #[test]
    fn custom_listener_traffic_attribution_is_separate_from_mixed_and_wsl() {
        let collector = TrafficStatsCollector::new_in_memory();
        let listener_named_id = Uuid::new_v4();
        let listener_unnamed_id = Uuid::new_v4();
        collector.update_custom_listener_names(HashMap::from([(
            listener_named_id,
            "Office LAN".to_string(),
        )]));
        let hour = current_utc_hour_epoch();
        let named_inbound = antlane_common::custom_listener_mihomo_name(listener_named_id);
        let unnamed_inbound = antlane_common::custom_listener_mihomo_name(listener_unnamed_id);
        let named_key = traffic_custom_listener_key(listener_named_id);
        let unnamed_key = traffic_custom_listener_key(listener_unnamed_id);

        let snap = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn(
                    "in-1",
                    "tcp",
                    63001,
                    &named_inbound,
                    vec!["US-01", "Proxy"],
                    100,
                    300,
                ),
                make_conn(
                    "in-2",
                    "tcp",
                    63002,
                    &unnamed_inbound,
                    vec!["JP-01", "Proxy"],
                    50,
                    150,
                ),
                make_conn(
                    "mix-1",
                    "tcp",
                    63003,
                    MIXED_PORT_LISTENER_NAME,
                    vec!["US-01", "Proxy"],
                    10,
                    20,
                ),
                make_conn(
                    "wsl-1",
                    "tcp",
                    63004,
                    "antlane-wsl-mixed-lo",
                    vec!["US-01", "Proxy"],
                    30,
                    40,
                ),
                make_conn(
                    "in-direct",
                    "tcp",
                    63005,
                    &named_inbound,
                    vec!["DIRECT"],
                    999,
                    999,
                ),
            ],
        };
        collector.reconcile_at_hour(&snap, &[], hour);
        let windows = [TrafficBucketWindow {
            start_hour_epoch: hour,
            end_hour_epoch: hour + 1,
        }];
        let cfg = AppConfig::default();
        let full = collector.query(&windows, &cfg).unwrap();
        assert_eq!(full.total_upload_bytes, 190);
        assert_eq!(full.total_download_bytes, 510);
        assert_eq!(full.total_connections, 4);

        let named_rule = full
            .rules
            .iter()
            .find(|r| r.rule_key == named_key)
            .expect("named custom listener rule stat");
        assert_eq!(named_rule.rule_name, "Office LAN");
        assert_eq!(named_rule.upload_bytes, 100);
        assert_eq!(named_rule.download_bytes, 300);
        assert!(named_rule
            .apps
            .iter()
            .any(|a| a.app_key == named_key && a.app_name == "Office LAN"));

        let unnamed_rule = full
            .rules
            .iter()
            .find(|r| r.rule_key == unnamed_key)
            .expect("unnamed custom listener rule stat");
        assert_eq!(unnamed_rule.rule_name, unnamed_key);
        assert_eq!(unnamed_rule.upload_bytes, 50);
        assert_eq!(unnamed_rule.download_bytes, 150);

        assert!(full.rules.iter().any(|r| r.rule_key == TRAFFIC_MIXED_PORT_KEY));
        assert!(full.rules.iter().any(|r| r.rule_key == TRAFFIC_WSL_PROXY_KEY));

        // Standard-user query preserves custom listener rows with empty apps list.
        let scoped = collector.query_for_caller(&windows, &cfg, false).unwrap();
        let scoped_named = scoped
            .rules
            .iter()
            .find(|r| r.rule_key == named_key)
            .expect("standard-user view must include custom listener row");
        assert!(scoped_named.apps.is_empty());
        assert!(scoped.apps.iter().any(|a| a.app_key == named_key));

        // resolve_fallback_proxy_name ignores antlane-in-* listener names.
        assert_eq!(
            resolve_fallback_proxy_name(
                Some(&named_inbound),
                false,
                MihomoMode::Rule,
                None,
                &[],
            ),
            None
        );
    }

    #[test]
    fn custom_listener_connections_isolate_colliding_source_ports_and_poll_failures() {
        let collector = TrafficStatsCollector::new_in_memory();
        let listener_id = Uuid::new_v4();
        collector.update_custom_listener_names(HashMap::from([(
            listener_id,
            "Dev Proxy".to_string(),
        )]));
        let inbound_name = antlane_common::custom_listener_mihomo_name(listener_id);
        let listener_key = traffic_custom_listener_key(listener_id);
        let hour = current_utc_hour_epoch();
        let t0 = Instant::now();

        let win_tcp = collector.register_flow(
            FlowProto::Tcp,
            Some(52001),
            "r-win".to_string(),
            "AppRule".to_string(),
            r"c:\app.exe".to_string(),
            "app.exe".to_string(),
            r"C:\app.exe".to_string(),
            Some("Proxy".to_string()),
            false,
            None,
        );
        let snap = MihomoConnectionsSnapshot {
            connections: vec![make_conn(
                "in-collide",
                "tcp",
                52001,
                &inbound_name,
                vec!["US-01", "Proxy"],
                220,
                660,
            )],
        };
        collector.reconcile_at_hour_with_now(&snap, &[], hour, t0);

        // Both the transparent flow and the custom listener conn are tracked independently.
        assert!(collector.has_active_mixed_conns());
        assert_eq!(collector.live_counts_at(t0), (Some(2), 1));

        let windows = [TrafficBucketWindow {
            start_hour_epoch: hour,
            end_hour_epoch: hour + 1,
        }];
        let res = collector.query(&windows, &AppConfig::default()).unwrap();
        assert!(res.apps.iter().any(|a| a.app_key == listener_key && a.app_name == "Dev Proxy"));
        assert!(!res.apps.iter().any(|a| a.app_key == r"c:\app.exe"));

        // Even with mixed_listener_active=false, active custom listener count > 0 triggers stale
        // reporting after 5s on poll failure while keeping local active_apps accurate.
        collector.record_mihomo_poll_failure_at(false, t0 + Duration::from_secs(1));
        assert_eq!(
            collector.live_counts_at(t0 + Duration::from_secs(4)),
            (Some(2), 1)
        );
        assert_eq!(
            collector.live_counts_at(t0 + Duration::from_secs(5)),
            (None, 1)
        );

        // Once the custom listener connection closes, active_mixed_conns clears cleanly.
        collector.reconcile_at_hour_with_now(
            &MihomoConnectionsSnapshot::default(),
            &[],
            hour,
            t0 + Duration::from_secs(6),
        );
        assert!(!collector.has_active_mixed_conns());
        assert_eq!(
            collector.live_counts_at(t0 + Duration::from_secs(6)),
            (Some(1), 1)
        );

        drop(win_tcp);
    }

    #[test]
    fn classify_and_fallback_resolve_cross_profile_target_names() {
        let pid = Uuid::new_v4();
        let encoded = antlane_common::cross_profile_node_mihomo_name(pid, "🇯🇵 东京 01").unwrap();
        let mut profile_names = HashMap::new();
        profile_names.insert(pid, "BackupSub".to_string());

        assert_eq!(
            classify_mihomo_chains_with_profiles(
                &[encoded.clone(), "GLOBAL".into()],
                None,
                &[],
                &profile_names,
            ),
            Some("BackupSub / 🇯🇵 东京 01".to_string())
        );
        assert_eq!(
            classify_mihomo_chains(&[encoded.clone()], None, &[]),
            Some("🇯🇵 东京 01".to_string())
        );
        assert_eq!(
            resolve_fallback_proxy_name_with_profiles(
                Some(&encoded),
                true,
                MihomoMode::Rule,
                None,
                &[],
                &profile_names,
            ),
            Some("BackupSub / 🇯🇵 东京 01".to_string())
        );
    }

    #[test]
    fn domain_normalization_lowercases_trims_rejects_ips_and_caps_length() {
        assert_eq!(
            normalize_traffic_domain(Some("Example.COM.")),
            "example.com"
        );
        assert_eq!(
            normalize_traffic_domain(Some("  API.GitHub.COM...  ")),
            "api.github.com"
        );
        assert_eq!(
            normalize_traffic_domain(Some("Sub.Domain.Org.:443")),
            "sub.domain.org"
        );

        for unresolved in [
            None,
            Some(""),
            Some("   "),
            Some("."),
            Some("..."),
            Some("1.2.3.4"),
            Some("1.2.3.4:443"),
            Some("127.0.0.1"),
            Some("2001:db8::1"),
            Some("[2001:db8::1]"),
            Some("[2001:db8::1]:443"),
            Some("fe80::1%12"),
            Some("[fe80::1%12]"),
            Some(TRAFFIC_OTHER_DOMAINS_KEY),
            Some(TRAFFIC_UNRESOLVED_DOMAIN_KEY),
            Some("bad\ndomain.com"),
        ] {
            assert_eq!(
                normalize_traffic_domain(unresolved),
                TRAFFIC_UNRESOLVED_DOMAIN_KEY,
                "expected unresolved sentinel for {:?}",
                unresolved
            );
        }

        let long_domain = format!("{}.example.com", "a".repeat(200));
        let normalized = normalize_traffic_domain(Some(&long_domain));
        assert_eq!(normalized.chars().count(), MAX_DOMAIN_LEN);
        assert_eq!(normalized, "a".repeat(MAX_DOMAIN_LEN));
    }

    #[test]
    fn v1_persisted_stats_deserializes_losslessly_and_upgrades_to_v2() {
        let dir = std::env::temp_dir().join(format!("antlane-traffic-v1-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic_stats.json");
        let h1 = current_utc_hour_epoch() - 2;
        let h2 = current_utc_hour_epoch();

        let v1_json = serde_json::json!({
            "schema_version": 1,
            "hours": [{
                "hour_epoch": h1,
                "total": { "upload_bytes": 111, "download_bytes": 222, "connections": 3 },
                "rules": {
                    "rule-legacy": {
                        "rule_name": "LegacyApp",
                        "total": { "upload_bytes": 111, "download_bytes": 222, "connections": 3 },
                        "apps": {
                            "c:\\legacy.exe": {
                                "app_name": "legacy.exe",
                                "exe_path": "C:\\legacy.exe",
                                "total": { "upload_bytes": 111, "download_bytes": 222, "connections": 3 }
                            }
                        }
                    }
                },
                "proxies": {
                    "HK-01": { "upload_bytes": 111, "download_bytes": 222, "connections": 3 }
                }
            }]
        });
        fs::write(&path, serde_json::to_string(&v1_json).unwrap()).unwrap();

        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let windows = [
            TrafficBucketWindow {
                start_hour_epoch: h1,
                end_hour_epoch: h1 + 1,
            },
            TrafficBucketWindow {
                start_hour_epoch: h2,
                end_hour_epoch: h2 + 1,
            },
        ];
        let before = collector.query(&windows, &AppConfig::default()).unwrap();
        assert_eq!(before.total_upload_bytes, 111);
        assert_eq!(before.total_download_bytes, 222);
        assert_eq!(before.total_connections, 3);
        assert_eq!(before.rules.len(), 1);
        assert_eq!(before.rules[0].rule_name, "LegacyApp");
        assert!(before.rules[0].domains.is_empty());
        assert!(before.domains.is_empty());

        // Record v2 traffic with a domain, flush, and confirm disk upgrades to schema_version 2.
        {
            let mut buckets = collector.buckets.lock().unwrap();
            record_delta_locked(
                &mut buckets,
                h2,
                "rule-v2",
                "V2App",
                "c:\\v2.exe",
                "v2.exe",
                "C:\\v2.exe",
                "JP-01",
                "api.github.com",
                40,
                80,
                1,
            );
        }
        collector.dirty.store(true, Ordering::Release);
        collector.flush_now().unwrap();

        let disk_raw: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(disk_raw["schema_version"].as_u64(), Some(2));

        let reloaded = TrafficStatsCollector::load_or_new(path);
        let after = reloaded.query(&windows, &AppConfig::default()).unwrap();
        assert_eq!(after.total_upload_bytes, 151);
        assert_eq!(after.total_download_bytes, 302);
        assert_eq!(after.domains.len(), 1);
        assert_eq!(after.domains[0].domain, "api.github.com");
        assert_eq!(after.domains[0].download_bytes, 80);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_extracts_domains_for_tcp_udp_mixed_wsl_and_custom_listeners() {
        let collector = TrafficStatsCollector::new_in_memory();
        let listener_id = Uuid::new_v4();
        collector.update_custom_listener_names(HashMap::from([(
            listener_id,
            "Lab Inbound".to_string(),
        )]));
        let custom_inbound = antlane_common::custom_listener_mihomo_name(listener_id);
        let custom_key = traffic_custom_listener_key(listener_id);
        let hour = current_utc_hour_epoch();

        // 1. TCP flow with explicit display_domain (uppercase + trailing dot)
        let tcp_sni = collector.register_flow(
            FlowProto::Tcp,
            Some(56001),
            "rule-browser".into(),
            "Browser".into(),
            "c:\\browser.exe".into(),
            "browser.exe".into(),
            "C:\\browser.exe".into(),
            Some("Proxy".into()),
            true,
            Some("GitHub.COM.".into()),
        );
        tcp_sni.add_up(100);
        tcp_sni.add_down(400);

        // 2. TCP flow with no registered domain -> falls back to Mihomo metadata.host and preserves it on drop
        let tcp_mihomo_host = collector.register_flow(
            FlowProto::Tcp,
            Some(56002),
            "rule-browser".into(),
            "Browser".into(),
            "c:\\browser.exe".into(),
            "browser.exe".into(),
            "C:\\browser.exe".into(),
            Some("Proxy".into()),
            true,
            None,
        );
        tcp_mihomo_host.add_up(50);
        tcp_mihomo_host.add_down(200);

        // 3. TCP flow with IP literal domain -> maps to TRAFFIC_UNRESOLVED_DOMAIN_KEY
        let tcp_ip = collector.register_flow(
            FlowProto::Tcp,
            Some(56003),
            "rule-browser".into(),
            "Browser".into(),
            "c:\\browser.exe".into(),
            "browser.exe".into(),
            "C:\\browser.exe".into(),
            Some("Proxy".into()),
            true,
            Some("8.8.8.8".into()),
        );
        tcp_ip.add_up(20);
        tcp_ip.add_down(30);

        // 4. UDP flow multiplexed across domain and IP-literal connections
        let udp_flow = collector.register_flow(
            FlowProto::Udp,
            Some(56004),
            "rule-udp".into(),
            "UdpApp".into(),
            "c:\\udp.exe".into(),
            "udp.exe".into(),
            "C:\\udp.exe".into(),
            Some("Proxy".into()),
            true,
            None,
        );

        let snap = MihomoConnectionsSnapshot {
            connections: vec![
                make_conn_with_host(
                    "t-1",
                    "tcp",
                    56001,
                    "antlane-t-1",
                    "ignored-when-registered.example",
                    vec!["HK-01", "Proxy"],
                    100,
                    400,
                ),
                make_conn_with_host(
                    "t-2",
                    "tcp",
                    56002,
                    "antlane-t-1",
                    "API.OpenAI.COM.",
                    vec!["HK-01", "Proxy"],
                    50,
                    200,
                ),
                make_conn_with_host(
                    "t-3",
                    "tcp",
                    56003,
                    "antlane-t-1",
                    "8.8.8.8",
                    vec!["HK-01", "Proxy"],
                    20,
                    30,
                ),
                make_conn_with_host(
                    "u-1",
                    "udp",
                    56004,
                    "antlane-t-1",
                    "QUIC.Google.COM.",
                    vec!["HK-01", "Proxy"],
                    60,
                    180,
                ),
                make_conn_with_host(
                    "u-2",
                    "udp",
                    56004,
                    "antlane-t-1",
                    "1.1.1.1",
                    vec!["HK-01", "Proxy"],
                    10,
                    20,
                ),
                make_conn_with_host(
                    "mix-1",
                    "tcp",
                    61101,
                    MIXED_PORT_LISTENER_NAME,
                    "CDN.Example.ORG.",
                    vec!["US-01", "Proxy"],
                    70,
                    330,
                ),
                make_conn_with_host(
                    "wsl-1",
                    "tcp",
                    61102,
                    "antlane-wsl-mixed-lo",
                    "Registry.Npmjs.Org",
                    vec!["JP-01", "Proxy"],
                    80,
                    420,
                ),
                make_conn_with_host(
                    "in-1",
                    "tcp",
                    61103,
                    &custom_inbound,
                    "[2606:4700::1]",
                    vec!["SG-01", "Proxy"],
                    15,
                    25,
                ),
            ],
        };
        collector.reconcile_at_hour(&snap, &[], hour);

        // Tail bytes on tcp_sni and tcp_mihomo_host stay attributed to their resolved domains.
        tcp_sni.add_down(100);
        tcp_mihomo_host.add_down(50);
        drop(tcp_sni);
        drop(tcp_mihomo_host);
        drop(tcp_ip);
        drop(udp_flow);

        let res = collector
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: hour,
                    end_hour_epoch: hour + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();

        fn find_domain<'a>(list: &'a [TrafficDomainStat], name: &str) -> &'a TrafficDomainStat {
            list.iter()
                .find(|d| d.domain == name)
                .unwrap_or_else(|| panic!("missing domain {name} in {:?}", list))
        }

        assert_eq!(find_domain(&res.domains, "github.com").download_bytes, 500);
        assert_eq!(find_domain(&res.domains, "api.openai.com").download_bytes, 250);
        assert_eq!(find_domain(&res.domains, "quic.google.com").download_bytes, 180);
        assert_eq!(find_domain(&res.domains, "cdn.example.org").download_bytes, 330);
        assert_eq!(find_domain(&res.domains, "registry.npmjs.org").download_bytes, 420);
        // Unresolved combines tcp_ip (30) + u-2 (20) + custom listener IPv6 (25) = 75
        assert_eq!(
            find_domain(&res.domains, TRAFFIC_UNRESOLVED_DOMAIN_KEY).download_bytes,
            75
        );
        assert_eq!(
            find_domain(&res.domains, TRAFFIC_UNRESOLVED_DOMAIN_KEY).connections,
            3
        );

        let browser_rule = res
            .rules
            .iter()
            .find(|r| r.rule_key == "rule-browser")
            .unwrap();
        assert_eq!(find_domain(&browser_rule.domains, "github.com").download_bytes, 500);
        assert_eq!(find_domain(&browser_rule.domains, "api.openai.com").download_bytes, 250);
        assert_eq!(
            find_domain(&browser_rule.domains, TRAFFIC_UNRESOLVED_DOMAIN_KEY).download_bytes,
            30
        );

        let mixed_rule = res
            .rules
            .iter()
            .find(|r| r.rule_key == TRAFFIC_MIXED_PORT_KEY)
            .unwrap();
        assert_eq!(find_domain(&mixed_rule.domains, "cdn.example.org").download_bytes, 330);

        let wsl_rule = res
            .rules
            .iter()
            .find(|r| r.rule_key == TRAFFIC_WSL_PROXY_KEY)
            .unwrap();
        assert_eq!(find_domain(&wsl_rule.domains, "registry.npmjs.org").download_bytes, 420);

        let custom_rule = res.rules.iter().find(|r| r.rule_key == custom_key).unwrap();
        assert_eq!(
            find_domain(&custom_rule.domains, TRAFFIC_UNRESOLVED_DOMAIN_KEY).download_bytes,
            25
        );
    }

    #[test]
    fn domain_top_k_folding_caps_hour_and_rule_buckets_and_conserves_totals() {
        let dir = std::env::temp_dir().join(format!("antlane-traffic-topk-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("traffic_stats.json");
        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let hour = current_utc_hour_epoch();

        // Insert > 4x candidate pool (1,100 distinct domains) across multiple rules in one hour
        // to exercise candidate-overflow compaction as well as query/flush strict caps.
        let mut expected_total_up = 0u64;
        let mut expected_total_down = 0u64;
        let mut expected_total_conns = 0u64;
        {
            let mut buckets = collector.buckets.lock().unwrap();
            for i in 0..1100u64 {
                let up = i + 1;
                let down = (i + 1) * 10;
                let rule_idx = i % 10;
                record_delta_locked(
                    &mut buckets,
                    hour,
                    &format!("rule-{rule_idx}"),
                    &format!("Rule {rule_idx}"),
                    "app.exe",
                    "app.exe",
                    "C:\\app.exe",
                    "HK-01",
                    &format!("d-{i:04}.example.com"),
                    up,
                    down,
                    1,
                );
                expected_total_up += up;
                expected_total_down += down;
                expected_total_conns += 1;
            }
            // Heavy latecomer after candidate overflow MUST survive in top 255.
            record_delta_locked(
                &mut buckets,
                hour,
                "rule-0",
                "Rule 0",
                "app.exe",
                "app.exe",
                "C:\\app.exe",
                "HK-01",
                "heavy-latecomer.example.com",
                50_000,
                100_000,
                2,
            );
            expected_total_up += 50_000;
            expected_total_down += 100_000;
            expected_total_conns += 2;

            let bucket = buckets.get(&hour).unwrap();
            assert!(
                bucket.domains.len() <= MAX_DOMAIN_CANDIDATES_PER_HOUR,
                "in-memory candidate pool must remain bounded, got {}",
                bucket.domains.len()
            );
            let mem_sum_down: u64 = bucket.domains.values().map(|c| c.download_bytes).sum();
            assert_eq!(mem_sum_down, expected_total_down);
        }

        // Query strictly enforces 256 global / 64 per-rule caps and conserves totals.
        let snap = collector
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: hour,
                    end_hour_epoch: hour + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(snap.domains.len(), MAX_DOMAINS_PER_HOUR);
        let top_real_domain = snap
            .domains
            .iter()
            .find(|d| d.domain != TRAFFIC_OTHER_DOMAINS_KEY)
            .unwrap();
        assert_eq!(top_real_domain.domain, "heavy-latecomer.example.com");
        assert_eq!(top_real_domain.download_bytes, 100_000);
        assert!(snap.domains.iter().any(|d| d.domain == "d-1099.example.com"));
        assert!(!snap.domains.iter().any(|d| d.domain == "d-0000.example.com"));
        assert!(snap
            .domains
            .iter()
            .any(|d| d.domain == TRAFFIC_OTHER_DOMAINS_KEY));
        let sum_up: u64 = snap.domains.iter().map(|c| c.upload_bytes).sum();
        let sum_down: u64 = snap.domains.iter().map(|c| c.download_bytes).sum();
        let sum_conns: u64 = snap.domains.iter().map(|c| c.connections).sum();
        assert_eq!(sum_up, expected_total_up);
        assert_eq!(sum_down, expected_total_down);
        assert_eq!(sum_conns, expected_total_conns);

        let rule_0 = snap.rules.iter().find(|r| r.rule_key == "rule-0").unwrap();
        assert_eq!(rule_0.domains.len(), MAX_DOMAINS_PER_RULE_HOUR);
        let top_rule_real_domain = rule_0
            .domains
            .iter()
            .find(|d| d.domain != TRAFFIC_OTHER_DOMAINS_KEY)
            .unwrap();
        assert_eq!(top_rule_real_domain.domain, "heavy-latecomer.example.com");
        assert_eq!(top_rule_real_domain.download_bytes, 100_000);
        assert!(rule_0
            .domains
            .iter()
            .any(|d| d.domain == TRAFFIC_OTHER_DOMAINS_KEY));
        let rule_0_sum_down: u64 = rule_0.domains.iter().map(|c| c.download_bytes).sum();
        assert_eq!(rule_0_sum_down, rule_0.download_bytes);

        // Persisted JSON strictly enforces 256 global / 64 per-rule caps.
        collector.dirty.store(true, Ordering::Release);
        collector.flush_now().unwrap();
        let persisted: PersistedTrafficStats =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(persisted.hours.len(), 1);
        assert_eq!(persisted.hours[0].domains.len(), MAX_DOMAINS_PER_HOUR);
        for rule_entry in persisted.hours[0].rules.values() {
            assert!(
                rule_entry.domains.len() <= MAX_DOMAINS_PER_RULE_HOUR,
                "persisted rule domains exceeded cap: {}",
                rule_entry.domains.len()
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sustained_heavy_hitter_ranks_first_and_persisted_json_enforces_strict_caps() {
        let dir = std::env::temp_dir().join(format!("antlane-traffic-hitter-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("traffic_stats.json");
        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let hour = current_utc_hour_epoch();

        {
            let mut buckets = collector.buckets.lock().unwrap();
            // Fill the rule with 64 existing domains × 100 B each.
            for i in 0..64u64 {
                record_delta_locked(
                    &mut buckets,
                    hour,
                    "rule-stream",
                    "StreamApp",
                    "stream.exe",
                    "stream.exe",
                    "C:\\stream.exe",
                    "HK-01",
                    &format!("base-{i:02}.example.com"),
                    0,
                    100,
                    1,
                );
            }
            // Now a new domain receives 20 small deltas × 60 B = 1,200 B total.
            for _ in 0..20 {
                record_delta_locked(
                    &mut buckets,
                    hour,
                    "rule-stream",
                    "StreamApp",
                    "stream.exe",
                    "stream.exe",
                    "C:\\stream.exe",
                    "HK-01",
                    "sustained-heavy.example.com",
                    0,
                    60,
                    1,
                );
            }
        }

        let snap = collector
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: hour,
                    end_hour_epoch: hour + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        let rule = snap
            .rules
            .iter()
            .find(|r| r.rule_key == "rule-stream")
            .unwrap();
        assert_eq!(rule.domains.len(), MAX_DOMAINS_PER_RULE_HOUR);
        assert_eq!(rule.domains[0].domain, "sustained-heavy.example.com");
        assert_eq!(rule.domains[0].download_bytes, 1_200);
        let other = rule
            .domains
            .iter()
            .find(|d| d.domain == TRAFFIC_OTHER_DOMAINS_KEY)
            .expect("tail domains folded into __other_domains__");
        // 2 displaced 100 B base domains folded into __other_domains__; sustained-heavy NOT folded.
        assert_eq!(other.download_bytes, 200);
        assert_eq!(
            rule.domains.iter().map(|d| d.download_bytes).sum::<u64>(),
            64 * 100 + 1_200
        );

        // Flush to disk and verify persisted JSON enforces strict caps and retains #1 heavy hitter.
        collector.dirty.store(true, Ordering::Release);
        collector.flush_now().unwrap();
        let disk_text = fs::read_to_string(&path).unwrap();
        assert!(disk_text.len() <= SOFT_TRAFFIC_STATS_FILE_BYTES);
        let persisted: PersistedTrafficStats = serde_json::from_str(&disk_text).unwrap();
        let persisted_rule = persisted.hours[0].rules.get("rule-stream").unwrap();
        assert_eq!(persisted_rule.domains.len(), MAX_DOMAINS_PER_RULE_HOUR);
        assert_eq!(
            persisted_rule
                .domains
                .get("sustained-heavy.example.com")
                .map(|c| c.download_bytes),
            Some(1_200)
        );
        assert_eq!(
            persisted_rule
                .domains
                .get(TRAFFIC_OTHER_DOMAINS_KEY)
                .map(|c| c.download_bytes),
            Some(200)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn serialize_stats_within_budget_rechecks_after_partial_pass_without_dropping_hours() {
        let base_h = current_utc_hour_epoch() - 40;
        let mut buckets = BTreeMap::new();

        // Hour 0 has 30 domains (will be compacted in Trimmed pass, modified_since_check = 1).
        for d in 0..30u64 {
            record_delta_locked(
                &mut buckets,
                base_h,
                "rule-0",
                "Rule 0",
                "app.exe",
                "app.exe",
                "C:\\app.exe",
                "HK-01",
                &format!("h0-domain-{d:02}.example.com"),
                10,
                (d + 1) * 50,
                1,
            );
        }
        // Hours 1..32 each have only 1 domain (no compaction needed in Trimmed pass).
        // With 32 total hours, check_interval = 32 / 16 = 2 > modified_since_check (1).
        for h_off in 1..32i64 {
            record_delta_locked(
                &mut buckets,
                base_h + h_off,
                "rule-tail",
                "Rule Tail",
                "app.exe",
                "app.exe",
                "C:\\app.exe",
                "HK-01",
                "single.example.com",
                10,
                100,
                1,
            );
        }

        let mut hours: Vec<HourBucket> = buckets.into_values().collect();
        assert_eq!(hours.len(), 32);

        let full_len = serde_json::to_string(&PersistedTrafficStatsRef {
            schema_version: TRAFFIC_STATS_SCHEMA_VERSION,
            hours: hours.as_slice(),
        })
        .unwrap()
        .len();
        // Budget is 1 byte under full JSON size; compacting hour 0 alone suffices.
        let budget = full_len - 1;
        let outcome = serialize_stats_within_budget(&mut hours, budget).unwrap();

        assert!(
            outcome.removed_epochs.is_empty(),
            "no historical hours should be dropped when hour 0 compaction brought JSON within budget; removed {:?}",
            outcome.removed_epochs
        );
        assert_eq!(outcome.compacted_hour, None);
        assert_eq!(hours.len(), 32);
        assert!(outcome.json.len() <= budget);
        assert_eq!(
            outcome.domain_compactions,
            vec![(base_h, DomainCompactionPass::Trimmed)]
        );
    }

    #[test]
    fn soft_disk_compaction_compacts_oldest_hour_domains_before_dropping_hours() {
        let dir = std::env::temp_dir().join(format!("antlane-traffic-soft-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("traffic_stats.json");
        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let base_h = current_utc_hour_epoch() - 6;

        {
            let mut buckets = collector.buckets.lock().unwrap();
            for h_off in 0..6i64 {
                for d in 0..60u64 {
                    record_delta_locked(
                        &mut buckets,
                        base_h + h_off,
                        "rule-1",
                        "Rule 1",
                        "app.exe",
                        "app.exe",
                        "C:\\app.exe",
                        "HK-01",
                        &format!("sub-{d:03}-very-long-domain-label.example.com"),
                        10,
                        (d + 1) * 100,
                        1,
                    );
                }
            }
        }

        let full_len = {
            let buckets = collector.buckets.lock().unwrap();
            let hours: Vec<HourBucket> = buckets.values().cloned().collect();
            serde_json::to_string(&PersistedTrafficStatsRef {
                schema_version: TRAFFIC_STATS_SCHEMA_VERSION,
                hours: hours.as_slice(),
            })
            .unwrap()
            .len()
        };

        // Pick a budget strictly smaller than full_len, where compacting oldest hours' tail
        // domains brings total JSON under budget WITHOUT dropping any hour.
        let soft_budget = full_len / 2;
        collector.flush_now_with_budget(soft_budget).unwrap();

        let disk_len = fs::metadata(&path).unwrap().len() as usize;
        assert!(
            disk_len <= soft_budget,
            "expected disk size {disk_len} <= soft_budget {soft_budget}"
        );

        let buckets = collector.buckets.lock().unwrap();
        assert_eq!(buckets.len(), 6, "no hours should be dropped when domain compaction suffices");
        let oldest = buckets.get(&base_h).unwrap();
        let newest = buckets.get(&(base_h + 5)).unwrap();
        assert!(
            oldest.domains.len() <= 16,
            "oldest hour domains should be compacted, got {}",
            oldest.domains.len()
        );
        assert!(
            newest.domains.len() > oldest.domains.len(),
            "newest hour should retain more domain granularity than oldest"
        );
        // Every hour's total download bytes must remain 100% conserved.
        let expected_per_hour_down: u64 = (0..60u64).map(|d| (d + 1) * 100).sum();
        for h_off in 0..6i64 {
            let b = buckets.get(&(base_h + h_off)).unwrap();
            assert_eq!(b.total.download_bytes, expected_per_hour_down);
            let dom_sum: u64 = b.domains.values().map(|c| c.download_bytes).sum();
            assert_eq!(dom_sum, expected_per_hour_down);
        }
        drop(buckets);

        // Now flush with a tiny budget that cannot fit all 6 hours even after full domain folding ->
        // oldest hours are dropped while newest hour survives.
        let tiny_budget = 600;
        collector.flush_now_with_budget(tiny_budget).unwrap();
        let disk_len_after = fs::metadata(&path).unwrap().len() as usize;
        assert!(disk_len_after <= tiny_budget);
        let buckets = collector.buckets.lock().unwrap();
        assert!(buckets.len() < 6);
        assert!(buckets.contains_key(&(base_h + 5)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn standard_user_query_strips_all_global_and_per_rule_domains() {
        let collector = TrafficStatsCollector::new_in_memory();
        let h = current_utc_hour_epoch();
        let app_rule_id = Uuid::new_v4().to_string();
        let custom_id = Uuid::new_v4();
        let custom_key = traffic_custom_listener_key(custom_id);

        {
            let mut buckets = collector.buckets.lock().unwrap();
            record_delta_locked(
                &mut buckets,
                h,
                &app_rule_id,
                "SecretApp",
                "c:\\secret.exe",
                "secret.exe",
                "C:\\secret.exe",
                "HK-01",
                "internal-secret.corp.example",
                100,
                500,
                2,
            );
            record_delta_locked(
                &mut buckets,
                h,
                TRAFFIC_MIXED_PORT_KEY,
                TRAFFIC_MIXED_PORT_KEY,
                TRAFFIC_MIXED_PORT_KEY,
                TRAFFIC_MIXED_PORT_KEY,
                "",
                "US-01",
                "mixed-target.example.org",
                50,
                250,
                1,
            );
            record_delta_locked(
                &mut buckets,
                h,
                TRAFFIC_WSL_PROXY_KEY,
                TRAFFIC_WSL_PROXY_KEY,
                TRAFFIC_WSL_PROXY_KEY,
                "WSL 2",
                "",
                "JP-01",
                "wsl-registry.example.net",
                30,
                120,
                1,
            );
            record_delta_locked(
                &mut buckets,
                h,
                &custom_key,
                "CustomIn",
                &custom_key,
                "CustomIn",
                "",
                "SG-01",
                "custom-inbound.example.io",
                20,
                80,
                1,
            );
        }

        let windows = [TrafficBucketWindow {
            start_hour_epoch: h,
            end_hour_epoch: h + 1,
        }];
        let cfg = AppConfig::default();

        let elevated = collector.query_for_caller(&windows, &cfg, true).unwrap();
        assert_eq!(elevated.domains.len(), 4);
        assert!(elevated.rules.iter().all(|r| !r.domains.is_empty()));

        let standard = collector.query_for_caller(&windows, &cfg, false).unwrap();
        assert!(
            standard.domains.is_empty(),
            "standard user snapshot.domains must be empty"
        );
        for rule in &standard.rules {
            assert!(
                rule.domains.is_empty(),
                "standard user rule {} domains must be empty",
                rule.rule_key
            );
        }
        let json = serde_json::to_string(&standard).unwrap();
        for forbidden in [
            "internal-secret.corp.example",
            "mixed-target.example.org",
            "wsl-registry.example.net",
            "custom-inbound.example.io",
        ] {
            assert!(
                !json.contains(forbidden),
                "domain '{forbidden}' leaked into standard-user traffic stats: {json}"
            );
        }
    }

    #[test]
    fn flush_if_dirty_uses_incremental_delta_and_reloads_losslessly() {
        let dir = std::env::temp_dir().join(format!("antlane-traffic-delta-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("traffic_stats.json");
        let delta_path = traffic_stats_delta_path(&path);
        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let cur_h = current_utc_hour_epoch();

        {
            let mut buckets = collector.buckets.lock().unwrap();
            for h_off in 1..=24i64 {
                for d in 0..8u64 {
                    record_delta_locked(
                        &mut buckets,
                        cur_h - h_off,
                        "rule-hist",
                        "HistRule",
                        "app.exe",
                        "app.exe",
                        "C:\\app.exe",
                        "HK-01",
                        &format!("hist-{h_off}-{d}.example.com"),
                        100,
                        200,
                        1,
                    );
                }
            }
            record_delta_locked(
                &mut buckets,
                cur_h,
                "rule-cur",
                "CurRule",
                "cur.exe",
                "cur.exe",
                "C:\\cur.exe",
                "JP-01",
                "cur-1.example.com",
                50,
                150,
                1,
            );
        }
        collector.dirty.store(true, Ordering::Release);
        collector.flush_if_dirty().unwrap();
        assert!(path.exists());
        assert!(!delta_path.exists());
        let base_before = fs::read_to_string(&path).unwrap();

        // Update only current hour and call flush_if_dirty -> writes tiny delta.json, leaves base intact
        {
            let mut buckets = collector.buckets.lock().unwrap();
            record_delta_locked(
                &mut buckets,
                cur_h,
                "rule-cur",
                "CurRule",
                "cur.exe",
                "cur.exe",
                "C:\\cur.exe",
                "JP-01",
                "cur-2.example.com",
                25,
                75,
                2,
            );
        }
        collector.dirty.store(true, Ordering::Release);
        collector.flush_if_dirty().unwrap();

        assert!(delta_path.exists());
        let base_after = fs::read_to_string(&path).unwrap();
        assert_eq!(base_after, base_before);
        assert!(
            fs::metadata(&delta_path).unwrap().len() < fs::metadata(&path).unwrap().len()
        );

        let reloaded = TrafficStatsCollector::load_or_new(path.clone());
        let snap = reloaded
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: cur_h - 24,
                    end_hour_epoch: cur_h + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(snap.total_upload_bytes, 24 * 8 * 100 + 75);
        assert_eq!(snap.total_download_bytes, 24 * 8 * 200 + 225);
        assert_eq!(snap.total_connections, 24 * 8 + 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_or_new_ignores_stale_delta_after_checkpoint_or_clear() {
        let dir = std::env::temp_dir().join(format!("antlane-traffic-stale-delta-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("traffic_stats.json");
        let delta_path = traffic_stats_delta_path(&path);
        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let cur_h = current_utc_hour_epoch();

        {
            let mut buckets = collector.buckets.lock().unwrap();
            record_delta_locked(
                &mut buckets,
                cur_h,
                "r",
                "R",
                "a.exe",
                "a.exe",
                "C:\\a.exe",
                "HK",
                "a.example",
                100,
                200,
                1,
            );
        }
        collector.dirty.store(true, Ordering::Release);
        collector.flush_if_dirty().unwrap();

        {
            let mut buckets = collector.buckets.lock().unwrap();
            record_delta_locked(
                &mut buckets,
                cur_h,
                "r",
                "R",
                "a.exe",
                "a.exe",
                "C:\\a.exe",
                "HK",
                "b.example",
                10,
                20,
                1,
            );
        }
        collector.dirty.store(true, Ordering::Release);
        collector.flush_if_dirty().unwrap();
        let stale_delta_bytes = fs::read_to_string(&delta_path).unwrap();

        // Clear writes a newer generation empty base file; re-planting the old delta must be ignored
        collector.clear().unwrap();
        assert!(!delta_path.exists());
        fs::write(&delta_path, &stale_delta_bytes).unwrap();

        let reloaded = TrafficStatsCollector::load_or_new(path.clone());
        let snap = reloaded
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: cur_h - 1,
                    end_hour_epoch: cur_h + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(snap.total_upload_bytes, 0);
        assert_eq!(snap.total_download_bytes, 0);
        assert_eq!(snap.total_connections, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flush_if_dirty_checkpoints_and_cleans_delta_on_hour_rollover() {
        let dir = std::env::temp_dir().join(format!("antlane-traffic-rollover-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("traffic_stats.json");
        let delta_path = traffic_stats_delta_path(&path);
        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let cur_h = current_utc_hour_epoch();

        {
            let mut buckets = collector.buckets.lock().unwrap();
            record_delta_locked(
                &mut buckets,
                cur_h - 1,
                "r",
                "R",
                "a.exe",
                "a.exe",
                "C:\\a.exe",
                "HK",
                "prev.example",
                10,
                20,
                1,
            );
        }
        collector.dirty.store(true, Ordering::Release);
        collector.flush_if_dirty().unwrap();

        // Simulate rollover: pretend previous checkpoint belonged to cur_h - 1 and cur_h is new
        collector.persist_state.lock().unwrap().base_checkpoint_hour = Some(cur_h - 1);
        fs::write(&delta_path, r#"{"schema_version":2,"generation":999,"hours":[]}"#).unwrap();
        {
            let mut buckets = collector.buckets.lock().unwrap();
            record_delta_locked(
                &mut buckets,
                cur_h,
                "r",
                "R",
                "a.exe",
                "a.exe",
                "C:\\a.exe",
                "HK",
                "new.example",
                30,
                40,
                1,
            );
        }
        collector.dirty.store(true, Ordering::Release);
        collector.flush_if_dirty().unwrap();

        assert!(!delta_path.exists());
        let reloaded = TrafficStatsCollector::load_or_new(path.clone());
        let snap = reloaded
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: cur_h - 2,
                    end_hour_epoch: cur_h + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(snap.total_upload_bytes, 40);
        assert_eq!(snap.total_download_bytes, 60);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flush_now_with_budget_reuses_cached_hours_and_compacts_incrementally() {
        let dir = std::env::temp_dir().join(format!("antlane-traffic-cache-budget-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("traffic_stats.json");
        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let base_h = current_utc_hour_epoch() - 4;

        {
            let mut buckets = collector.buckets.lock().unwrap();
            for h_off in 0..4i64 {
                for d in 0..40u64 {
                    record_delta_locked(
                        &mut buckets,
                        base_h + h_off,
                        "rule-1",
                        "Rule 1",
                        "app.exe",
                        "app.exe",
                        "C:\\app.exe",
                        "HK-01",
                        &format!("cached-{d:03}-domain.example.com"),
                        10,
                        (d + 1) * 50,
                        1,
                    );
                }
            }
        }
        // First flush warms cached_hours without compaction
        collector.flush_now().unwrap();
        let warm_len = fs::metadata(&path).unwrap().len() as usize;
        assert_eq!(collector.persist_state.lock().unwrap().cached_hours.len(), 4);

        // Mutate newest hour only and flush with a tighter budget
        {
            let mut buckets = collector.buckets.lock().unwrap();
            record_delta_locked(
                &mut buckets,
                base_h + 3,
                "rule-1",
                "Rule 1",
                "app.exe",
                "app.exe",
                "C:\\app.exe",
                "HK-01",
                "extra-domain.example.com",
                100,
                200,
                1,
            );
        }
        let budget = warm_len / 2;
        collector.flush_now_with_budget(budget).unwrap();
        let disk_len = fs::metadata(&path).unwrap().len() as usize;
        assert!(disk_len <= budget);

        let expected_per_hour_down: u64 = (0..40u64).map(|d| (d + 1) * 50).sum();
        let reloaded = TrafficStatsCollector::load_or_new(path.clone());
        let snap = reloaded
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: base_h,
                    end_hour_epoch: base_h + 4,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(snap.total_download_bytes, expected_per_hour_down * 4 + 200);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compaction_concurrent_write_is_not_lost_on_subsequent_flush() {
        let dir =
            std::env::temp_dir().join(format!("antlane-traffic-compact-race-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("traffic_stats.json");
        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let cur_h = current_utc_hour_epoch();

        // Seed 30 bytes across >16 domains so budget compaction triggers Trimmed/Folded passes.
        {
            let mut buckets = collector.buckets.lock().unwrap();
            for d in 0..30u64 {
                record_delta_locked(
                    &mut buckets,
                    cur_h,
                    "rule-1",
                    "Rule 1",
                    "app.exe",
                    "app.exe",
                    "C:\\app.exe",
                    "HK-01",
                    &format!("race-domain-{d:03}.example.com"),
                    0,
                    1,
                    1,
                );
            }
        }
        collector.flush_now().unwrap();
        let warm_len = fs::metadata(&path).unwrap().len() as usize;
        let tight_budget = warm_len / 2;

        // Simulate a concurrent 7-byte write arriving right before compaction sync-back.
        let collector_for_hook = Arc::clone(&collector);
        collector
            .flush_internal_impl(tight_budget, true, || {
                let mut buckets = collector_for_hook.buckets.lock().unwrap();
                record_delta_locked(
                    &mut buckets,
                    cur_h,
                    "rule-1",
                    "Rule 1",
                    "app.exe",
                    "app.exe",
                    "C:\\app.exe",
                    "HK-01",
                    "concurrent-late.example.com",
                    0,
                    7,
                    1,
                );
            })
            .unwrap();

        {
            let buckets = collector.buckets.lock().unwrap();
            assert_eq!(buckets.get(&cur_h).unwrap().total.download_bytes, 37);
        }
        assert!(collector.dirty.load(Ordering::Acquire));

        let initial_reloaded = TrafficStatsCollector::load_or_new(path.clone());
        let initial_snap = initial_reloaded
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: cur_h,
                    end_hour_epoch: cur_h + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(initial_snap.total_download_bytes, 30);

        // Subsequent incremental flush must re-serialize and persist the 7-byte write.
        collector.flush_if_dirty().unwrap();
        let after_delta = TrafficStatsCollector::load_or_new(path.clone())
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: cur_h,
                    end_hour_epoch: cur_h + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(after_delta.total_download_bytes, 37);

        // Repeat with flush_now() to ensure the full checkpoint path preserves the write too.
        collector.flush_now().unwrap();
        let after_full = TrafficStatsCollector::load_or_new(path.clone())
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: cur_h,
                    end_hour_epoch: cur_h + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(after_full.total_download_bytes, 37);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_full_checkpoint_retry_does_not_downgrade_to_delta() {
        let dir =
            std::env::temp_dir().join(format!("antlane-traffic-ckpt-fail-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("traffic_stats.json");
        let delta_path = traffic_stats_delta_path(&path);
        let blocker_tmp = path.with_extension(format!("{}.json.tmp", std::process::id()));
        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let cur_h = current_utc_hour_epoch();
        let prev_h = cur_h - 1;

        {
            let mut buckets = collector.buckets.lock().unwrap();
            record_delta_locked(
                &mut buckets,
                prev_h,
                "r",
                "R",
                "a.exe",
                "a.exe",
                "C:\\a.exe",
                "HK",
                "old.example",
                10,
                20,
                1,
            );
            record_delta_locked(
                &mut buckets,
                cur_h,
                "r",
                "R",
                "a.exe",
                "a.exe",
                "C:\\a.exe",
                "HK",
                "cur.example",
                30,
                40,
                1,
            );
        }
        collector.flush_now().unwrap();
        assert_eq!(
            collector.persist_state.lock().unwrap().base_checkpoint_hour,
            Some(cur_h)
        );

        // Remove the older hour from memory and inject a full checkpoint write failure.
        {
            let mut buckets = collector.buckets.lock().unwrap();
            buckets.remove(&prev_h);
        }
        collector.dirty.store(true, Ordering::Release);
        fs::create_dir_all(&blocker_tmp).unwrap();

        let err = collector.flush_if_dirty();
        assert!(err.is_err());
        assert!(collector.dirty.load(Ordering::Acquire));
        assert_eq!(
            collector.persist_state.lock().unwrap().base_checkpoint_hour,
            None
        );

        // Remove blocker and retry: must perform a full checkpoint, not a delta write.
        fs::remove_dir_all(&blocker_tmp).unwrap();
        collector.flush_if_dirty().unwrap();
        assert!(!delta_path.exists());

        let reloaded = TrafficStatsCollector::load_or_new(path.clone());
        let snap = reloaded
            .query(
                &[TrafficBucketWindow {
                    start_hour_epoch: prev_h,
                    end_hour_epoch: cur_h + 1,
                }],
                &AppConfig::default(),
            )
            .unwrap();
        assert_eq!(snap.total_upload_bytes, 30);
        assert_eq!(snap.total_download_bytes, 40);
        assert_eq!(reloaded.buckets.lock().unwrap().len(), 1);
        assert!(reloaded.buckets.lock().unwrap().contains_key(&cur_h));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn over_budget_compaction_skips_incompressible_app_only_hours() {
        let dir =
            std::env::temp_dir().join(format!("antlane-traffic-app-only-budget-{}", Uuid::new_v4()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("traffic_stats.json");
        let collector = TrafficStatsCollector::load_or_new(path.clone());
        let base_h = current_utc_hour_epoch() - 4;

        {
            let mut buckets = collector.buckets.lock().unwrap();
            for h_off in 0..4i64 {
                for a in 0..24u64 {
                    record_delta_locked(
                        &mut buckets,
                        base_h + h_off,
                        "rule-app",
                        "App Rule",
                        &format!("app-{a:02}.exe"),
                        &format!("App {a:02}"),
                        &format!("C:\\Apps\\app-{a:02}.exe"),
                        "HK-01",
                        "",
                        10,
                        100 + a,
                        1,
                    );
                }
                if let Some(bucket) = buckets.get_mut(&(base_h + h_off)) {
                    for rule in bucket.rules.values_mut() {
                        rule.domains.clear();
                    }
                }
            }
        }
        collector.flush_now().unwrap();
        let warm_len = fs::metadata(&path).unwrap().len() as usize;
        {
            let persist = collector.persist_state.lock().unwrap();
            assert_eq!(persist.cached_hours.len(), 4);
            for entry in persist.cached_hours.values() {
                assert_eq!(
                    entry.compaction_caps,
                    HourDomainCompactionCaps {
                        can_trim: false,
                        can_fold: false,
                    }
                );
            }
        }

        let tight_budget = warm_len / 2;
        collector.flush_now_with_budget(tight_budget).unwrap();
        let disk_len = fs::metadata(&path).unwrap().len() as usize;
        assert!(disk_len <= tight_budget);

        let surviving_epochs: Vec<i64>;
        {
            let persist = collector.persist_state.lock().unwrap();
            surviving_epochs = persist.cached_hours.keys().copied().collect();
            assert!(!surviving_epochs.is_empty());
            assert!(surviving_epochs.len() < 4);
            for entry in persist.cached_hours.values() {
                assert_eq!(
                    entry.compaction_caps,
                    HourDomainCompactionCaps {
                        can_trim: false,
                        can_fold: false,
                    }
                );
            }
        }

        let reloaded = TrafficStatsCollector::load_or_new(path.clone());
        let reloaded_epochs: Vec<i64> = reloaded.buckets.lock().unwrap().keys().copied().collect();
        assert_eq!(reloaded_epochs, surviving_epochs);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_outbounds_lease_gates_collection_and_clears_on_expiry_failure_or_staleness() {
        use crate::mihomo::{LoopbackIpFamily, MihomoConnectionItem, MihomoConnectionMetadata};

        let collector = TrafficStatsCollector::new_in_memory();
        let snap = MihomoConnectionsSnapshot {
            connections: vec![MihomoConnectionItem {
                id: "mixed-1".into(),
                upload: 0,
                download: 0,
                chains: vec!["Node A".into(), "Proxy".into()],
                rule: String::new(),
                rule_payload: String::new(),
                metadata: MihomoConnectionMetadata {
                    network: "tcp".into(),
                    local_source_family: Some(LoopbackIpFamily::V4),
                    source_port: Some(50001),
                    inbound_name: MIXED_PORT_LISTENER_NAME.into(),
                    inbound_port: Some(7890),
                    ..Default::default()
                },
            }],
        };
        let t0 = Instant::now();

        // 1. Without an active lease, reconcile stores nothing in `local`.
        collector.reconcile_at_hour_with_now(&snap, &[], 0, t0);
        assert!(collector.mixed_live_state.lock().unwrap().local.is_empty());

        // 2. With an active lease, reconcile populates `local` and local_outbounds_at returns it.
        collector.touch_dashboard_local_lease_at(t0);
        collector.reconcile_at_hour_with_now(&snap, &[], 0, t0 + Duration::from_secs(1));
        assert_eq!(collector.local_outbounds_at(&[], t0 + Duration::from_secs(2)).len(), 1);

        // 3. Poll failure clears `local` immediately.
        collector.record_mihomo_poll_failure_at(true, t0 + Duration::from_secs(3));
        assert!(collector.mixed_live_state.lock().unwrap().local.is_empty());

        // 4. Stale snapshot clears `local` immediately on read.
        collector.reconcile_at_hour_with_now(&snap, &[], 0, t0 + Duration::from_secs(4));
        assert_eq!(collector.mixed_live_state.lock().unwrap().local.len(), 1);
        let stale_at = t0 + Duration::from_secs(4) + MIXED_LIVE_SNAPSHOT_STALE_AFTER;
        assert!(collector.local_outbounds_at(&[], stale_at).is_empty());
        assert!(collector.mixed_live_state.lock().unwrap().local.is_empty());

        // 5. Once past DASHBOARD_LOCAL_LEASE_DURATION, reconcile clears `local` and lease.
        collector.reconcile_at_hour_with_now(&snap, &[], 0, stale_at + Duration::from_secs(1));
        assert_eq!(collector.mixed_live_state.lock().unwrap().local.len(), 1);
        let expired_at = stale_at + DASHBOARD_LOCAL_LEASE_DURATION;
        collector.reconcile_at_hour_with_now(&snap, &[], 0, expired_at);
        let state = collector.mixed_live_state.lock().unwrap();
        assert!(state.local.is_empty());
        assert!(state.dashboard_local_until.is_none());
    }

    #[test]
    fn local_outbounds_clears_cached_routes_when_renewing_expired_lease() {
        use crate::mihomo::{LoopbackIpFamily, MihomoConnectionItem, MihomoConnectionMetadata};

        let collector = TrafficStatsCollector::new_in_memory();
        let snap = MihomoConnectionsSnapshot {
            connections: vec![MihomoConnectionItem {
                id: "mixed-1".into(),
                upload: 0,
                download: 0,
                chains: vec!["Node A".into(), "Proxy".into()],
                rule: String::new(),
                rule_payload: String::new(),
                metadata: MihomoConnectionMetadata {
                    network: "tcp".into(),
                    local_source_family: Some(LoopbackIpFamily::V4),
                    source_port: Some(50001),
                    inbound_name: MIXED_PORT_LISTENER_NAME.into(),
                    inbound_port: Some(7890),
                    ..Default::default()
                },
            }],
        };
        let t0 = Instant::now();
        collector.touch_dashboard_local_lease_at(t0);
        // Reconcile succeeds at +9s, so snapshot is still fresh (< 5s) at +10.1s.
        collector.reconcile_at_hour_with_now(&snap, &[], 0, t0 + Duration::from_secs(9));
        let renew_at = t0 + Duration::from_millis(10_100);
        assert!(!TrafficStatsCollector::is_dashboard_local_lease_active(
            &collector.mixed_live_state.lock().unwrap(),
            renew_at,
        ));
        assert!(collector.local_outbounds_at(&[], renew_at).is_empty());
        assert!(collector.mixed_live_state.lock().unwrap().local.is_empty());

        // Renewed lease allows the next reconcile to populate routes again.
        collector.reconcile_at_hour_with_now(&snap, &[], 0, t0 + Duration::from_secs(11));
        assert_eq!(
            collector
                .local_outbounds_at(&[], t0 + Duration::from_secs(12))
                .len(),
            1
        );
    }
}
